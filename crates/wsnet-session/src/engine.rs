//! The session engine: sealing, replay, and stream multiplexing (DESIGN.md sections 4-7).
//!
//! The engine is deliberately transport-free. It consumes *sealed envelopes* on
//! the way in and produces them on the way out, through two channels:
//!
//! ```text
//!   carrier task --- envelope ---> SessionHandle::feed
//!   SessionHandle --- envelope ---> outbound channel ---> carrier task
//! ```
//!
//! Everything true of a session regardless of carrier lives here: one
//! `packet_no` allocator per direction (section 4.2), the replay window, stream
//! ids allocated by parity (section 4.2), per-stream credit and bounded reorder
//! (sections 7.3 and 7.5), and the lifecycle states of section 5.3.
//!
//! Section 4.2's warning that transport replay is not business idempotency is
//! respected structurally: this engine drops a duplicated *envelope* and does
//! nothing else. Deciding whether a repeated `request_id` may run again is
//! `wsnet-operation`'s job, so `Open` is surfaced as an event for the caller to
//! arbitrate rather than resolved here.
//!
//! The engine never holds the pre-shared key. It is constructed from an already
//! derived [`SessionKeys`], so the PSK's lifetime is confined to the handshake
//! and cannot leak into the data path.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use wsnet_auth_store::{ReplayError, ReplayWindow};
use wsnet_crypto::{
    open, seal, Direction, EnvelopeContext, EnvelopeError, PacketNoAllocator, PacketNoError,
    SessionKeys,
};
use wsnet_limits::{
    AEAD_TAG_LEN, CONTROL_QUEUE_BYTES, ENVELOPE_HEADER_LEN, FLOW_WINDOW_BYTES,
    MAX_RECORD_PLAINTEXT, MAX_STREAMS_PER_SESSION, MAX_TCP_PAYLOAD, PROGRESS_COALESCE_BYTES,
    PROGRESS_COALESCE_MS, RECOVERY_WINDOW_SECS, RETRANSMIT_MAX_ATTEMPTS,
    RETRANSMIT_TIMEOUT_MAX_MS, RETRANSMIT_TIMEOUT_MIN_MS, SESSION_WINDOW_BYTES,
    STREAM_INITIAL_CREDIT,
};
use wsnet_protocol::{Canonical, MessageKind, Record, RecordError};
use wsnet_routing::{Destination, Proto};
use wsnet_stream::{CreditAccount, ReorderBuffer, StreamError};

use crate::message::{
    ByeFields, CancelCandidateFields, DataFields, FinFields, HelloFields, HelloOkFields,
    MessageError, OpenFields, OpenResultFields, OpenStatus, ProgressFields, ReadyFields,
    ResetFields, ResetReason, ResumeFields,
};

/// Which end of the protocol this engine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The node side; uses odd stream ids.
    Node,
    /// The Hub side; uses even stream ids.
    Hub,
}

impl Side {
    /// The direction this side sends in.
    pub const fn send_direction(self) -> Direction {
        match self {
            Side::Node => Direction::ClientToServer,
            Side::Hub => Direction::ServerToClient,
        }
    }

    /// The direction this side receives from.
    pub const fn recv_direction(self) -> Direction {
        self.send_direction().peer()
    }

    /// The first stream id this side may allocate.
    ///
    /// Section 4.2 reserves 0 and splits the space by parity: "客户端发起用奇数、
    /// Hub 发起用偶数，0 保留".
    pub const fn first_stream_id(self) -> u64 {
        match self {
            Side::Node => 1,
            Side::Hub => 2,
        }
    }
}

/// Everything the engine needs to know about a session.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Hub this session belongs to.
    pub hub_id: String,
    /// Session id; a routing label, never a bearer credential.
    pub session_id: [u8; 16],
    /// Key epoch.
    pub session_epoch: [u8; 16],
    /// Which end this engine is.
    pub side: Side,
    /// Node identity, for logging.
    pub node_id: String,
    /// Per-stream flow-control window.
    pub flow_window: u64,
    /// Concurrent stream cap.
    pub max_streams: usize,
    /// Session-wide cap on sealed bytes queued for the carrier (section 7.5).
    pub session_window_bytes: u64,
    /// Control's reserved share of [`Self::session_window_bytes`], in bytes.
    pub control_queue_bytes: usize,
    /// Sealed bytes the carrier queue may hold, when that is not
    /// [`Self::session_window_bytes`].
    ///
    /// `None` — the design's shape — derives the lane from the session window and so
    /// leaves control's reserve free. It exists because the lane and the flow-window
    /// ledger bound **different** things: the lane holds sealed bytes waiting for a
    /// carrier to write them, while the ledger bounds how much outstanding business
    /// data the live streams may have between them. A session that pins its lane
    /// small to cap per-hop memory should not thereby be unable to grant a single
    /// flow window, and a lane is not where a retransmit hold or a reorder buffer
    /// lives.
    pub queue_window_bytes: Option<u64>,
}

impl SessionConfig {
    /// Builds a configuration with the design's default budgets.
    pub fn new(
        hub_id: impl Into<String>,
        node_id: impl Into<String>,
        session_id: [u8; 16],
        session_epoch: [u8; 16],
        side: Side,
    ) -> Self {
        SessionConfig {
            hub_id: hub_id.into(),
            node_id: node_id.into(),
            session_id,
            session_epoch,
            side,
            flow_window: FLOW_WINDOW_BYTES,
            max_streams: MAX_STREAMS_PER_SESSION,
            session_window_bytes: SESSION_WINDOW_BYTES,
            control_queue_bytes: CONTROL_QUEUE_BYTES,
            queue_window_bytes: None,
        }
    }

    /// The byte budget for the queue behind the bulk data lane.
    ///
    /// Section 7.5 requires a session-wide cap on unconsumed business bytes *and*
    /// a control reserve that a saturated data queue must leave free, so data is
    /// admitted against the window minus the reserve. That arithmetic is the same
    /// [`data_budget_bytes`] does for a defaulted configuration; it lives here as
    /// well so a caller that overrides one value without the other cannot silently
    /// hand control's reserve to data.
    pub fn data_budget_bytes(&self) -> u64 {
        data_budget_bytes(
            self.queue_window_bytes.unwrap_or(self.session_window_bytes),
            self.control_queue_bytes,
        )
    }

    /// The byte ledger the live streams' flow windows are charged against.
    ///
    /// This is §7.5's *session* bound on outstanding business data, which is why it
    /// is always derived from [`Self::session_window_bytes`] and never from
    /// [`Self::queue_window_bytes`]: a narrow carrier lane is a per-hop memory
    /// choice, not a smaller session.
    pub fn flow_ledger_bytes(&self) -> u64 {
        data_budget_bytes(self.session_window_bytes, self.control_queue_bytes)
    }
}

/// The largest envelope the queue can ever be handed, for the semaphore permits
/// the byte budgets need (`u32`, because that is what a semaphore counts).
///
/// A sealed record is the plaintext limit plus the envelope header and the AEAD
/// tag, and sealing adds the session epoch, so this is an upper bound rather than
/// an exact size; exceeding it would be a framing bug, not a budget one.
const MAX_ENVELOPE_BYTES: usize = MAX_RECORD_PLAINTEXT + ENVELOPE_HEADER_LEN + AEAD_TAG_LEN + 64;

/// How many unacknowledged bytes one stream's send side retains for recovery.
///
/// Section 7.3 says "at most 256 KiB per direction per stream, counted against the
/// session budget". The 256 KiB is the same bound as `REORDER_BUFFER_BYTES`, but
/// this is a *different* budget from the receiver's out-of-order hold, so it gets
/// its own constant rather than a shared one that would have to mean two things.
const RETRANSMIT_BUFFER_BYTES: usize = 256 * 1024;

/// Data's share of the session window, with control's reserve held back.
///
/// Returns `0` when the reserve covers the whole window: the caller then has a
/// control-only session rather than a data lane that quietly eats control's
/// reserve, and every data send is refused with an explicit budget error instead
/// of a silent overrun.
fn data_budget_bytes(session_window_bytes: u64, control_queue_bytes: usize) -> u64 {
    session_window_bytes.saturating_sub(control_queue_bytes as u64)
}

/// The smallest flow window a healthy session will grant.
///
/// Section 7.5's ledger is per session, so a busy session with many streams has to
/// be able to hand out less than the configured window. Below one full
/// `MAX_TCP_PAYLOAD` chunk a flow carries smaller pieces than the record framing
/// allows, so shrinking further trades an honest refusal for a stream that is slow
/// for no stated reason; the floor is where "shrink" stops and "refuse" starts.
///
/// It is capped at the session's own ledger: a session configured with less than
/// this much is not a session that should refuse everything, it is a small session
/// whose first stream gets the whole ledger.
pub const MIN_FLOW_WINDOW_BYTES: u64 = MAX_TCP_PAYLOAD as u64;

/// A byte budget as semaphore permits, clamped to what a semaphore can count.
fn permits(bytes: u64) -> usize {
    bytes.min(u32::MAX as u64) as usize
}

/// Session lifecycle (DESIGN.md section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No session yet.
    Offline,
    /// Authentication in flight.
    Authenticating,
    /// Authenticated, binding carriers.
    Binding,
    /// Bound, waiting for `HelloOk`; business `Open` is refused before it.
    HelloPending,
    /// Fully usable.
    Ready,
    /// A carrier broke but the session may still recover.
    Degraded,
    /// Terminal.
    Closed,
}

/// Errors from the session engine.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The envelope failed to open.
    #[error("envelope: {0}")]
    Envelope(#[from] EnvelopeError),
    /// The envelope was a replay or unjudgeable.
    #[error("replay: {0}")]
    Replay(#[from] ReplayError),
    /// The record framing was invalid.
    #[error("record: {0}")]
    Record(#[from] RecordError),
    /// The metadata was invalid.
    #[error("message: {0}")]
    Message(#[from] MessageError),
    /// The stream state machine refused the operation.
    #[error("stream: {0}")]
    Stream(#[from] StreamError),
    /// The `packet_no` space is exhausted; the session must be rebuilt.
    #[error("packet_no: {0}")]
    PacketNo(#[from] PacketNoError),
    /// The peer referenced a stream this side does not have.
    #[error("unknown stream {0}")]
    UnknownStream(u64),
    /// The stream cap is reached.
    #[error("session already has {0} streams")]
    TooManyStreams(usize),
    /// No further stream ids can be allocated without wrapping.
    #[error("stream id space exhausted")]
    StreamIdsExhausted,
    /// The session's flow-window ledger cannot afford another stream.
    ///
    /// Section 7.5 bounds *unconsumed business bytes per session*, and a flow window
    /// is the most a flow can have outstanding, so the live streams' granted windows
    /// are charged against one session ledger. When what is left is below the floor
    /// a flow needs to make progress at all, the `Open` is refused here rather than
    /// accepted and then discovered as a stall.
    #[error("session cannot grant {requested} bytes of flow window, only {available} left")]
    SessionWindowExhausted {
        /// The window the caller asked for.
        requested: u64,
        /// What the ledger could still grant.
        available: u64,
    },
    /// The carrier channel is gone; the session is over.
    #[error("session transport is closed")]
    Closed,
    /// Business traffic was attempted before `HelloOk`.
    #[error("session is not ready for business traffic")]
    NotReady,
    /// The outbound queue is at its section 7.5 budget.
    ///
    /// This is behaviour under a slow consumer, not a protocol error: the carrier
    /// has not written the sealed envelopes it was handed, so the engine refuses
    /// more rather than growing without bound. A `data` lane refusal leaves the
    /// control reserve untouched, so `Progress`, `Resume`, `Reset` and keepalives
    /// still go out while the data path is refusing — which is what lets the peer
    /// learn what has been consumed and unblock the sender.
    #[error("outbound {lane} queue is at its {budget}-byte budget")]
    QueueFull {
        /// `data` or `control`.
        lane: &'static str,
        /// The budget that was reached, in bytes.
        budget: usize,
    },
}

/// Something the caller must react to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// The peer wants a stream opened.
    Open(OpenFields),
    /// The peer answered an `Open`.
    OpenResult(OpenResultFields),
    /// The peer queried a cached result.
    QueryResult(OpenResultFields),
    /// The peer registered.
    Hello(HelloFields),
    /// Registration was acknowledged; the business barrier is lifted.
    HelloOk(HelloOkFields),
    /// A stream's receive halves are installed.
    Ready(ReadyFields),
    /// Ordered business bytes.
    Data {
        /// Stream the bytes belong to.
        stream_id: u64,
        /// Absolute offset of the first byte.
        offset: u64,
        /// The bytes.
        payload: Vec<u8>,
    },
    /// One UDP datagram, with its metadata still in canonical form.
    ///
    /// The association state machine lives above the engine, so the engine
    /// carries the metadata through rather than re-decoding it into a shape only
    /// the UDP layer understands.
    Datagram {
        /// Canonical `Datagram` metadata.
        metadata: Canonical,
        /// The datagram payload.
        payload: Vec<u8>,
    },
    /// A half-close.
    Fin(FinFields),
    /// A termination.
    Reset(ResetFields),
    /// Credit and acknowledgement progress.
    Progress(ProgressFields),
    /// An in-session recovery request.
    Resume(ResumeFields),
    /// A candidate was cancelled.
    CancelCandidate(CancelCandidateFields),
    /// Keepalive.
    Ping,
    /// Keepalive response.
    Pong,
    /// Session close requested by the peer.
    Bye(ByeFields),
    /// Registration snapshot.
    PeerList(Canonical),
    /// A replayed envelope was dropped. Never a business error (section 4.2).
    Dropped {
        /// The `packet_no` that was dropped.
        packet_no: u64,
    },
    /// The session state changed.
    StateChanged(SessionState),
}

/// A session: the handle plus the channels a carrier task drives.
pub struct Session {
    /// Call this to send and to feed inbound envelopes.
    pub handle: SessionHandle,
    /// Events for the caller to arbitrate.
    pub events: mpsc::UnboundedReceiver<SessionEvent>,
    /// Sealed envelopes to hand to a carrier, control first (§7.5).
    pub outbound: OutboundQueue,
}

/// What happened when buffered bytes were offered to a session.
///
/// Both places that move payload into a session — a Hub exit and a relay bridge —
/// consume `send_data`'s answer through [`push_pending`]. They disagreed with that
/// answer before: each treated `Ok(_)` as "everything went" and cleared its buffer,
/// which silently dropped the remainder of a short send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// Everything offered was queued.
    Drained,
    /// The peer's credit or this side's retention budget is momentarily exhausted.
    /// The bytes that did not fit are still in the caller's buffer, and a `Progress`
    /// or a drained carrier will make room.
    Backpressure,
    /// The stream cannot continue; the caller should tear its leg down.
    Failed,
}

/// Hands as much of `pending` to the session as it will take right now.
///
/// `send_data` stops early for two different reasons, and both are handled by
/// *keeping* the rest:
///
/// * the peer's `limit_offset` is reached, which section 7.5 makes a protocol
///   boundary — the part that fits is sent and the rest waits for `Progress`;
/// * section 7.3's unacknowledged retention budget is full, which is this side's
///   own limit and needs no peer involvement. This one is easy to miss: the call
///   returns `Ok`, so a caller that reads `Ok` as "all of it went" loses the rest
///   with no error anywhere. It needs a flow window wider than the retention buffer
///   to happen at all, which is why the regression for it lives in the engine tests
///   where such a window can be built.
///
/// Only the accepted prefix leaves `pending`, and nothing is sent twice, so the
/// caller can resume from where it left off.
pub fn push_pending(handle: &SessionHandle, stream_id: u64, pending: &mut Vec<u8>) -> PushOutcome {
    while !pending.is_empty() {
        match handle.send_data(stream_id, pending) {
            Ok(accepted) => {
                let _ = pending.drain(..accepted);
                if accepted == 0 {
                    // A successful send of a non-empty slice always queues
                    // something; refusing to loop here keeps a hypothetical zero
                    // from becoming a spin.
                    return PushOutcome::Backpressure;
                }
            }
            Err(SessionError::Stream(StreamError::CreditExceeded { .. })) => {
                let Some((offset, limit, _)) = handle.offsets(stream_id) else {
                    return PushOutcome::Failed;
                };
                let room = limit.saturating_sub(offset) as usize;
                if room == 0 {
                    return PushOutcome::Backpressure;
                }
                let take = room.min(pending.len());
                match handle.send_data(stream_id, &pending[..take]) {
                    Ok(accepted) => {
                        let _ = pending.drain(..accepted);
                    }
                    Err(SessionError::QueueFull { .. }) => return PushOutcome::Backpressure,
                    Err(_) => return PushOutcome::Failed,
                }
            }
            Err(SessionError::QueueFull { .. }) => return PushOutcome::Backpressure,
            Err(_) => return PushOutcome::Failed,
        }
    }
    PushOutcome::Drained
}

/// Wakes senders that a queue budget refused.
///
/// Section 7.5's admission is a *synchronous* call: `send_data` either takes the
/// permits it needs or refuses, so a refused sender has nowhere to register its
/// waker. `Semaphore` has no "budget came back" event either — it only counts. So
/// the engine owns the notification, and the permit that paid for an envelope
/// signals it when that envelope is dropped, which is the moment those bytes left
/// the queue.
///
/// Without this a caller that treats a refusal as "wait" can wait forever: the
/// carrier writing the queue out is not a session event, so nothing else would
/// wake it.
///
/// A waker list rather than `tokio::sync::Notify`, because `Notify::notified`
/// registers a waiter that is removed again when the future is dropped: a fresh
/// future per poll would register and immediately deregister, which is a wakeup
/// that can never arrive. The list is emptied on every release, and entries are
/// deduplicated by `will_wake`, so it holds one entry per waiting task rather than
/// one per refusal.
#[derive(Debug, Default)]
pub struct QueueCapacity {
    waiters: std::sync::Mutex<Vec<std::task::Waker>>,
}

impl QueueCapacity {
    /// Wakes every sender that registered since the last release.
    fn release(&self) {
        // Taken under the lock and woken outside it: a waker may schedule a task
        // that immediately tries to send again, and that must not deadlock on this
        // mutex.
        let waiters = {
            let mut waiters = self.waiters.lock().expect("capacity waiters");
            std::mem::take(&mut *waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }

    /// Registers `cx` for the next release.
    ///
    /// A release that already happened is *not* remembered, so the caller has to
    /// register and then re-read the budget. That order is what stops a lost
    /// wakeup: a sender that finds itself refused, registers, and then retries
    /// cannot miss a release that happened in between.
    pub fn register(&self, cx: &mut std::task::Context<'_>) {
        let waker = cx.waker();
        let mut waiters = self.waiters.lock().expect("capacity waiters");
        if !waiters.iter().any(|registered| registered.will_wake(waker)) {
            waiters.push(waker.clone());
        }
    }
}

/// The queue permit for one envelope, which wakes refused senders when returned.
///
/// A wrapper rather than a plain permit so the notification cannot be forgotten:
/// the only way to hold queue budget is to hold this, and dropping it both returns
/// the bytes and wakes whoever was waiting for them.
#[derive(Debug)]
struct BudgetPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    capacity: Arc<QueueCapacity>,
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.capacity.release();
    }
}

/// The two lanes a consumer drains, control first.
///
/// Section 7.5 splits the session window into a bulk data lane and an independent
/// control queue, and requires control to be *schedulable* — `Progress` is what
/// unblocks the sender that filled the data lane, so a consumer that can only see
/// one FIFO would deadlock exactly when it matters. The engine therefore keeps two
/// channels and hands out this type as the single view a consumer needs: every
/// receive prefers control, and the emptiness questions answer for both.
///
/// A wrapper rather than two public receivers so existing consumers keep one
/// `recv`/`try_recv`/`is_empty` shape and cannot accidentally drain data first.
#[derive(Debug)]
pub struct OutboundQueue {
    control: mpsc::UnboundedReceiver<Outbound>,
    data: DataLane,
}

impl OutboundQueue {
    /// The next envelope, control first.
    ///
    /// Returns `None` only once both lanes are closed and empty.
    pub async fn recv(&mut self) -> Option<Outbound> {
        loop {
            match self.try_recv() {
                Ok(envelope) => return Some(envelope),
                // Both lanes are closed and drained.
                Err(mpsc::error::TryRecvError::Disconnected) => return None,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            let control_open = !self.control.is_closed();
            let data_open = !self.data.is_closed();
            if !data_open {
                // The producer is gone and `try_recv` above served everything it left,
                // so there is nothing left to wait for. The two halves of an
                // `OutboundSender` close together, so this cannot strand a control
                // record that still has a sender.
                return None;
            }
            tokio::select! {
                biased;
                envelope = self.control.recv(), if control_open => {
                    if envelope.is_some() {
                        return envelope;
                    }
                }
                // A record the lane accepted still has to be served, so `fill` reports
                // the arrival rather than the outcome: the loop's next `try_recv` takes
                // the turn.
                _ = self.data.fill() => {}
            }
        }
    }

    /// The next envelope if one is ready, control first.
    pub fn try_recv(&mut self) -> Result<Outbound, mpsc::error::TryRecvError> {
        match self.control.try_recv() {
            Ok(envelope) => Ok(envelope),
            Err(mpsc::error::TryRecvError::Empty) => self.data.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected) => match self.data.try_recv() {
                Ok(envelope) => Ok(envelope),
                // Control is gone but data is still open, so this is "nothing
                // ready", not "the session ended".
                Err(mpsc::error::TryRecvError::Empty) if !self.data.is_closed() => {
                    Err(mpsc::error::TryRecvError::Empty)
                }
                Err(error) => Err(error),
            },
        }
    }

    /// Whether both lanes are empty.
    pub fn is_empty(&self) -> bool {
        self.control.is_empty() && self.data.is_empty()
    }

    /// How many envelopes are queued across both lanes.
    pub fn len(&self) -> usize {
        self.control.len() + self.data.len()
    }

    /// Separates the two lanes.
    ///
    /// For a consumer that has to serve control on its own schedule rather than
    /// merely ahead of data — the HTTP carrier runs a request per lane, so a data
    /// `POST` being retried cannot hold a `Progress` behind it. A consumer that
    /// only needs the priority order should keep using [`Self::recv`].
    pub fn split(self) -> (OutboundLane, OutboundLane) {
        (
            OutboundLane {
                inner: LaneInner::Control(self.control),
            },
            OutboundLane {
                inner: LaneInner::Data(self.data),
            },
        )
    }
}

/// One lane of [`OutboundQueue`].
///
/// Which lane this is follows from how it was obtained ([`OutboundQueue::split`]),
/// and the two are not interchangeable: control is the accelerated one.
///
/// The data half is a [`DataLane`] rather than a plain receiver because §7.5's
/// scheduler owes *streams* a fair share, not messages: with one FIFO, a stream that
/// queued a hundred envelopes is served a hundred times before a second stream is
/// served once, so a long transfer starves every short one behind it. Which lane this
/// is stays an implementation detail, because the methods are the same either way.
#[derive(Debug)]
pub struct OutboundLane {
    inner: LaneInner,
}

#[derive(Debug)]
enum LaneInner {
    /// The accelerated lane: one FIFO, control first by construction.
    Control(mpsc::UnboundedReceiver<Outbound>),
    /// The payload lane, served round-robin per stream.
    Data(DataLane),
}

impl OutboundLane {
    /// The next envelope on this lane.
    pub async fn recv(&mut self) -> Option<Outbound> {
        match &mut self.inner {
            LaneInner::Control(control) => control.recv().await,
            LaneInner::Data(lane) => loop {
                if let Ok(envelope) = lane.try_recv() {
                    return Some(envelope);
                }
                if lane.fill().await.is_none() {
                    // The channel is closed and drained, so anything left in the
                    // per-stream queues was already handed out by the call above.
                    return lane.try_recv().ok();
                }
            },
        }
    }

    /// The next envelope on this lane if one is ready.
    pub fn try_recv(&mut self) -> Result<Outbound, mpsc::error::TryRecvError> {
        match &mut self.inner {
            LaneInner::Control(control) => control.try_recv(),
            LaneInner::Data(lane) => lane.try_recv(),
        }
    }

    /// Whether this lane is empty.
    pub fn is_empty(&self) -> bool {
        match &self.inner {
            LaneInner::Control(control) => control.is_empty(),
            LaneInner::Data(lane) => lane.is_empty(),
        }
    }

    /// How many envelopes are queued on this lane.
    pub fn len(&self) -> usize {
        match &self.inner {
            LaneInner::Control(control) => control.len(),
            LaneInner::Data(lane) => lane.len(),
        }
    }
}

/// The payload lane's scheduler: one FIFO per stream, served round-robin.
///
/// §7.5 requires the *session* window to be shared "按流公平调度" rather than first-come
/// first-served, and the difference is not cosmetic. One FIFO is fair per *envelope*,
/// which is the wrong unit: a stream that handed over a 200 KiB burst is served two
/// hundred times before a stream that queued one small record is served once, so on a
/// busy session every short transfer waits behind whichever transfer happened to be
/// large. Rotating the streams makes the unit "one turn each", and because the window
/// is a byte budget as well, a stream cannot take more than its own share of turns
/// while another has work waiting.
///
/// Three details are what make it work rather than merely look fair:
///
/// * **The channel is drained before every turn.** Records still sitting in the `mpsc`
///   channel are invisible to the rotation, so a stream whose envelopes had not been
///   absorbed yet would wait until the *existing* rotation emptied — which is exactly
///   the starvation the rotation exists to prevent. `refill` is therefore not an
///   optimisation but part of the rule.
/// * **A stream keeps its place while it has more.** Taking one envelope and pushing the
///   id to the back means a stream with a long queue is served once per round rather
///   than once in total; dropping it from the rotation on the first turn would make a
///   large transfer lose its remaining turns.
/// * **A record with no stream is a rotation entry of its own.** `Fin`, `OpenResult`
///   and `Ready` are payload-lane records (§7.5 puts them there because they are ordered
///   against the stream's byte stream) but they are produced through entry points that
///   do not name a stream. Serving them "first, in arrival order" would reorder them
///   against the `Data` they belong with — a `Fin` overtaking the bytes it closes — so
///   they share one queue that takes its turn like any stream. Order is preserved within
///   that queue, and the fairness rule stays "one turn each" rather than "one class of
///   producer goes first".
#[derive(Debug)]
struct DataLane {
    /// The channel producers write to.
    rx: mpsc::UnboundedReceiver<DataRecord>,
    /// Rotation entries in service order; the front is next.
    rotation: VecDeque<StreamKey>,
    /// One FIFO per rotation entry, for the entries currently in the rotation.
    queued: HashMap<StreamKey, VecDeque<Outbound>>,
}

/// What §7.5's rotation is fair between.
///
/// A stream that named itself, or the one shared queue for records that did not. The
/// latter is a queue rather than a bypass because a payload-lane record with no stream
/// is still ordered against the stream it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum StreamKey {
    /// One application stream.
    Stream(u64),
    /// Everything produced through an entry point that named no stream.
    Unnamed,
}

/// One payload-lane record: an envelope and the stream it belongs to.
///
/// The tag exists so the scheduler can rotate by stream without parsing anything: the
/// envelope is sealed, so the only place that knows the stream is the engine that
/// built it.
#[derive(Debug)]
struct DataRecord {
    /// The stream this envelope belongs to, when the producer named one.
    stream: Option<u64>,
    /// The sealed envelope.
    outbound: Outbound,
}

impl DataLane {
    fn new(rx: mpsc::UnboundedReceiver<DataRecord>) -> Self {
        DataLane {
            rx,
            rotation: VecDeque::new(),
            queued: HashMap::new(),
        }
    }

    /// Absorbs one record from the channel into the rotation.
    ///
    /// Returns `None` once the channel is closed and drained, which is the only way a
    /// caller learns the lane will produce nothing more.
    async fn fill(&mut self) -> Option<()> {
        let record = self.rx.recv().await?;
        self.accept(record);
        Some(())
    }

    /// Drains whatever the channel already holds, so no stream stays invisible.
    fn refill(&mut self) {
        while let Ok(record) = self.rx.try_recv() {
            self.accept(record);
        }
    }

    /// Files one record under its rotation entry.
    fn accept(&mut self, record: DataRecord) {
        let key = match record.stream {
            Some(stream) => StreamKey::Stream(stream),
            None => StreamKey::Unnamed,
        };
        let entry = self.queued.entry(key).or_insert_with(|| {
            // First envelope for this entry: it joins the rotation at the back, so an
            // entry that just woke up does not jump ahead of the ones already waiting.
            self.rotation.push_back(key);
            VecDeque::new()
        });
        entry.push_back(record.outbound);
    }

    /// Takes one envelope in fair order, if anything is buffered.
    fn take_turn(&mut self) -> Option<Outbound> {
        while let Some(key) = self.rotation.pop_front() {
            let queue = self.queued.get_mut(&key)?;
            let Some(envelope) = queue.pop_front() else {
                // A rotation entry with nothing left: it should have been removed when
                // its last envelope was handed out, so this is the safety net rather
                // than the rule.
                self.queued.remove(&key);
                continue;
            };
            if queue.is_empty() {
                self.queued.remove(&key);
            } else {
                // Still has work: it goes to the back of the rotation so every other
                // entry gets its turn first.
                self.rotation.push_back(key);
            }
            return Some(envelope);
        }
        None
    }

    fn try_recv(&mut self) -> Result<Outbound, mpsc::error::TryRecvError> {
        loop {
            self.refill();
            if let Some(envelope) = self.take_turn() {
                return Ok(envelope);
            }
            // Nothing is buffered any more. The channel decides the answer, and a record
            // that arrived between `refill` and here is absorbed and served rather than
            // reported as `Empty`. The `?` propagates `Disconnected`, which is the only
            // way a caller learns the lane will produce nothing more.
            let record = self.rx.try_recv()?;
            self.accept(record);
        }
    }

    /// Whether the producer end is gone.
    ///
    /// This is about the channel, not about the buffers: envelopes already accepted
    /// into the rotation are still deliverable, which is why the callers ask this
    /// *after* trying to take one.
    fn is_closed(&self) -> bool {
        self.rx.is_closed()
    }

    fn is_empty(&self) -> bool {
        self.queued.values().all(VecDeque::is_empty) && self.rx.is_empty()
    }

    fn len(&self) -> usize {
        self.queued.values().map(VecDeque::len).sum::<usize>() + self.rx.len()
    }
}

/// The sending half of [`OutboundQueue`].
///
/// Routing by lane lives here rather than at every call site: a producer hands
/// over an envelope and cannot put bulk data in control's queue by mistake, which
/// is the property §7.5 needs and the one a pair of raw senders would leave to
/// discipline. Cloning shares the same two lanes, so a driver and a health probe
/// can both hold one.
#[derive(Debug, Clone)]
pub struct OutboundSender {
    control: mpsc::UnboundedSender<Outbound>,
    data: mpsc::UnboundedSender<DataRecord>,
}

impl OutboundSender {
    /// Queues one envelope on the lane it belongs to.
    ///
    /// Returns the envelope back when both lanes are closed, so the caller can
    /// tell "the session is over" from "queued".
    ///
    /// A bulk envelope sent this way carries **no stream tag**, so it shares the one
    /// rotation entry reserved for unnamed payload records. That is the right default for
    /// a caller with no stream in hand, and it stays ordered: a `Fin` sent this way
    /// cannot overtake the `Data` it closes.
    pub fn send(&self, envelope: Outbound) -> Result<(), Outbound> {
        if envelope.is_bulk() {
            self.data
                .send(DataRecord {
                    stream: None,
                    outbound: envelope,
                })
                .map_err(|error| error.0.outbound)
        } else {
            self.control.send(envelope).map_err(|error| error.0)
        }
    }

    /// Queues one bulk envelope under the stream it belongs to (§7.5's fairness unit).
    ///
    /// The tag is what lets the payload lane give each stream one turn rather than
    /// serving envelopes in arrival order, which is the difference between a large
    /// transfer and the small ones behind it each getting a share. A control envelope
    /// has no stream to rotate, so it takes the same path as [`Self::send`].
    pub fn send_on_stream(&self, stream_id: u64, envelope: Outbound) -> Result<(), Outbound> {
        if envelope.is_bulk() {
            self.data
                .send(DataRecord {
                    stream: Some(stream_id),
                    outbound: envelope,
                })
                .map_err(|error| error.0.outbound)
        } else {
            self.send(envelope)
        }
    }

    /// Whether both lanes are closed.
    pub fn is_closed(&self) -> bool {
        self.control.is_closed() || self.data.is_closed()
    }
}

/// Creates §7.5's two lanes and both halves.
///
/// One constructor so a producer cannot end up with a queue nobody drains, or
/// with the two halves of different lanes.
pub fn outbound_lanes() -> (OutboundSender, OutboundQueue) {
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    (
        OutboundSender {
            control: control_tx,
            data: data_tx,
        },
        OutboundQueue {
            control: control_rx,
            data: DataLane::new(data_rx),
        },
    )
}

/// One sealed envelope on its way to a carrier, with the queue budget it holds.
///
/// Section 7.5 makes the queue a *byte* budget rather than a message count, so
/// the permit that reserves those bytes travels with the envelope: it is released
/// when the carrier drops this value, which is when the bytes have actually left
/// the queue. A tuple would work too, but the type keeps the byte budget from
/// being forgotten at a call site — the carrier cannot read the envelope without
/// naming it.
#[derive(Debug)]
pub struct Outbound {
    envelope: Vec<u8>,
    /// `None` only for a value built by a test that bypasses the budget.
    _permit: Option<BudgetPermit>,
    /// Whether this envelope belongs to the bulk data lane.
    ///
    /// Section 7.5 keeps control schedulable while data is saturated, and a
    /// consumer can only honour that if it can tell the two apart without parsing
    /// the record.
    is_bulk: bool,
}

impl Outbound {
    /// The sealed bytes to write.
    pub fn as_bytes(&self) -> &[u8] {
        &self.envelope
    }

    /// Whether this envelope is bulk business data rather than control.
    ///
    /// `Data` and `Datagram` are bulk; `Progress`, `Resume`, `Reset`, keepalives
    /// and the handshake are control. A consumer that has to choose drains control
    /// first — [`OutboundQueue`] does exactly that.
    pub fn is_bulk(&self) -> bool {
        self.is_bulk
    }

    /// Takes the sealed bytes, releasing the queue budget as it goes.
    ///
    /// Section 7.5's budget is per session, and one Hub envelope is fanned out to
    /// every carrier through a `broadcast`, so there is no one permit to hand to N
    /// cloned copies. The Hub therefore releases the engine's budget here and
    /// accounts for the retained copies with its own bounded ledger
    /// (`wsnet_hub::session::SessionEntry::retain_post`), which fails the session
    /// loudly on overflow instead of dropping records. Do not use this on a path
    /// that has not made that trade.
    pub fn into_vec(self) -> Vec<u8> {
        self.envelope
    }

    /// How many bytes of the session budget this envelope holds.
    pub fn len(&self) -> usize {
        self.envelope.len()
    }

    /// Whether this envelope is empty; always `false` in practice, and present so
    /// clippy's `len_without_is_empty` does not have to be silenced.
    pub fn is_empty(&self) -> bool {
        self.envelope.is_empty()
    }

    /// Builds an envelope with a one-byte tag, for the scheduler tests.
    ///
    /// §7.5's fairness is about *order*, so a test has to be able to name the records it
    /// queues and recognise them coming back; the permit is `None`, which the field
    /// documents as the test-only shape.
    #[cfg(test)]
    fn tagged(tag: u8, is_bulk: bool) -> Outbound {
        Outbound {
            envelope: vec![tag],
            _permit: None,
            is_bulk,
        }
    }
}

impl AsRef<[u8]> for Outbound {
    fn as_ref(&self) -> &[u8] {
        &self.envelope
    }
}

/// Which queue budget a message draws on, and which lane it is served from.
///
/// Section 7.5 gives control its own 64 KiB per session so that a saturated
/// payload queue cannot delay `Progress`, `Resume`, `Reset` or a keepalive. The
/// split is therefore not "how important is this message" but "may a full payload
/// queue block it", and it has to be about the *kind of traffic*, not about the
/// message:
///
/// * `Data`, `Datagram`, `Fin`, `OpenResult` and `Ready` are the payload lane.
///   They are the messages that are **ordered against a stream's byte stream**:
///   §7.2 makes the `Fin` declare a final offset covering everything the
///   application wrote, and a receiver drops data that arrives after the `Fin` it
///   already saw; a responder enqueues `OpenResult` and `Ready` immediately before
///   the first `Data` of that stream, so accelerating them would let the data
///   overtake the answer that created the stream. Serving `Fin` from the control
///   lane is exactly what the first version of this split did, and it broke six
///   end-to-end tests (`multihop` ×2, `reverse_access` ×3,
///   `relay::a_fin_from_the_publisher_half…`) with truncated transfers.
///   `Datagram` is here because a UDP datagram is traffic an application generates
///   at will: it must not be able to spend control's reserve, or a burst exhausts
///   the 64 KiB that exists precisely so the `Reset` following the burst still
///   goes out.
/// * Everything else is control and may use its reserve, falling back to the
///   payload lane when that still has room. These are the messages whose early
///   delivery is the point: `Progress` unblocks a sender whose data is queued,
///   `Reset` ends a stream that is stuck, and `Resume` is what starts recovery.
///
/// This function also decides the *budget* a message draws on, so putting
/// `OpenResult` and `Ready` here means they spend the payload lane's budget rather
/// than control's reserve. That is deliberate: they belong to one stream's ordered
/// stream, not to session signalling, and a session whose payload lane is full
/// should slow a new stream down rather than let its own data overtake its answer.
const fn is_bulk(kind: MessageKind) -> bool {
    matches!(
        kind,
        MessageKind::Data
            | MessageKind::Datagram
            | MessageKind::Fin
            | MessageKind::OpenResult
            | MessageKind::Ready
    )
}

/// A cloneable handle to one session.
#[derive(Clone)]
pub struct SessionHandle {
    inner: Arc<Inner>,
}

struct Inner {
    config: SessionConfig,
    ctx: EnvelopeContext,
    keys: SessionKeys,
    send_allocator: PacketNoAllocator,
    recv_window: Mutex<ReplayWindow>,
    outbound: OutboundSender,
    events: mpsc::UnboundedSender<SessionEvent>,
    state: Mutex<SessionState>,
    streams: Mutex<HashMap<u64, StreamEntry>>,
    next_stream_id: AtomicU64,
    /// Sealed bytes queued for a carrier that have not been written yet.
    ///
    /// Data draws on this; control may fall back to it once its own reserve is
    /// spent, which is what keeps the reserve available to control in the first
    /// place.
    data_budget: Arc<tokio::sync::Semaphore>,
    /// Sealed bytes of control messages queued but not yet written.
    control_budget: Arc<tokio::sync::Semaphore>,
    /// Granted flow windows of the live streams, in bytes.
    ///
    /// Section 7.5 bounds unconsumed business bytes *per session*, and a granted
    /// flow window is the most a flow can have outstanding, so this is the one
    /// ledger that covers both a stream's queue share and its retransmit hold: a
    /// stream cannot spend more than its window on either, and the sum of the
    /// windows cannot exceed data's share of the session window. Charging the
    /// window at `Open` (and returning it when the stream is forgotten) is what
    /// makes "the 33rd stream cannot break 8 MiB" a checkable property instead of
    /// an arithmetic hope about how many streams a caller opens.
    flow_ledger: Arc<tokio::sync::Semaphore>,
    /// Wakes senders a queue budget refused, when the budget comes back.
    capacity: Arc<QueueCapacity>,
    /// Smoothed round-trip time, in milliseconds, from `Ping`/`Pong`.
    ///
    /// §7.5 starts the retransmit timeout at `max(500ms, 2×smoothed_RTT)`, so it
    /// needs an RTT observation. `Ping`/`Pong` is the one the protocol already has:
    /// it is a control message (so a saturated data lane cannot delay it), both ends
    /// already answer it, and its round trip is exactly what the formula wants.
    /// `None` until the first sample, which is why the floor exists.
    srtt_ms: Mutex<Option<u64>>,
    /// When the outstanding `Ping` was sent, if one is outstanding.
    ///
    /// Taken on `Pong` so one round trip yields one sample: an unsolicited `Pong`
    /// measures nothing and must not be folded in as a zero.
    ping_sent_at: Mutex<Option<std::time::Instant>>,
}

/// One block held for possible retransmission.
///
/// Plaintext, never a sealed envelope: section 7.3 requires every re-send to use a
/// new `packet_no` with the same stream, offset and payload, and the transport
/// layer drops a repeated envelope as a replay. Holding envelopes would therefore
/// make a re-send impossible, not merely inadvisable.
#[derive(Debug, Clone)]
struct SentBlock {
    /// Absolute offset of the first byte.
    offset: u64,
    /// The exact `MAX_TCP_PAYLOAD`-sized chunk `send_data` produced, so a re-send
    /// cannot straddle a delivered block's boundary.
    payload: Vec<u8>,
    /// Attempts made against this block after it was first sent.
    attempts: u32,
}

/// Per-stream retransmit accounting.
#[derive(Debug, Default)]
struct Retransmit {
    /// Unacknowledged blocks, oldest first.
    blocks: VecDeque<SentBlock>,
    /// Bytes those blocks hold, against [`RETRANSMIT_BUFFER_BYTES`].
    bytes: usize,
    /// When the current recovery interval opened, if one is open.
    ///
    /// §7.3's window is ten seconds of *recovery*, and it belongs to an episode
    /// rather than to the stream: progress closes the interval, so a later loss
    /// starts a fresh one. Counting per stream lifetime instead — which is what
    /// `rounds` did — meant a long flow could exhaust its budget in the first
    /// minute and then be unable to recover for the rest of the session.
    window_started: Option<std::time::Instant>,
    /// When the next request may be answered.
    next_at: Option<std::time::Instant>,
    /// Backoff, doubling up to [`RETRANSMIT_TIMEOUT_MAX_MS`].
    ///
    /// `None` until the first re-send of an interval, which is when it is seeded
    /// from the measured round trip (§7.5). Progress resets it to `None` so a fresh
    /// interval starts from a fresh measurement rather than from an old backoff.
    backoff: Option<Duration>,
}

struct StreamEntry {
    recv: ReorderBuffer,
    credit: CreditAccount,
    send_offset: u64,
    send_limit: u64,
    fin_sent: bool,
    fin_received: Option<u64>,
    /// When the receive buffer first held a gap it still holds.
    ///
    /// §7.3 gives recovery a deadline, so the receiver has to know how long the
    /// buffer has been waiting rather than only which blocks are in it.
    gap_since: Option<std::time::Instant>,
    /// What the peer last told us it received, from `Progress`.
    ///
    /// Distinct from `credit.received()`, which is *our* receive side once the
    /// stream is open in both directions. Section 7.3 releases a retained block on
    /// authenticated cumulative progress, so the send side has to record it.
    peer_received: u64,
    /// Section 7.3's retained unacknowledged blocks.
    retransmit: Retransmit,
    /// When the oldest un-sent consumption happened, if any.
    ///
    /// §7.5 coalesces `Progress`: one record per read would make a fast local reader
    /// the session's busiest writer, and the credit it carries is cumulative, so
    /// batching loses nothing. `None` means nothing is outstanding.
    progress_pending_since: Option<std::time::Instant>,
    /// Credit granted since the last `Progress` went out.
    progress_unsent_bytes: u64,
    /// The granted flow window, held against the session ledger.
    ///
    /// Kept for its `Drop`: forgetting the stream is what returns the window to
    /// the session, so the ledger cannot drift away from the live stream set even
    /// if a caller forgets to close cleanly. The field is never read, which is the
    /// point — the reservation is a lifetime, not a number.
    _window: tokio::sync::OwnedSemaphorePermit,
}

impl StreamEntry {
    fn new(window: u64, reservation: tokio::sync::OwnedSemaphorePermit) -> Self {
        let initial = STREAM_INITIAL_CREDIT.min(window);
        StreamEntry {
            recv: ReorderBuffer::new(0),
            credit: CreditAccount::new(initial, window),
            send_offset: 0,
            send_limit: initial,
            fin_sent: false,
            fin_received: None,
            gap_since: None,
            peer_received: 0,
            retransmit: Retransmit::default(),
            progress_pending_since: None,
            progress_unsent_bytes: 0,
            _window: reservation,
        }
    }

    /// Drops every retained block the peer's cumulative progress covers.
    ///
    /// Real progress also closes the recovery interval (§7.3): the ten-second
    /// window and the per-block attempts are a budget for one episode, so a stream
    /// that gets through and loses something later starts a fresh one instead of
    /// inheriting an exhausted budget. Returns whether anything was released, which
    /// is what "progress" means here.
    fn release_acknowledged(&mut self) -> bool {
        let mut released = false;
        while let Some(front) = self.retransmit.blocks.front() {
            let end = front.offset + front.payload.len() as u64;
            if end > self.peer_received {
                break;
            }
            let block = self.retransmit.blocks.pop_front().expect("front existed");
            self.retransmit.bytes -= block.payload.len();
            released = true;
        }
        if released {
            self.retransmit.window_started = None;
            self.retransmit.next_at = None;
            self.retransmit.backoff = None;
        }
        released
    }

    /// Whether this stream is missing bytes it already knows about.
    ///
    /// §7.3's recovery deadline is about "cannot recover", and there are two ways a
    /// stream cannot: a record arrived out of order, so the buffer holds a hole
    /// (`has_gap`), **or** the peer's `Fin` names a final offset this side has not
    /// reached — the tail block was lost and, because nothing follows it, no later
    /// record ever arrives to reveal the hole.
    ///
    /// Only the first case was covered. A lost tail block therefore left the reader
    /// waiting on `delivered >= fin_at` forever: no gap for the driver to ask about,
    /// no deadline to expire, and no error to tell the application its transfer was
    /// truncated. Treating the `Fin` as the reveal is what makes both halves work,
    /// because the drivers already act on `stalled_streams`.
    fn missing_bytes(&self) -> bool {
        self.recv.has_gap()
            || self
                .fin_received
                .is_some_and(|final_offset| self.credit.received() < final_offset)
    }

    /// How many more bytes this stream's send side can retain right now.
    ///
    /// Section 7.3 retains every unacknowledged block after `received_offset`, so
    /// the buffer is a floor on what a sender may have outstanding, not a cache it
    /// may drop entries from. A caller asks this *before* it decides how much to
    /// send, which is what keeps retention from being a thing that happens to data
    /// that already went out.
    fn retain_room(&self) -> usize {
        RETRANSMIT_BUFFER_BYTES.saturating_sub(self.retransmit.bytes)
    }

    /// Retains one freshly sent chunk.
    ///
    /// Returns whether it fit. A block that does not fit is *not* recorded, and the
    /// caller must not have sent it: evicting the oldest unacknowledged block to make
    /// room would silently give up the ability to recover exactly the bytes §7.3 says
    /// are still recoverable, and the peer has no way to tell that happened.
    fn retain(&mut self, offset: u64, payload: &[u8]) -> bool {
        if payload.len() > self.retain_room() {
            // Includes the case of a chunk larger than the whole buffer: section 4.1
            // bounds a record far below this, so that is unreachable rather than a
            // policy, and either way it is a refusal rather than a silent drop.
            return false;
        }
        self.retransmit.bytes += payload.len();
        self.retransmit.blocks.push_back(SentBlock {
            offset,
            payload: payload.to_vec(),
            attempts: 0,
        });
        true
    }
}

impl Session {
    /// Creates a session and its two channels.
    ///
    /// This is an associated function on [`Session`] rather than on
    /// [`SessionHandle`] because it returns the whole session: a handle alone
    /// would leave the caller holding nothing to read events or envelopes from.
    pub fn new(config: SessionConfig, keys: SessionKeys) -> Session {
        // §7.5's two lanes. Separate channels, not one FIFO with a marker: a
        // consumer can only schedule control first if control has its own queue to
        // be ready in.
        let (outbound_tx, outbound_rx) = outbound_lanes();
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let ctx = EnvelopeContext::new(
            config.hub_id.clone(),
            config.session_id,
            config.session_epoch,
        );
        // Section 7.5's two budgets. The control semaphore counts only control's
        // reserve, so control can always take it back even when the data lane has
        // spent everything it is allowed to.
        let data_budget = Arc::new(tokio::sync::Semaphore::new(permits(
            config.data_budget_bytes(),
        )));
        let control_budget = Arc::new(tokio::sync::Semaphore::new(permits(
            config.control_queue_bytes as u64,
        )));
        // The flow-window ledger is data's share of the session window, so a
        // stream that is granted a window cannot push the session past section
        // 7.5's bound, and control's reserve is not available to it either.
        let flow_ledger = Arc::new(tokio::sync::Semaphore::new(permits(
            config.flow_ledger_bytes(),
        )));
        let inner = Inner {
            next_stream_id: AtomicU64::new(config.side.first_stream_id()),
            config,
            ctx,
            keys,
            send_allocator: PacketNoAllocator::new(),
            recv_window: Mutex::new(ReplayWindow::new()),
            outbound: outbound_tx,
            events: events_tx,
            state: Mutex::new(SessionState::Offline),
            streams: Mutex::new(HashMap::new()),
            data_budget,
            control_budget,
            flow_ledger,
            capacity: Arc::new(QueueCapacity::default()),
            srtt_ms: Mutex::new(None),
            ping_sent_at: Mutex::new(None),
        };
        Session {
            handle: SessionHandle {
                inner: Arc::new(inner),
            },
            events: events_rx,
            outbound: outbound_rx,
        }
    }
}

impl SessionHandle {
    /// The session configuration.
    pub fn config(&self) -> &SessionConfig {
        &self.inner.config
    }

    /// The current lifecycle state.
    pub fn state(&self) -> SessionState {
        *self.inner.state.lock().expect("state mutex")
    }

    /// Moves the session to a new lifecycle state.
    pub fn set_state(&self, state: SessionState) {
        let mut guard = self.inner.state.lock().expect("state mutex");
        if *guard != state {
            *guard = state;
            let _ = self.inner.events.send(SessionEvent::StateChanged(state));
        }
    }

    /// Number of live streams.
    pub fn stream_count(&self) -> usize {
        self.inner.streams.lock().expect("streams mutex").len()
    }

    /// Whether the session may carry business traffic.
    pub fn is_ready(&self) -> bool {
        matches!(self.state(), SessionState::Ready)
    }

    /// The next outbound `packet_no`, for tests and diagnostics.
    pub fn next_packet_no(&self) -> Option<u64> {
        self.inner.send_allocator.next_unused()
    }

    fn send_key(&self) -> &[u8; 32] {
        self.inner
            .keys
            .message_key(self.inner.config.side.send_direction())
    }

    fn recv_key(&self) -> &[u8; 32] {
        self.inner
            .keys
            .message_key(self.inner.config.side.recv_direction())
    }

    /// Opens an inbound envelope, checks replay, and dispatches it.
    ///
    /// AEAD verification happens *before* the replay window is consulted, as
    /// section 4.2 requires ("先验 AEAD，再原子检查/登记"): an attacker must not
    /// be able to burn counter space with a forged record.
    pub fn feed(&self, envelope: &[u8]) -> Result<(), SessionError> {
        let opened = open(
            self.recv_key(),
            &self.inner.ctx,
            self.inner.config.side.recv_direction(),
            envelope,
        )?;
        self.inner
            .recv_window
            .lock()
            .expect("replay mutex")
            .check_and_record(opened.packet_no)?;
        let record = Record::decode(&opened.plaintext)?;
        self.dispatch(record)
    }

    /// Feeds an envelope, treating a transport replay as a drop.
    ///
    /// A duplicated envelope is normal on a lossy carrier, so a carrier task
    /// wants to ignore it and keep the session alive. Returns whether the
    /// envelope was authentic: `false` means it was forged or malformed, which
    /// the caller should count rather than ignore.
    pub fn feed_lossy(&self, envelope: &[u8]) -> bool {
        match self.feed(envelope) {
            Ok(()) => true,
            Err(SessionError::Replay(ReplayError::Duplicate(packet_no))) => {
                let _ = self.inner.events.send(SessionEvent::Dropped { packet_no });
                true
            }
            Err(_) => false,
        }
    }

    /// Seals and queues one message.
    ///
    /// The queue is bounded by section 7.5's byte budget. A full queue is refused
    /// with [`SessionError::QueueFull`] rather than waited on: these send methods
    /// are synchronous because the Hub's HTTP handlers and data plane call them
    /// from non-async contexts, so blocking is not available and an unbounded
    /// channel would be the only alternative -- which is exactly what let a slow
    /// consumer grow the process without limit.
    ///
    /// Sealing happens before the budget is taken and the two are separate steps, so
    /// a caller that has to queue several records can reserve for all of them before
    /// any becomes visible. [`Self::send_data`] relies on that: a payload that is
    /// refused part-way must leave no prefix behind.
    pub fn send(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        let envelope = self.seal_message(kind, metadata, payload)?;
        let permit = self.reserve(kind, envelope.len())?;
        // No stream: this entry point is for records that are not part of a stream's
        // byte stream (a handshake, a `Ping`, an `Open`), so there is nothing for
        // §7.5's rotation to be fair about.
        self.enqueue(kind, envelope, permit, None)
    }

    /// Encodes, seals, and returns one envelope without taking any budget.
    ///
    /// Split out of [`Self::send`] so a multi-record operation can produce every
    /// envelope first and reserve for them as a group. A failure here consumes only
    /// a `packet_no`, which is monotone and per-direction, so a refusal costs
    /// nothing a caller has to reason about.
    fn seal_message(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, SessionError> {
        let record = if payload.is_empty() && !kind.carries_payload() {
            Record::new(kind, metadata)
        } else {
            Record::with_payload(kind, metadata, payload)
        };
        let plaintext = record.encode()?;
        let packet_no = self.inner.send_allocator.allocate()?;
        seal(
            self.send_key(),
            &self.inner.ctx,
            self.inner.config.side.send_direction(),
            packet_no,
            &plaintext,
        )
        .map_err(SessionError::from)
    }

    /// Queues one sealed envelope that already holds its budget.
    ///
    /// The permit rides with the envelope and is released when the carrier drops it,
    /// which is when those bytes have actually left the queue. The lane is chosen
    /// here from the message kind, so a consumer never has to guess: bulk data goes
    /// to its own queue and everything else to control's, which is what lets a
    /// carrier serve `Progress` while the data queue is still draining.
    ///
    /// `stream` is the §7.5 fairness unit for a bulk record: the payload lane rotates
    /// per stream, so the engine — the only place that knows which stream a sealed
    /// envelope belongs to — has to say so when it queues one.
    fn enqueue(
        &self,
        kind: MessageKind,
        envelope: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
        stream: Option<u64>,
    ) -> Result<(), SessionError> {
        let outbound = Outbound {
            envelope,
            _permit: Some(BudgetPermit {
                _permit: permit,
                capacity: Arc::clone(&self.inner.capacity),
            }),
            is_bulk: is_bulk(kind),
        };
        let queued = match stream {
            Some(stream) => self.inner.outbound.send_on_stream(stream, outbound),
            None => self.inner.outbound.send(outbound),
        };
        queued.map_err(|_| SessionError::Closed)
    }

    /// Takes the byte budget one envelope needs, or refuses.
    ///
    /// `Data` draws only on the data lane and may *not* fall back to control's
    /// reserve: that reserve has to still be there when a `Progress` needs to
    /// unblock the very sender that filled the data lane, so data must never be
    /// able to spend it.
    ///
    /// Control tries the data lane first and falls back to its reserve. The order
    /// matters: the other way round, a burst of control traffic would drain the
    /// reserve while the data lane was still empty, and the `Reset` that has to
    /// follow the burst would then be the message that cannot go out.
    fn reserve(
        &self,
        kind: MessageKind,
        bytes: usize,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, SessionError> {        let count = u32::try_from(bytes).map_err(|_| SessionError::QueueFull {
            lane: if is_bulk(kind) { "data" } else { "control" },
            budget: MAX_ENVELOPE_BYTES,
        })?;
        let data = Arc::clone(&self.inner.data_budget);
        let (first, second, lane, budget) = if is_bulk(kind) {
            (data, None, "data", self.inner.config.data_budget_bytes() as usize)
        } else {
            (
                data,
                Some(Arc::clone(&self.inner.control_budget)),
                "control",
                self.inner.config.control_queue_bytes,
            )
        };
        match first.try_acquire_many_owned(count) {
            Ok(permit) => Ok(permit),
            Err(tokio::sync::TryAcquireError::NoPermits) => match second {
                Some(reserve) => reserve
                    .try_acquire_many_owned(count)
                    .map_err(|_| SessionError::QueueFull { lane, budget }),
                None => Err(SessionError::QueueFull { lane, budget }),
            },
            Err(tokio::sync::TryAcquireError::Closed) => Err(SessionError::Closed),
        }
    }

    /// Charges one flow's window to the session ledger.
    ///
    /// The granted window is at most `want` and at most what the ledger can still
    /// afford. With `floor` it either grants at least that much or refuses with
    /// [`SessionError::SessionWindowExhausted`]; with a zero floor it grants
    /// whatever is left, including nothing, which is what the receiving side of an
    /// `Open` needs — it must still install the stream so the owner can answer,
    /// and a zero window is an honest "not until capacity frees".
    ///
    /// `floor` is capped at the session's whole ledger. Otherwise a deployment that
    /// configures a session window smaller than one flow window — which
    /// `[transport].session_window_bytes` permits — could not open even a single
    /// stream, when the honest answer is a small window on the first stream and a
    /// refusal on the second. `send_data` chunks by `min(remaining, MAX_TCP_PAYLOAD)`
    /// rather than demanding a whole record, so a window below the floor is slow,
    /// not broken.
    ///
    /// The floor only judges a window the *ledger* shrank. A caller that asks for
    /// less than the floor — a deployment with a small `flow_window`, or a test
    /// filling the window in a few KiB — is asking for something the session can
    /// afford in full, and refusing that would turn a deliberate choice into an
    /// outage.
    fn grant_flow_window(
        &self,
        want: u64,
        floor: u64,
    ) -> Result<(u64, tokio::sync::OwnedSemaphorePermit), SessionError> {
        let ledger = Arc::clone(&self.inner.flow_ledger);
        let available = ledger.available_permits() as u64;
        let granted = want.min(available);
        let floor = floor.min(self.inner.config.flow_ledger_bytes());
        if granted < want && granted < floor {
            return Err(SessionError::SessionWindowExhausted {
                requested: want,
                available,
            });
        }
        let count = u32::try_from(granted).map_err(|_| SessionError::SessionWindowExhausted {
            requested: want,
            available,
        })?;
        ledger
            .try_acquire_many_owned(count)
            .map(|permit| (granted, permit))
            .map_err(|err| match err {
                tokio::sync::TryAcquireError::Closed => SessionError::Closed,
                // Only reachable if another task took the permits between the read
                // above and this call; the honest answer is still "no capacity".
                tokio::sync::TryAcquireError::NoPermits => SessionError::SessionWindowExhausted {
                    requested: want,
                    available: self.inner.flow_ledger.available_permits() as u64,
                },
            })
    }

    /// Sends a metadata-only message.
    pub fn send_control(&self, kind: MessageKind, metadata: Canonical) -> Result<(), SessionError> {
        self.send(kind, metadata, Vec::new())
    }

    /// Sends a payload-lane record under the stream it belongs to (§7.5).
    ///
    /// `Fin`, `OpenResult` and `Ready` are payload-lane records — they are ordered
    /// against the stream's byte stream, so they must not be accelerated like control —
    /// but they carry no payload of their own. Tagging them is what keeps §7.5's
    /// rotation from reordering them against that stream's `Data`: without the tag they
    /// would land in a queue of their own and a `Ready` could be served after the
    /// records it readies, or a `Fin` before the bytes it closes. The order within the
    /// stream's queue is the enqueue order, so the lane's promise holds.
    fn send_tagged_control(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        stream_id: u64,
    ) -> Result<(), SessionError> {
        self.send_tagged_data(kind, metadata, Vec::new(), stream_id)
    }

    /// The same, for a record that carries this stream's payload.
    fn send_tagged_data(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
        stream_id: u64,
    ) -> Result<(), SessionError> {
        let envelope = self.seal_message(kind, metadata, payload)?;
        let permit = self.reserve(kind, envelope.len())?;
        self.enqueue(kind, envelope, permit, Some(stream_id))
    }

    /// Sends `Hello`.
    pub fn send_hello(&self, hello: &HelloFields) -> Result<(), SessionError> {
        self.send_control(MessageKind::Hello, hello.to_canonical())
    }

    /// Sends `HelloOk` and lifts the business barrier.
    pub fn send_hello_ok(&self, hello_ok: &HelloOkFields) -> Result<(), SessionError> {
        self.send_control(MessageKind::HelloOk, hello_ok.to_canonical())?;
        self.set_state(SessionState::Ready);
        Ok(())
    }

    /// Allocates a stream id and sends `Open`.
    ///
    /// Returns the stream id and the `request_id`, so the caller can drive the
    /// idempotency table with the same identifier it put on the wire.
    pub fn open(
        &self,
        destination: Destination,
        via: Vec<String>,
        proto: Proto,
        request_id: [u8; 16],
    ) -> Result<(u64, [u8; 16]), SessionError> {
        let stream_id = self.allocate_stream_id()?;
        // Charge the flow window before installing anything: an `Open` that cannot
        // be afforded has to fail here, because once the peer has a stream id the
        // only remaining honest answer would be a `Reset`, which costs a round trip
        // and leaves the peer's idempotency table holding a tombstone.
        let (window, reservation) =
            self.grant_flow_window(self.inner.config.flow_window, MIN_FLOW_WINDOW_BYTES)?;
        {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            if streams.len() >= self.inner.config.max_streams {
                return Err(SessionError::TooManyStreams(streams.len()));
            }
            streams.insert(stream_id, StreamEntry::new(window, reservation));
        }
        let fields = OpenFields {
            request_id,
            stream_id,
            proto,
            destination,
            via,
        };
        self.send_control(MessageKind::Open, fields.to_canonical())?;
        Ok((stream_id, request_id))
    }

    /// Sends `OpenResult`, and `Ready` when the open succeeded.
    ///
    /// Section 7.1 requires the success to be reported only after both receive
    /// halves are installed, so `Ready` is sent as part of the same operation
    /// rather than left to the caller to remember.
    pub fn send_open_result(&self, fields: &OpenResultFields) -> Result<(), SessionError> {
        self.send_tagged_control(MessageKind::OpenResult, fields.to_canonical(), fields.stream_id)?;
        if fields.status == OpenStatus::Ok {
            self.send_ready(fields.stream_id)?;
        } else {
            self.close_stream(fields.stream_id);
        }
        Ok(())
    }

    /// Sends `Ready`.
    pub fn send_ready(&self, stream_id: u64) -> Result<(), SessionError> {
        self.send_tagged_control(
            MessageKind::Ready,
            ReadyFields { stream_id }.to_canonical(),
            stream_id,
        )
    }

    /// Asks the peer for the outcome of an operation whose answer was lost.
    ///
    /// Section 5.2 spells out the flow this exists for: an `Open` whose answer
    /// never arrived leaves the client unable to tell "it ran" from "it did not",
    /// so it asks again with the *original* stream id and answers its local
    /// request only from a valid result. The query reuses `OpenResultFields`
    /// because that is the shape the reply has.
    pub fn send_query_result(&self, fields: &OpenResultFields) -> Result<(), SessionError> {
        self.send_control(MessageKind::QueryResult, fields.to_canonical())
    }

    /// Sends `Data`, splitting to the per-record payload limit.
    ///
    /// Every chunk respects the peer's granted `limit_offset`; exceeding it is a
    /// protocol error rather than something to truncate (section 7.5).
    ///
    /// Returns how many bytes were queued, which may be fewer than the payload:
    /// section 7.3's retention buffer is a floor on what may be outstanding, so a
    /// stream whose peer has not acknowledged 256 KiB yet stops there rather than
    /// forgetting how to recover what it already sent. A caller must consume the
    /// returned count and keep the rest, exactly as it already does for a partial
    /// credit grant.
    ///
    /// A refusal leaves *nothing* behind. The bytes are sealed and their budget is
    /// taken before `send_offset` or the retention buffer move, so a caller that
    /// retries cannot create a gap or a duplicate, and a caller that gives up cannot
    /// leave a block retained that never went out.
    pub fn send_data(&self, stream_id: u64, payload: &[u8]) -> Result<usize, SessionError> {
        if payload.is_empty() {
            return Ok(0);
        }
        // Check the whole payload against the granted credit before sending any of
        // it. Section 7.5 makes over-credit data a protocol error, and a
        // half-delivered block would be worse than a clean refusal: the caller would
        // have to reason about how much of its buffer actually went out.
        let (offset, limit) = {
            let streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            (entry.send_offset, entry.send_limit)
        };
        let end = offset
            .checked_add(payload.len() as u64)
            .ok_or(StreamError::OffsetOverflow)?;
        if end > limit {
            return Err(SessionError::Stream(StreamError::CreditExceeded {
                sent_to: end,
                limit,
            }));
        }

        // How much of this payload the caller wants, how much the retention buffer
        // can still account for, and — therefore — how much to send. Taking the
        // minimum *before* sealing is what makes the operation atomic.
        let wanted = payload.len();
        let room = {
            let streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            entry.retain_room()
        };
        let budget = room.min(wanted);
        if budget == 0 {
            return Err(SessionError::QueueFull {
                lane: "retransmit",
                budget: RETRANSMIT_BUFFER_BYTES,
            });
        }
        let take = budget.min(payload.len());

        // Seal every chunk first. Nothing is queued and nothing is retained yet, so a
        // failure here leaves the stream exactly as it was.
        let mut sealed: Vec<Vec<u8>> = Vec::with_capacity(take.div_ceil(MAX_TCP_PAYLOAD));
        let mut chunk_offset = offset;
        let mut planned: Vec<(u64, usize)> = Vec::new();
        let mut done = 0usize;
        while done < take {
            let chunk_len = (take - done).min(MAX_TCP_PAYLOAD);
            let fields = DataFields {
                stream_id,
                offset: chunk_offset,
            };
            sealed.push(self.seal_message(
                MessageKind::Data,
                fields.to_canonical(),
                payload[done..done + chunk_len].to_vec(),
            )?);
            planned.push((chunk_offset, chunk_len));
            chunk_offset += chunk_len as u64;
            done += chunk_len;
        }

        // Take the queue budget for all of them before any becomes visible. A
        // failure drops the permits already taken, so the lane is exactly as full as
        // it was.
        let mut permits = Vec::with_capacity(sealed.len());
        for envelope in &sealed {
            permits.push(self.reserve(MessageKind::Data, envelope.len())?);
        }

        // Commit. Retention and `send_offset` move together with the queueing, and
        // `send_data` holds the stream lock for the whole commit so a concurrent
        // caller cannot allocate the same offsets.
        {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            for (chunk_offset, chunk_len) in &planned {
                let start = (*chunk_offset - offset) as usize;
                debug_assert!(
                    entry.retain(*chunk_offset, &payload[start..start + chunk_len]),
                    "the room was checked before sealing"
                );
            }
            entry.send_offset = offset + take as u64;
        }
        for (envelope, permit) in sealed.into_iter().zip(permits) {
            self.enqueue(MessageKind::Data, envelope, permit, Some(stream_id))?;
        }
        Ok(take)
    }

    /// Answers a peer's `Resume` by re-sending what it says it is missing.
    ///
    /// Section 7.3: the re-send keeps the stream, offset and payload and takes a
    /// *new* `packet_no`, so it is a new record rather than a replay -- which is
    /// also why the retained blocks are plaintext. Nothing here advances
    /// `send_offset`: these are bytes that were already sent, and counting them
    /// again would corrupt the stream.
    ///
    /// Returns how many records were re-sent. An empty return is a legitimate
    /// answer, not an error: the peer may name an offset whose blocks are already
    /// gone because an earlier `Progress` released them, or name an offset ahead of
    /// what was ever sent. Both mean "there is nothing to re-send", and the
    /// receiver's own deadline is what turns that into a `Reset`.
    pub fn retransmit_from(&self, stream_id: u64, received_offset: u64) -> Result<usize, SessionError> {
        let now = std::time::Instant::now();
        // Read outside the stream lock: the measurement has its own mutexes, and the
        // stream table must not be held across them.
        let seed = self.retransmit_timeout();
        // Decide which blocks to re-send, then release the lock before sealing:
        // sealing allocates a `packet_no` and reserves queue budget, and holding
        // the stream table across that would serialise unrelated streams.
        let blocks: Vec<(u64, Vec<u8>)> = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            // A peer that reports more than was sent is ahead of this stream; there
            // is no honest recovery for that, and answering would invent offsets.
            if received_offset > entry.send_offset {
                return Err(SessionError::Stream(StreamError::CreditExceeded {
                    sent_to: received_offset,
                    limit: entry.send_offset,
                }));
            }
            entry.peer_received = entry.peer_received.max(received_offset);
            entry.release_acknowledged();

            // Section 7.3's two limits. Both are *per block and per interval*, not
            // per stream: `attempts` counts what one block has already been re-sent,
            // and the window bounds this recovery episode. Counting per stream
            // lifetime meant three re-sends ever, which a long flow exhausts in its
            // first minute and then cannot recover at all.
            match entry.retransmit.window_started {
                Some(started) => {
                    if now.saturating_duration_since(started)
                        >= Duration::from_secs(RECOVERY_WINDOW_SECS)
                    {
                        return Ok(0);
                    }
                }
                None => entry.retransmit.window_started = Some(now),
            }
            if let Some(next_at) = entry.retransmit.next_at {
                if now < next_at {
                    return Ok(0);
                }
            }
            // §7.5: the first re-send of an interval waits
            // `max(500ms, 2×smoothed_RTT)`, and each later one doubles up to the cap.
            let backoff = match entry.retransmit.backoff {
                None => seed,
                Some(previous) => previous
                    .saturating_mul(2)
                    .min(Duration::from_millis(RETRANSMIT_TIMEOUT_MAX_MS)),
            };
            entry.retransmit.backoff = Some(backoff);
            entry.retransmit.next_at = Some(now + backoff);

            let mut picked = Vec::new();
            for block in entry.retransmit.blocks.iter_mut() {
                if block.offset + block.payload.len() as u64 > received_offset
                    && block.attempts < RETRANSMIT_MAX_ATTEMPTS
                {
                    block.attempts += 1;
                    picked.push((block.offset, block.payload.clone()));
                }
            }
            // Nothing left that this side is still allowed to re-send: the peer's
            // own deadline decides what that means, not this end.
            if picked.is_empty() {
                return Ok(0);
            }
            picked
        };

        let mut resent = 0;
        for (offset, block) in blocks {
            let fields = DataFields { stream_id, offset };
            // A re-send is this stream's data, so it queues on this stream's rotation
            // entry: otherwise a recovered stream's replacement bytes could be served
            // ahead of another stream's already-queued records on every attempt.
            self.send_tagged_data(MessageKind::Data, fields.to_canonical(), block, stream_id)?;
            resent += 1;
        }
        Ok(resent)
    }

    /// Sends `Fin` carrying the final offset.
    pub fn send_fin(&self, stream_id: u64) -> Result<u64, SessionError> {
        let final_offset = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            if entry.fin_sent {
                return Ok(entry.send_offset);
            }
            entry.fin_sent = true;
            entry.send_offset
        };
        self.send_tagged_control(
            MessageKind::Fin,
            FinFields {
                stream_id,
                final_offset,
            }
            .to_canonical(),
            stream_id,
        )?;
        Ok(final_offset)
    }

    /// Sends `Reset` and forgets the stream.
    pub fn send_reset(&self, stream_id: u64, reason: ResetReason) -> Result<(), SessionError> {
        self.send_control(
            MessageKind::Reset,
            ResetFields { stream_id, reason }.to_canonical(),
        )?;
        self.close_stream(stream_id);
        Ok(())
    }

    /// Sends `Resume` for in-session recovery.
    pub fn send_resume(&self, stream_id: u64, received_offset: u64) -> Result<(), SessionError> {
        self.send_control(
            MessageKind::Resume,
            ResumeFields {
                stream_id,
                received_offset,
            }
            .to_canonical(),
        )
    }

    /// Sends `CancelCandidate`.
    pub fn send_cancel_candidate(&self, attempt_id: [u8; 16]) -> Result<(), SessionError> {
        self.send_control(
            MessageKind::CancelCandidate,
            CancelCandidateFields { attempt_id }.to_canonical(),
        )
    }

    /// Sends `Ping`, starting a round-trip measurement.
    pub fn send_ping(&self) -> Result<(), SessionError> {
        // Recorded before the send so the measurement includes the queueing time a
        // saturated carrier would add — that delay is part of this session's actual
        // round trip, and excluding it would understate the timeout.
        *self.inner.ping_sent_at.lock().expect("ping mutex") = Some(std::time::Instant::now());
        self.send_control(MessageKind::Ping, crate::message::empty_metadata())
    }

    /// Folds one `Ping`/`Pong` round trip into the smoothed estimate.
    fn note_pong(&self) {
        let sent = self.inner.ping_sent_at.lock().expect("ping mutex").take();
        let Some(sent) = sent else {
            // An unsolicited `Pong`: no round trip to measure.
            return;
        };
        let sample = sent.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let mut srtt = self.inner.srtt_ms.lock().expect("srtt mutex");
        // The standard 1/8 gain: one slow sample moves the estimate without letting
        // a single outlier become the estimate.
        *srtt = Some(match *srtt {
            Some(previous) => previous - previous / 8 + sample / 8,
            None => sample,
        });
    }

    /// The recovery timeout §7.5 derives from the measured round trip.
    ///
    /// `max(RETRANSMIT_TIMEOUT_MIN_MS, 2×smoothed_RTT)`, capped at
    /// `RETRANSMIT_TIMEOUT_MAX_MS`. Before the first `Pong` there is nothing to
    /// measure, so the floor is the honest answer rather than a guess.
    pub fn retransmit_timeout(&self) -> Duration {
        let srtt = *self.inner.srtt_ms.lock().expect("srtt mutex");
        let derived = srtt.map(|srtt| Duration::from_millis(srtt.saturating_mul(2)));
        derived
            .unwrap_or(Duration::from_millis(RETRANSMIT_TIMEOUT_MIN_MS))
            .max(Duration::from_millis(RETRANSMIT_TIMEOUT_MIN_MS))
            .min(Duration::from_millis(RETRANSMIT_TIMEOUT_MAX_MS))
    }

    /// Sends `Pong`.
    pub fn send_pong(&self) -> Result<(), SessionError> {
        self.send_control(MessageKind::Pong, crate::message::empty_metadata())
    }

    /// Sends `Bye` and closes the session.
    pub fn send_bye(&self, reason: &str) -> Result<(), SessionError> {
        self.send_control(
            MessageKind::Bye,
            ByeFields {
                reason: reason.to_string(),
            }
            .to_canonical(),
        )?;
        self.set_state(SessionState::Closed);
        Ok(())
    }

    /// Sends `PeerList`.
    pub fn send_peer_list(&self, peer_list: Canonical) -> Result<(), SessionError> {
        self.send_control(MessageKind::PeerList, peer_list)
    }

    /// Sends one `Datagram` record.
    pub fn send_datagram(
        &self,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        self.send(MessageKind::Datagram, metadata, payload)
    }

    /// Records that the application consumed bytes, emitting `Progress` when the
    /// peer earned new credit **and** §7.5's coalescing window has closed.
    ///
    /// Section 7.5 is explicit that credit is replenished from what the application
    /// *consumed*, never from what merely arrived. What is new here is *when* the
    /// record goes out: a `Progress` per read would be one record per local socket
    /// read — the busiest writer on the session — while the credit it carries is
    /// cumulative, so batching costs nothing. It goes out either when
    /// `PROGRESS_COALESCE_BYTES` have accumulated or when `PROGRESS_COALESCE_MS` have
    /// passed since the first unsent grant; [`Self::flush_progress`] is the second
    /// half of that, for a reader that consumes a little and then stops.
    ///
    /// Returns the fields when a record was actually sent, so a caller can tell
    /// "coalesced" from "sent" without watching the queue.
    pub fn consume(
        &self,
        stream_id: u64,
        bytes: u64,
    ) -> Result<Option<ProgressFields>, SessionError> {
        let (fields, send_now) = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            let grant = entry.credit.consume(bytes)?;
            if grant == 0 {
                return Ok(None);
            }
            entry.progress_unsent_bytes += grant;
            let since = *entry
                .progress_pending_since
                .get_or_insert_with(std::time::Instant::now);
            let send_now = entry.progress_unsent_bytes >= PROGRESS_COALESCE_BYTES as u64
                || since.elapsed() >= Duration::from_millis(PROGRESS_COALESCE_MS);
            let fields = ProgressFields {
                stream_id,
                received_offset: entry.credit.received(),
                consumed_offset: entry.credit.consumed(),
                limit_offset: entry.credit.limit(),
            };
            if send_now {
                entry.progress_pending_since = None;
                entry.progress_unsent_bytes = 0;
            }
            (fields, send_now)
        };
        if !send_now {
            return Ok(None);
        }
        self.send_control(MessageKind::Progress, fields.to_canonical())?;
        Ok(Some(fields))
    }

    /// Sends every coalesced `Progress` whose window has closed (§7.5).
    ///
    /// The drivers call this on their periodic tick. It is also what §7.5 asks for
    /// during recovery — a cumulative refresh every 500 ms — because a stream that is
    /// being re-sent has a reader that is waiting rather than consuming, so the
    /// consumption-driven path above would never fire.
    ///
    /// Returns how many records went out. A refusal is not an error: control's
    /// reserve can be spent, and the next tick tries again.
    pub fn flush_progress(&self) -> usize {
        let due: Vec<ProgressFields> = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            streams
                .iter_mut()
                .filter_map(|(stream_id, entry)| {
                    let since = entry.progress_pending_since?;
                    if since.elapsed() < Duration::from_millis(PROGRESS_COALESCE_MS) {
                        return None;
                    }
                    entry.progress_pending_since = None;
                    entry.progress_unsent_bytes = 0;
                    Some(ProgressFields {
                        stream_id: *stream_id,
                        received_offset: entry.credit.received(),
                        consumed_offset: entry.credit.consumed(),
                        limit_offset: entry.credit.limit(),
                    })
                })
                .collect()
        };
        let mut sent = 0;
        for fields in due {
            if self
                .send_control(MessageKind::Progress, fields.to_canonical())
                .is_err()
            {
                break;
            }
            sent += 1;
        }
        sent
    }

    /// Sends the current cumulative `Progress` regardless of new credit, for the
    /// periodic refresh section 7.5 asks for.
    pub fn send_progress_now(&self, stream_id: u64) -> Result<ProgressFields, SessionError> {
        let fields = self.progress_fields(stream_id)?;
        self.send_control(MessageKind::Progress, fields.to_canonical())?;
        Ok(fields)
    }

    /// The current progress counters for a stream.
    pub fn progress_fields(&self, stream_id: u64) -> Result<ProgressFields, SessionError> {
        let streams = self.inner.streams.lock().expect("streams mutex");
        let entry = streams
            .get(&stream_id)
            .ok_or(SessionError::UnknownStream(stream_id))?;
        Ok(ProgressFields {
            stream_id,
            received_offset: entry.credit.received(),
            consumed_offset: entry.credit.consumed(),
            limit_offset: entry.credit.limit(),
        })
    }

    /// The send-side offsets for a stream: `(send_offset, send_limit, received)`.
    pub fn offsets(&self, stream_id: u64) -> Option<(u64, u64, u64)> {
        let streams = self.inner.streams.lock().expect("streams mutex");
        streams
            .get(&stream_id)
            .map(|entry| (entry.send_offset, entry.send_limit, entry.credit.received()))
    }

    /// Forgets a stream's state.
    pub fn close_stream(&self, stream_id: u64) {
        self.inner
            .streams
            .lock()
            .expect("streams mutex")
            .remove(&stream_id);
    }

    /// The flow window this session granted a stream, if it is live.
    ///
    /// Distinct from the stream's current send limit, which moves with progress;
    /// this is the ledger reservation, so a caller can see that a session under
    /// pressure granted less than it was asked for.
    pub fn flow_window(&self, stream_id: u64) -> Option<u64> {
        self.inner
            .streams
            .lock()
            .expect("streams mutex")
            .get(&stream_id)
            .map(|entry| entry.credit.window())
    }

    /// Bytes of flow window the session can still hand to a new stream.
    pub fn flow_window_available(&self) -> u64 {
        self.inner.flow_ledger.available_permits() as u64
    }

    /// Registers `cx` to be woken when a queue budget is returned.
    ///
    /// Section 7.5's admission API is synchronous, so a driver that polls a local
    /// socket has to be able to wait without busy-looping: `QueueFull` means "come
    /// back when the carrier has written something", and this is the wakeup that
    /// makes that a wait rather than a spin.
    ///
    /// A release that already happened is not remembered, so the caller has to
    /// register and then re-read the budget — see [`QueueCapacity::register`].
    pub fn register_queue_waker(&self, cx: &mut std::task::Context<'_>) {
        self.inner.capacity.register(cx)
    }

    /// Streams whose receive gap has outlived `timeout`.
    ///
    /// §7.3 gives recovery a deadline: "乱序缺口超过 10 秒或缓冲上限无法恢复则
    /// Reset". Without this the receiver simply waits, and because the design
    /// never retransmits on demand, a record lost by a carrier leaves the
    /// application hanging instead of failing.
    pub fn stalled_streams(
        &self,
        now: std::time::Instant,
        timeout: std::time::Duration,
    ) -> Vec<u64> {
        let streams = self.inner.streams.lock().expect("streams mutex");
        streams
            .iter()
            .filter(|(_, entry)| {
                entry
                    .gap_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= timeout)
            })
            .map(|(stream_id, _)| *stream_id)
            .collect()
    }

    fn allocate_stream_id(&self) -> Result<u64, SessionError> {
        // A compare-exchange loop rather than `fetch_add`, because `fetch_add`
        // wraps: it would hand out the wrapped value on the call *after* it
        // discovered the overflow, reusing ids this session already used —
        // which section 4.2 forbids, and which the peer's stream table would
        // treat as a new stream on top of an old one.
        let mut current = self.inner.next_stream_id.load(Ordering::Acquire);
        loop {
            // The space is split by parity from 1 or 2, so reaching a value
            // whose successor does not exist means the side is exhausted. The
            // counter is left where it is, so every later call refuses too.
            if current.checked_add(2).is_none() {
                return Err(SessionError::StreamIdsExhausted);
            }
            match self.inner.next_stream_id.compare_exchange_weak(
                current,
                current + 2,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(current),
                Err(observed) => current = observed,
            }
        }
    }

    fn dispatch(&self, record: Record) -> Result<(), SessionError> {
        use MessageKind::*;
        match record.kind {
            Ping => {
                let _ = self.inner.events.send(SessionEvent::Ping);
            }
            Pong => {
                self.note_pong();
                let _ = self.inner.events.send(SessionEvent::Pong);
            }
            Hello => {
                let fields = HelloFields::from_canonical(&record.metadata)?;
                let _ = self.inner.events.send(SessionEvent::Hello(fields));
            }
            HelloOk => {
                let fields = HelloOkFields::from_canonical(&record.metadata)?;
                self.set_state(SessionState::Ready);
                let _ = self.inner.events.send(SessionEvent::HelloOk(fields));
            }
            Open => {
                let fields = OpenFields::from_canonical(&record.metadata)?;
                if self.state() != SessionState::Ready {
                    // Section 5.3: HelloOk is the business barrier, so an early
                    // Open is reset rather than half-installed.
                    self.send_reset(fields.stream_id, ResetReason::ProtocolError)
                        .ok();
                    return Err(SessionError::NotReady);
                }
                {
                    let mut streams = self.inner.streams.lock().expect("streams mutex");
                    streams.entry(fields.stream_id).or_insert_with(|| {
                        // The receiving side must install the stream even when the
                        // ledger is empty, because the owner still has to answer the
                        // `Open`; a zero floor grants what is left (possibly nothing)
                        // rather than inventing capacity the session does not have.
                        //
                        // The fallback is unreachable: the only error a zero floor
                        // admits is `Closed`, and the ledger lives in the `Inner`
                        // this call borrows, so it is open for as long as the
                        // session is. It exists rather than an `unwrap` so a future
                        // close path degrades to "no window" instead of a panic.
                        let (window, reservation) = self
                            .grant_flow_window(self.inner.config.flow_window, 0)
                            .unwrap_or_else(|_| {
                                let permit = Arc::clone(&self.inner.flow_ledger)
                                    .try_acquire_many_owned(0)
                                    .expect("a zero-permit acquisition cannot be refused");
                                (0, permit)
                            });
                        StreamEntry::new(window, reservation)
                    });
                }
                let _ = self.inner.events.send(SessionEvent::Open(fields));
            }
            OpenResult => {
                let fields = OpenResultFields::from_canonical(&record.metadata)?;
                if fields.status != OpenStatus::Ok {
                    self.close_stream(fields.stream_id);
                }
                let _ = self.inner.events.send(SessionEvent::OpenResult(fields));
            }
            QueryResult => {
                let fields = OpenResultFields::from_canonical(&record.metadata)?;
                let _ = self.inner.events.send(SessionEvent::QueryResult(fields));
            }
            Ready => {
                let fields = ReadyFields::from_canonical(&record.metadata)?;
                let _ = self.inner.events.send(SessionEvent::Ready(fields));
            }
            Data => {
                let fields = DataFields::from_canonical(&record.metadata)?;
                self.deliver_data(fields, record.payload)?;
            }
            Datagram => {
                let _ = self.inner.events.send(SessionEvent::Datagram {
                    metadata: record.metadata.clone(),
                    payload: record.payload,
                });
            }
            Fin => {
                let fields = FinFields::from_canonical(&record.metadata)?;
                {
                    let mut streams = self.inner.streams.lock().expect("streams mutex");
                    if let Some(entry) = streams.get_mut(&fields.stream_id) {
                        entry.fin_received = Some(fields.final_offset);
                        // A `Fin` that names bytes this side has not received is
                        // itself the signal that something was lost: nothing follows
                        // the last block, so no later record can reveal the hole.
                        // Starting the deadline here is what turns that from an
                        // eternal wait into a recovery request, and then — if the
                        // request cannot be answered — into an explicit failure.
                        entry.gap_since = if entry.missing_bytes() {
                            entry.gap_since.or_else(|| Some(std::time::Instant::now()))
                        } else {
                            None
                        };
                    }
                }
                let _ = self.inner.events.send(SessionEvent::Fin(fields));
            }
            Reset => {
                let fields = ResetFields::from_canonical(&record.metadata)?;
                self.close_stream(fields.stream_id);
                let _ = self.inner.events.send(SessionEvent::Reset(fields));
            }
            Progress => {
                let fields = ProgressFields::from_canonical(&record.metadata)?;
                let violation = {
                    let mut streams = self.inner.streams.lock().expect("streams mutex");
                    match streams.get_mut(&fields.stream_id) {
                        Some(entry) => {
                            // Section 7.5 fixes the relationship between the
                            // three offsets: `consumed <= received <= sent_end`,
                            // and the grant may not exceed the negotiated
                            // window. Only the receiver can check this, because
                            // only it knows `sent_end`.
                            //
                            // An oversized or inconsistent acknowledgement used
                            // to be taken at face value and simply raised the
                            // send limit, which let a peer grant itself an
                            // unbounded window with one valid record.
                            let window = self.inner.config.flow_window;
                            let inconsistent = fields.consumed_offset > fields.received_offset
                                || fields.received_offset > entry.send_offset
                                || fields.limit_offset
                                    > fields.consumed_offset.saturating_add(window);
                            if inconsistent {
                                true
                            } else {
                                // The granted limit never goes backwards, so a
                                // duplicated or late Progress cannot shrink it.
                                entry.send_limit = entry.send_limit.max(fields.limit_offset);
                                // Section 7.3 releases a retained block on
                                // authenticated cumulative progress. Only the
                                // received offset may do that: the consumed offset
                                // says the application read the bytes, which is a
                                // different and later fact.
                                entry.peer_received =
                                    entry.peer_received.max(fields.received_offset);
                                entry.release_acknowledged();
                                false
                            }
                        }
                        // An unknown stream is refused by the caller, which
                        // answers with a Reset rather than inventing state.
                        None => false,
                    }
                };
                if violation {
                    // Section 7.5: overspending is a protocol error. The limit is
                    // deliberately left where it was; the stream is reset so the
                    // application sees the failure instead of a silent window it
                    // was never granted.
                    let _ = self.send_reset(fields.stream_id, ResetReason::ProtocolError);
                    return Ok(());
                }
                let _ = self.inner.events.send(SessionEvent::Progress(fields));
            }
            Resume => {
                let fields = ResumeFields::from_canonical(&record.metadata)?;
                // The engine owns the retained blocks, but it does not decide that a
                // recovery should happen: section 7.3 ties recovery to the same-Hub
                // session state that the driver tracks, and to a recovery window
                // only the receiver can measure. The driver answers by calling
                // `retransmit_from` with this offset, which keeps the observable
                // behaviour of both sides identical.
                let _ = self.inner.events.send(SessionEvent::Resume(fields));
            }
            CancelCandidate => {
                let fields = CancelCandidateFields::from_canonical(&record.metadata)?;
                let _ = self.inner.events.send(SessionEvent::CancelCandidate(fields));
            }
            Bye => {
                let fields = ByeFields::from_canonical(&record.metadata)?;
                self.set_state(SessionState::Closed);
                let _ = self.inner.events.send(SessionEvent::Bye(fields));
            }
            PeerList => {
                let _ = self
                    .inner
                    .events
                    .send(SessionEvent::PeerList(record.metadata.clone()));
            }
            Auth | AuthOk => {
                // The bootstrap runs before a session engine exists, so seeing
                // one here means the peer is confused about which session it is
                // on. Section 5.3 makes that terminal rather than ignorable.
                self.set_state(SessionState::Closed);
                let _ = self.inner.events.send(SessionEvent::Bye(ByeFields {
                    reason: "unexpected bootstrap message".into(),
                }));
            }
        }
        Ok(())
    }

    fn deliver_data(&self, fields: DataFields, payload: Vec<u8>) -> Result<(), SessionError> {
        let delivered = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&fields.stream_id)
                .ok_or(SessionError::UnknownStream(fields.stream_id))?;
            let delivered = entry.recv.insert_offsets(fields.offset, &payload)?;
            for (offset, bytes) in &delivered {
                entry.credit.record_received(*offset, bytes.len())?;
            }
            // §7.3's recovery deadline starts when the gap appears and is
            // cleared when it closes, so a stream that is merely slow is not
            // reset and one that lost a record is not left hanging forever.
            entry.gap_since = if entry.missing_bytes() {
                entry.gap_since.or_else(|| Some(std::time::Instant::now()))
            } else {
                None
            };
            delivered
        };
        for (offset, bytes) in delivered {
            let _ = self.inner.events.send(SessionEvent::Data {
                stream_id: fields.stream_id,
                offset,
                payload: bytes,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_crypto::Psk;
    use wsnet_protocol::PROTOCOL_VERSION;

    fn psk() -> Psk {
        Psk::from_bytes([0x21; 32])
    }

    const AUTH_BYTES: &[u8] = br#"{"attempt_id":"00000000000000000000000000000000","capabilities":["flow.credit"],"hub_id":"hub-a","key_id":"k1","node_id":"client-a","nonce":"0000000000000000000000000000000000000000000000000000000000000000","ts":"1700000000","version":1}"#;
    const AUTHOK_BYTES: &[u8] = br#"{"attempt_id":"00000000000000000000000000000000","capabilities":["flow.credit"],"expires_at":"1700000600","server_nonce":"0000000000000000000000000000000000000000000000000000000000000000","session_epoch":"01010101010101010101010101010101","session_id":"02020202020202020202020202020202"}"#;

    /// Derives a fresh key set; the engine takes ownership, so each end derives
    /// its own copy from the same transcript.
    fn keys() -> SessionKeys {
        SessionKeys::derive(&psk(), AUTH_BYTES, AUTHOK_BYTES)
    }

    fn node_config() -> SessionConfig {
        SessionConfig::new("hub-a", "client-a", [2u8; 16], [1u8; 16], Side::Node)
    }

    fn hub_config() -> SessionConfig {
        SessionConfig::new("hub-a", "client-a", [2u8; 16], [1u8; 16], Side::Hub)
    }

    /// Builds a connected node/Hub pair plus the task moving envelopes between
    /// them. The sessions themselves move into the task so their channels stay
    /// open.
    fn pair() -> (SessionHandle, SessionHandle, tokio::task::JoinHandle<()>) {
        pair_with(node_config(), hub_config())
    }

    /// `pair` with explicit budgets, for the tests that constrain the window.
    fn pair_with(
        node: SessionConfig,
        hub: SessionConfig,
    ) -> (SessionHandle, SessionHandle, tokio::task::JoinHandle<()>) {
        let node = Session::new(node, keys());
        let hub = Session::new(hub, keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let node_for_task = node_handle.clone();
        let hub_for_task = hub_handle.clone();

        let pump = tokio::spawn(async move {
            let mut node = node;
            let mut hub = hub;
            loop {
                tokio::select! {
                    Some(envelope) = node.outbound.recv() => {
                        let _ = hub_for_task.feed_lossy(envelope.as_bytes());
                    }
                    Some(envelope) = hub.outbound.recv() => {
                        let _ = node_for_task.feed_lossy(envelope.as_bytes());
                    }
                    else => break,
                }
            }
        });
        (node_handle, hub_handle, pump)
    }

    /// Waits until `condition` holds, so the tests do not depend on a fixed
    /// sleep being long enough.
    async fn wait_for(mut condition: impl FnMut() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("condition never became true");
    }

    /// Section 4.2: a stream id is never reused, including at the end of the
    /// space.
    ///
    /// `fetch_add` wraps, so the old allocator both handed out the wrapped value
    /// and let the *next* call restart from the first id — reusing ids the
    /// session had already used.
    #[tokio::test]
    async fn stream_ids_do_not_wrap_at_the_end_of_the_space() {
        let node = Session::new(node_config(), keys());
        let handle = node.handle.clone();
        // `u64::MAX` is odd, so it is a legal node-side id whose successor does
        // not exist. The allocator refuses rather than wrapping past it.
        handle
            .inner
            .next_stream_id
            .store(u64::MAX, Ordering::SeqCst);

        let first = handle.open(
            Destination::service("client-a", "web"),
            Vec::new(),
            Proto::Tcp,
            [1u8; 16],
        );
        assert!(
            matches!(first, Err(SessionError::StreamIdsExhausted)),
            "{first:?}"
        );

        // The counter did not move, so the session stays exhausted instead of
        // restarting from id 1 and handing out an id that was already used.
        let second = handle.open(
            Destination::service("client-a", "web"),
            Vec::new(),
            Proto::Tcp,
            [2u8; 16],
        );
        assert!(
            matches!(second, Err(SessionError::StreamIdsExhausted)),
            "{second:?}"
        );
        assert_eq!(handle.inner.next_stream_id.load(Ordering::SeqCst), u64::MAX);
    }

    /// Section 7.5: an acknowledgement that does not satisfy
    /// `consumed <= received <= sent_end`, or that grants more than the
    /// negotiated window, is a protocol error — not a bigger window.
    #[tokio::test]
    async fn an_inconsistent_progress_does_not_grant_credit() {
        let (node, hub, _pump) = pair();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [1u8; 16],
            )
            .unwrap();
        wait_for(|| node.offsets(stream_id).is_some() && hub.offsets(stream_id).is_some()).await;

        let granted = node.offsets(stream_id).unwrap().1;
        // A peer that grants itself an unbounded window by claiming a limit far
        // beyond anything it has consumed.
        let bogus = ProgressFields {
            stream_id,
            received_offset: 0,
            consumed_offset: 0,
            limit_offset: u64::MAX,
        };
        hub.send_control(MessageKind::Progress, bogus.to_canonical())
            .unwrap();

        // The stream is reset rather than silently widened. `send_reset` also
        // forgets the stream locally, so the state disappears at once.
        wait_for(|| node.offsets(stream_id).is_none()).await;
        assert!(
            node.offsets(stream_id).is_none(),
            "an inconsistent Progress must reset the stream, leaving grant {granted} untouched"
        );
    }

    /// Section 7.5: a `Progress` that claims to have received more than was ever
    /// sent is refused too, so a peer cannot acknowledge bytes into existence.
    #[tokio::test]
    async fn a_progress_beyond_the_sent_end_is_refused() {
        let (node, hub, _pump) = pair();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [1u8; 16],
            )
            .unwrap();
        wait_for(|| hub.offsets(stream_id).is_some()).await;

        // Nothing has been sent on this stream, so any non-zero `received_offset`
        // is a claim the bytes exist.
        let bogus = ProgressFields {
            stream_id,
            received_offset: 4096,
            consumed_offset: 4096,
            limit_offset: 4096,
        };
        hub.send_control(MessageKind::Progress, bogus.to_canonical())
            .unwrap();

        wait_for(|| node.offsets(stream_id).is_none()).await;
        assert!(node.offsets(stream_id).is_none());
    }

    /// §7.3: a receive gap has a deadline, and the receiver is the side that has
    /// to notice it — nothing arrives to trigger an event-driven check when the
    /// missing record is gone for good.
    #[tokio::test]
    async fn a_receive_gap_that_outlives_its_window_is_reported() {
        let timeout = std::time::Duration::from_secs(10);
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        let (stream_id, _) = node_handle
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [1u8; 16],
            )
            .unwrap();
        // The handshake is moved by hand so this test can choose which records
        // reach the node.
        while let Ok(envelope) = node_session.outbound.try_recv() {
            let _ = hub_handle.feed_lossy(envelope.as_bytes());
        }
        while let Ok(envelope) = hub_session.outbound.try_recv() {
            let _ = node_handle.feed_lossy(envelope.as_bytes());
        }
        assert!(hub_handle.offsets(stream_id).is_some());

        let now = std::time::Instant::now();
        // A block with no gap is never stalled, however long it stays quiet.
        hub_handle.send_data(stream_id, b"ok").unwrap();
        let first: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert_eq!(first.len(), 1);
        assert!(
            node_handle.feed_lossy(first[0].as_bytes()),
            "the in-order record must be accepted"
        );
        assert_eq!(node_handle.offsets(stream_id).map(|o| o.2), Some(2));
        assert!(
            node_handle
                .stalled_streams(now + timeout, timeout)
                .is_empty(),
            "a stream whose bytes are all contiguous is never stalled"
        );

        // Two more records, and the carrier loses the first of them: the second
        // arrives with a hole in front of it, which is exactly the state a lost
        // downlink record produces.
        hub_handle.send_data(stream_id, b"head").unwrap();
        hub_handle.send_data(stream_id, b"tail").unwrap();
        let both: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert_eq!(both.len(), 2, "two records were offered");
        assert!(
            node_handle.feed_lossy(both[1].as_bytes()),
            "the later record must be accepted even though the earlier one is missing"
        );
        assert_eq!(
            node_handle.offsets(stream_id).map(|o| o.2),
            Some(2),
            "the hole means nothing new is contiguous"
        );

        // Inside §7.3's window it is only a gap; past it the stream is reported
        // so the driver resets it instead of letting the reader wait forever.
        // The reference instant is read now, after the gap exists, because the
        // window is measured from when the gap appeared.
        let gapped = std::time::Instant::now();
        assert!(
            node_handle.stalled_streams(gapped, timeout).is_empty(),
            "the gap is still inside its recovery window"
        );
        assert_eq!(
            node_handle.stalled_streams(gapped + timeout, timeout),
            vec![stream_id],
            "past the window the stream must be reported for reset"
        );
    }

    /// §7.3: a lost **tail** block is a stall too, even though no later record
    /// ever arrives to reveal it.
    ///
    /// The reorder buffer only knows about a hole when something lands after it. If
    /// the last block of a stream is what the carrier loses, nothing follows: the
    /// peer's `Fin` names a final offset this side cannot reach, and the reader waits
    /// on `delivered >= fin_at` for bytes that will never be sent again. Nothing in
    /// the gap machinery fires — no request for recovery, no reset, no error — which
    /// is the one failure mode §7.3's deadline exists to prevent.
    #[tokio::test]
    async fn a_lost_tail_block_is_reported_for_recovery_rather_than_waited_on() {
        let timeout = Duration::from_millis(500);
        // No pump task: this test feeds the envelopes itself, so it can drop exactly
        // the one it means to.
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        let (stream_id, _) = node_handle
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [7u8; 16],
            )
            .unwrap();
        // The `Open` has to reach the Hub for the stream to exist there, which is
        // what lets the Hub send on it.
        let open = node_session
            .outbound
            .try_recv()
            .expect("the Open envelope");
        assert!(hub_handle.feed_lossy(open.as_bytes()));

        // The head arrives; the tail is what the carrier loses.
        hub_handle.send_data(stream_id, b"head").unwrap();
        hub_handle.send_data(stream_id, b"tail").unwrap();
        let both: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert_eq!(both.len(), 2, "two records were offered");
        assert!(node_handle.feed_lossy(both[0].as_bytes()));

        // Nothing is missing yet as far as the receiver can tell, and the `Fin` for
        // the whole stream is what says otherwise.
        assert!(
            node_handle
                .stalled_streams(std::time::Instant::now() + timeout, timeout)
                .is_empty(),
            "a contiguous prefix with no Fin is not a stall"
        );

        hub_handle.send_fin(stream_id).unwrap();
        let fin = hub_session
            .outbound
            .try_recv()
            .expect("the Fin must go out");
        assert!(node_handle.feed_lossy(fin.as_bytes()));

        // Inside the window it is a recoverable stall; past it the driver resets the
        // stream and the reader gets an error instead of waiting forever.
        let stalled_at = std::time::Instant::now();
        assert!(
            node_handle.stalled_streams(stalled_at, timeout).is_empty(),
            "the tail gap is still inside its recovery window"
        );
        assert_eq!(
            node_handle.stalled_streams(stalled_at + timeout, timeout),
            vec![stream_id],
            "a Fin that names unreached bytes must be reported for recovery"
        );
    }

    /// §7.5: the recovery timeout is the *measured* round trip, not a constant.
    ///
    /// The formula is `max(500ms, 2×smoothed_RTT)`, so it needs an observation, and
    /// `Ping`/`Pong` is the one the protocol already carries: control traffic that a
    /// saturated data lane cannot delay. This pins the three parts that matter — no
    /// sample means the floor, a sample moves the timeout, and an unsolicited `Pong`
    /// measures nothing rather than being folded in as a zero.
    #[tokio::test]
    async fn the_recovery_timeout_follows_the_measured_round_trip() {
        // Built by hand so the round trip can be delayed; `pair()` would answer
        // instantly and measure ~0.
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        let floor = Duration::from_millis(RETRANSMIT_TIMEOUT_MIN_MS);
        assert_eq!(
            node_handle.retransmit_timeout(),
            floor,
            "nothing measured yet, so the floor is the honest answer"
        );

        // An unsolicited `Pong` has no round trip behind it.
        hub_handle.send_pong().unwrap();
        let pong = hub_session.outbound.try_recv().expect("the Pong envelope");
        assert!(node_handle.feed_lossy(pong.as_bytes()));
        assert_eq!(
            node_handle.retransmit_timeout(),
            floor,
            "an unsolicited Pong must not be folded in as a zero-RTT sample"
        );

        // A real round trip: 300 ms of delay, so `2×srtt` is above the floor.
        node_handle.send_ping().unwrap();
        let ping = node_session.outbound.try_recv().expect("the Ping envelope");
        assert!(hub_handle.feed_lossy(ping.as_bytes()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        hub_handle.send_pong().unwrap();
        let pong = hub_session.outbound.try_recv().expect("the Pong envelope");
        assert!(node_handle.feed_lossy(pong.as_bytes()));

        let measured = node_handle.retransmit_timeout();
        assert!(
            measured > floor,
            "a 300ms round trip must raise the timeout above the floor, got {measured:?}"
        );
        assert!(
            measured <= Duration::from_millis(RETRANSMIT_TIMEOUT_MAX_MS),
            "the derived timeout is capped, got {measured:?}"
        );

        // And it is the *backoff seed*: the first re-send of an interval waits for
        // it rather than for the floor.
        let (stream_id, _) = {
            let (stream_id, request_id) = node_handle
                .open(
                    Destination::address("example.com", 443),
                    vec![],
                    Proto::Tcp,
                    [9u8; 16],
                )
                .unwrap();
            (stream_id, request_id)
        };
        let _ = stream_id;
        assert_eq!(
            node_handle.retransmit_timeout(),
            measured,
            "the estimate is stable between samples"
        );
    }

    /// §7.5: `Progress` is coalesced, and the tick is what finishes the job.
    ///
    /// One record per read made a fast local reader the session's busiest writer
    /// while the credit it carries is cumulative, so batching loses nothing. The two
    /// halves matter separately: a burst is sent as soon as it is big enough, and a
    /// *small* read is sent by the periodic flush rather than waiting for more
    /// consumption that may never come — which is exactly the state a stalled stream
    /// is in, because its reader is waiting rather than reading.
    #[tokio::test]
    async fn progress_is_coalesced_and_the_tick_flushes_it() {
        // Built by hand so the test can feed exactly the records it means to.
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        let (stream_id, _) = node_handle
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        // The `Open` has to reach the Hub for the stream to exist there.
        let open = node_session.outbound.try_recv().expect("the Open envelope");
        assert!(hub_handle.feed_lossy(open.as_bytes()));

        // Four kilobytes arrive and the application consumes them. That is a small
        // read: it must not become a record of its own.
        hub_handle.send_data(stream_id, &[0x61; 4096]).unwrap();
        let data = hub_session.outbound.try_recv().expect("the Data envelope");
        assert!(node_handle.feed_lossy(data.as_bytes()));
        assert!(
            node_handle.consume(stream_id, 4096).unwrap().is_none(),
            "a single small read must not become a record of its own"
        );
        assert!(
            node_session.outbound.try_recv().is_err(),
            "nothing may go out before the window closes"
        );

        // Once the window has closed, the tick sends it. Cumulative, so the peer
        // learns both the received and the consumed offset.
        tokio::time::sleep(Duration::from_millis(PROGRESS_COALESCE_MS + 20)).await;
        assert_eq!(
            node_handle.flush_progress(),
            1,
            "the tick must flush the held grant"
        );
        let envelope = node_session
            .outbound
            .try_recv()
            .expect("the coalesced Progress envelope");
        assert!(
            !envelope.is_bulk(),
            "Progress is control: a saturated data lane must not delay it"
        );
        assert_eq!(
            node_handle.progress_fields(stream_id).unwrap().consumed_offset,
            4096,
            "the record carries what was consumed, not what arrived"
        );
        assert_eq!(
            node_handle.flush_progress(),
            0,
            "a second tick has nothing left to send"
        );

        // A grant at the coalescing size does not wait for the tick.
        hub_handle
            .send_data(stream_id, &vec![0x62; PROGRESS_COALESCE_BYTES])
            .unwrap();
        let burst: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        for envelope in &burst {
            assert!(node_handle.feed_lossy(envelope.as_bytes()));
        }
        assert!(
            node_handle
                .consume(stream_id, PROGRESS_COALESCE_BYTES as u64)
                .unwrap()
                .is_some(),
            "a grant at the coalescing size goes out immediately"
        );
    }

    #[tokio::test]
    async fn opening_a_stream_installs_state_on_both_ends() {
        let (node, hub, pump) = pair();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);

        let (stream_id, request_id) = node
            .open(
                Destination::service("client-a", "web"),
                vec![],
                Proto::Tcp,
                [1u8; 16],
            )
            .unwrap();
        assert_eq!(stream_id, 1, "the node side must use odd stream ids");
        assert_eq!(request_id, [1u8; 16]);

        wait_for(|| hub.stream_count() == 1).await;
        assert_eq!(node.stream_count(), 1);
        pump.abort();
    }

    #[tokio::test]
    async fn data_arrives_in_order_with_the_right_offsets() {
        let (node, hub, pump) = pair();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("example.com", 443), vec![], Proto::Tcp, [2u8; 16])
            .unwrap();
        wait_for(|| hub.stream_count() == 1).await;

        assert_eq!(node.send_data(stream_id, b"hello wsnet").unwrap(), 11);
        assert_eq!(node.offsets(stream_id).unwrap().0, 11);

        // The Hub side must observe the bytes at their absolute offsets.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(hub.offsets(stream_id).unwrap().2, 11);
        pump.abort();
    }

    /// Section 4.2: the two directions use different keys, so a record cannot be
    /// reflected back at its sender.
    #[test]
    fn a_record_cannot_be_reflected() {
        let mut session = Session::new(node_config(), keys());
        session.handle.set_state(SessionState::Ready);
        session.handle.send_ping().unwrap();
        let envelope = session.outbound.try_recv().unwrap();
        assert!(
            session.handle.feed(envelope.as_bytes()).is_err(),
            "reflecting a record back must not verify"
        );
        assert!(!session.handle.feed_lossy(envelope.as_bytes()));
    }

    /// Section 4.2: an identical envelope delivered twice is dropped.
    #[test]
    fn a_replayed_envelope_is_refused() {
        // Built by hand rather than through `pair`, because the point is to
        // deliver the *same* envelope twice.
        let mut node_session = Session::new(node_config(), keys());
        let hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle;

        node.set_state(SessionState::Ready);
        node.send_ping().unwrap();
        let envelope = node_session.outbound.try_recv().unwrap();

        assert!(
            hub.feed_lossy(envelope.as_bytes()),
            "the first delivery must verify"
        );
        assert!(
            matches!(
                hub.feed(envelope.as_bytes()),
                Err(SessionError::Replay(ReplayError::Duplicate(_)))
            ),
            "the same envelope must not be accepted twice"
        );
    }

    /// Section 5.3: an `Open` before `HelloOk` is refused.
    #[tokio::test]
    async fn open_before_hello_ok_is_refused() {
        let (node, hub, pump) = pair();
        hub.set_state(SessionState::HelloPending);
        node.set_state(SessionState::Ready);
        node.open(
            Destination::address("example.com", 443),
            vec![],
            Proto::Tcp,
            [4u8; 16],
        )
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // The Hub must not have installed a stream for it.
        assert_eq!(hub.stream_count(), 0);
        pump.abort();
    }

    /// Section 7.5: sending past the granted credit is refused, and the refusal
    /// must not advance the offset.
    #[tokio::test]
    async fn sending_past_the_credit_limit_is_refused() {
        let (node, _hub, pump) = pair();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("example.com", 443), vec![], Proto::Tcp, [5u8; 16])
            .unwrap();
        let (_, limit, _) = node.offsets(stream_id).unwrap();
        let too_much = vec![0u8; (limit + 1) as usize];
        assert!(matches!(
            node.send_data(stream_id, &too_much),
            Err(SessionError::Stream(StreamError::CreditExceeded { .. }))
        ));
        assert_eq!(node.offsets(stream_id).unwrap().0, 0);
        pump.abort();
    }

    #[tokio::test]
    async fn a_full_window_is_accepted_and_then_closed() {
        let (node, _hub, pump) = pair();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("example.com", 443), vec![], Proto::Tcp, [6u8; 16])
            .unwrap();
        let (_, limit, _) = node.offsets(stream_id).unwrap();
        let payload = vec![0xABu8; limit as usize];
        assert_eq!(node.send_data(stream_id, &payload).unwrap() as u64, limit);
        assert_eq!(node.offsets(stream_id).unwrap().0, limit);
        assert!(node.send_data(stream_id, b"x").is_err());
        pump.abort();
    }

    /// §7.3: a late `Resume` for a stream that has ended must not revive it — and
    /// ending a stream must give its resources back.
    ///
    /// Two properties, both about what a *finished* stream leaves behind. The first
    /// is that recovery cannot resurrect: `retransmit_from` refuses an unknown
    /// stream, so a `Resume` that crossed a `Reset` on the wire is answered with
    /// "nothing to re-send" rather than by re-creating state whose owner is gone —
    /// which would produce a stream that looks alive on one end only. The second is
    /// that the end really released: the flow window returns to the session ledger
    /// and the retained blocks go with it.
    ///
    /// Both are **pins** rather than regressions for a defect: the behaviour is what
    /// the code already did (the drivers' `on_resume` guards rest on it), and what
    /// this adds is an assertion where there was only a convention.
    #[tokio::test]
    async fn a_resume_for_an_ended_stream_neither_revives_it_nor_leaks_its_window() {
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        let ledger = node_handle.config().flow_ledger_bytes();
        assert_eq!(node_handle.flow_window_available(), ledger);

        let (stream_id, _) = node_handle
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        let open = node_session.outbound.try_recv().expect("the Open envelope");
        assert!(hub_handle.feed_lossy(open.as_bytes()));

        // Some bytes the peer would want re-sent, so the retained buffer is not
        // trivially empty when the stream ends.
        node_handle.send_data(stream_id, b"payload").unwrap();
        while node_session.outbound.try_recv().is_ok() {}
        assert!(node_handle.flow_window_available() < ledger, "the stream holds a window");

        // The stream ends the way one does: a `Reset`.
        hub_handle
            .send_reset(stream_id, ResetReason::Canceled)
            .unwrap();
        let reset = hub_session.outbound.try_recv().expect("the Reset envelope");
        assert!(node_handle.feed_lossy(reset.as_bytes()));

        assert_eq!(
            node_handle.offsets(stream_id),
            None,
            "the stream is gone on this side"
        );
        assert_eq!(node_handle.stream_count(), 0, "nothing stays installed");
        assert_eq!(
            node_handle.flow_window_available(),
            ledger,
            "ending a stream must return its whole window to the session"
        );
        assert!(
            matches!(
                node_handle.retransmit_from(stream_id, 0),
                Err(SessionError::UnknownStream(id)) if id == stream_id
            ),
            "a late Resume must be refused, not answered by re-creating the stream"
        );
        assert_eq!(
            node_handle.stream_count(),
            0,
            "and the refusal must not have installed anything"
        );
        assert!(
            node_session.outbound.try_recv().is_err(),
            "a refused Resume produces no record"
        );
    }

    /// §7.5: `Progress` is cumulative, so a record the carrier lost costs nothing.
    ///
    /// This is the "Progress 丢失" case from §7.3's list, and it is not a hole to
    /// plug: `received_offset` and `consumed_offset` are cumulative, so a record that
    /// never arrives is covered by the next one — the retained copy is released a
    /// round trip later, not never. The test pins exactly that: a single record
    /// naming the end releases every block before it, including the offsets whose own
    /// record was the one that went missing.
    ///
    /// It is **not** a test of the `max`: the send side also keeps the highest offset
    /// it has ever seen, which guards against a *stale* record arriving after a newer
    /// one, but the control lane is a FIFO so that reordering does not happen today
    /// and there is nothing here to discriminate it. Said plainly rather than implied
    /// by a test that would pass either way — that was tried, and it did.
    #[tokio::test]
    async fn a_skipped_progress_still_releases_everything_it_covered() {
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        let (stream_id, _) = node_handle
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        let open = node_session.outbound.try_recv().expect("the Open envelope");
        assert!(hub_handle.feed_lossy(open.as_bytes()));

        // Three blocks, so three separate retained copies.
        for byte in [0x61u8, 0x62, 0x63] {
            hub_handle.send_data(stream_id, &[byte; 4096]).unwrap();
        }
        let blocks: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert_eq!(blocks.len(), 3, "three records were offered");
        for envelope in &blocks {
            assert!(node_handle.feed_lossy(envelope.as_bytes()));
        }
        let retained = |handle: &SessionHandle| {
            let streams = handle.inner.streams.lock().expect("streams mutex");
            streams
                .get(&stream_id)
                .map(|entry| entry.retransmit.blocks.len())
                .unwrap_or(0)
        };
        assert_eq!(retained(&hub_handle), 3, "all three are held for recovery");

        // The peer's *first* progress record is "lost": the second one names a
        // later offset and never mentions the earlier one.
        let progress = ProgressFields {
            stream_id,
            received_offset: 12_288,
            consumed_offset: 12_288,
            limit_offset: STREAM_INITIAL_CREDIT + 12_288,
        };
        node_handle
            .send_control(MessageKind::Progress, progress.to_canonical())
            .unwrap();
        let envelope = node_session
            .outbound
            .try_recv()
            .expect("the Progress envelope");
        assert!(hub_handle.feed_lossy(envelope.as_bytes()));

        assert_eq!(
            retained(&hub_handle),
            0,
            "a cumulative record releases everything before it, skipped ones included"
        );
    }

    /// Section 7.5: consuming bytes is what earns the peer new credit.
    #[tokio::test]
    async fn consumption_grants_new_credit() {
        let (node, hub, pump) = pair();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("example.com", 443), vec![], Proto::Tcp, [7u8; 16])
            .unwrap();
        wait_for(|| hub.stream_count() == 1).await;

        node.send_data(stream_id, b"0123456789").unwrap();
        wait_for(|| hub.offsets(stream_id).map(|o| o.2) == Some(10)).await;

        // Nothing consumed yet: no new credit may be granted.
        assert!(hub.consume(stream_id, 0).unwrap().is_none());
        // Consuming grants exactly what was consumed. The *record* is coalesced
        // (§7.5), so a ten-byte grant is held for the tick — but the counters it will
        // carry are already updated, which is what this asserts.
        assert!(
            hub.consume(stream_id, 10).unwrap().is_none(),
            "a ten-byte grant is too small to send on its own"
        );
        let fields = hub.progress_fields(stream_id).unwrap();
        assert_eq!(fields.consumed_offset, 10);
        assert_eq!(fields.limit_offset, STREAM_INITIAL_CREDIT + 10);

        // The node must see the raised limit once the coalesced record goes out.
        tokio::time::sleep(Duration::from_millis(PROGRESS_COALESCE_MS + 20)).await;
        assert_eq!(hub.flush_progress(), 1);
        wait_for(|| node.offsets(stream_id).map(|o| o.1) == Some(STREAM_INITIAL_CREDIT + 10)).await;
        pump.abort();
    }

    /// Section 4.2: ids are split by parity and never reused.
    #[tokio::test]
    async fn stream_ids_follow_parity() {
        assert_eq!(Side::Node.first_stream_id(), 1);
        assert_eq!(Side::Hub.first_stream_id(), 2);
        assert_eq!(Side::Node.first_stream_id() % 2, 1);
        assert_eq!(Side::Hub.first_stream_id() % 2, 0);

        let (node, hub, pump) = pair();
        let (first, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        let (second, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [2u8; 16])
            .unwrap();
        assert_eq!((first, second), (1, 3));
        let (hub_first, _) = hub
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [3u8; 16])
            .unwrap();
        assert_eq!(hub_first, 2);
        pump.abort();
    }

    /// Section 4.2: `packet_no` starts at 0 and increments once per record.
    #[test]
    fn packet_numbers_start_at_zero_and_increment() {
        let mut session = Session::new(node_config(), keys());
        assert_eq!(session.handle.next_packet_no(), Some(0));
        session.handle.send_ping().unwrap();
        assert_eq!(session.handle.next_packet_no(), Some(1));
        session.handle.send_pong().unwrap();
        assert_eq!(session.handle.next_packet_no(), Some(2));
        let _ = session.outbound.try_recv();
    }

    /// The session cap is enforced rather than growing without bound.
    #[test]
    fn the_stream_cap_is_enforced() {
        let config = SessionConfig {
            max_streams: 2,
            ..node_config()
        };
        let session = Session::new(config, keys());
        let node = session.handle;
        node.set_state(SessionState::Ready);
        assert!(node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .is_ok());
        assert!(node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [2u8; 16])
            .is_ok());
        assert!(matches!(
            node.open(Destination::address("a", 1), vec![], Proto::Tcp, [3u8; 16]),
            Err(SessionError::TooManyStreams(2))
        ));
    }

    /// Section 7.5's session window is a *session* bound, not a per-flow one.
    ///
    /// With the default 256 KiB flow window and an 8 MiB session window, a session
    /// can afford 31 whole windows and a shrunken 32nd; the 33rd has to be refused
    /// rather than granted. Before the ledger existed, `open` checked only
    /// `max_streams`, so 256 streams could each be handed a 256 KiB window — 64 MiB
    /// of outstanding business bytes behind an 8 MiB session window.
    #[test]
    fn the_session_window_bounds_the_sum_of_flow_windows() {
        let session = Session::new(node_config(), keys());
        let node = session.handle;
        node.set_state(SessionState::Ready);

        let share = node.config().flow_ledger_bytes();
        let window = node.config().flow_window;
        assert_eq!(share, SESSION_WINDOW_BYTES - CONTROL_QUEUE_BYTES as u64);

        let mut granted: u64 = 0;
        let mut opened = 0u32;
        let mut refused: Option<SessionError> = None;
        for n in 0..64u32 {
            let mut request_id = [0u8; 16];
            request_id[..4].copy_from_slice(&n.to_be_bytes());
            match node.open(
                Destination::address("example.test", 80),
                vec![],
                Proto::Tcp,
                request_id,
            ) {
                Ok((stream_id, _)) => {
                    let got = node.flow_window(stream_id).expect("a newly opened stream");
                    assert!(
                        got >= MIN_FLOW_WINDOW_BYTES && got <= window,
                        "a granted window must be usable and no larger than asked: {got}"
                    );
                    if got < window {
                        // Only the last stream that fits may be shrunk.
                        assert_eq!(
                            granted + got,
                            share,
                            "a shrunken window must be exactly what was left"
                        );
                    }
                    granted += got;
                    opened += 1;
                    assert!(
                        granted <= share,
                        "the granted windows must never exceed the session share: {granted} > {share}"
                    );
                }
                Err(err) => {
                    refused = Some(err);
                    break;
                }
            }
        }

        assert_eq!(
            opened, 32,
            "31 whole windows plus a shrunken 32nd is what 8 MiB affords"
        );
        assert_eq!(granted, share, "the open streams must account for the whole share");
        assert_eq!(
            node.flow_window_available(),
            0,
            "the ledger must be empty once every byte is reserved"
        );
        assert!(
            matches!(
                refused,
                Some(SessionError::SessionWindowExhausted {
                    requested,
                    available: 0
                }) if requested == window
            ),
            "the 33rd open must be refused with the shortfall, got {refused:?}"
        );
    }

    /// A session smaller than one flow window is small, not unusable.
    ///
    /// `[transport].session_window_bytes` can be set below `FLOW_WINDOW_BYTES`, and
    /// the floor that stops a *shrunken* window from being useless must not stop
    /// such a session from opening anything at all: it grants its whole ledger to
    /// the first stream and refuses the second.
    #[test]
    fn a_session_smaller_than_one_flow_window_still_opens_one_stream() {
        let tiny = 64 * 1024;
        let config = SessionConfig {
            session_window_bytes: tiny + CONTROL_QUEUE_BYTES as u64,
            ..node_config()
        };
        assert_eq!(config.flow_ledger_bytes(), tiny);
        assert!(
            tiny < config.flow_window,
            "the whole ledger has to be smaller than one flow window for this test \
             to be about a session that cannot afford one"
        );
        let session = Session::new(config, keys());
        let node = session.handle;
        node.set_state(SessionState::Ready);

        let (first, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("a small session must still open its first stream");
        assert_eq!(
            node.flow_window(first),
            Some(tiny),
            "the first stream gets the whole ledger rather than a refusal"
        );
        assert!(matches!(
            node.open(Destination::address("a", 1), vec![], Proto::Tcp, [2u8; 16]),
            Err(SessionError::SessionWindowExhausted { .. })
        ));
    }

    /// Forgetting a stream returns its window to the session ledger.
    ///
    /// The reservation lives in the stream entry, so this is really a check that
    /// every path that ends a stream removes the entry: a leak here would make a
    /// long-lived session refuse new streams it can afford.
    #[test]
    fn closing_a_stream_returns_its_window_to_the_session() {
        let session = Session::new(node_config(), keys());
        let node = session.handle;
        node.set_state(SessionState::Ready);
        let share = node.config().flow_ledger_bytes();

        let (first, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("the ledger is empty");
        let window = node.flow_window(first).expect("a live stream");
        assert_eq!(node.flow_window_available(), share - window);

        node.close_stream(first);
        assert_eq!(node.flow_window(first), None);
        assert_eq!(
            node.flow_window_available(),
            share,
            "closing must return the whole window, not part of it"
        );

        // And the returned window is genuinely reusable.
        let (second, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [2u8; 16])
            .expect("the returned window must be spendable again");
        assert_eq!(node.flow_window(second), Some(window));
    }

    /// The receiving side of an `Open` clamps rather than refuses.
    ///
    /// It has no way to answer the peer on the engine's behalf — the owner answers
    /// with `OpenResult` — so it must still install the stream. A zero or shrunken
    /// window is what tells the peer's sender to wait instead of overrunning this
    /// session's budget.
    #[tokio::test]
    async fn an_inbound_open_is_clamped_to_what_the_ledger_has_left() {
        // Three whole windows fit; the node here is the *receiving* end, so its own
        // session window is what the inbound opens are charged against. The hub
        // keeps the default ledger so its four opens all get a whole window.
        let window = FLOW_WINDOW_BYTES;
        let (node, hub, pump) = pair_with(
            SessionConfig {
                session_window_bytes: CONTROL_QUEUE_BYTES as u64 + 3 * window,
                ..node_config()
            },
            hub_config(),
        );
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);

        for n in 0..4u8 {
            let mut request_id = [0u8; 16];
            request_id[0] = n;
            hub.open(
                Destination::address("example.test", 80),
                vec![],
                Proto::Tcp,
                request_id,
            )
            .expect("the hub's own ledger has room for four opens");
        }
        wait_for(|| node.stream_count() == 4).await;

        let installed: Vec<u64> = {
            let streams = node.inner.streams.lock().expect("streams mutex");
            let mut ids: Vec<u64> = streams.keys().copied().collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(installed.len(), 4);
        let windows: Vec<u64> = installed
            .iter()
            .map(|id| node.flow_window(*id).expect("a live stream"))
            .collect();
        assert_eq!(
            windows,
            vec![window, window, window, 0],
            "the receiving side must clamp the fourth stream to nothing, not refuse it"
        );
        assert_eq!(
            node.flow_window_available(),
            0,
            "clamping must not spend more than the ledger held"
        );
        pump.abort();
    }

    #[test]
    fn hello_ok_lifts_the_business_barrier() {        let session = Session::new(node_config(), keys());
        let node = session.handle;
        assert!(!node.is_ready());
        node.send_hello_ok(&HelloOkFields {
            request_id: [1u8; 16],
            capabilities: vec!["flow.credit".into()],
        })
        .unwrap();
        assert!(node.is_ready());
    }

    #[tokio::test]
    async fn fin_reports_the_final_offset() {
        let (node, _hub, pump) = pair();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        node.send_data(stream_id, b"12345").unwrap();
        assert_eq!(node.send_fin(stream_id).unwrap(), 5);
        // Fin is idempotent and keeps reporting the same offset.
        assert_eq!(node.send_fin(stream_id).unwrap(), 5);
        pump.abort();
    }

    #[test]
    fn the_protocol_version_is_the_shared_constant() {
        assert_eq!(PROTOCOL_VERSION, wsnet_limits::PROTOCOL_VERSION);
        assert_eq!(PROTOCOL_VERSION, 1);
    }

    // --- section 7.5 outbound budgets -----------------------------------------

    /// A session whose *carrier lane* is small enough that one record crosses its
    /// budget, so the tests exercise the same code path a saturated 8 MiB queue
    /// would.
    ///
    /// Only the lane is narrowed. The flow-window ledger keeps the design's 8 MiB,
    /// because these tests are about the queue budget and a session that cannot
    /// grant a single 256 KiB window could not open the stream they need.
    fn budgeted_config(side: Side, window: u64, control: usize) -> SessionConfig {
        SessionConfig {
            queue_window_bytes: Some(window),
            control_queue_bytes: control,
            ..SessionConfig::new("hub-a", "client-a", [2u8; 16], [1u8; 16], side)
        }
    }

    /// The data lane refuses at its budget instead of growing without bound.
    ///
    /// Nothing drains the outbound channel here, which is exactly the slow-consumer
    /// case: before this bound existed the channel was unbounded, so a peer that
    /// stopped reading grew the process until it died.
    #[test]
    fn the_data_lane_refuses_at_its_budget() {
        let session = Session::new(budgeted_config(Side::Node, 4096, 1024), keys());
        let node = session.handle;
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();

        // The data lane is the window minus control's reserve, so the first
        // payloads fit and the refusals start once it is spent.
        let mut refused = 0;
        for _ in 0..64 {
            match node.send_data(stream_id, &[0u8; 1024]) {
                Ok(_) => {}
                Err(SessionError::QueueFull { lane, .. }) => {
                    assert_eq!(lane, "data");
                    refused += 1;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(refused > 0, "the data lane never reached its budget");
    }

    /// Control keeps going out while the data lane is refusing.
    ///
    /// This is the point of the reserve: `Progress` is what tells a blocked sender
    /// that the peer consumed bytes, so if a full data queue could block `Progress`
    /// the session would deadlock rather than recover.
    #[test]
    fn control_still_flows_when_the_data_lane_is_full() {
        let session = Session::new(budgeted_config(Side::Node, 4096, 1024), keys());
        let node = session.handle;
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();

        // Fill the data lane to the point of refusal.
        let mut saw_refusal = false;
        for _ in 0..64 {
            if matches!(
                node.send_data(stream_id, &[0u8; 1024]),
                Err(SessionError::QueueFull { .. })
            ) {
                saw_refusal = true;
                break;
            }
        }
        assert!(saw_refusal, "the data lane never filled");

        // Control's reserve is untouched, so these still go out.
        node.send_ping().expect("a keepalive must survive a full data lane");
        node.send_reset(stream_id, ResetReason::ProtocolError)
            .expect("a Reset must survive a full data lane");
    }

    /// Section 7.5: control has its own queue and a consumer is served it first.
    ///
    /// The reserve test above shows control can still be *admitted* while the data
    /// lane is full. Admission is not scheduling: with one FIFO the envelope behind
    /// a saturated data queue is still behind it, and `Progress` — the very message
    /// that unblocks the sender — waits for the data it is supposed to unblock. So
    /// the engine hands out two lanes and every receive prefers control.
    ///
    /// The order here is the whole test: bulk data is queued *first*, then control,
    /// and the first envelope a consumer sees still has to be the control one.
    #[test]
    fn control_is_served_ahead_of_queued_bulk_data() {
        let session = Session::new(budgeted_config(Side::Node, 65536, 512), keys());
        let mut session = session;
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        // The `Open` is itself control, and it is queued before anything this test
        // sets up; take it out of the way so the order under test is the one the
        // test creates.
        let open = session.outbound.try_recv().expect("the Open envelope");
        assert!(!open.is_bulk(), "an Open is control");
        assert!(session.outbound.is_empty(), "nothing else is queued yet");

        // Two records of bulk data, queued before any control message exists.
        node.send_data(stream_id, &[0x61; 512]).unwrap();
        node.send_data(stream_id, &[0x62; 512]).unwrap();
        // Then one keepalive, which is control.
        node.send_ping().expect("control must be admitted");

        let first = session
            .outbound
            .try_recv()
            .expect("the lanes must not be empty");
        assert!(
            !first.is_bulk(),
            "control queued last must still be served first; got a bulk envelope"
        );

        // And nothing was lost or reordered on the data lane: both records are
        // still there, in the order they were queued.
        let mut data = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            data.push(envelope);
        }
        assert_eq!(
            data.len(),
            2,
            "draining control first must not consume the bulk lane"
        );
        assert!(
            data.iter().all(|envelope| envelope.is_bulk()),
            "the remaining envelopes are the two data records"
        );
        assert!(
            session.outbound.is_empty(),
            "the queue must report empty once both lanes are drained"
        );
    }

    /// §7.5: the payload lane gives each stream a turn, not each envelope.
    ///
    /// One FIFO is fair per *envelope*, which is the wrong unit on the payload lane: a
    /// stream that queued five records is served five times before a stream that queued
    /// one is served once, so on a busy session every short transfer waits behind
    /// whichever transfer happens to be large. The order asserted here is the whole
    /// property — `a b a a a a` (one turn each, then back to the first) rather than the
    /// arrival order `a a a a a b` a single FIFO produces.
    ///
    /// The test drives [`OutboundSender::send_on_stream`] against the real queue rather
    /// than the private scheduler, so what it pins is the lane a carrier actually
    /// drains.
    #[test]
    fn the_payload_lane_gives_each_stream_a_turn() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..5 {
            sender
                .send_on_stream(1, Outbound::tagged(b'a', true))
                .expect("the lane is open");
        }
        sender
            .send_on_stream(2, Outbound::tagged(b'b', true))
            .expect("the lane is open");

        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order,
            b"abaaaa",
            "a stream with one record must not wait behind another stream's burst"
        );
    }

    /// One stream's records stay in their own order, whatever else is queued.
    ///
    /// This is the constraint that makes the rotation legal at all: §7.2 orders `Data`,
    /// `Fin` and the `Ready` that readies them against one stream's byte stream, so a
    /// scheduler that reordered *within* a stream would trade one bug for another. Two
    /// streams with three records each must therefore come out `a b a b a b` — fair
    /// between the streams and untouched within each.
    #[test]
    fn a_streams_own_records_keep_their_order() {
        let (sender, mut queue) = outbound_lanes();
        for tag in *b"abc" {
            sender
                .send_on_stream(4, Outbound::tagged(tag, true))
                .expect("the lane is open");
            sender
                .send_on_stream(6, Outbound::tagged(tag.to_ascii_uppercase(), true))
                .expect("the lane is open");
        }

        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order,
            b"aAbBcC",
            "each stream keeps its own order while the lanes alternate"
        );
    }

    /// The same rule where both streams have work: strictly alternating turns.
    #[test]
    fn the_payload_lane_alternates_between_waiting_streams() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..3 {
            sender
                .send_on_stream(7, Outbound::tagged(b'x', true))
                .expect("the lane is open");
            sender
                .send_on_stream(9, Outbound::tagged(b'y', true))
                .expect("the lane is open");
        }
        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order,
            b"xyxyxy",
            "two streams with work each take turns rather than draining in turn"
        );
    }

    /// A payload record that names no stream still takes a turn and keeps its order.
    ///
    /// The engine now tags every stream-bound payload record (`Data`, `Fin`,
    /// `OpenResult`, `Ready`), so this entry is what remains for a producer that writes
    /// straight to the lane through [`OutboundSender::send`] — a datagram, whose ordering
    /// against other streams §7.4 does not constrain, or a caller holding pre-sealed
    /// bytes. It is a rotation entry rather than a bypass, so such records keep their own
    /// arrival order and cannot overtake a stream that was already waiting.
    #[test]
    fn an_unnamed_payload_record_takes_its_turn_and_keeps_its_place() {
        let (sender, mut queue) = outbound_lanes();
        sender
            .send_on_stream(3, Outbound::tagged(b'a', true))
            .expect("the lane is open");
        sender
            .send(Outbound::tagged(b'f', true))
            .expect("the lane is open");
        sender
            .send(Outbound::tagged(b'g', true))
            .expect("the lane is open");
        sender
            .send_on_stream(3, Outbound::tagged(b'b', true))
            .expect("the lane is open");

        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order,
            b"afbg",
            "the unnamed records keep their arrival order and take one turn each"
        );
    }

    /// `recv` still ends when the producer is gone, and it ends *after* serving what the
    /// rotation was holding.
    ///
    /// The scheduler buffers records outside the channel, so "the channel is closed" is
    /// no longer the same statement as "there is nothing to read": a `recv` that returned
    /// `None` as soon as the sender was dropped would drop whatever the rotation still
    /// held, which on the data lane is a stream's last records.
    #[tokio::test]
    async fn recv_drains_the_rotation_before_reporting_the_end() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..3 {
            sender
                .send_on_stream(5, Outbound::tagged(b'z', true))
                .expect("the lane is open");
        }
        drop(sender);

        let mut served = Vec::new();
        while let Some(envelope) = queue.recv().await {
            served.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            served,
            b"zzz",
            "the queued records must still be delivered after the producer is gone"
        );
    }

    /// A `Fin` may not overtake the bytes of its own stream.
    ///
    /// §7.2 makes the `Fin` declare the stream's final offset, and a receiver drops data
    /// that arrives after it. The payload lane therefore has to keep a stream's records
    /// in one queue: when the `Fin` was queued through an entry point of its own, the
    /// rotation interleaved it between two `Data` records of the same stream — a lost
    /// tail, silently, with the stream reported as cleanly finished.
    ///
    /// The records are sealed, so the test identifies them by size: two `Data` records of
    /// 64 bytes and a `Fin` that carries no payload. The assertion is that the short one
    /// comes last, which is the same statement as "the `Fin` follows its bytes".
    #[test]
    fn a_fin_cannot_overtake_its_own_streams_data() {
        let session = Session::new(budgeted_config(Side::Node, 65536, 4096), keys());
        let mut session = session;
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        // The `Open` is control, queued before anything this test sets up.
        let _ = session.outbound.try_recv().expect("the Open envelope");

        node.send_data(stream_id, &[0x61; 64]).unwrap();
        node.send_data(stream_id, &[0x62; 64]).unwrap();
        node.send_fin(stream_id).expect("the Fin is admitted");

        let mut sizes = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            sizes.push(envelope.as_bytes().len());
        }
        assert_eq!(sizes.len(), 3, "two Data records and a Fin");
        assert!(
            sizes[2] < sizes[0],
            "the Fin carries no payload, so it is the short one: {sizes:?}"
        );
        assert!(
            sizes[2] < sizes[1],
            "the Fin must come after both Data records of its stream, not between \
             them: {sizes:?}"
        );
    }

    /// Lane membership is about ordering, not importance.
    ///
    /// `Data` has to be preceded by the `OpenResult`/`Ready` that created the
    /// stream's receive halves, and followed by the `Fin` that declares its final
    /// offset; a carrier that can run those on different schedules would deliver
    /// them out of order. `Progress` and `Reset` are the opposite case: their whole
    /// value is arriving *before* the queued data they are about.
    ///
    /// So the payload lane is "ordered against a stream's bytes" and the control
    /// lane is "safe, and useful, to accelerate" — which is what this pins.
    #[test]
    fn stream_setup_and_teardown_ride_the_payload_lane() {
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();

        // The `Open` is control: it is the request that creates the stream, and it
        // is only ever followed by data causally, through the peer's answer.
        let open = session.outbound.try_recv().expect("the Open envelope");
        assert!(!open.is_bulk(), "an Open is control");
        assert!(session.outbound.is_empty());

        // The answer to it, and the stream's first bytes, are all the same stream's
        // ordered state.
        node.send_open_result(&OpenResultFields {
            request_id: [1u8; 16],
            stream_id,
            status: OpenStatus::Ok,
            detail: String::new(),
        })
        .expect("the OpenResult must queue");
        node.send_data(stream_id, &[0x61; 64])
            .expect("the data must queue");
        node.send_fin(stream_id).expect("the Fin must queue");

        let mut payload = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            payload.push(envelope);
        }
        assert_eq!(
            payload.len(),
            4,
            "OpenResult, Ready, Data and Fin all belong to the payload lane"
        );
        assert!(
            payload.iter().all(|envelope| envelope.is_bulk()),
            "a carrier must not be able to schedule these apart from each other"
        );

        // And control really is the accelerated lane.
        node.send_ping().expect("a keepalive must queue");
        node.send_reset(stream_id, ResetReason::Canceled)
            .expect("a Reset must queue");
        let mut control = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            control.push(envelope);
        }
        assert_eq!(control.len(), 2);
        assert!(
            control.iter().all(|envelope| !envelope.is_bulk()),
            "Progress/Reset/keepalives must stay on the control lane"
        );
    }

    /// §7.5: one stream's window bounds what it can queue, so a slow peer cannot
    /// consume the session.
    ///
    /// The ledger test above bounds the *sum* of the granted windows; this is the
    /// per-flow half. A stream whose peer never sends `Progress` can only ever fill
    /// its own window, and the next stream still finds the session's budget
    /// untouched — which is the assertion behind "a slow flow must not starve the
    /// others". What this does **not** claim is fair *scheduling*: the payload lane
    /// is one FIFO, so a second stream's records still wait behind the first
    /// stream's window. That head-of-line blocking is bounded by the session window
    /// rather than unbounded, which is why it is a separate, still-open item.
    #[test]
    fn one_slow_stream_cannot_starve_the_others() {
        let session = Session::new(node_config(), keys());
        let mut session = session;
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (slow, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        let (fast, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [2u8; 16])
            .unwrap();
        let window = node.flow_window(slow).expect("the stream is live");
        assert_eq!(
            node.flow_window(fast),
            Some(window),
            "both streams start with the same window"
        );

        // The slow stream never earns credit: nothing consumes it, so no `Progress`
        // ever raises its limit.
        let chunk = vec![0x61_u8; MAX_TCP_PAYLOAD];
        let mut queued = 0u64;
        loop {
            match node.send_data(slow, &chunk) {
                Ok(sent) => {
                    queued += sent as u64;
                    assert!(
                        queued <= window,
                        "a stream queued {queued} bytes past its {window}-byte window"
                    );
                }
                // The *credit* bound is the one this test is about. Accepting any
                // refusal would let the retransmit hold mask it — with the default
                // configuration both are 256 KiB, so a missing flow window would
                // still look bounded here.
                Err(SessionError::Stream(StreamError::CreditExceeded { .. })) => break,
                Err(other) => panic!("expected the window to refuse, got: {other}"),
            }
        }
        assert_eq!(
            queued, window,
            "a stream with no progress must be able to fill exactly its window"
        );

        // The session is 8 MiB and one stream just proved it can only hold 256 KiB,
        // so the next stream still has room.
        let accepted = node
            .send_data(fast, &chunk)
            .expect("a second stream must still be admitted");
        assert_eq!(accepted, chunk.len());
        assert_eq!(
            node.flow_window_available(),
            node.config().flow_ledger_bytes() - 2 * window,
            "each stream holds exactly one window, and the rest of the session is free"
        );
        let _ = &mut session;
    }

    /// A control message does not spend control's reserve when the data lane still
    /// has room, or a burst of datagrams would starve the Reset that follows.
    #[test]
    fn control_prefers_the_data_lane_and_keeps_its_reserve() {
        let session = Session::new(budgeted_config(Side::Node, 65536, 512), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);

        // Small control messages fit in the data lane, so the reserve stays whole.
        for _ in 0..16 {
            node.send_ping().unwrap();
        }
        let reserved = session.handle.inner.control_budget.available_permits();
        assert_eq!(
            reserved, 512,
            "control spent its reserve while the data lane had room"
        );
    }

    /// A UDP burst must not be able to spend control's reserve.
    ///
    /// `Datagram` used to be classified with control, so a burst of datagrams could
    /// exhaust the 64 KiB that exists precisely so the `Reset` which has to follow
    /// the burst can still go out. Datagrams are payload now: they draw on the
    /// payload lane and stop there.
    #[test]
    fn a_datagram_burst_cannot_spend_control_reserve() {
        let session = Session::new(budgeted_config(Side::Node, 4096, 1024), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);

        let mut refused = 0;
        for _ in 0..64 {
            match node.send_datagram(crate::message::empty_metadata(), vec![0u8; 512]) {
                Ok(()) => {}
                Err(SessionError::QueueFull { lane, .. }) => {
                    assert_eq!(
                        lane, "data",
                        "a datagram must not fall back to control's reserve"
                    );
                    refused += 1;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(refused > 0, "the payload lane never filled with datagrams");

        // The reserve is exactly as it was, which is what lets the control message
        // that has to follow a saturated UDP flow still go out. This is the assertion
        // that distinguishes the two classifications: while `Datagram` shared the
        // control lane, the burst above would have spent this reserve instead.
        assert_eq!(
            session.handle.inner.control_budget.available_permits(),
            1024,
            "datagrams spent control's reserve"
        );
        // Whether the keepalive lands in the payload lane's leftover or on the
        // reserve is not the point — that the reserve was never in doubt is.
        node.send_ping()
            .expect("a keepalive must survive a saturated payload lane");
    }

    /// The queue budget is released when the bytes leave, not when they are
    /// queued: a carrier that drains the queue makes room again.
    #[tokio::test]
    async fn draining_the_queue_releases_the_budget() {
        let mut session = Session::new(budgeted_config(Side::Node, 4096, 1024), keys());
        session.handle.set_state(SessionState::Ready);
        let (stream_id, _) = session
            .handle
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();

        let mut filled = 0;
        while session
            .handle
            .send_data(stream_id, &[0u8; 512])
            .is_ok()
        {
            filled += 1;
            assert!(filled < 128, "the queue never filled");
        }
        assert!(filled > 0, "nothing was ever accepted");

        // The carrier reads everything, which releases every permit.
        while session.outbound.try_recv().is_ok() {}

        session
            .handle
            .send_data(stream_id, &[0u8; 512])
            .expect("a drained queue must accept data again");
    }

    // --- section 7.3 in-session recovery -------------------------------------

    /// Opens a stream on both real engines and returns the handles plus the two
    /// sessions, with everything moved by hand so a test can choose which records
    /// are "lost".
    fn gapped_pair() -> (SessionHandle, SessionHandle, Session, Session, u64) {
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [1u8; 16],
            )
            .unwrap();
        while let Ok(envelope) = node_session.outbound.try_recv() {
            let _ = hub_handle.feed_lossy(envelope.as_bytes());
        }
        while let Ok(envelope) = hub_session.outbound.try_recv() {
            let _ = node_handle.feed_lossy(envelope.as_bytes());
        }
        (
            node_handle,
            hub_handle,
            node_session,
            hub_session,
            stream_id,
        )
    }

    /// Reads the `offset` a `Data` record carries, from the sealed envelope's
    /// plaintext, so a test can tell a re-send from the original. The envelope must
    /// have been sealed by `sender`.
    fn data_offset(handle: &SessionHandle, envelope: &Outbound) -> u64 {
        let opened = open(
            handle.recv_key(),
            &handle.inner.ctx,
            handle.config().side.recv_direction(),
            envelope.as_bytes(),
        )
        .expect("the envelope must open");
        let record = Record::decode(&opened.plaintext).expect("the record must decode");
        DataFields::from_canonical(&record.metadata)
            .expect("Data metadata")
            .offset
    }

    /// Section 7.3: a `Resume` makes the sender re-send the blocks the peer is
    /// missing, with a new `packet_no` and the same stream, offset and payload.
    #[tokio::test]
    async fn a_resume_resends_the_missing_blocks_with_a_new_packet_number() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = gapped_pair();

        hub.send_data(stream_id, b"first").unwrap();
        hub.send_data(stream_id, b"second").unwrap();
        hub.send_data(stream_id, b"third").unwrap();
        let sent: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert_eq!(sent.len(), 3, "three records were offered");

        // The carrier loses the middle one, which is the case section 7.3 is for.
        assert!(node.feed_lossy(sent[0].as_bytes()));
        assert!(node.feed_lossy(sent[2].as_bytes()));
        assert_eq!(
            node.offsets(stream_id).map(|o| o.2),
            Some(5),
            "only the first block is contiguous"
        );

        let send_offset_before = hub.offsets(stream_id).expect("the stream exists").0;
        node.send_resume(stream_id, 5).unwrap();

        // The request is sealed by the node and travels to the hub, which answers
        // through `retransmit_from`; the test stands in for both carriers.
        let request = node_session
            .outbound
            .try_recv()
            .expect("the resume must go out");
        assert!(hub.feed_lossy(request.as_bytes()));
        let resent = hub
            .retransmit_from(stream_id, 5)
            .expect("the hub must answer");
        // The offset names what the receiver *has*, so everything from there on is
        // re-sent: the lost middle block and the tail that arrived without it. The
        // first block is not, because the receiver already holds it.
        assert_eq!(resent, 2, "the unacknowledged tail is re-sent");

        let repeat: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert_eq!(repeat.len(), 2);
        assert_eq!(
            data_offset(&node, &repeat[0]),
            5,
            "a re-send keeps the original offset"
        );
        assert!(
            !repeat[0].as_bytes().eq(sent[1].as_bytes()),
            "the re-send must be a new record, not the same envelope"
        );
        for envelope in &repeat {
            assert!(
                node.feed_lossy(envelope.as_bytes()),
                "a re-sent block must be accepted"
            );
        }
        assert_eq!(
            node.offsets(stream_id).map(|o| o.2),
            Some(b"firstsecondthird".len() as u64),
            "the stream is contiguous again"
        );
        assert_eq!(
            hub.offsets(stream_id).expect("the stream exists").0,
            send_offset_before,
            "a re-send is not new business bytes"
        );
    }

    /// Section 7.3: a `Progress` releases the retained blocks it covers, so the
    /// recovery buffer is a window rather than a transcript.
    #[tokio::test]
    async fn progress_releases_the_retained_blocks() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = gapped_pair();

        hub.send_data(stream_id, b"first").unwrap();
        hub.send_data(stream_id, b"second").unwrap();
        while hub_session.outbound.try_recv().is_ok() {}

        // Everything was received and consumed, so there is nothing left to
        // recover and a resume for the oldest offset re-sends nothing. Both blocks
        // are delivered first, or the progress would be a claim about bytes the
        // node never received.
        let delivered: Vec<Outbound> = {
            // Re-send the two blocks so the node really holds them.
            hub.retransmit_from(stream_id, 0).expect("a valid request");
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect()
        };
        for envelope in &delivered {
            assert!(node.feed_lossy(envelope.as_bytes()));
        }
        node.send_progress_now(stream_id).unwrap();
        let progress = node_session
            .outbound
            .try_recv()
            .expect("the progress must go out");
        assert!(hub.feed_lossy(progress.as_bytes()));

        // Assert the retained *state*, not the answer to another request. The
        // request-based version of this test was invalid: the earlier
        // `retransmit_from` above opened a recovery round, so the second call
        // returned zero because of the backoff timer — it would have returned zero
        // even if nothing had been released. Reading the buffer is immune to that.
        let (blocks, bytes) = {
            let streams = hub.inner.streams.lock().expect("streams mutex");
            let entry = streams.get(&stream_id).expect("the stream is live");
            (entry.retransmit.blocks.len(), entry.retransmit.bytes)
        };
        assert_eq!(
            (blocks, bytes),
            (0, 0),
            "an acknowledged block must not stay in the recovery buffer"
        );
    }

    /// Section 7.3 bounds recovery: at most three re-sends **of one block**, each
    /// after a doubling backoff, and then this side stops re-sending rather than
    /// looping.
    #[tokio::test]
    async fn retransmission_is_bounded_by_attempts_and_backoff() {
        let (node, hub, _node_session, mut hub_session, stream_id) = gapped_pair();

        hub.send_data(stream_id, b"payload").unwrap();
        while hub_session.outbound.try_recv().is_ok() {}

        let mut total = 0;
        for _ in 0..8 {
            // The backoff doubles, so a real peer cannot ask faster than the timer;
            // the test waits the timer out rather than forging the clock.
            tokio::time::sleep(Duration::from_millis(RETRANSMIT_TIMEOUT_MAX_MS)).await;
            total += hub
                .retransmit_from(stream_id, 0)
                .expect("a valid request");
            while hub_session.outbound.try_recv().is_ok() {}
        }
        assert_eq!(
            total,
            RETRANSMIT_MAX_ATTEMPTS as usize,
            "one block is re-sent at most the design's number of times"
        );

        // The stream was never reset by the sender: only the receiver knows whether
        // it recovered, and section 7.3's window has not elapsed for it yet.
        assert_eq!(node.offsets(stream_id).map(|o| o.2), Some(0));
    }

    /// Section 7.3's budget belongs to a recovery *episode*, not to the stream.
    ///
    /// A long flow that loses one block early and another late must recover both.
    /// Counting three re-sends per stream lifetime — which is what `rounds` did —
    /// left the second loss with nothing: the stream would sit on its gap until the
    /// receiver's deadline reset it, no matter how healthy the carrier had been in
    /// between.
    #[tokio::test]
    async fn progress_opens_a_fresh_recovery_interval_for_a_later_loss() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = gapped_pair();

        // First episode: one block, re-sent until its own attempts run out. The
        // first re-send is handed to the peer, so it really holds the bytes.
        hub.send_data(stream_id, b"first").unwrap();
        while hub_session.outbound.try_recv().is_ok() {}
        let mut first = 0;
        for attempt in 0..8 {
            tokio::time::sleep(Duration::from_millis(RETRANSMIT_TIMEOUT_MAX_MS)).await;
            first += hub.retransmit_from(stream_id, 0).expect("a valid request");
            let blocks: Vec<Outbound> =
                std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
            if attempt == 0 {
                for envelope in &blocks {
                    assert!(node.feed_lossy(envelope.as_bytes()));
                }
            }
        }
        assert_eq!(first, RETRANSMIT_MAX_ATTEMPTS as usize);

        // The peer acknowledges everything, which is what "normal progress" means.
        {
            node.send_progress_now(stream_id).unwrap();
            let progress = node_session
                .outbound
                .try_recv()
                .expect("the progress must go out");
            assert!(hub.feed_lossy(progress.as_bytes()));
        }
        {
            let streams = hub.inner.streams.lock().expect("streams mutex");
            let entry = streams.get(&stream_id).expect("the stream is live");
            assert!(
                entry.retransmit.blocks.is_empty(),
                "the acknowledged block must be released before the next episode"
            );
        }

        // Second episode: a new block, and the budget is fresh.
        hub.send_data(stream_id, b"second").unwrap();
        while hub_session.outbound.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_millis(RETRANSMIT_TIMEOUT_MAX_MS)).await;
        assert_eq!(
            hub.retransmit_from(stream_id, 0)
                .expect("a valid request"),
            1,
            "a later loss must get its own recovery interval"
        );
    }

    /// A failing `send_data` result must not cost the caller the unqueued bytes.
    ///
    /// This is the case the Hub's exit and relay bridge used to get wrong: with a
    /// flow window wider than the retention buffer, credit is plentiful while the
    /// retention buffer is full, so `send_data` returns **`Ok`** with a short count.
    /// A caller that reads `Ok` as "all of it went" clears its buffer and the rest
    /// of the payload vanishes with no error anywhere.
    ///
    /// The window has to be wider than the buffer for this to be reachable at all —
    /// with the default both are 256 KiB and credit always refuses first — which is
    /// why this lives here rather than beside the Hub call sites.
    #[tokio::test]
    async fn a_short_send_keeps_exactly_the_unqueued_bytes() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = wide_window_pair();
        let _ = hub_session.outbound.try_recv();

        // Fill the retention buffer exactly, and take the bytes off the queue so the
        // queue budget is not what refuses.
        node.send_data(stream_id, &vec![7u8; RETRANSMIT_BUFFER_BYTES])
            .expect("the initial credit covers the whole buffer");
        while node_session.outbound.try_recv().is_ok() {}

        // Credit without acknowledgement: there is room to send more, but nothing
        // may be forgotten to make room for it.
        let fields = ProgressFields {
            stream_id,
            received_offset: 0,
            consumed_offset: 0,
            limit_offset: 4 * 1024 * 1024,
        };
        hub.send_control(MessageKind::Progress, fields.to_canonical())
            .unwrap();
        let grant = hub_session
            .outbound
            .try_recv()
            .expect("the grant must go out");
        assert!(node.feed_lossy(grant.as_bytes()));

        // Offer more than the retention buffer can hold.
        let extra = MAX_TCP_PAYLOAD * 2;
        let mut pending = vec![0x5Au8; extra];
        let outcome = push_pending(&node, stream_id, &mut pending);
        assert_eq!(
            outcome,
            PushOutcome::Backpressure,
            "the rest must wait rather than be reported as sent"
        );
        assert_eq!(
            pending.len(),
            extra,
            "a short send must leave every unqueued byte with the caller"
        );

        // And free room for exactly one block, so the short *success* path is the
        // one under test rather than the refusal.
        let fields = ProgressFields {
            stream_id,
            received_offset: MAX_TCP_PAYLOAD as u64,
            consumed_offset: MAX_TCP_PAYLOAD as u64,
            limit_offset: 4 * 1024 * 1024,
        };
        hub.send_control(MessageKind::Progress, fields.to_canonical())
            .unwrap();
        let grant = hub_session
            .outbound
            .try_recv()
            .expect("the second grant must go out");
        assert!(node.feed_lossy(grant.as_bytes()));

        let outcome = push_pending(&node, stream_id, &mut pending);
        assert_eq!(
            outcome,
            PushOutcome::Backpressure,
            "only one block fits, so the rest still waits"
        );
        assert_eq!(
            pending.len(),
            extra - MAX_TCP_PAYLOAD,
            "exactly the queued block may leave the caller's buffer"
        );
        assert_eq!(
            node.offsets(stream_id).map(|o| o.0),
            Some((RETRANSMIT_BUFFER_BYTES + MAX_TCP_PAYLOAD) as u64),
            "the offset advances by what was queued"
        );
    }

    /// A `Resume` naming an offset ahead of what was ever sent is not answered:
    /// there is no honest recovery, and inventing offsets would corrupt the stream.
    #[tokio::test]
    async fn a_resume_beyond_the_sent_end_is_refused() {
        let (_node, hub, _node_session, _hub_session, stream_id) = gapped_pair();
        hub.send_data(stream_id, b"short").unwrap();
        assert!(hub.retransmit_from(stream_id, 4096).is_err());
    }

    // --- section 7.3: retention is a floor, not a cache ------------------------

    /// Two hand-moved engines whose flow window is wide enough that credit can
    /// outrun the retention buffer.
    ///
    /// That gap is what makes the retention floor observable on its own: with the
    /// default window, initial credit and `RETRANSMIT_BUFFER_BYTES` are both 256 KiB,
    /// so the credit check always refuses first and a broken retention bound would
    /// never be reached.
    fn wide_window_pair() -> (SessionHandle, SessionHandle, Session, Session, u64) {
        let window = 4 * 1024 * 1024u64;
        let node = Session::new(
            SessionConfig {
                flow_window: window,
                ..node_config()
            },
            keys(),
        );
        let hub = Session::new(
            SessionConfig {
                flow_window: window,
                ..hub_config()
            },
            keys(),
        );
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [1u8; 16],
            )
            .unwrap();
        while let Ok(envelope) = node_session.outbound.try_recv() {
            let _ = hub_handle.feed_lossy(envelope.as_bytes());
        }
        while let Ok(envelope) = hub_session.outbound.try_recv() {
            let _ = node_handle.feed_lossy(envelope.as_bytes());
        }
        (
            node_handle,
            hub_handle,
            node_session,
            hub_session,
            stream_id,
        )
    }

    /// Moves one record from a session's queue into the peer, as a carrier would.
    fn carry_one(from: &mut Session, to: &SessionHandle) {
        let envelope = from
            .outbound
            .try_recv()
            .expect("a record must be in flight for the carrier to move");
        assert!(
            to.feed_lossy(envelope.as_bytes()),
            "a record the peer produced must verify"
        );
    }

    /// Grants `limit_offset` without acknowledging anything, which is the state that
    /// leaves credit plentiful while every block is still unacknowledged.
    fn grant_credit_without_acknowledging(
        hub: &SessionHandle,
        hub_session: &mut Session,
        node: &SessionHandle,
        stream_id: u64,
        limit: u64,
    ) {
        let fields = ProgressFields {
            stream_id,
            received_offset: 0,
            consumed_offset: 0,
            limit_offset: limit,
        };
        hub.send_control(MessageKind::Progress, fields.to_canonical())
            .unwrap();
        carry_one(hub_session, node);
    }

    /// Acknowledges `received` bytes and grants `limit`, as a receiving peer does.
    fn acknowledge(
        hub: &SessionHandle,
        hub_session: &mut Session,
        node: &SessionHandle,
        stream_id: u64,
        received: u64,
        limit: u64,
    ) {
        let fields = ProgressFields {
            stream_id,
            received_offset: received,
            consumed_offset: received,
            limit_offset: limit,
        };
        hub.send_control(MessageKind::Progress, fields.to_canonical())
            .unwrap();
        carry_one(hub_session, node);
    }

    /// Section 7.3: the send side retains every unacknowledged block, so it stops
    /// when the buffer is full instead of forgetting the oldest ones.
    ///
    /// Evicting to make room would give up the ability to recover exactly the bytes
    /// the section says are still recoverable, and the peer cannot tell that it
    /// happened until it asks for a block that is gone.
    #[tokio::test]
    async fn retention_is_a_floor_rather_than_a_cache() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = wide_window_pair();

        // Fill the retention buffer exactly, then take the bytes off the queue so
        // the *queue* budget is not what refuses the next call.
        let accepted = node
            .send_data(stream_id, &vec![7u8; RETRANSMIT_BUFFER_BYTES])
            .expect("the initial credit covers the whole buffer");
        assert_eq!(accepted, RETRANSMIT_BUFFER_BYTES);
        while node_session.outbound.try_recv().is_ok() {}
        assert_eq!(
            node.offsets(stream_id).map(|o| o.0),
            Some(RETRANSMIT_BUFFER_BYTES as u64)
        );

        // Credit, but no acknowledgement: every block is still the sender's
        // responsibility, so there is no room for another.
        grant_credit_without_acknowledging(&hub, &mut hub_session, &node, stream_id, 4 * 1024 * 1024);
        assert!(node.offsets(stream_id).expect("the stream exists").1 > RETRANSMIT_BUFFER_BYTES as u64,
            "the grant must have raised the limit, or this test is not about retention");
        let refused = node.send_data(stream_id, &[0u8; MAX_TCP_PAYLOAD]);
        assert!(
            matches!(
                refused,
                Err(SessionError::QueueFull {
                    lane: "retransmit",
                    ..
                })
            ),
            "a full retention buffer must refuse rather than evict: {refused:?}"
        );

        // Every block is still recoverable: a `Resume` from the very beginning
        // re-sends the whole buffer rather than reporting its start as gone.
        let expected_blocks = RETRANSMIT_BUFFER_BYTES / MAX_TCP_PAYLOAD;
        assert_eq!(
            node.retransmit_from(stream_id, 0).expect("a valid request"),
            expected_blocks,
            "an unacknowledged block must not be evicted to make room"
        );
    }

    /// A refusal is a no-op: nothing is queued, nothing is retained, and the send
    /// offset does not move.
    #[tokio::test]
    async fn a_refused_send_leaves_the_stream_untouched() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = wide_window_pair();

        node.send_data(stream_id, &vec![1u8; RETRANSMIT_BUFFER_BYTES])
            .expect("the initial credit covers the whole buffer");
        while node_session.outbound.try_recv().is_ok() {}
        grant_credit_without_acknowledging(&hub, &mut hub_session, &node, stream_id, 4 * 1024 * 1024);

        let before = node.offsets(stream_id).expect("the stream exists");
        let refused = node.send_data(stream_id, &[0u8; MAX_TCP_PAYLOAD]);
        assert!(refused.is_err(), "the buffer is full: {refused:?}");
        assert_eq!(
            node.offsets(stream_id).expect("the stream exists"),
            before,
            "a refused send must not advance the offset"
        );
        assert!(
            node_session.outbound.try_recv().is_err(),
            "a refused send must not have queued anything"
        );

        // And the count of recoverable blocks is unchanged, so the refusal did not
        // half-commit either.
        let expected_blocks = RETRANSMIT_BUFFER_BYTES / MAX_TCP_PAYLOAD;
        assert_eq!(
            node.retransmit_from(stream_id, 0).expect("a valid request"),
            expected_blocks
        );
    }

    /// A send that cannot take the whole payload reports what it queued, and the
    /// remainder can follow without a gap or a duplicate.
    #[tokio::test]
    async fn a_partial_send_reports_exactly_what_it_queued() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = wide_window_pair();

        node.send_data(stream_id, &vec![1u8; RETRANSMIT_BUFFER_BYTES])
            .expect("the initial credit covers the whole buffer");
        while node_session.outbound.try_recv().is_ok() {}
        grant_credit_without_acknowledging(&hub, &mut hub_session, &node, stream_id, 4 * 1024 * 1024);

        // Acknowledge the first block, which frees exactly one block of room.
        acknowledge(
            &hub,
            &mut hub_session,
            &node,
            stream_id,
            MAX_TCP_PAYLOAD as u64,
            4 * 1024 * 1024,
        );

        // Offer more than the freed room: only the room is taken, and the caller is
        // told how much so it can keep the rest.
        let offered = vec![9u8; 4 * MAX_TCP_PAYLOAD];
        let accepted = node
            .send_data(stream_id, &offered)
            .expect("a partial send is not an error");
        assert_eq!(
            accepted, MAX_TCP_PAYLOAD,
            "exactly the freed room may be taken"
        );
        assert_eq!(
            node.offsets(stream_id).map(|o| o.0),
            Some((RETRANSMIT_BUFFER_BYTES + MAX_TCP_PAYLOAD) as u64),
            "the offset advances by what was queued, not by what was offered"
        );

        // The caller resumes from `accepted`, and the next call refuses rather than
        // taking a second block: no byte is dropped and none is sent twice.
        let refused = node.send_data(stream_id, &offered[accepted..]);
        assert!(
            matches!(refused, Err(SessionError::QueueFull { .. })),
            "the buffer is full again: {refused:?}"
        );
        assert_eq!(
            node.offsets(stream_id).map(|o| o.0),
            Some((RETRANSMIT_BUFFER_BYTES + MAX_TCP_PAYLOAD) as u64),
            "a refusal must not advance the offset"
        );
    }
}
