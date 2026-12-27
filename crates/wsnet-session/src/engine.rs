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
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
// `std::time::Instant` panics on wasm32-unknown-unknown; this alias is the std
// type on native and a `Date.now()` stand-in on wasm32 (src/instant.rs).
use crate::instant::Instant;

use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use wsnet_crypto::{open, Direction, EnvelopeContext, EnvelopeError, PacketNoError, SessionKeys};
use wsnet_limits::{ReplayError, ReplayWindow};
use wsnet_limits::{
    AEAD_TAG_LEN, CONTROL_QUEUE_BYTES, ENVELOPE_HEADER_LEN, FLOW_WINDOW_BYTES, MAX_CARRIER_RECORD,
    MAX_IN_FLIGHT_RECORDS, MAX_RECORD_PLAINTEXT, MAX_STREAMS_PER_SESSION, MAX_TCP_PAYLOAD,
    PROGRESS_COALESCE_BYTES, PROGRESS_COALESCE_MS, RECOVERY_WINDOW_SECS, REORDER_BUFFER_BYTES,
    REORDER_MAX_BLOCKS, RETRANSMIT_MAX_ATTEMPTS, RETRANSMIT_TIMEOUT_MAX_MS,
    RETRANSMIT_TIMEOUT_MIN_MS, SESSION_WINDOW_BYTES, STREAM_INITIAL_CREDIT,
};
use wsnet_protocol::{Canonical, MessageKind, Record, RecordError};
use wsnet_routing::{Destination, Proto};
use wsnet_stream::{CreditAccount, ReorderBuffer, StreamError};

use crate::recovery_budget::submission::{
    business_lane, AttemptId, BusinessLane, PreparedInstance, SenderGeneration, SubmissionCore,
    SubmissionError, SubmissionLimits,
};
use crate::recovery_budget::{BudgetAdmissionError, BudgetInitError, BusinessRecord};

use crate::liability::{
    data_responsibility_met, try_retire_terminals, Challenge, CommitVerdict, ControlByteBudget,
    DebtBook, IssueKind, LiabRow, LiabilityError, LiabilityGate, LiabilityPhase,
    LiabilityPhaseTracker, OpenErr, PeerAck, PingFields, PongFields, ProofClock,
    ResponsibilityPool, RowKind, SnapshotReceiver, SnapshotSender, SnapshotStaging, StagedLease,
};
use crate::message::{
    ByeFields, CancelCandidateFields, DataFields, FinFields, HelloFields, HelloOkFields,
    MessageError, OpenFields, OpenResultFields, OpenStatus, ProgressFields, ReadyFields,
    ResetFields, ResetReason, ResumeFields,
};
use crate::padding::{PaddingObservation, PaddingPolicy};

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
    /// R15 section 6.8 padding policy for records *this* engine seals.
    ///
    /// Defaults to [`PaddingPolicy::disabled`]. The native Node supplies its
    /// transport policy. A Hub may separately opt in for its outbound records.
    pub padding: PaddingPolicy,
    /// The process-wide extra-byte budget R15's padding is charged against.
    ///
    /// `None` means "no extra bytes may be produced": a session built without a
    /// shared budget pads zero even when its policy is enabled, which keeps the
    /// default off and fails closed rather than adding unaccounted bytes.
    pub extra_budget: Option<Arc<crate::extra_budget::ExtraBudget>>,
    /// Optional read-only record of what this session's seal path produced (R15).
    ///
    /// `None` on every production path: nothing is counted unless a measurement
    /// asked, and the handle changes no decision.
    pub padding_observation: Option<Arc<PaddingObservation>>,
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
            padding: PaddingPolicy::disabled(),
            extra_budget: None,
            padding_observation: None,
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

    /// How many ordinary events this session's bounded event FIFO admits.
    ///
    /// The capacity is derived from configuration and then clamped:
    ///
    /// * one slot per `size_of::<EventSlot>() + MAX_TCP_PAYLOAD` bytes of
    ///   [`Self::data_budget_bytes`], so the queued payload stays the same order as
    ///   the frozen session/flow budget instead of being sized by a wire-window
    ///   number alone;
    /// * capped by the frozen [`MAX_IN_FLIGHT_RECORDS`] in-flight bound;
    /// * floored at [`EVENT_ORDINARY_FLOOR`], because the worst-case single-record
    ///   notification burst (one record event plus up to [`REORDER_MAX_BLOCKS`]
    ///   blocks released by one gap-closing `Data`) must always be admissible.
    ///
    /// The signal and terminal reserves are additional, fixed slots, so the total
    /// per-session FIFO bound is
    /// `(ordinary + EVENT_SIGNAL_SLOTS + EVENT_TERMINAL_SLOTS)` slots. Each slot
    /// holds only Rust metadata; a queued `Data` event additionally owns its
    /// payload `Vec`, which the engine's own send path chunks at `MAX_TCP_PAYLOAD`
    /// but which a peer may legally send as one in-order block of up to
    /// `MAX_RECORD_PLAINTEXT`. The conservative payload ceiling is therefore
    /// `ordinary * MAX_RECORD_PLAINTEXT`; exact resident sizes must be measured in
    /// the R06/R13 resource gates. This is a metadata bound, not a throughput
    /// promise: a full FIFO refuses inbound work with
    /// [`SessionError::EventsBackpressure`] instead of growing.
    pub fn event_capacity(&self) -> usize {
        let per_slot = (std::mem::size_of::<EventSlot>() + MAX_TCP_PAYLOAD).max(1) as u64;
        let by_budget = self.data_budget_bytes() / per_slot;
        (by_budget.min(MAX_IN_FLIGHT_RECORDS) as usize).max(EVENT_ORDINARY_FLOOR)
    }
}

/// The largest envelope the queue can ever be handed, for the semaphore permits
/// the byte budgets need (`u32`, because that is what a semaphore counts).
///
/// A sealed record is the plaintext limit plus the envelope header and the AEAD
/// tag, and sealing adds the session epoch, so this is an upper bound rather than
/// an exact size; exceeding it would be a framing bug, not a budget one.
const MAX_ENVELOPE_BYTES: usize = MAX_RECORD_PLAINTEXT + ENVELOPE_HEADER_LEN + AEAD_TAG_LEN + 64;

/// Bytes one sealed envelope will occupy for a record's encoded plaintext.
///
/// Exact, unlike [`MAX_ENVELOPE_BYTES`]: sealing prepends the fixed cleartext header
/// (`version | session_epoch | packet_no`) and appends the fixed AEAD tag, so the
/// queue budget can be charged for the real envelope *before* `prepare`/`seal`
/// allocates the irreversible `packet_no`. That order is the contract (E2): a
/// `QueueFull` is a synchronous refusal a caller is expected to retry (the Hub
/// exit's 250 ms safety net, a coalesced `Progress` tick), so it must consume no
/// packet number — otherwise a merely congested producer burns the direction's
/// `REPLAY_WINDOW` budget at retry rate. Every engine producer charges first and
/// debug-asserts this prediction against the envelope it actually got.
fn sealed_envelope_len(plaintext_len: usize) -> usize {
    ENVELOPE_HEADER_LEN + plaintext_len + AEAD_TAG_LEN
}

/// How many unacknowledged bytes one stream's send side retains for recovery.
///
/// Section 7.3 says "at most 256 KiB per direction per stream, counted against the
/// session budget". The 256 KiB is the same bound as `REORDER_BUFFER_BYTES`, but
/// this is a *different* budget from the receiver's out-of-order hold, so it gets
/// its own constant rather than a shared one that would have to mean two things.
const RETRANSMIT_BUFFER_BYTES: usize = 256 * 1024;

/// Bytes the payload lane credits one rotation entry per pass (DESIGN §6.8).
///
/// Section 6.8 requires the large flows to rotate **by bytes** ("大流按字节公平轮转"),
/// and a per-envelope turn is not that: one stream that queued a burst of 96 KiB
/// records is served 96 KiB per turn while a stream of small records is served a
/// few bytes per turn, which is the same starvation the rotation was introduced to
/// remove, only expressed in bytes. The lane therefore runs deficit round robin:
/// every visit to a stream credits one quantum, and the stream is served whole
/// records until the credit is spent.
///
/// The quantum is a small multiple of the largest envelope the engine can seal, so
/// the *worst case* byte ratio between two continuously eligible streams in one pass
/// is bounded: each pass serves between `quantum − MAX_ENVELOPE_BYTES` and `quantum`
/// bytes, i.e. at most `quantum / (quantum − MAX_ENVELOPE_BYTES)` between two
/// equally-loaded streams. Four envelopes makes that bound 4/3 while keeping one
/// pass short enough that a single stream cannot hold the lane for long.
pub const DATA_LANE_QUANTUM_BYTES: usize = 4 * MAX_ENVELOPE_BYTES;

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
    /// The bounded liability pool cannot admit another stream.
    #[error("session liability pool is full")]
    LiabilityPoolFull,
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
    /// The typed submission authority refused the operation.
    #[error("submission: {0}")]
    Submission(#[from] SubmissionError),
    /// Retained data must fit the original business record's immutable charge.
    #[error("recovered data is inconsistent with the original record length")]
    RecoveryLengthMismatch,
    /// An *authenticated* record carried liability metadata that did not decode
    /// strictly (a non-empty `Ping`/`Pong` shape outside the frozen schema).
    ///
    /// This is its own error because it is not a forgery: the AEAD already
    /// opened, so counting it as unauthentic would hide a peer that negotiated
    /// the liability contract and then emitted an unusable proof shape. It is
    /// refused whole — no proof state, debt or responsibility moves — and
    /// reported as [`FeedOutcome::Malformed`].
    #[error("liability metadata is malformed: {0}")]
    LiabilitySchema(&'static str),
    /// The shared physical control staging table or byte ledger refused a control.
    #[error("control staging refused: {0}")]
    ControlStagingFull(&'static str),
    /// A message kind does not belong to the requested traffic lane.
    ///
    /// The typed engine paths take the lane from the message kind, so a carrier
    /// cannot smuggle a control message onto the business ledger (or the reverse)
    /// by asking for the wrong typed constructor.
    #[error("message kind {kind:?} is not {expected} traffic")]
    WrongLane {
        /// The kind that was offered.
        kind: MessageKind,
        /// Which classification was required.
        expected: &'static str,
    },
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
    /// The bounded session event FIFO has no free slot of the required class.
    ///
    /// This is explicit backpressure, not a protocol error and not a silent drop:
    /// an inbound record is refused *before* the replay window or any stream state
    /// is touched, so the carrier may deliver the same authenticated envelope again
    /// once the consumer drains. The terminal class (the session-closing
    /// notification and a peer `Bye`) has its own reserve so it is admitted even
    /// while business events are refused.
    #[error("session event queue is full for {class} events ({queued} of {capacity} slots held)")]
    EventsBackpressure {
        /// `ordinary`, `signal` or `terminal`.
        class: &'static str,
        /// Slots in that class currently held by queued or reserved events.
        queued: usize,
        /// Slots that class admits.
        capacity: usize,
    },
}

impl SessionError {
    /// A transient submission refusal for fresh stream Data or Fin. The caller
    /// must retain unsent bytes and arrange a timer as well as queue wakeups.
    /// This does not classify replay, recovery, control, or other operations.
    pub fn is_retryable_stream_submission(&self) -> bool {
        matches!(
            self,
            Self::Submission(
                SubmissionError::StagingFull
                    | SubmissionError::Budget(BudgetAdmissionError::HistoryFull {
                        recheck_at: Some(_)
                    })
            )
        )
    }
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
    /// A liability proof request: a `Ping` whose metadata is the strict
    /// challenge/round/cut/seen shape. The empty legacy keepalive stays
    /// [`Self::Ping`] and is never proof evidence.
    LiabilityPing(PingFields),
    /// One liability snapshot record carried on `Pong` (PAGE/COMMIT/UNAVAILABLE).
    /// The engine has already validated/applied it against the single receiver
    /// candidate; this event is the driver's observation of the typed record.
    LiabilityPong(PongFields),
    /// The peer's COMMIT completed a proof round: identity matched the current
    /// challenge/round, the complete snapshot was applied atomically, and every
    /// admitted row is now typed responsibility the driver must reconcile.
    LiabilityProofApplied {
        /// Applied proof round.
        round: u64,
        /// Applied frozen cut.
        cut: u64,
    },
    /// The peer's COMMIT matched its candidate but pages are missing, so nothing
    /// was applied. This is the bounded-degradation observable for a lost page.
    LiabilityProofIncomplete {
        /// Number of missing pages.
        missing: usize,
    },
    /// The peer explicitly reported that it could not prove its round.
    LiabilityProofUnavailable,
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

impl SessionEvent {
    /// Whether this event is *observable business activity* for the R2
    /// [`LiabilityPhaseTracker`].
    ///
    /// This is the one shared classifier both endpoint drivers call, so the two
    /// sides cannot drift. It deliberately excludes every control record —
    /// `Ping`/`Pong`, `Progress`, the liability challenge/rounds and snapshots,
    /// `StateChanged`, `Dropped`, `PeerList` and `Bye`. Counting those would let
    /// a peer's keepalive or its own proof traffic continually reset the other
    /// endpoint's idle window and re-arm the 1 Hz cadence R2 removes.
    pub fn is_business_activity(&self) -> bool {
        matches!(
            self,
            SessionEvent::Open(_)
                | SessionEvent::OpenResult(_)
                | SessionEvent::QueryResult(_)
                | SessionEvent::Hello(_)
                | SessionEvent::HelloOk(_)
                | SessionEvent::Ready(_)
                | SessionEvent::Data { .. }
                | SessionEvent::Datagram { .. }
                | SessionEvent::Fin(_)
                | SessionEvent::Reset(_)
                | SessionEvent::Resume(_)
                | SessionEvent::CancelCandidate(_)
        )
    }
}

/// Reserved slots for lifecycle notifications, local resets and drop notices.
///
/// These are deliberately small and fixed: the class exists so a stalled *business*
/// consumer can never block a state transition, a local teardown or a
/// duplicate-notice from being reported, without letting those signals grow
/// without bound. A refusal in this class is either a no-op transition (a state
/// change that was therefore not applied) or an explicit, logged refusal — never a
/// silent drop.
pub const EVENT_SIGNAL_SLOTS: usize = 32;

/// Reserved slots for the session-terminal notifications.
///
/// The terminal class holds the one irreversibly session-closing
/// `StateChanged(Closed)` notification and a peer [`SessionEvent::Bye`]. It is
/// its own class precisely so "the session ended" is admitted while ordinary
/// business events are being refused. The reserve is finite, so a peer cannot grow
/// the queue by repeating `Bye`: the transition to `Closed` happens once (it is
/// absorbing), and further `Bye` records are refused at `feed` before the replay
/// window is touched.
pub const EVENT_TERMINAL_SLOTS: usize = 4;

/// Smallest ordinary capacity, derived from the frozen reorder-block bound.
///
/// A single `Data` record can release the block it carries plus every block the
/// peer had buffered out of order, which §7.3 bounds by
/// [`REORDER_MAX_BLOCKS`]. The floor gives a narrow session room for the largest
/// legal single-record notification burst plus a matching reservation margin, so
/// the event bound is never made narrower than what one record can legally emit.
pub const EVENT_ORDINARY_FLOOR: usize = 2 * (REORDER_MAX_BLOCKS + 2);

/// Which accounting class one FIFO slot belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventClass {
    /// Business and protocol events: bounded by the configured capacity, and the
    /// class an inbound record reserves before it is processed.
    Ordinary,
    /// Lifecycle/state notifications, local resets and duplicate notices.
    Signal,
    /// The session-terminal notifications.
    Terminal,
}

impl EventClass {
    const fn index(self) -> usize {
        match self {
            Self::Ordinary => 0,
            Self::Signal => 1,
            Self::Terminal => 2,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Signal => "signal",
            Self::Terminal => "terminal",
        }
    }
}

/// One queued event and the class whose slot it holds.
#[derive(Debug)]
struct EventSlot {
    class: EventClass,
    event: SessionEvent,
}

#[derive(Debug)]
struct EventState {
    /// The single ordered FIFO. Classes are accounting pools, not separate queues:
    /// the order a consumer observes is the order the engine produced.
    slots: VecDeque<EventSlot>,
    /// Queued slots per class.
    queued: [usize; 3],
    /// Outstanding reservations per class, not yet turned into queued events.
    reserved: [usize; 3],
    /// Set when the producing side (the session's `Inner`) is gone.
    closed: bool,
}

/// The bounded, ordered session event FIFO.
///
/// Three properties are the whole point of this type:
///
/// * **Bounded.** The slot count per class is fixed at construction. Queue
///   storage never grows past it, so a stalled consumer cannot grow the process.
/// * **Ordered, never coalesced.** Every produced event is appended to one
///   `VecDeque`; no state event is merged into another, and nothing is cleared to
///   make room. A terminal notification therefore keeps its place after the events
///   that were already accepted.
/// * **Reserved admission.** An inbound record reserves the worst-case number of
///   slots its dispatch can produce *before* the replay window or stream state is
///   modified, so a full FIFO refuses the record whole rather than dropping a
///   notification after some state changed. Terminal notifications have an
///   independent reserve and are admitted while ordinary capacity is exhausted.
#[derive(Debug)]
struct EventFifo {
    state: Mutex<EventState>,
    notify: tokio::sync::Notify,
    capacity: [usize; 3],
}

impl EventFifo {
    fn new(ordinary_capacity: usize) -> Self {
        Self {
            state: Mutex::new(EventState {
                slots: VecDeque::new(),
                queued: [0; 3],
                reserved: [0; 3],
                closed: false,
            }),
            notify: tokio::sync::Notify::new(),
            capacity: [ordinary_capacity, EVENT_SIGNAL_SLOTS, EVENT_TERMINAL_SLOTS],
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, EventState> {
        self.state.lock().expect("session event fifo mutex")
    }

    /// Reserves `ordinary` and `terminal` slots before a record is processed.
    ///
    /// Reserving (rather than checking) is what makes the guarantee hold under
    /// concurrent carriers: reserved slots are counted as used, so a second
    /// admission cannot spend the same room before the first one's events are
    /// queued. An unused reservation is released when the guard drops.
    fn reserve(
        &self,
        ordinary: usize,
        terminal: usize,
    ) -> Result<EventAdmission<'_>, SessionError> {
        let mut state = self.lock();
        self.check(&state, EventClass::Ordinary, ordinary)?;
        self.check(&state, EventClass::Terminal, terminal)?;
        state.reserved[EventClass::Ordinary.index()] += ordinary;
        state.reserved[EventClass::Terminal.index()] += terminal;
        drop(state);
        Ok(EventAdmission {
            fifo: self,
            ordinary,
            terminal,
        })
    }

    fn check(
        &self,
        state: &EventState,
        class: EventClass,
        slots: usize,
    ) -> Result<(), SessionError> {
        let index = class.index();
        if state.queued[index] + state.reserved[index] + slots > self.capacity[index] {
            return Err(SessionError::EventsBackpressure {
                class: class.name(),
                queued: state.queued[index] + state.reserved[index],
                capacity: self.capacity[index],
            });
        }
        Ok(())
    }

    /// Appends one event that already holds a reservation of `class`.
    fn push_reserved(&self, class: EventClass, event: SessionEvent) -> bool {
        let mut state = self.lock();
        let index = class.index();
        if state.reserved[index] == 0 {
            return false;
        }
        state.reserved[index] -= 1;
        state.queued[index] += 1;
        state.slots.push_back(EventSlot { class, event });
        drop(state);
        self.notify.notify_one();
        true
    }

    /// Reserves one signal-class slot, or reports that the class is full.
    ///
    /// Callers use this to make the admission decision *before* they change any
    /// session state, so a later `queue` cannot be refused once the state is
    /// already modified. Dropping the reservation without queueing releases it.
    fn reserve_signal(&self) -> Option<SignalReservation<'_>> {
        let index = EventClass::Signal.index();
        let mut state = self.lock();
        if state.queued[index] + state.reserved[index] >= self.capacity[index] {
            return None;
        }
        state.reserved[index] += 1;
        drop(state);
        Some(SignalReservation {
            fifo: self,
            held: true,
        })
    }

    /// Appends one event without a reservation, if its class has a free slot.
    ///
    /// Used by producers whose event is generated outside a record's admission
    /// window and that are advisory by nature (a duplicate-transport notice). A
    /// refusal is reported to the caller, which logs it; nothing it protects has
    /// been changed yet.
    fn push_best_effort(&self, class: EventClass, event: SessionEvent) -> bool {
        let mut state = self.lock();
        let index = class.index();
        if state.queued[index] + state.reserved[index] >= self.capacity[index] {
            return false;
        }
        state.queued[index] += 1;
        state.slots.push_back(EventSlot { class, event });
        drop(state);
        self.notify.notify_one();
        true
    }

    /// Pops the oldest event, releasing its class slot.
    fn pop(&self) -> Option<SessionEvent> {
        let mut state = self.lock();
        let slot = state.slots.pop_front()?;
        state.queued[slot.class.index()] -= 1;
        Some(slot.event)
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Marks the producing side gone and wakes a waiting consumer.
    ///
    /// `notify_one` rather than `notify_waiters`: there is exactly one receiver, and
    /// a stored permit is what closes the race where the consumer checks
    /// [`EventFifo::is_closed`] just before this flag is set and then waits.
    fn close(&self) {
        self.lock().closed = true;
        // Woken outside the lock: a waker may poll `recv` again immediately.
        self.notify.notify_one();
    }

    fn len(&self) -> usize {
        self.lock().slots.len()
    }

    fn is_empty(&self) -> bool {
        self.lock().slots.is_empty()
    }

    fn class_len(&self, class: EventClass) -> usize {
        let state = self.lock();
        state.queued[class.index()] + state.reserved[class.index()]
    }

    fn class_capacity(&self, class: EventClass) -> usize {
        self.capacity[class.index()]
    }

    /// The whole FIFO's fixed slot bound: every class' capacity, reservations
    /// included. A read-only observation for the residency snapshot.
    fn total_capacity(&self) -> usize {
        self.capacity.iter().sum()
    }
}

/// A pre-reserved slice of the event FIFO, consumed as a record's events are
/// produced. Unused slots are released on drop, including on a panic path.
#[derive(Debug)]
struct EventAdmission<'a> {
    fifo: &'a EventFifo,
    ordinary: usize,
    terminal: usize,
}

impl EventAdmission<'_> {
    /// Queues one ordinary event from the record's reservation.
    ///
    /// The reservation is a worst case, so a producer that under-reserved (a bug,
    /// not a configuration) falls back to the bounded signal pool: the queue still
    /// never grows past its fixed capacity, and the event is reported as unqueued
    /// rather than silently appended somewhere unbounded.
    ///
    /// The counter is only decremented after the queue accepted the event, so a
    /// refusal (which cannot happen while the reservation is held) leaves the
    /// admission's own arithmetic consistent with the queue's.
    fn push(&mut self, event: SessionEvent) -> bool {
        if self.ordinary == 0 {
            return self.fifo.push_best_effort(EventClass::Signal, event);
        }
        if self.fifo.push_reserved(EventClass::Ordinary, event) {
            self.ordinary -= 1;
            return true;
        }
        false
    }

    /// Queues one terminal event from the record's terminal reservation.
    fn push_terminal(&mut self, event: SessionEvent) -> bool {
        if self.terminal == 0 {
            return self.fifo.push_best_effort(EventClass::Terminal, event);
        }
        if self.fifo.push_reserved(EventClass::Terminal, event) {
            self.terminal -= 1;
            return true;
        }
        false
    }
}

impl Drop for EventAdmission<'_> {
    fn drop(&mut self) {
        if self.ordinary == 0 && self.terminal == 0 {
            return;
        }
        let ordinary = EventClass::Ordinary.index();
        let terminal = EventClass::Terminal.index();
        let mut state = self.fifo.lock();
        // Saturating: a drop must not panic (a panic here could double-panic while
        // unwinding), and each class is only ever decremented by its own owner.
        state.reserved[ordinary] = state.reserved[ordinary].saturating_sub(self.ordinary);
        state.reserved[terminal] = state.reserved[terminal].saturating_sub(self.terminal);
    }
}

/// One reserved signal-class slot.
///
/// A producer that must change session state before publishing a notice takes this
/// first: the admission decision is therefore made before the state moves, and the
/// later [`SignalReservation::queue`] cannot be refused. Dropping it unqueued
/// returns the slot.
#[derive(Debug)]
struct SignalReservation<'a> {
    fifo: &'a EventFifo,
    held: bool,
}

impl SignalReservation<'_> {
    /// Queues the reserved notice. Always succeeds while the reservation is held.
    fn queue(mut self, event: SessionEvent) {
        self.held = false;
        // The slot is already reserved, so this cannot fail.
        let queued = self.fifo.push_reserved(EventClass::Signal, event);
        debug_assert!(queued, "a reserved signal slot must accept its event");
    }
}

impl Drop for SignalReservation<'_> {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        let index = EventClass::Signal.index();
        let mut state = self.fifo.lock();
        state.reserved[index] = state.reserved[index].saturating_sub(1);
    }
}

/// The one release receipt a session's owners publish as they really go away
/// (R10 E2-d, read-only).
///
/// Production fields are scalars, atomics or fixed arrays of atomics: no
/// `Arc<Inner>`, no `SessionHandle`, no callback, no permit and no lock of its
/// own. Each edge is written exactly once by the existing drop path that already
/// exists for it (the event sender's `Drop`, the last field of `Inner`), and the
/// numbers are *copied* from state the engine already maintains — nothing is
/// cleared, drained or set to zero by hand. No engine decision reads this type.
#[derive(Debug)]
struct OwnerReleaseReceipt {
    // Integration tests can retain the bounded phase history, never a session owner.
    #[cfg(feature = "test-stream-receipt")]
    final_streams: std::sync::OnceLock<(StreamPhaseTrace, u64, usize)>,
    /// The session this receipt belongs to, taken from its own configuration so a
    /// probe can never be attributed to another session or epoch.
    session_id: [u8; 16],
    session_epoch: [u8; 16],
    /// The real FIFO state on the producer's drop edge (`EventSender::drop`).
    fifo_slots_at_drop: AtomicUsize,
    fifo_queued_at_drop: [AtomicUsize; 3],
    fifo_reserved_at_drop: [AtomicUsize; 3],
    fifo_published: AtomicBool,
    /// Published by [`OwnerReleaseSentinel`] after every other `Inner` field has
    /// been dropped.
    inner_fields_dropped: AtomicBool,
}

impl OwnerReleaseReceipt {
    fn new(config: &SessionConfig) -> Self {
        Self {
            #[cfg(feature = "test-stream-receipt")]
            final_streams: std::sync::OnceLock::new(),
            session_id: config.session_id,
            session_epoch: config.session_epoch,
            fifo_slots_at_drop: AtomicUsize::new(0),
            fifo_queued_at_drop: [
                AtomicUsize::new(0),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ],
            fifo_reserved_at_drop: [
                AtomicUsize::new(0),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ],
            fifo_published: AtomicBool::new(false),
            inner_fields_dropped: AtomicBool::new(false),
        }
    }
}

/// Publishes the after-fields half of the release receipt (R10 E2-d).
///
/// Declared as the **last** field of [`Inner`] on purpose: Rust drops a struct's
/// fields in declaration order, so this type's `Drop` runs only after every other
/// owned field — the outbound sender, the event sender, the stream table, the
/// three budgets — has really been dropped. It performs one atomic store and
/// nothing else; it holds no queue, no handle and no permit, so it cannot keep any
/// of them alive.
#[derive(Debug)]
struct OwnerReleaseSentinel(Arc<OwnerReleaseReceipt>);

impl Drop for OwnerReleaseSentinel {
    fn drop(&mut self) {
        self.0.inner_fields_dropped.store(true, Ordering::Release);
    }
}

/// The producing half of a session's event FIFO, held by the session's `Inner`.
///
/// Dropping it closes the FIFO, which is how a consumer learns the session is
/// gone — the same signal an `mpsc` receiver gets when its last sender drops.
#[derive(Debug)]
struct EventSender {
    fifo: Arc<EventFifo>,
    /// The session's release receipt, published on this real producer-drop edge
    /// (R10 E2-d). Private; `None` only for a sender built without a receipt.
    receipt: Option<Arc<OwnerReleaseReceipt>>,
}

impl EventSender {
    fn fifo(&self) -> &EventFifo {
        &self.fifo
    }
}

impl Drop for EventSender {
    fn drop(&mut self) {
        if let Some(receipt) = &self.receipt {
            // The FIFO's real state on the producer's own drop edge, read under
            // the FIFO's existing lock and no other. The values are copied; no
            // slot is drained, cleared or released early, and a non-zero snapshot
            // is reported as the non-zero number it is.
            let state = self.fifo.lock();
            receipt
                .fifo_slots_at_drop
                .store(state.slots.len(), Ordering::Release);
            for (index, value) in state.queued.iter().enumerate() {
                receipt.fifo_queued_at_drop[index].store(*value, Ordering::Release);
            }
            for (index, value) in state.reserved.iter().enumerate() {
                receipt.fifo_reserved_at_drop[index].store(*value, Ordering::Release);
            }
            drop(state);
            receipt.fifo_published.store(true, Ordering::Release);
        }
        self.fifo.close();
    }
}

/// A cloneable, non-owning, read-only observation of one session's owner-release
/// end points (R10 E2-d).
///
/// Built by [`SessionHandle::owner_probe`] while the session is alive, and usable
/// after it is gone. Every field is private and holds no `SessionHandle`, no
/// `Inner`, no `Hub`, no outbound queue and no `EventFifo`: the three budget
/// handles are the session's own `Arc<Semaphore>` allocations, kept alive only so
/// `available_permits()` stays readable once the session has been dropped. They
/// hold no permit, lease or execution right, and this type exposes no way to
/// acquire, close or reset anything. The FIFO is a `Weak`, so an upgrade failure
/// *is* the observation that the allocation was dropped and the probe can never
/// keep it alive. Nothing in the engine reads these numbers.
#[derive(Clone, Debug)]
pub struct SessionOwnerProbe {
    data_budget: Arc<tokio::sync::Semaphore>,
    control_budget: Arc<tokio::sync::Semaphore>,
    flow_ledger: Arc<tokio::sync::Semaphore>,
    data_capacity: u64,
    control_capacity: u64,
    flow_capacity: u64,
    fifo: Weak<EventFifo>,
    receipt: Arc<OwnerReleaseReceipt>,
}

impl SessionOwnerProbe {
    /// Test-only phase ring, owner cancellations and number of outstanding
    /// streams before the session's fields were destroyed.
    /// A missing receipt or a poisoned trace is never a successful retirement.
    #[cfg(feature = "test-stream-receipt")]
    pub fn final_stream_evidence(&self) -> Option<(&StreamPhaseTrace, u64, usize)> {
        if !self.inner_fields_dropped() {
            return None;
        }
        self.receipt
            .final_streams
            .get()
            .map(|(trace, cancels, live)| (trace, *cancels, *live))
    }

    /// The exact session id this probe was taken from.
    pub fn session_id(&self) -> [u8; 16] {
        self.receipt.session_id
    }

    /// The exact session epoch this probe was taken from, so a reading can never
    /// be attributed to a replacement session under the same id.
    pub fn session_epoch(&self) -> [u8; 16] {
        self.receipt.session_epoch
    }

    /// The owned byte counts of the session's three bounded pools
    /// (data, control, flow), read from the real semaphores as
    /// `capacity - available_permits()` — the same production counters
    /// [`SessionHandle::queue_residency`] reports. All three are zero exactly when
    /// every real owner has returned its permits.
    pub fn bytes_in_use(&self) -> (u64, u64, u64) {
        (
            self.data_capacity
                .saturating_sub(self.data_budget.available_permits() as u64),
            self.control_capacity
                .saturating_sub(self.control_budget.available_permits() as u64),
            self.flow_capacity
                .saturating_sub(self.flow_ledger.available_permits() as u64),
        )
    }

    /// The FIFO's real slot count on the producer's drop edge, or `None` while
    /// that edge has not run. A non-zero value is reported as non-zero.
    pub fn fifo_slots_at_producer_drop(&self) -> Option<usize> {
        self.receipt
            .fifo_published
            .load(Ordering::Acquire)
            .then(|| self.receipt.fifo_slots_at_drop.load(Ordering::Acquire))
    }

    /// The FIFO's real per-class queued counts on the producer's drop edge.
    pub fn fifo_queued_at_producer_drop(&self) -> Option<[usize; 3]> {
        self.receipt
            .fifo_published
            .load(Ordering::Acquire)
            .then(|| {
                [
                    self.receipt.fifo_queued_at_drop[0].load(Ordering::Acquire),
                    self.receipt.fifo_queued_at_drop[1].load(Ordering::Acquire),
                    self.receipt.fifo_queued_at_drop[2].load(Ordering::Acquire),
                ]
            })
    }

    /// The FIFO's real per-class reserved counts on the producer's drop edge.
    pub fn fifo_reserved_at_producer_drop(&self) -> Option<[usize; 3]> {
        self.receipt
            .fifo_published
            .load(Ordering::Acquire)
            .then(|| {
                [
                    self.receipt.fifo_reserved_at_drop[0].load(Ordering::Acquire),
                    self.receipt.fifo_reserved_at_drop[1].load(Ordering::Acquire),
                    self.receipt.fifo_reserved_at_drop[2].load(Ordering::Acquire),
                ]
            })
    }

    /// Whether the bounded event FIFO allocation was really dropped. The probe
    /// holds a `Weak`, so this is an observation, never a hold.
    pub fn fifo_deallocated(&self) -> bool {
        self.fifo.strong_count() == 0
    }

    /// Whether every field of the session's `Inner` has been dropped, published
    /// by the sentinel declared last in the struct.
    pub fn inner_fields_dropped(&self) -> bool {
        self.receipt.inner_fields_dropped.load(Ordering::Acquire)
    }

    /// Whether every real owner has released: the three owned byte pools are all
    /// zero, the FIFO allocation is gone and the after-fields receipt fired.
    pub fn all_owners_released(&self) -> bool {
        let (data, control, flow) = self.bytes_in_use();
        data == 0
            && control == 0
            && flow == 0
            && self.fifo_deallocated()
            && self.inner_fields_dropped()
    }
}

/// The receiving half of a session's bounded event FIFO.
///
/// The method shapes deliberately mirror `tokio::sync::mpsc::UnboundedReceiver`
/// (`recv`/`try_recv`/`is_empty`) so a carrier task keeps its consumption code and
/// only its receiver type changes. The private storage is a bounded `VecDeque`
/// instead of a channel, because a terminal notification has to be admissible
/// while the ordinary capacity is full and must keep its position in one order.
#[derive(Debug)]
pub struct SessionEvents {
    fifo: Arc<EventFifo>,
}

impl SessionEvents {
    /// The next event in order, or `None` once the producer is gone and drained.
    pub async fn recv(&mut self) -> Option<SessionEvent> {
        loop {
            if let Some(event) = self.fifo.pop() {
                return Some(event);
            }
            if self.fifo.is_closed() {
                return None;
            }
            // `notify_one` stores a permit when nobody is waiting, so a push
            // between the pop above and this await cannot be lost.
            self.fifo.notify.notified().await;
        }
    }

    /// The next event in order if one is ready.
    pub fn try_recv(&mut self) -> Result<SessionEvent, mpsc::error::TryRecvError> {
        match self.fifo.pop() {
            Some(event) => Ok(event),
            None if self.fifo.is_closed() => Err(mpsc::error::TryRecvError::Disconnected),
            None => Err(mpsc::error::TryRecvError::Empty),
        }
    }

    /// Whether no event is queued (a reservation not yet queued does not count).
    pub fn is_empty(&self) -> bool {
        self.fifo.is_empty()
    }

    /// How many events are queued.
    pub fn len(&self) -> usize {
        self.fifo.len()
    }

    /// How many ordinary slots the FIFO admits.
    pub fn capacity(&self) -> usize {
        self.fifo.class_capacity(EventClass::Ordinary)
    }

    /// Ordinary slots currently held (queued business events plus reservations).
    pub fn ordinary_len(&self) -> usize {
        self.fifo.class_len(EventClass::Ordinary)
    }

    /// Signal slots currently held (state/reset/drop notifications).
    pub fn signal_len(&self) -> usize {
        self.fifo.class_len(EventClass::Signal)
    }

    /// Terminal slots currently held.
    pub fn terminal_len(&self) -> usize {
        self.fifo.class_len(EventClass::Terminal)
    }

    /// Whether the producing side is gone. A drained closed FIFO yields `None`
    /// from [`Self::recv`], exactly like a closed channel.
    pub fn is_closed(&self) -> bool {
        self.fifo.is_closed()
    }
}

impl Default for SessionEvents {
    /// An empty, already-closed FIFO with no producer.
    ///
    /// This exists so a caller (in practice a test) can `mem::take` the real
    /// receiver out of a [`Session`] and leave a well-typed placeholder behind.
    /// A default value carries no events and never yields one.
    fn default() -> Self {
        let fifo = Arc::new(EventFifo::new(EVENT_ORDINARY_FLOOR));
        fifo.close();
        Self { fifo }
    }
}

/// A session: the handle plus the channels a carrier task drives.
pub struct Session {
    /// Call this to send and to feed inbound envelopes.
    pub handle: SessionHandle,
    /// Events for the caller to arbitrate.
    pub events: SessionEvents,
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
    push_pending_with(handle, stream_id, pending, false)
}

/// The typed producer form of [`push_pending`].
///
/// Identical credit/backpressure/retention semantics; each accepted chunk is minted
/// and sealed as a retained business identity so a Hub carrier can account for the
/// physical start. The Hub exits and the relay bridge use this form, which is what
/// makes the live production paths traverse the accounted route instead of the
/// explicitly unaccounted legacy byte path.
pub fn push_pending_business(
    handle: &SessionHandle,
    stream_id: u64,
    pending: &mut Vec<u8>,
) -> PushOutcome {
    push_pending_with(handle, stream_id, pending, true)
}

fn push_pending_with(
    handle: &SessionHandle,
    stream_id: u64,
    pending: &mut Vec<u8>,
    typed: bool,
) -> PushOutcome {
    let send = |stream_id: u64, bytes: &[u8]| {
        if typed {
            handle.send_data_business(stream_id, bytes)
        } else {
            handle.send_data(stream_id, bytes)
        }
    };
    while !pending.is_empty() {
        match send(stream_id, pending) {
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
                match send(stream_id, &pending[..take]) {
                    Ok(accepted) => {
                        let _ = pending.drain(..accepted);
                    }
                    Err(SessionError::QueueFull { .. }) => return PushOutcome::Backpressure,
                    Err(error) if typed && error.is_retryable_stream_submission() => {
                        return PushOutcome::Backpressure
                    }
                    Err(_) => return PushOutcome::Failed,
                }
            }
            Err(SessionError::QueueFull { .. }) => return PushOutcome::Backpressure,
            // The caller retains the unsent suffix and retries on a queue wake
            // or timer. Live budget samples can expire without a queue event.
            Err(error) if typed && error.is_retryable_stream_submission() => {
                return PushOutcome::Backpressure
            }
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
        self.recv_tagged().await.map(|(_, envelope)| envelope)
    }

    /// The next envelope with the §7.5 rotation entry it was queued under.
    ///
    /// The tag is the read-only information [`OutboundLane::recv_tagged`] reports for
    /// one lane, carried across the whole-queue view as well. A consumer that has to
    /// hand an envelope to a second carrier queue — the Node driver hands every
    /// session record to the bound carrier's own uplink — has to pass the entry on, or
    /// the carrier cannot tell which parked batch covers which stream and one refused
    /// batch can withhold every later entry. Control records report `None`, exactly as
    /// they were queued, because there is no stream for §7.5 to be fair about.
    ///
    /// Returns `None` only once both lanes are closed and empty.
    pub async fn recv_tagged(&mut self) -> Option<(Option<u64>, Outbound)> {
        loop {
            match self.try_recv_tagged() {
                Ok(record) => return Some(record),
                // Both lanes are closed and drained.
                Err(mpsc::error::TryRecvError::Disconnected) => return None,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            let control_open = !self.control.is_closed();
            let data_open = !self.data.is_closed();
            if !data_open {
                // The producer is gone and `try_recv_tagged` above served everything it
                // left, so there is nothing left to wait for. The two halves of an
                // `OutboundSender` close together, so this cannot strand a control
                // record that still has a sender.
                return None;
            }
            tokio::select! {
                biased;
                envelope = self.control.recv(), if control_open => {
                    if let Some(envelope) = envelope {
                        return Some((None, envelope));
                    }
                }
                // A record the lane accepted still has to be served, so `fill` reports
                // the arrival rather than the outcome: the loop's next
                // `try_recv_tagged` takes the turn.
                _ = self.data.fill() => {}
            }
        }
    }

    /// The next envelope if one is ready, control first.
    pub fn try_recv(&mut self) -> Result<Outbound, mpsc::error::TryRecvError> {
        self.try_recv_tagged().map(|(_, envelope)| envelope)
    }

    /// The next envelope and its rotation entry, if one is ready.
    ///
    /// The same hand-out order as [`Self::try_recv`]; only the already-attached tag is
    /// reported next to the envelope.
    pub fn try_recv_tagged(
        &mut self,
    ) -> Result<(Option<u64>, Outbound), mpsc::error::TryRecvError> {
        match self.control.try_recv() {
            Ok(envelope) => Ok((None, envelope)),
            Err(mpsc::error::TryRecvError::Empty) => self.data.try_recv().map(DataRecord::parts),
            Err(mpsc::error::TryRecvError::Disconnected) => match self.data.try_recv() {
                Ok(record) => Ok(record.parts()),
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
        self.recv_tagged().await.map(|(_, envelope)| envelope)
    }

    /// The next envelope on this lane with the §7.5 rotation entry it was queued
    /// under.
    ///
    /// The tag is **read-only** information the producer already attached with
    /// [`OutboundSender::send_on_stream`]: it lets a carrier that cannot send one
    /// entry's batch right now keep that entry's order while it serves another. A
    /// control envelope, and a payload envelope queued through the untagged path,
    /// report `None` (the shared "unnamed" rotation entry); nothing here grants,
    /// reserves or reorders anything by itself.
    pub async fn recv_tagged(&mut self) -> Option<(Option<u64>, Outbound)> {
        match &mut self.inner {
            LaneInner::Control(control) => control.recv().await.map(|envelope| (None, envelope)),
            LaneInner::Data(lane) => loop {
                if let Ok(record) = lane.try_recv() {
                    return Some(record.parts());
                }
                if lane.fill().await.is_none() {
                    // The channel is closed and drained, so anything left in the
                    // per-stream queues was already handed out by the call above.
                    return lane.try_recv().ok().map(DataRecord::parts);
                }
            },
        }
    }

    /// The next envelope on this lane if one is ready.
    pub fn try_recv(&mut self) -> Result<Outbound, mpsc::error::TryRecvError> {
        self.try_recv_tagged().map(|(_, envelope)| envelope)
    }

    /// The next envelope and its rotation entry, if one is ready.
    ///
    /// The same hand-out order as [`Self::try_recv`]; only the already-attached tag
    /// is reported next to the envelope.
    pub fn try_recv_tagged(
        &mut self,
    ) -> Result<(Option<u64>, Outbound), mpsc::error::TryRecvError> {
        match &mut self.inner {
            LaneInner::Control(control) => control.try_recv().map(|envelope| (None, envelope)),
            LaneInner::Data(lane) => lane.try_recv().map(DataRecord::parts),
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
    queued: HashMap<StreamKey, FlowQueue>,
    /// Records an earlier pass already debited from its flow's deficit but has not
    /// handed to the consumer yet.
    ///
    /// Deficit round robin serves *bytes*, not records: one visit may take several
    /// whole records before the quantum is spent, while the consumer still asks for
    /// one envelope per call. Holding the rest here keeps the pass atomic — the
    /// alternative, spending the credit one record per call, is exactly the
    /// per-envelope fairness this scheduler exists to replace. Moved values, not
    /// copies, and the total is bounded by [`DATA_LANE_QUANTUM_BYTES`].
    served: VecDeque<DataRecord>,
}

/// One rotation entry's payload queue and its byte credit.
#[derive(Debug, Default)]
struct FlowQueue {
    /// Whole records waiting for this entry, in enqueue order. The record keeps the
    /// stream tag the producer attached (R08 F1), so a consumer can tell entries
    /// apart without parsing the sealed envelope.
    records: VecDeque<DataRecord>,
    /// Bytes this entry may still spend, carried across passes until it is drained.
    deficit: usize,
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

impl DataRecord {
    /// Splits the record into its rotation entry and its envelope.
    fn parts(self) -> (Option<u64>, Outbound) {
        let DataRecord { stream, outbound } = self;
        (stream, outbound)
    }
}

impl DataLane {
    fn new(rx: mpsc::UnboundedReceiver<DataRecord>) -> Self {
        DataLane {
            rx,
            rotation: VecDeque::new(),
            queued: HashMap::new(),
            served: VecDeque::new(),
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
    ///
    /// R08 F1: the whole [`DataRecord`] is kept, not only its envelope. The stream
    /// tag the producer attached is what a carrier needs to keep one entry's order
    /// while it parks another entry's batch (see [`OutboundLane::try_recv_tagged`]);
    /// dropping it here was the only place that information was lost, and retaining
    /// it adds no copy — the record already owned it.
    fn accept(&mut self, record: DataRecord) {
        let key = match record.stream {
            Some(stream) => StreamKey::Stream(stream),
            None => StreamKey::Unnamed,
        };
        let entry = self.queued.entry(key).or_insert_with(|| {
            // First envelope for this entry: it joins the rotation at the back, so an
            // entry that just woke up does not jump ahead of the ones already waiting.
            self.rotation.push_back(key);
            FlowQueue::default()
        });
        entry.records.push_back(record);
    }

    /// Takes one envelope in byte-fair order, if anything is buffered.
    ///
    /// One *pass* per rotation entry: the entry is credited
    /// [`DATA_LANE_QUANTUM_BYTES`] and then served whole records until the credit
    /// cannot afford the next one, at which point it goes to the back of the
    /// rotation. Fairness is therefore per byte rather than per envelope, and a
    /// record larger than one whole quantum is still served (once per pass, with the
    /// overshoot carried as a zeroed credit) so progress never depends on a record
    /// fitting the quantum.
    fn take_turn(&mut self) -> Option<DataRecord> {
        if let Some(record) = self.served.pop_front() {
            return Some(record);
        }
        while let Some(key) = self.rotation.pop_front() {
            let drained = {
                let Some(flow) = self.queued.get_mut(&key) else {
                    continue;
                };
                if flow.records.is_empty() {
                    self.queued.remove(&key);
                    continue;
                }
                flow.deficit = flow.deficit.saturating_add(DATA_LANE_QUANTUM_BYTES);
                let mut served_any = false;
                while let Some(head) = flow.records.front() {
                    let len = head.outbound.len();
                    if flow.deficit < len {
                        if !served_any {
                            // A single record bigger than a whole quantum: serving it
                            // once per pass is what keeps the lane total. Refusing it
                            // would make progress depend on the record's size rather
                            // than on its turn, which is the deadlock this arm exists
                            // to rule out.
                            flow.deficit = 0;
                            if let Some(record) = flow.records.pop_front() {
                                self.served.push_back(record);
                            }
                        }
                        break;
                    }
                    flow.deficit -= len;
                    if let Some(record) = flow.records.pop_front() {
                        self.served.push_back(record);
                    }
                    served_any = true;
                }
                // A drained entry starts its next episode from zero, so an idle flow
                // cannot bank credit it never queued work for.
                flow.records.is_empty()
            };
            if drained {
                if let Some(flow) = self.queued.get_mut(&key) {
                    flow.deficit = 0;
                }
                self.queued.remove(&key);
            } else {
                self.rotation.push_back(key);
            }
            if let Some(record) = self.served.pop_front() {
                return Some(record);
            }
        }
        None
    }

    fn try_recv(&mut self) -> Result<DataRecord, mpsc::error::TryRecvError> {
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
        self.served.is_empty()
            && self.queued.values().all(|flow| flow.records.is_empty())
            && self.rx.is_empty()
    }

    fn len(&self) -> usize {
        self.served.len()
            + self
                .queued
                .values()
                .map(|flow| flow.records.len())
                .sum::<usize>()
            + self.rx.len()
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
    ///
    /// `Err` hands the caller's own envelope back by move on a closed lane, which is
    /// the documented contract the engine, Hub and Node call sites rely on. Boxing it
    /// would allocate on that path and change the public signature; the payload's size
    /// is dominated by the typed provenance/identity this crate must not strip.
    #[allow(clippy::result_large_err)]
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
    ///
    /// The `Err` variant returns the caller's own envelope by move, exactly like
    /// [`Self::send`]; see the reason on that method for the local lint allowance.
    #[allow(clippy::result_large_err)]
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

/// Engine-created provenance for one outbound envelope.
///
/// There is no public constructor and no way to attach this to a bare `Vec<u8>`:
/// only the engine's own sealing paths produce an [`Outbound`], so a carrier cannot
/// invent a business identity or silently re-wrap arbitrary bytes as an accounted
/// record. Legacy byte output is explicit rather than implied.
#[derive(Debug)]
pub enum OutboundProvenance {
    /// Compatibility byte output: sealed by the engine but deliberately NOT
    /// physically accounted (no budget debit, no exposure, no attempt). The lane is
    /// still recorded so a carrier routes it correctly while knowing it holds no
    /// accounted identity.
    Legacy {
        /// The ordered business lane this legacy record belongs to, if any.
        lane: Option<BusinessLane>,
    },
    /// One ordered business envelope whose identity the engine minted and retains.
    Business {
        /// The retained business identity.
        record: BusinessRecord,
        /// The ordered lane it belongs to.
        lane: BusinessLane,
    },
    /// True control traffic with its own independent reserve.
    Control,
}

impl OutboundProvenance {
    /// The provenance of a legacy byte output for this kind.
    fn legacy(kind: MessageKind) -> Self {
        Self::Legacy {
            lane: business_lane(kind),
        }
    }

    /// Whether this envelope is the explicitly unaccounted legacy byte path.
    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy { .. })
    }

    /// Whether the engine minted and retains an accounted identity for this
    /// envelope. `false` means it must not be reported as a physical attempt.
    pub fn is_accounted(&self) -> bool {
        !self.is_legacy()
    }

    /// The ordered business lane, when this envelope is one.
    pub fn lane(&self) -> Option<BusinessLane> {
        match self {
            Self::Legacy { lane } => *lane,
            Self::Business { lane, .. } => Some(*lane),
            Self::Control => None,
        }
    }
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
    /// Legacy byte output. Empty for a typed engine-prepared envelope, whose bytes
    /// live in the cached instance below.
    envelope: Vec<u8>,
    /// Engine-created provenance. A carrier reads it; it cannot mint one.
    provenance: OutboundProvenance,
    /// Present only for the typed accounted path: the owned cached instance with its
    /// pre-reserved debit, so a carrier starts exactly the bytes the engine sealed.
    prepared: Option<PreparedInstance>,
    /// `None` only for a value built by a test that bypasses the budget.
    _permit: Option<BudgetPermit>,
    /// Whether this envelope belongs to the bulk data lane.
    ///
    /// Section 7.5 keeps control schedulable while data is saturated, and a
    /// consumer can only honour that if it can tell the two apart without parsing
    /// the record.
    is_bulk: bool,
    /// The staged-liability release this envelope carries, if any: PAGE/COMMIT/
    /// UNAVAILABLE snapshot records hold their shared `<= 2` instance slot and
    /// charged control bytes until this envelope — the carrier's real reference —
    /// is dropped.
    _liability: Option<LiabilityStagedRelease>,
}

impl Outbound {
    /// The sealed bytes to write.
    ///
    /// A typed envelope returns the core's cached ciphertext, which is frozen for
    /// the instance's whole life; the legacy path returns its own buffer.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.prepared {
            Some(prepared) => &prepared.bytes()[..],
            None => &self.envelope,
        }
    }

    /// Engine-created provenance. Legacy byte output reports
    /// [`OutboundProvenance::Legacy`] and must not be described as accounted.
    pub fn provenance(&self) -> &OutboundProvenance {
        &self.provenance
    }

    /// The retained business identity, for a typed business envelope.
    pub fn record(&self) -> Option<&BusinessRecord> {
        match &self.provenance {
            OutboundProvenance::Business { record, .. } => Some(record),
            _ => None,
        }
    }

    /// Whether this envelope is bulk business data rather than control.
    ///
    /// `Data`, `Datagram`, `Fin`, `OpenResult` and `Ready` are bulk; `Progress`,
    /// `Resume`, `Reset`, keepalives and the handshake are control. A consumer that
    /// has to choose drains control first — [`OutboundQueue`] does exactly that.
    pub fn is_bulk(&self) -> bool {
        self.is_bulk
    }

    /// Takes an unguarded byte vector for legacy callers only.
    ///
    /// Liability-bearing records must use [`Self::into_payload`]: returning a
    /// naked `Vec` would sever the staged-slot lease from its physical owner.
    pub fn into_vec(self) -> Vec<u8> {
        let Outbound {
            envelope,
            prepared,
            _liability,
            ..
        } = self;
        assert!(
            _liability.is_none(),
            "liability-bearing outbound requires into_payload"
        );
        match prepared {
            Some(prepared) => prepared.bytes().to_vec(),
            None => envelope,
        }
    }

    /// Moves bytes and all lifetime guards into a cloneable carrier payload.
    /// Clones share a single immutable `Bytes` allocation; its owner (and the
    /// liability release) runs only after the last carrier/buffer reference drops.
    pub fn into_payload(self) -> OutboundPayload {
        let Outbound {
            envelope,
            provenance,
            prepared,
            _permit,
            _liability,
            ..
        } = self;
        let bytes = match prepared {
            Some(prepared) => prepared.bytes().clone(),
            None => Bytes::from(envelope),
        };
        OutboundPayload {
            control: provenance.lane().is_none(),
            bytes: Bytes::from_owner(OwnedPayloadOwner {
                bytes,
                _permit,
                _liability,
            }),
        }
    }

    /// Takes the engine-prepared cached instance plus its queue and liability leases.
    /// `None` means legacy byte output, which has no prepared identity.
    pub fn into_prepared(self) -> Option<PreparedOutbound> {
        let Outbound {
            envelope: _,
            provenance,
            prepared,
            _permit,
            is_bulk: _,
            _liability,
        } = self;
        prepared.map(|instance| PreparedOutbound {
            instance,
            provenance,
            _permit,
            _liability,
        })
    }

    /// How many bytes of the session budget this envelope holds.
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether this envelope is empty; always `false` in practice, and present so
    /// clippy's `len_without_is_empty` does not have to be silenced.
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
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
            provenance: OutboundProvenance::Legacy { lane: None },
            prepared: None,
            _permit: None,
            is_bulk,
            _liability: None,
        }
    }

    /// Builds an envelope of `len` bytes all equal to `tag`, for the byte-fairness
    /// tests of the payload lane.
    ///
    /// §6.8's rule is about bytes, so a test that queues only one-byte tags cannot
    /// tell byte fairness from per-envelope fairness. The first byte still names the
    /// record; the rest are filler of the requested size.
    #[cfg(test)]
    fn sized(tag: u8, len: usize, is_bulk: bool) -> Outbound {
        Outbound {
            envelope: vec![tag; len.max(1)],
            provenance: OutboundProvenance::Legacy { lane: None },
            prepared: None,
            _permit: None,
            is_bulk,
            _liability: None,
        }
    }
}

impl AsRef<[u8]> for Outbound {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// One engine-prepared FIFO item: the owned cached instance together with the
/// queue budget it held, so a carrier can keep both across the physical write.
///
/// The identity and the ciphertext come from the engine's authority; there is no
/// constructor from a bare `Vec<u8>`.
#[derive(Debug)]
pub struct PreparedOutbound {
    instance: PreparedInstance,
    provenance: OutboundProvenance,
    _permit: Option<BudgetPermit>,
    _liability: Option<LiabilityStagedRelease>,
}

/// A byte buffer whose physical owner also holds any staged-liability release.
/// `Bytes` clones share this owner, so fan-out and transport clones release only
/// when the last real buffer reference disappears.
#[derive(Clone, Debug)]
pub struct OutboundPayload {
    bytes: Bytes,
    control: bool,
}

impl OutboundPayload {
    /// Whether all source records belong to the engine's true control lane.
    /// Ordered business remains business even when its wire payload is small.
    pub fn is_control(&self) -> bool {
        self.control
    }

    /// Immutable wire bytes. Keep this payload alive for as long as any copied
    /// carrier buffer derived from it remains queued or in flight.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Moves the shared owner-backed buffer into a carrier body without copying.
    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }

    /// Length of the immutable wire buffer.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the wire buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Creates an independently owned encoded buffer while retaining all source
    /// owners until this encoded buffer's final clone is dropped.
    pub fn encoded(bytes: Vec<u8>, holds: Vec<Self>) -> Self {
        Self {
            control: !holds.is_empty() && holds.iter().all(Self::is_control),
            bytes: Bytes::from_owner(EncodedPayloadOwner {
                bytes,
                _holds: holds,
            }),
        }
    }
}

struct OwnedPayloadOwner {
    bytes: Bytes,
    _permit: Option<BudgetPermit>,
    _liability: Option<LiabilityStagedRelease>,
}
impl AsRef<[u8]> for OwnedPayloadOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct EncodedPayloadOwner {
    bytes: Vec<u8>,
    _holds: Vec<OutboundPayload>,
}
impl AsRef<[u8]> for EncodedPayloadOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl AsRef<[u8]> for OutboundPayload {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl std::ops::Deref for OutboundPayload {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl PreparedOutbound {
    /// The owned cached instance, retryable with the SAME bytes after a definite
    /// refusal.
    pub fn instance(&self) -> &PreparedInstance {
        &self.instance
    }

    /// Takes an unguarded business instance. A liability-bearing item must use
    /// [`Self::into_payload`] so its physical owner is not severed.
    pub fn into_instance(self) -> PreparedInstance {
        assert!(
            self._liability.is_none(),
            "liability-bearing prepared item requires into_payload"
        );
        self.instance
    }

    /// Converts the prepared cached bytes into a carrier-owned shared buffer.
    pub fn into_payload(self) -> OutboundPayload {
        let bytes = self.instance.bytes().clone();
        OutboundPayload {
            control: self.provenance.lane().is_none(),
            bytes: Bytes::from_owner(OwnedPayloadOwner {
                bytes,
                _permit: self._permit,
                _liability: self._liability,
            }),
        }
    }

    pub fn provenance(&self) -> &OutboundProvenance {
        &self.provenance
    }

    /// The retained business identity, if this is a business envelope.
    pub fn record(&self) -> Option<&BusinessRecord> {
        self.instance.record()
    }

    /// The ordered business lane, if this is a business envelope.
    pub fn lane(&self) -> Option<BusinessLane> {
        self.instance.lane()
    }

    pub fn packet_no(&self) -> u64 {
        self.instance.packet_no()
    }

    pub fn bytes(&self) -> &Bytes {
        self.instance.bytes()
    }

    /// The sender generation this capability was minted in.
    pub fn generation(&self) -> SenderGeneration {
        self.instance.generation()
    }

    /// The cancellable capability id.
    pub fn attempt(&self) -> AttemptId {
        self.instance.attempt()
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

/// The most ordinary events one inbound record of `kind` can produce.
///
/// Every kind but `Data` produces exactly one ordinary event. `Data` produces one
/// event per delivered block, and one `insert` can deliver the block it carries
/// plus every block the peer had buffered, which §7.3 bounds by
/// [`REORDER_MAX_BLOCKS`]. Reserving this worst case up front is what lets `feed`
/// refuse a full FIFO before touching the replay window or the reorder buffer.
///
/// The terminal kinds reserve nothing ordinary: their notifications come from the
/// terminal class, so a peer `Bye` is admitted and announced even when every
/// ordinary slot is held by business events.
const fn events_per_record(kind: MessageKind) -> usize {
    match kind {
        MessageKind::Data => 1 + REORDER_MAX_BLOCKS,
        MessageKind::Bye | MessageKind::Auth | MessageKind::AuthOk => 0,
        // A typed liability `Pong` can produce the snapshot observation plus one
        // proof outcome (applied/incomplete/unavailable), so its worst case is
        // reserved up front like every other kind. A `Ping` produces exactly one
        // event whether it is the legacy keepalive or the typed request.
        MessageKind::Pong => 2,
        _ => 1,
    }
}

/// The most terminal events one inbound record of `kind` can produce.
///
/// `Bye` (and an unexpected bootstrap record) closes the session: one
/// `StateChanged(Closed)` plus the `Bye` itself. Everything else produces none.
const fn terminal_events_per_record(kind: MessageKind) -> usize {
    match kind {
        MessageKind::Bye | MessageKind::Auth | MessageKind::AuthOk => 2,
        _ => 0,
    }
}

/// A read-only, numeric snapshot of one session's byte and record owners.
///
/// R08's residence account needs the *current* value of every bounded pool the
/// engine owns, not only the configured caps, and the pools live behind `Inner`,
/// which an integration test cannot reach. This type is that observation and
/// nothing else: plain numbers, no permit, no ticket, no callback, no `Inner`
/// reference and no way to mutate what it measured. Every figure is derived from an
/// existing counter (semaphore permits in use, retained block bytes, reorder bytes,
/// event slots), so reading it never grants, reserves, refunds or advances credit.
///
/// The numbers are a per-owner account, not a total RSS: sealing, the kernel socket
/// buffer, TLS records and the allocator are outside the process's own accounting
/// and are reported separately as an honest exclusion. `data_queued_bytes` and
/// `control_queued_bytes` are sealed bytes held by the two outbound queues;
/// `flow_granted_bytes` is the sum of granted flow windows, which is the single
/// authority for unconsumed business bytes; `retransmit_bytes` and `reorder_bytes`
/// are per-stream physical holds bounded by the same ledger and by
/// `REORDER_BUFFER_BYTES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueueResidency {
    /// Sealed bytes queued on the bulk data lane and not yet written by a carrier.
    pub data_queued_bytes: u64,
    /// Sealed bytes queued on the independent control lane and not yet written.
    pub control_queued_bytes: u64,
    /// Sum of the live streams' granted flow windows (unconsumed business credit).
    pub flow_granted_bytes: u64,
    /// Bytes retained per stream for possible retransmission (§7.3).
    pub retransmit_bytes: u64,
    /// Bytes held in the streams' out-of-order reorder buffers.
    pub reorder_bytes: u64,
    /// Event slots currently occupied (queued plus reserved) in the bounded FIFO.
    pub event_slots_used: usize,
    /// The FIFO's fixed slot bound, all classes included.
    pub event_slots_capacity: usize,
    /// Live streams.
    pub streams: usize,
    /// The configured concurrent-stream cap, which bounds the two per-stream pools
    /// (`retransmit_capacity_bytes`, `reorder_capacity_bytes`).
    pub max_streams: usize,
    /// Retained-recovery bytes the live streams may hold, from
    /// `max_streams × RETRANSMIT_BUFFER_BYTES` (the per-stream §7.3 cap).
    ///
    /// This is the *capacity* side of `retransmit_bytes`, so a caller can form a
    /// per-session bound without assuming how many streams are open right now.
    pub retransmit_capacity_bytes: u64,
    /// Out-of-order bytes the live streams may hold, from
    /// `max_streams × REORDER_BUFFER_BYTES` (the per-direction §7.3 total).
    pub reorder_capacity_bytes: u64,
}

impl QueueResidency {
    /// An upper bound on the sealed bytes this engine is currently holding in its
    /// four outbound/recovery pools.
    ///
    /// The honest way to produce one is to sum the pools that really hold sealed
    /// bytes and to say what is left out, rather than to add every number in sight:
    ///
    /// * **Included:** `data_queued_bytes`, `control_queued_bytes`, `retransmit_bytes`,
    ///   `reorder_bytes`. Each is a count of sealed bytes that some structure still
    ///   owns, so their sum cannot overstate what is resident and cannot double-count,
    ///   because a record lives in exactly one of those four places — the lane that has
    ///   not written it yet, the retransmit buffer that may send it again, or the
    ///   reorder buffer waiting for the gap in front of it.
    /// * **Excluded here, reported next to it:** `event_slots_*` counts FIFO *slots*,
    ///   not payload bytes; [`Self::event_bytes_upper_bound`] is the separate
    ///   conservative byte allowance for them, so this method's name says "sealed"
    ///   rather than pretending the FIFO payload is zero. `flow_granted_bytes` is a
    ///   *credit* ledger — the sum of windows the peer is allowed to send, not bytes
    ///   this process holds. Adding it would be the "credit masquerading as memory"
    ///   inflation this account exists to avoid, and a session with a fully granted
    ///   window and an empty queue has a bound of zero while `flow_granted_bytes` is
    ///   megabytes.
    /// * **Outside the engine entirely:** HTTP framing, the kernel's socket buffers,
    ///   TLS records and the allocator's own overhead. None of them is observable from
    ///   here, and none is guessed at.
    ///
    /// This is therefore neither a lower bound nor an upper bound on *process* memory:
    /// it is an exact per-owner account of the sealed bytes the engine itself owns.
    /// The whole engine-owned figure — sealed pools plus the EventFifo allowance — is
    /// [`Self::resident_bytes_upper_bound`]. Nothing here is a measured RSS and
    /// nothing may be subtracted from a measured RSS as a claim.
    pub fn sealed_bytes_upper_bound(&self) -> u64 {
        self.data_queued_bytes
            .saturating_add(self.control_queued_bytes)
            .saturating_add(self.retransmit_bytes)
            .saturating_add(self.reorder_bytes)
    }

    /// A conservative byte allowance for the queued/reserved EventFifo slots.
    ///
    /// `event_slots_capacity` is a *slot* bound (ordinary capacity plus the fixed
    /// signal and terminal reserves), and every slot holds at most one
    /// [`SessionEvent`] that was produced from one inbound carrier record. A record's
    /// plaintext is capped by `MAX_RECORD_PLAINTEXT` ("section 4.1"), so its sealed
    /// form is ≤ [`MAX_CARRIER_RECORD`]; the event's own owned payload is the record's
    /// plaintext, which is smaller again. Multiplying the two shipped constants is
    /// therefore a conservative ceiling, not a fabricated number.
    ///
    /// It is deliberately an **allowance, not a measurement**: the engine keeps no
    /// per-slot byte counter, so this must never be reported as an observed byte
    /// count. `event_slots_used` is the observed slot count.
    pub fn event_bytes_upper_bound(&self) -> u64 {
        (self.event_slots_capacity as u64).saturating_mul(MAX_CARRIER_RECORD as u64)
    }

    /// The whole engine-owned resident-byte ceiling: the four sealed pools
    /// ([`Self::sealed_bytes_upper_bound`]) **plus** the EventFifo allowance
    /// ([`Self::event_bytes_upper_bound`]).
    ///
    /// This is the figure R08 E1's cross-owner sum must use for the engine term; it
    /// still excludes credit (`flow_granted_bytes`), kernel/TLS/allocator memory and
    /// every Hub/Node-owned pool, which their own owners report.
    pub fn resident_bytes_upper_bound(&self) -> u64 {
        self.sealed_bytes_upper_bound()
            .saturating_add(self.event_bytes_upper_bound())
    }

    /// The same figure over the *observed* slots instead of the capacity: a
    /// conservative live sample a test can compare inside the capacity ceiling.
    /// The event term is an allowance over the observed slot count, not a byte
    /// measurement.
    pub fn observed_resident_bytes_upper_bound(&self) -> u64 {
        self.sealed_bytes_upper_bound().saturating_add(
            (self.event_slots_used as u64).saturating_mul(MAX_CARRIER_RECORD as u64),
        )
    }
}

/// Read-only stream lifecycle counters for one session (R08 F1 release exit).
///
/// These are plain monotone counts taken from the engine's own atomics. They grant
/// nothing, refund nothing and are consulted by no engine decision; they exist so a
/// release claim can be stated as "the terminal event was sent and the release edge
/// ran", which the byte snapshots alone cannot distinguish from a session that
/// simply never had the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamLifecycleCounts {
    /// Times [`SessionHandle::close_stream`] ran, which is where a stream's flow
    /// window, retained recovery blocks and slot are returned.
    pub close_stream_calls: u64,
    /// `Reset` records this session handed to a carrier.
    pub resets_sent: u64,
    /// `Fin` records this session handed to a carrier.
    pub fins_sent: u64,
    /// Times a real stream **owner** abandoned an unfinished stream and the
    /// cancellation of section 7.2's `Reset` was published for it (R08 R-4/R-5).
    ///
    /// This is the discriminator the release cases need: a stream that ended
    /// because the application dropped its half is a different fact from a
    /// half-close that is merely still waiting for credit, and both leave the byte
    /// snapshots identical. It is counted only where the owner's own drop performs
    /// the cancellation, never by the driver's deadline paths, so a run can state
    /// that a real producer cancel happened rather than infer one.
    pub owner_cancels: u64,
    /// Times an `OpenResult{Ok}` was **dispatched to this session's consumer**
    /// (R10 D5-a, read-only).
    ///
    /// The trigger point is the receive-side dispatch of the `OpenResult` record,
    /// which is where a caller's open really becomes answered locally. It is not a
    /// producer-side count of records handed to a carrier, so it cannot be
    /// satisfied by this session sending one.
    pub open_results_ok: u64,
    /// Times a `Ready` was **dispatched to this session's consumer** (R10 D5-a,
    /// read-only).
    ///
    /// `Ready` is per stream and follows `OpenResult{Ok}` on the same ordered
    /// business lane. This is the session-wide number of such dispatches: it is
    /// **not** a per-leg figure, so a chain claim must pair it with the per-stream
    /// [`Self::stream_phase`] / [`Self::stream_phase_trace`] association rather
    /// than treat the total as some particular leg's readiness.
    pub ready_events: u64,
}

/// Why the engine forgot one stream, as far as a still-held uplink body is concerned
/// (R18O repair, read-only).
///
/// [`SessionHandle::close_stream`] means "this engine no longer owns the stream". That
/// is a complete answer for local accounting, but it is **not** a statement that the
/// peer no longer wants this side's not-yet-delivered uplink bytes: a carrier's POST lane
/// carries `outbound` records whose receiver is the peer, and a plain local teardown
/// publishes no terminal record to it. This evidence is the missing half — it records
/// *how* the stream ended, so a carrier that still owns sealed bytes for it can tell
/// "provably unreachable" from "merely forgotten locally".
///
/// Only [`Self::PeerReset`] and [`Self::ResetQueued`] license discarding uplink bytes:
/// both mean the peer either declared the stream dead or will be told that it is. The
/// other variants are deliberately not release proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamRetirement {
    /// The **peer** reset the stream. §7.2's `Reset` is terminal for both directions, so
    /// the peer neither expects nor wants another byte of this stream's uplink.
    PeerReset,
    /// This side's own terminal `Reset` was accepted by the **control lane**. A true
    /// control envelope is queued with the unnamed rotation entry, which a parked POST
    /// body can never discard (only named business entries are releasable), so the peer
    /// will be told the stream ended in an explicit `Reset` rather than by a silent cut.
    ResetQueued,
    /// A plain local teardown — the owner's clean two-way end (`Fin` both ways, no
    /// `Reset`), an open/ready failure, a deadline path or a direct `close_stream`.
    /// The engine has forgotten the stream but the peer was told nothing terminal, so
    /// uplink bytes covered by it must be kept until the session itself ends.
    Unproven,
}

impl StreamRetirement {
    /// Whether the peer is provably done with this stream: it reset the stream itself,
    /// or this side's `Reset` was accepted for delivery to it (R18O repair).
    ///
    /// This is the only question a carrier may ask before discarding sealed uplink
    /// bytes. A live stream, [`Self::Unproven`], and "no retirement record at all"
    /// all answer `false`.
    pub fn is_peer_terminal(self) -> bool {
        matches!(
            self,
            StreamRetirement::PeerReset | StreamRetirement::ResetQueued
        )
    }
}

/// How many stream-retirement evidence records the engine keeps (R18O repair).
///
/// A carrier's park holds a fixed, small number of bodies (a shipped cap of a few bodies
/// per lane, each covering at most one POST batch of records), and it consults the
/// evidence on every lane iteration, including the retirement edge wake. This bound is
/// therefore far above what one release decision can need; exceeding it only evicts the
/// oldest record, which makes a carrier keep the bytes (the conservative direction),
/// never drop them.
const STREAM_RETIREMENT_EVIDENCE_SLOTS: usize = 256;

/// One live stream's numeric send/receive figures (R08 F1, read-only).
///
/// Every field is an existing engine counter read under the stream lock: the two
/// send-side offsets, the peer's last acknowledged offset, this side's receive
/// progress (`received`/`consumed`/`limit`) and the two per-stream byte holds. They
/// grant no credit, reserve no budget and are consulted by no engine decision; they
/// exist so a stalled stream can be told apart from a released one by number rather
/// than by inference. No key, permit, ticket or `Inner` reference is reachable
/// through this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamNumbers {
    /// The stream this reading belongs to.
    pub stream_id: u64,
    /// Bytes this side has sent on the stream.
    pub send_offset: u64,
    /// The send-side limit the peer's credit currently grants.
    pub send_limit: u64,
    /// What the peer last reported receiving (`Progress`), §7.3.
    pub peer_received: u64,
    /// Bytes this side has received and authenticated.
    pub received_offset: u64,
    /// Bytes this side has handed to the application (credit is earned here).
    pub consumed_offset: u64,
    /// The receive-side limit this side has granted the peer.
    pub limit_offset: u64,
    /// Bytes retained for possible retransmission (§7.3).
    pub retransmit_bytes: u64,
    /// Bytes held in this stream's out-of-order reorder buffer.
    pub reorder_bytes: u64,
}

/// One numeric phase event of a session's bounded phase trace (R10 D5/D2).
///
/// The trace exists so a chain's per-leg ordering can be stated as numbers instead
/// of inferred from a gauge that only ever samples the present: `seq` is the
/// session's own monotone sequence, so `created(B) > created(A)` and
/// `retired(B) < retired(A)` are ordinary integer comparisons. It carries no
/// payload, no key and no handle, and nothing in the engine consults it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamPhaseEvent {
    /// The stream the phase happened to (the engine's own id).
    pub stream_id: u64,
    /// What happened.
    pub phase: StreamPhase,
    /// The session's monotone sequence number (1-based, never reused).
    pub seq: u64,
    /// For [`StreamPhase::ResetSent`] only: the reason carried on the `Reset`
    /// record that was actually admitted; `None` for every other phase.
    ///
    /// Read-only diagnosis (R06 post-retirement Reset attribution). It is copied
    /// from the `reason` argument the engine already had, so it adds no meaning
    /// the reset path did not already decide, and nothing in the engine consults
    /// it.
    pub reset_reason: Option<ResetReason>,
    /// For [`StreamPhase::ResetSent`] only: a short static tag naming the engine
    /// caller that produced it; `""` when the caller did not tag itself.
    ///
    /// This is an observation label, not a wire value and not a decision input.
    /// It exists because the bounded trace previously showed *that* a reset was
    /// admitted but not *who* asked for it, which made a repeated post-retirement
    /// admission impossible to attribute without guessing.
    pub reset_cause: &'static str,
}

/// The phase kinds the bounded trace records (R10 D5/D2).
///
/// These are local, numeric observations of edges the engine already has. They are
/// not wire values: no protocol kind is added, and `Ready` here means exactly what
/// [`SessionEvent::Ready`] means at dispatch time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamPhase {
    /// A stream's engine state was installed (`begin_open` or an inbound `Open`).
    #[default]
    Created = 0,
    /// An `OpenResult{Ok}` for the stream was dispatched to this side's consumer.
    OpenResultOk = 1,
    /// An `OpenResult` with a non-`Ok` status was dispatched.
    OpenResultFailed = 2,
    /// A `Ready` for the stream was dispatched to this side's consumer.
    Ready = 3,
    /// This side handed a `Reset` to a carrier for the stream (teardown start).
    ResetSent = 4,
    /// This side handed a `Fin` to a carrier for the stream.
    FinSent = 5,
    /// The stream's engine state was forgotten (`close_stream`).
    Retired = 6,
}

/// A read-only snapshot of one session's bounded phase trace (R10 D5).
///
/// `entries` holds at most [`PHASE_TRACE_SLOTS`] of the most recent events in
/// sequence order and `overflow` counts how many records were dropped by the ring.
/// An overflow is reported rather than hidden: a case that needs a longer sequence
/// reads sooner or splits the observation instead of pretending the ring was
/// complete.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamPhaseTrace {
    /// The retained events, oldest first.
    pub entries: Vec<StreamPhaseEvent>,
    /// How many events the ring discarded because it was full.
    pub overflow: u64,
}

/// The fixed size of every session's phase ring (R10 D5: bounded, never grown).
pub const PHASE_TRACE_SLOTS: usize = 32;

/// The fixed, numeric-only ring behind [`SessionHandle::stream_phase_trace`].
#[derive(Debug)]
struct PhaseTraceRing {
    slots: [StreamPhaseEvent; PHASE_TRACE_SLOTS],
    /// Total records ever written; also the last sequence number handed out.
    written: u64,
    overflow: u64,
}

impl Default for PhaseTraceRing {
    fn default() -> Self {
        PhaseTraceRing {
            slots: [StreamPhaseEvent::default(); PHASE_TRACE_SLOTS],
            written: 0,
            overflow: 0,
        }
    }
}

impl PhaseTraceRing {
    fn record(
        &mut self,
        stream_id: u64,
        phase: StreamPhase,
        reset_reason: Option<ResetReason>,
        reset_cause: &'static str,
    ) {
        let seq = self.written.saturating_add(1);
        self.written = seq;
        let index = ((seq - 1) % PHASE_TRACE_SLOTS as u64) as usize;
        if seq > PHASE_TRACE_SLOTS as u64 {
            self.overflow = self.overflow.saturating_add(1);
        }
        self.slots[index] = StreamPhaseEvent {
            stream_id,
            phase,
            seq,
            reset_reason,
            reset_cause,
        };
    }

    fn snapshot(&self) -> StreamPhaseTrace {
        let retained = self.written.min(PHASE_TRACE_SLOTS as u64) as usize;
        // Before the ring wraps, the retained events start at slot 0; after it
        // wraps, they start at the slot the next write will overwrite.
        let start = if self.written <= PHASE_TRACE_SLOTS as u64 {
            0
        } else {
            (self.written as usize) % PHASE_TRACE_SLOTS
        };
        let mut entries = Vec::with_capacity(retained);
        for offset in 0..retained {
            entries.push(self.slots[(start + offset) % PHASE_TRACE_SLOTS]);
        }
        StreamPhaseTrace {
            entries,
            overflow: self.overflow,
        }
    }

    /// The most recent retained event for one stream, if the ring still holds one.
    fn last_for(&self, stream_id: u64) -> Option<StreamPhaseEvent> {
        self.snapshot()
            .entries
            .into_iter()
            .rev()
            .find(|event| event.stream_id == stream_id)
    }
}

/// Read-only applied receiver state and optional per-stream debt clock.
///
/// The outer tuple is (applied_cut, row_cut, obligation_frontier, delivered_end);
/// the optional inner tuple is (first_debt_at_ms, last_contiguous_at_ms,
/// deadline_ms, expired, cleared).
pub type LiabilityDebtSnapshot = (u64, u64, u64, u64, Option<(u64, u64, u64, bool, bool)>);

/// A cloneable handle to one session.
#[derive(Clone)]
pub struct SessionHandle {
    inner: Arc<Inner>,
}

/// The per-session liability runtime: typed proof state, no carrier knowledge.
///
/// It is deliberately **not** the responsibility pool. The pool and the snapshot
/// staging window live with the driver that owns the real streams, queue and
/// carrier references; this runtime holds only what the engine can decide
/// without guessing: the challenger proof clock of *this* direction, the single
/// receiver candidate of the peer's snapshots, the per-stream delivery-debt book
/// and the dual-capability gate.
struct LiabilityRuntime {
    /// Negotiated dual capability gate; `None` until the accepted AuthOk/HelloOk
    /// lists were installed.
    gate: Option<LiabilityGate>,
    /// This session's liability epoch (derived from the shared `session_epoch`).
    epoch: u64,
    /// Challenger-side independent proof clock.
    proof: ProofClock,
    /// Receiver of the peer attestor's snapshots.
    receiver: SnapshotReceiver,
    /// Per-stream transport delivery debt.
    debt: DebtBook,
    /// This endpoint's single responsibility pool: local pending Open, received
    /// Open, active, closing and unacknowledged terminal all share one table of
    /// 256 ids. It is updated at the engine's own real edges (Open admission,
    /// `send_data` commit, Fin latch, terminal send) so its offsets are the
    /// committed ones, never a second simulated count.
    pool: ResponsibilityPool,
    /// Attestor-side frozen-cut sender: exactly one in-flight cut, one record
    /// staged at a time.
    sender: SnapshotSender,
    /// A staged record failed to queue: the in-flight cut must be aborted with
    /// a real UNAVAILABLE on the next pump instead of silently dropping a page.
    attest_restart: bool,
    /// Last time this endpoint re-sent its outstanding challenge, so the bounded
    /// retry spacing cannot become a spin.
    last_retry_at: Option<u64>,
    /// Authenticated-but-malformed liability records refused whole.
    malformed_total: u64,
    /// Monotone millisecond base for the liability clocks.
    started: Instant,
    /// R2: the shared Active/Idle phase criterion for this endpoint. Both ends
    /// hold their own tracker and use the same `SessionEvent` classifier; no
    /// phase is ever sent on the wire.
    phase: LiabilityPhaseTracker,
}

/// One physical staged-control resource domain shared by snapshot and ordinary
/// producers. It contains the existing table and byte ledger (not a shadow count).
struct LiabilityResources {
    staging: SnapshotStaging,
    budget: ControlByteBudget,
}

impl LiabilityResources {
    fn new() -> Self {
        Self {
            staging: SnapshotStaging::new(),
            budget: ControlByteBudget::new(),
        }
    }
}

impl LiabilityRuntime {
    fn new(epoch: u64) -> Self {
        LiabilityRuntime {
            gate: None,
            epoch,
            proof: ProofClock::new(epoch),
            receiver: SnapshotReceiver::new(epoch),
            debt: DebtBook::new(),
            pool: ResponsibilityPool::new(),
            sender: SnapshotSender::new(),
            attest_restart: false,
            last_retry_at: None,
            malformed_total: 0,
            started: Instant::now(),
            phase: LiabilityPhaseTracker::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    /// R2 fix (R06): typed business STATE that must pin the liability clock to
    /// Active even when no business *event* has been observed. The responsibility
    /// pool holds live/closing/terminal obligations at the engine's real stream
    /// edges, and `active_ids()` holds only live delivery debts (retained history
    /// is deliberately excluded so a settled session can still go Idle).
    ///
    /// Zero-credit backpressure is the motivating case: a live stream with
    /// `credit = 0`, received-but-unconsumed bytes and a frozen `consumed_offset`
    /// emits no `SessionEvent` at all, but the peer still owes delivery and the
    /// application is still waiting. Classifying that as Idle would stop the
    /// PAGECOMMIT proof rounds the test asserts must keep progressing.
    fn business_state_active(&self) -> bool {
        !self.pool.is_empty() || !self.debt.active_ids().is_empty()
    }
}

/// Release of one staged snapshot instance when the **real outbound envelope**
/// that carries it is dropped by the carrier.
///
/// This is the pairing the contract requires: the `SnapshotStaging` slot and the
/// charged control bytes are returned only after the envelope's last reference
/// (the carrier's write) is gone, never when the record is merely enqueued. The
/// guard holds the runtime `Arc`, and the runtime owns no reference back to the
/// session, so no host cycle is created; `Drop` takes the short liability mutex
/// with no `await`.
struct LiabilityStagedRelease {
    resources: Arc<Mutex<LiabilityResources>>,
    lease: StagedLease,
    bytes: usize,
}

impl fmt::Debug for LiabilityStagedRelease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiabilityStagedRelease")
            .field("slot", &self.lease.slot())
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for LiabilityStagedRelease {
    fn drop(&mut self) {
        if let Ok(mut resources) = self.resources.lock() {
            resources.staging.release(self.lease);
            resources.budget.release(self.bytes);
        }
    }
}

/// What one [`SessionHandle::liability_tick`] observed.
///
/// The driver must act on every field: an expired proof scope or an expired
/// debt is an explicit, typed failure to close/reset — never a silent drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiabilityTick {
    /// The proof scope expired (2 s due + the original 10 s grace, 12 s total):
    /// the session must close, no new Open may be admitted.
    pub proof_expired: bool,
    /// The current round is past its 2 s due point without a complete proof.
    pub degraded: bool,
    /// Whether new `Open` admission is blocked (due/expired).
    pub blocks_new_open: bool,
    /// Streams whose first full debt window expired without contiguous progress.
    pub expired_debts: Vec<u64>,
    /// The round currently in flight, if any.
    pub current_round: Option<u64>,
}

/// Read-only liability counters for evidence (they grant nothing).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiabilityCounters {
    /// Authenticated records whose typed liability shape did not decode.
    pub malformed_total: u64,
    /// Complete proof rounds the peer finished for this direction.
    pub completed_rounds: u64,
    /// Rounds that expired without a complete proof.
    pub expired_rounds: u64,
    /// Complete proofs that arrived after the 2 s due point.
    pub late_rounds: u64,
    /// Complete/stale proofs refused on identity or monotonicity.
    pub stale_proofs: u64,
    /// Snapshots atomically applied by the receiver.
    pub applied_total: u64,
    /// COMMITs whose page set was incomplete.
    pub matched_incomplete: u64,
    /// Explicit UNAVAILABLE records the peer sent.
    pub unavailable_total: u64,
    /// Active delivery-debt clocks.
    pub active_debts: usize,
}

/// Read-only numeric counters of one endpoint's single responsibility pool.
///
/// Every field is a length or a counter the pool already keeps: reading this type
/// grants no slot, retires no responsibility and cannot evict anything. It is the
/// admission/eviction discriminator a capacity claim needs — an `open_*_rejects`
/// that stayed zero says no normal `Open` was refused, and `capacity_peak` names
/// the real high-water mark the pool reached (the shipped bound is unchanged).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiabilityPoolCounters {
    /// Ids the pool currently holds, all states included.
    pub held: usize,
    /// Responsibilities retired after the peer acknowledged them.
    pub retired: u64,
    /// Locally initiated `Open`s refused by the pool (capacity/proof/duplicate).
    pub open_local_rejects: u64,
    /// Peer `Open`s refused by the pool.
    pub open_peer_rejects: u64,
    /// Local pending opens cancelled before admission completed.
    pub local_pending_cancelled: u64,
    /// Responsibilities that failed unresolved (honest-failure side).
    pub failed_unresolved: u64,
    /// High-water occupancy this pool reached.
    pub capacity_peak: usize,
}

/// Numeric read-only sample of the real resources backing liability owners.
///
/// `staged_snapshot_instances` and `queued_control_bytes` come directly from the
/// liability runtime's shared staging window and byte budget. `core_live_*` are
/// the submission core's live staged identities (prepared instances or frozen
/// body identities); they are not the SnapshotStaging class budget. Capacity
/// fields are ceilings, not current occupancy. The values are sampled from
/// independent owners and are not a transactionally coherent cross-owner view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiabilityOwnershipSnapshot {
    /// Actual snapshot instances currently held by their real staged leases.
    pub staged_snapshot_instances: usize,
    /// Actual ordinary-control staged slots currently occupied.
    pub staged_ordinary_control_instances: usize,
    /// Total actual liability staging slots occupied.
    pub staged_total_instances: usize,
    /// Actual control bytes charged until their staged owners are dropped.
    pub queued_control_bytes: usize,
    /// Actual live business identities in the submission core's bounded staging.
    pub core_live_business_identities: usize,
    /// Actual live control identities in the submission core's bounded staging.
    pub core_live_control_identities: usize,
    /// Business staging ceiling in the submission core (not current occupancy).
    pub core_business_capacity: usize,
    /// Control staging ceiling in the submission core (not current occupancy).
    pub core_control_capacity: usize,
}

struct Inner {
    config: SessionConfig,
    submission: Arc<SubmissionCore>,
    recv_window: Mutex<ReplayWindow>,
    outbound: OutboundSender,
    events: EventSender,
    state: Mutex<SessionState>,
    streams: Mutex<HashMap<u64, StreamEntry>>,
    next_stream_id: AtomicU64,
    /// How many times one stream's engine state was forgotten (R08 F1 release
    /// exit, read-only).
    ///
    /// This is the release edge itself: [`SessionHandle::close_stream`] is where the
    /// flow-window permit, the retained recovery blocks and the stream's slot are
    /// all returned, so a release claim can be checked against the number of times
    /// the edge really ran instead of against a snapshot that might read zero for
    /// other reasons.
    close_stream_calls: AtomicU64,
    /// How many `Reset` records this session handed to a carrier (read-only).
    resets_sent: AtomicU64,
    /// How many `Fin` records this session handed to a carrier (read-only).
    ///
    /// Fin and Reset are the two terminal events of section 7.2, and the pair
    /// distinguishes an ordinary half-close from an explicit failure without
    /// inferring either from a byte count.
    fins_sent: AtomicU64,
    /// How many times a stream's owning half was dropped while the stream was still
    /// unfinished, publishing the cancellation `Reset` (read-only, R08 R-4).
    ///
    /// Separate from [`Self::resets_sent`] on purpose: that counter also moves for a
    /// protocol-error reset and only when the carrier accepted the record, while this
    /// one names the *owner-side cancel* itself.
    owner_cancels: AtomicU64,
    /// How many `OpenResult{Ok}` records were dispatched to this side's consumer
    /// (R10 D5-a, read-only; see [`StreamLifecycleCounts::open_results_ok`]).
    open_results_ok: AtomicU64,
    /// How many `Ready` records were dispatched to this side's consumer (R10 D5-a,
    /// read-only; see [`StreamLifecycleCounts::ready_events`]).
    ready_events: AtomicU64,
    /// Stream-retirement epoch (R18O, read-only wake).
    ///
    /// [`SessionHandle::close_stream`] bumps this after the engine has really
    /// forgotten the stream, so an observer that still owns that stream's business
    /// bytes can wake and re-read the live set instead of waiting for a submission
    /// allowance that may never change. It publishes a monotone count and nothing
    /// else: no budget, credit, acknowledgement, terminal or stream state, and no
    /// engine decision consults it.
    stream_retirement: watch::Sender<u64>,
    /// How the most recent stream retirements ended, for the carriers that still own
    /// sealed uplink bytes for those streams (R18O repair, read-only).
    ///
    /// Bounded on purpose ([`STREAM_RETIREMENT_EVIDENCE_SLOTS`]): a record is inserted in
    /// [`SessionHandle::close_stream`] after the stream state is really gone, and old
    /// records are evicted oldest-first. Eviction only loses a release proof — a carrier
    /// then keeps its bytes — so the bound cannot turn into data loss. No engine decision
    /// reads this table; it grants, refunds and acknowledges nothing.
    retirement_evidence: Mutex<VecDeque<(u64, StreamRetirement)>>,
    /// The bounded numeric phase ring (R10 D5-b/D2).
    ///
    /// A short-lived `std::sync::Mutex` and nothing else: no `await` is taken while
    /// it is held, it holds no sender, task or `Arc<Inner>` of its own, and the
    /// engine's own decisions never read it.
    phase_trace: Mutex<PhaseTraceRing>,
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
    /// Serialises the check-then-send of one stream's single `Fin` (R17 N1).
    ///
    /// [`SessionHandle::send_fin_business`] reads the terminal offset, then asks
    /// the submission authority to queue that `Fin`. Only a queued record may
    /// latch `fin_sent`; a staging refusal must leave the stream retryable. Two
    /// concurrent half-closes would otherwise both observe the latch and report
    /// an offset that this attempt has not delivered, so the claim and the send
    /// are held together. Lock order is always this → `streams` (briefly) →
    /// the submission gate; no path takes it while already holding either, and
    /// `Fin` is one-per-stream, so a single session-wide lock is enough.
    fin_attempt: Mutex<()>,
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
    ping_sent_at: Mutex<Option<Instant>>,
    /// How many `Ping`→`Pong` round trips completed with a real sample.
    ///
    /// A read-only observation for the ≤100 ms control-latency evidence: a `Pong`
    /// is proof that the *peer* decoded our control record and answered under the
    /// session keys, so "sample count increased" is a peer-observed fact and not a
    /// local enqueue or flush. Nothing reads it inside the engine.
    rtt_samples: AtomicU64,
    /// When the most recent `Ping` control record was queued for a carrier.
    ///
    /// §7.5's control deadline is measured from the record being *enqueued*, so this
    /// is the lower end of that measurement: it is written inside [`Session::send_ping`]
    /// after the control lane accepted the record, which is the last moment the
    /// engine owns the message. Read-only.
    ping_enqueued_at: Mutex<Option<Instant>>,
    /// When the most recent solicited `Pong` was decoded from the peer.
    ///
    /// The peer-observed end of the control-latency measurement: a `Pong` exists
    /// only if the peer opened our `Ping` under the session keys, which is what
    /// makes this "the control record reached and was answered by the peer" rather
    /// than "we wrote bytes". An unsolicited `Pong` measures nothing and does not
    /// move it. Read-only.
    pong_observed_at: Mutex<Option<Instant>>,
    /// The session's liability runtime (challenger proof clock, snapshot
    /// receiver, delivery debts and the dual-capability gate).
    ///
    /// A short-lived `std::sync::Mutex`, taken only inside a single synchronous
    /// liability decision: no `await`, no carrier callback, no ticket and no
    /// second session's lock is held while it is. Notification of queue waiters
    /// always happens after it is released. The responsibility pool is *not*
    /// here: it lives with the driver that owns the real stream/carrier
    /// references whose lifetime the pool must follow.
    liability: Arc<Mutex<LiabilityRuntime>>,
    /// Shared actual physical staging table and byte ledger. Ordinary acquisition
    /// uses this lock without re-entering the runtime mutex; snapshot staging takes
    /// locks runtime→resources and no path takes them in reverse order.
    liability_resources: Arc<Mutex<LiabilityResources>>,
    /// The after-fields release receipt (R10 E2-d).
    ///
    /// Declared last on purpose: Rust drops fields in declaration order, so this
    /// sentinel's `Drop` is the observation that every other owned field of this
    /// session — the outbound lane sender, the event sender and its FIFO
    /// reference, the stream table, the three budget allocations — has really
    /// been dropped. It publishes one atomic and holds nothing else.
    _owner_release: OwnerReleaseSentinel,
}

// The last strong reference has gone. Only copy evidence already recorded by
// the owners. Do not run a close path or alter the after-fields sentinel.
#[cfg(feature = "test-stream-receipt")]
impl Drop for Inner {
    fn drop(&mut self) {
        if let (Ok(trace), Ok(streams)) = (self.phase_trace.get_mut(), self.streams.get_mut()) {
            let cancels = self.owner_cancels.load(Ordering::Acquire);
            let _ =
                self._owner_release
                    .0
                    .final_streams
                    .set((trace.snapshot(), cancels, streams.len()));
        }
    }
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
    /// The retained business identity this block was first submitted under.
    ///
    /// `Some` means the block was produced by the typed engine path, so a legal
    /// recovery re-sends it as the SAME original (a new cached envelope and one
    /// spent recovery selection) instead of inventing a second business identity.
    /// `None` is the explicitly unaccounted legacy byte path.
    record: Option<BusinessRecord>,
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
    window_started: Option<Instant>,
    /// When the next request may be answered.
    next_at: Option<Instant>,
    /// Backoff, doubling up to [`RETRANSMIT_TIMEOUT_MAX_MS`].
    ///
    /// `None` until the first re-send of an interval, which is when it is seeded
    /// from the measured round trip (§7.5). Progress resets it to `None` so a fresh
    /// interval starts from a fresh measurement rather than from an old backoff.
    backoff: Option<Duration>,
}

/// One sealed/prepared `Data` chunk of a `send_data` commit.
///
/// The two variants are the explicitly unaccounted legacy byte path and the typed
/// engine producer path; they differ in identity, never in credit, retention or
/// offset semantics.
enum DataChunk {
    /// Sealed legacy bytes with no accounted identity.
    Legacy(Vec<u8>),
    /// A retained business identity plus its owned cached envelope.
    Typed {
        record: BusinessRecord,
        prepared: PreparedInstance,
    },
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
    gap_since: Option<Instant>,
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
    progress_pending_since: Option<Instant>,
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

    /// Retains one freshly sent chunk together with its retained business identity.
    ///
    /// Returns whether it fit. A block that does not fit is *not* recorded, and the
    /// caller must not have sent it: evicting the oldest unacknowledged block to make
    /// room would silently give up the ability to recover exactly the bytes §7.3 says
    /// are still recoverable, and the peer has no way to tell that happened.
    ///
    /// `record` is `Some` for the typed engine producer path and `None` for the
    /// explicitly unaccounted legacy byte path; the identity is what makes a later
    /// legal recovery a repeat of the SAME original instead of a newly minted record.
    fn retain_typed(
        &mut self,
        offset: u64,
        payload: &[u8],
        record: Option<BusinessRecord>,
    ) -> bool {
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
            record,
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
        // The bounded event FIFO replaces the previous unbounded channel. Its
        // ordinary capacity comes from the configured data budget (capped by the
        // frozen in-flight bound, floored by the reorder-block burst), and the
        // signal/terminal classes are small fixed reserves, so a stalled consumer
        // can never grow this session's memory without bound.
        let event_fifo = Arc::new(EventFifo::new(config.event_capacity()));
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
        // R10 E2-d: the one release receipt shared by this session's own drop
        // edges. It is built from the same configuration the engine is being
        // built from, so its session id/epoch and capacities cannot drift from
        // the session they describe, and it holds no engine object of its own.
        let owner_receipt = Arc::new(OwnerReleaseReceipt::new(&config));
        // The submission core owns this direction's sender gate, budget and
        // `packet_no` allocator. Its business history is sized from the real
        // session/queue windows minus the control reserve (saturating), capped at
        // the frozen 4096 records; a configuration whose windows cannot hold one
        // sample falls back to the legal controls-only authority instead of
        // failing the session or waiting forever. The ring is the only extra
        // per-session allocation this adds, and R06/R13 must count it explicitly.
        let submission = Arc::new(SubmissionCore::with_limits(
            ctx,
            keys,
            config.side.send_direction(),
            {
                let mut limits = SubmissionLimits::from_session_window(
                    config
                        .queue_window_bytes
                        .unwrap_or(config.session_window_bytes),
                    config.session_window_bytes,
                    config.control_queue_bytes,
                );
                // A session with no data budget is legitimately controls-only;
                // one whose data budget is nonzero but smaller than a single
                // sample is an initialization error the authority reports by
                // refusing the typed business path (never by waiting forever).
                limits.business_enabled = config.data_budget_bytes() > 0;
                limits
            },
        ));
        // The liability epoch is derived from the shared `session_epoch` both
        // ends already negotiated, so the typed proof carries no extra identity
        // field and cannot disagree with the carrier session.
        let liability_epoch = {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&config.session_epoch[..8]);
            u64::from_be_bytes(bytes)
        };
        let inner = Inner {
            next_stream_id: AtomicU64::new(config.side.first_stream_id()),
            close_stream_calls: AtomicU64::new(0),
            resets_sent: AtomicU64::new(0),
            fins_sent: AtomicU64::new(0),
            owner_cancels: AtomicU64::new(0),
            open_results_ok: AtomicU64::new(0),
            ready_events: AtomicU64::new(0),
            stream_retirement: {
                let (retirement, _) = watch::channel(0u64);
                retirement
            },
            retirement_evidence: Mutex::new(VecDeque::new()),
            phase_trace: Mutex::new(PhaseTraceRing::default()),
            config,
            submission,
            recv_window: Mutex::new(ReplayWindow::new()),
            outbound: outbound_tx,
            events: EventSender {
                fifo: Arc::clone(&event_fifo),
                receipt: Some(Arc::clone(&owner_receipt)),
            },
            state: Mutex::new(SessionState::Offline),
            streams: Mutex::new(HashMap::new()),
            data_budget,
            control_budget,
            flow_ledger,
            capacity: Arc::new(QueueCapacity::default()),
            fin_attempt: Mutex::new(()),
            srtt_ms: Mutex::new(None),
            ping_sent_at: Mutex::new(None),
            rtt_samples: AtomicU64::new(0),
            ping_enqueued_at: Mutex::new(None),
            pong_observed_at: Mutex::new(None),
            liability: Arc::new(Mutex::new(LiabilityRuntime::new(liability_epoch))),
            liability_resources: Arc::new(Mutex::new(LiabilityResources::new())),
            _owner_release: OwnerReleaseSentinel(owner_receipt),
        };
        Session {
            handle: SessionHandle {
                inner: Arc::new(inner),
            },
            events: SessionEvents { fifo: event_fifo },
            outbound: outbound_rx,
        }
    }
}

/// What one [`SessionHandle::feed`] attempt did with an envelope.
///
/// The engine has always distinguished these cases internally — AEAD runs before
/// the replay window, so a duplicate is a [`ReplayError::Duplicate`], and a full
/// event FIFO is an [`SessionError::EventsBackpressure`] — but the only public
/// summary was [`SessionHandle::feed_lossy`]'s `bool`, which answers "was this
/// authentic?" and therefore cannot tell a record that is *news* from one that
/// only repeats what the engine already admitted.
///
/// That distinction is load-bearing for a caller whose liveness verdict *is* an
/// authenticated record: §5.3's recovery receipt. A captured record from this same
/// session, replayed as the body of a faked carrier success, opens under the
/// session keys — so `feed_lossy` says `true` — while proving nothing about the
/// peer being alive *now*. [`Self::Fresh`] is the only outcome that can carry that
/// meaning; the rest are authentic-but-not-news or not authentic at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedOutcome {
    /// The record opened under the session keys and was admitted by the engine.
    Fresh,
    /// The record authenticated, but its `packet_no` was already registered: a
    /// transport replay (`ReplayError::Duplicate`). Normal on a lossy carrier and
    /// still *authentic*, but by definition not news.
    Duplicate,
    /// The record authenticated, but the bounded event FIFO could not take it
    /// (`SessionError::EventsBackpressure`). The packet number stays unregistered,
    /// so the same envelope is deliverable again once the consumer drains.
    Backpressure,
    /// The record authenticated, but its typed liability metadata did not match
    /// the frozen strict shape ([`SessionError::LiabilitySchema`]).
    ///
    /// Authentic-but-unusable: it is counted separately from a forgery, and no
    /// proof/debt/responsibility state moves for it. The packet number *is*
    /// registered, because a well-formed duplicate of a malformed shape must not
    /// be accepted later as if it were news.
    Malformed,
    /// The envelope did not authenticate: forged, malformed, or bound to another
    /// session/epoch.
    Unauthentic,
}

impl FeedOutcome {
    /// The classification of one [`SessionHandle::feed`] error.
    ///
    /// Both public summaries (`feed_lossy`'s `bool` and `feed_outcome`) go through
    /// this single site, so they can never drift apart.
    fn of_error(error: &SessionError) -> Self {
        match error {
            SessionError::Replay(ReplayError::Duplicate(_)) => FeedOutcome::Duplicate,
            SessionError::EventsBackpressure { .. } => FeedOutcome::Backpressure,
            SessionError::LiabilitySchema(_) => FeedOutcome::Malformed,
            _ => FeedOutcome::Unauthentic,
        }
    }

    /// Whether the envelope authenticated under this session's keys.
    ///
    /// A duplicate, a backpressured record and a malformed liability shape are
    /// all authentic; only an [`Self::Unauthentic`] envelope was forged,
    /// malformed or foreign.
    pub fn is_authentic(self) -> bool {
        !matches!(self, FeedOutcome::Unauthentic)
    }

    /// Whether the engine admitted this record for the first time.
    ///
    /// Recovery evidence must be fresh: an authentic duplicate proves the peer
    /// *had* the keys, not that it is answering now.
    pub fn is_fresh(self) -> bool {
        matches!(self, FeedOutcome::Fresh)
    }

    /// Whether the record opened but carried a liability shape the frozen
    /// contract cannot use.
    pub fn is_malformed(self) -> bool {
        matches!(self, FeedOutcome::Malformed)
    }
}

impl SessionHandle {
    /// The session configuration.
    pub fn config(&self) -> &SessionConfig {
        &self.inner.config
    }

    /// A non-owning, read-only probe of this session's owner-release end points
    /// (R10 E2-d).
    ///
    /// It is taken while the session is alive and stays readable after the last
    /// owner is gone: it clones the three budget `Arc<Semaphore>` *allocations*
    /// (never a permit, lease or execution right), downgrades the event FIFO to a
    /// `Weak`, and clones the atomic release receipt. It creates no strong
    /// reference to the session, the `Inner`, the FIFO, an outbound queue, a lease
    /// or a ticket, takes no `await` and acquires no new lock; the only lock
    /// involved anywhere is the FIFO's existing mutex, read inside `EventSender`'s
    /// pre-existing `Drop`. The returned probe can therefore never keep any owner
    /// alive, and reading it changes no engine decision, budget or deadline.
    pub fn owner_probe(&self) -> SessionOwnerProbe {
        SessionOwnerProbe {
            data_budget: Arc::clone(&self.inner.data_budget),
            control_budget: Arc::clone(&self.inner.control_budget),
            flow_ledger: Arc::clone(&self.inner.flow_ledger),
            data_capacity: self.inner.config.data_budget_bytes(),
            control_capacity: self.inner.config.control_queue_bytes as u64,
            flow_capacity: self.inner.config.flow_ledger_bytes(),
            fifo: Arc::downgrade(&self.inner.events.fifo),
            receipt: Arc::clone(&self.inner._owner_release.0),
        }
    }

    /// The current lifecycle state.
    pub fn state(&self) -> SessionState {
        *self.inner.state.lock().expect("state mutex")
    }

    /// Moves the session to a new lifecycle state.
    ///
    /// The transition and its notification are one atomic unit: the bounded event
    /// FIFO is asked for the slot *before* the mirror moves. When the signal class
    /// is full (a consumer that has stopped draining), the transition is simply not
    /// applied — no state event is ever dropped, and no state is ever announced that
    /// did not change. `Closed` uses the terminal reserve, which is empty until the
    /// session is already `Closed`, so close is never refused.
    pub fn set_state(&self, state: SessionState) {
        self.transition(state, None)
    }

    fn transition(&self, state: SessionState, admission: Option<&mut EventAdmission<'_>>) {
        // Close the authoritative preparation gate before changing the mirror.
        // Never acquire the gate while holding the lifecycle/stream/queue locks.
        // Legacy queued bytes (including best-effort Bye) are not yet accounted
        // physical attempts; their downstream migration remains R06 task14-16.
        if state == SessionState::Closed {
            self.inner.submission.close();
        }
        let mut guard = self.inner.state.lock().expect("state mutex");
        if *guard == SessionState::Closed || *guard == state {
            return;
        }
        let fifo = self.inner.events.fifo();
        let event = SessionEvent::StateChanged(state);
        let admitted = if state == SessionState::Closed {
            match admission {
                Some(admission) => admission.push_terminal(event),
                None => fifo.push_best_effort(EventClass::Terminal, event),
            }
        } else {
            fifo.push_best_effort(EventClass::Signal, event)
        };
        if admitted {
            *guard = state;
            return;
        }
        if state == SessionState::Closed {
            // Unreachable by construction: the terminal reserve is empty until the
            // session is already Closed, so the first close always has its slot.
            // Close stays irreversible even if a future producer exhausts that
            // reserve, and the missing notification is loud rather than silent.
            *guard = state;
            tracing::warn!("session closed without a queued terminal state notification");
        } else {
            // Refused, not dropped: the transition did not happen, so the mirror,
            // its ordering and the queue stay consistent.
            tracing::warn!(
                ?state,
                "session event fifo signal reserve is full; state transition deferred"
            );
        }
    }

    /// Independent terminal preparation notification; subscribe before checking.
    /// This does not certify physical carrier quiescence or authenticated receipt.
    pub fn subscribe_submission_closed(&self) -> tokio::sync::watch::Receiver<bool> {
        self.inner.submission.subscribe_closed()
    }

    /// The session's per-direction submission authority.
    ///
    /// A carrier that wraps its whole unsplit sink uses
    /// [`SubmissionCore::prepare`]/`start` to authorize framed bytes; the legacy
    /// `send*`/`seal_message` byte path is NOT physically accounted and must not be
    /// described as if it were.
    pub fn submission(&self) -> &SubmissionCore {
        &self.inner.submission
    }

    /// Whether this session's sending direction has a configured business history.
    pub fn business_submission_available(&self) -> bool {
        self.inner.submission.business_available()
    }

    /// Why the typed business path is unavailable, when configuration caused it.
    /// Never silent: a wiring layer reports this instead of silently degrading.
    pub fn submission_initialization_error(&self) -> Option<BudgetInitError> {
        self.inner.submission.initialization_error()
    }

    /// Mints one retained business identity for this direction. Only the engine
    /// mints identities; a carrier can never invent one for bytes it holds.
    pub fn new_business_record(&self, payload_bytes: u64) -> BusinessRecord {
        self.inner.submission.new_business_record(payload_bytes)
    }
    /// The current sender generation of this direction.
    pub fn current_sender_generation(&self) -> SenderGeneration {
        self.inner.submission.current_generation()
    }

    /// Opens a new sender generation (a rebind). Deliberately does not reset the
    /// shared budget, packet numbers, exposure or the protected span.
    pub fn begin_sender_generation(&self) -> SenderGeneration {
        self.inner.submission.begin_generation()
    }

    /// Cancels one generation on the SAME sender gate as a physical start.
    pub fn cancel_sender_generation(&self, generation: SenderGeneration) -> bool {
        self.inner.submission.cancel_generation(generation)
    }

    /// Cancels one prepared capability before its start.
    pub fn cancel_submission_attempt(&self, attempt: AttemptId) -> bool {
        self.inner.submission.cancel_attempt(attempt)
    }

    /// Whether a capability is already cancelled. A start re-checks this under the
    /// gate, so holding an old envelope cannot revive a revoked capability.
    pub fn submission_revoked(&self, generation: SenderGeneration, attempt: AttemptId) -> bool {
        self.inner.submission.is_revoked(generation, attempt)
    }

    /// Subscribe BEFORE querying, so a cancel racing the query is still observed.
    pub fn subscribe_submission_revocation(&self) -> watch::Receiver<u64> {
        self.inner.submission.subscribe_revocation()
    }

    /// Subscribe BEFORE querying [`Self::next_submission_budget_change`]. The
    /// observer publishes credit-change hints; it never grants admission, which
    /// stays with the fresh sender gate, and it exposes no mutable budget, permit
    /// or raw stage to the carrier.
    pub fn subscribe_submission_budget(&self) -> watch::Receiver<()> {
        self.inner.submission.subscribe_budget_change()
    }

    /// The next instant the shared submission budget can change on its own (its
    /// oldest retained sample expires), or `None` when no self-driven change is
    /// scheduled. Read-only: it never refills the allowance, resets the lifetime
    /// supplement or extends a recovery selection.
    pub fn next_submission_budget_change(&self) -> Option<Instant> {
        self.inner.submission.next_budget_change()
    }

    /// Subscribe to the stream-retirement edge (R18O; read-only wake).
    ///
    /// Subscribe **before** checking [`Self::stream_numbers`]: a retirement racing
    /// that check then still wakes the subscriber. The delivered value is the
    /// monotone `close_stream` count — it names that the live set changed, never
    /// which bytes were delivered, acknowledged or refunded — and no engine decision
    /// reads this channel. It exists so a carrier holding business bytes for a stream
    /// can be woken by the engine's own release edge instead of waiting for a
    /// submission-allowance change that may never come (`recheck_at: None`).
    pub fn subscribe_stream_retirement(&self) -> watch::Receiver<u64> {
        self.inner.stream_retirement.subscribe()
    }

    /// Number of live streams.
    pub fn stream_count(&self) -> usize {
        self.inner.streams.lock().expect("streams mutex").len()
    }

    /// How many `Ping`→`Pong` round trips have completed with a real sample.
    ///
    /// §7.5's control deadline is about a control record *reaching the peer*: a
    /// `Pong` can only exist if the peer decoded our `Ping` under the session keys
    /// and its own control lane got the answer out, so this counter is the
    /// peer-observed half of the ≤100 ms evidence. It is read-only and counts only
    /// solicited round trips; an unsolicited `Pong` measures nothing and is not
    /// counted.
    pub fn rtt_samples(&self) -> u64 {
        self.inner.rtt_samples.load(Ordering::Acquire)
    }

    /// When the most recent `Ping` was queued on the control lane.
    ///
    /// The lower end of §7.5's control-latency measurement: taken after the control
    /// lane accepted the record, so it is an enqueue observation rather than a
    /// scheduling guess, and it is not affected by the caller's own wake-up delay.
    pub fn ping_enqueued_at(&self) -> Option<Instant> {
        *self
            .inner
            .ping_enqueued_at
            .lock()
            .expect("ping enqueue mutex")
    }

    /// When the most recent solicited `Pong` was decoded from the peer.
    ///
    /// The peer-observed end of the same measurement: the peer cannot answer a
    /// record it did not open under the session keys. An unsolicited `Pong` does not
    /// move it.
    pub fn pong_observed_at(&self) -> Option<Instant> {
        *self.inner.pong_observed_at.lock().expect("pong mutex")
    }

    /// A read-only numeric snapshot of this session's bounded byte/record pools.
    ///
    /// Every field is derived from an existing counter the session already
    /// maintains, so the observation neither grants budget, admission or credit nor
    /// changes any behaviour; it holds one lock at a time and never across an
    /// await. `data_queued_bytes`/`control_queued_bytes` are the *used* part of the
    /// two queue semaphores, `flow_granted_bytes` is the used part of the flow
    /// ledger (the frozen unconsumed-business-byte authority), and the per-stream
    /// figures are the retained retransmit blocks and the out-of-order buffers of
    /// the live streams. See [`QueueResidency`] for the honest exclusions.
    pub fn queue_residency(&self) -> QueueResidency {
        let data_budget = self.inner.config.data_budget_bytes();
        let flow_budget = self.inner.config.flow_ledger_bytes();
        let control_budget = self.inner.config.control_queue_bytes as u64;
        let (streams, retransmit_bytes, reorder_bytes) = {
            let streams = self.inner.streams.lock().expect("streams mutex");
            let mut retransmit_bytes = 0u64;
            let mut reorder_bytes = 0u64;
            for entry in streams.values() {
                retransmit_bytes = retransmit_bytes.saturating_add(entry.retransmit.bytes as u64);
                reorder_bytes = reorder_bytes.saturating_add(entry.recv.buffered() as u64);
            }
            (streams.len(), retransmit_bytes, reorder_bytes)
        };
        let fifo = self.inner.events.fifo();
        // Per-stream caps are shipped constants; the stream count is `max_streams`,
        // a configured bound, so the two capacity figures are finite without
        // assuming how many streams a caller actually opened.
        let max_streams = self.inner.config.max_streams;
        QueueResidency {
            data_queued_bytes: data_budget
                .saturating_sub(self.inner.data_budget.available_permits() as u64),
            control_queued_bytes: control_budget
                .saturating_sub(self.inner.control_budget.available_permits() as u64),
            flow_granted_bytes: flow_budget
                .saturating_sub(self.inner.flow_ledger.available_permits() as u64),
            retransmit_bytes,
            reorder_bytes,
            event_slots_used: fifo.len(),
            event_slots_capacity: fifo.total_capacity(),
            streams,
            max_streams,
            retransmit_capacity_bytes: (max_streams as u64)
                .saturating_mul(RETRANSMIT_BUFFER_BYTES as u64),
            reorder_capacity_bytes: (max_streams as u64)
                .saturating_mul(REORDER_BUFFER_BYTES as u64),
        }
    }

    /// Whether the session may carry business traffic.
    pub fn is_ready(&self) -> bool {
        matches!(self.state(), SessionState::Ready)
    }

    /// The next outbound `packet_no`, for tests and diagnostics.
    pub fn next_packet_no(&self) -> Option<u64> {
        self.inner.submission.next_unused()
    }

    fn recv_key(&self) -> &[u8; 32] {
        self.inner
            .submission
            .keys()
            .message_key(self.inner.config.side.recv_direction())
    }

    /// Opens an inbound envelope, admits its events, checks replay, and dispatches.
    ///
    /// AEAD verification happens *before* the replay window is consulted, as
    /// section 4.2 requires ("先验 AEAD，再原子检查/登记"): an attacker must not
    /// be able to burn counter space with a forged record.
    ///
    /// The decode is pure and the bounded event FIFO reserves the worst-case
    /// notification slots its dispatch can produce *before* the replay window or
    /// any stream state is touched. A full FIFO therefore refuses the record whole
    /// with [`SessionError::EventsBackpressure`], leaving the packet number
    /// unrecorded so the same authenticated envelope can be delivered again once
    /// the consumer drains. No event is dropped after state has been modified.
    pub fn feed(&self, envelope: &[u8]) -> Result<(), SessionError> {
        let opened = open(
            self.recv_key(),
            self.inner.submission.context(),
            self.inner.config.side.recv_direction(),
            envelope,
        )?;
        let record = Record::decode(&opened.plaintext)?;
        let mut admission = self.inner.events.fifo().reserve(
            events_per_record(record.kind),
            terminal_events_per_record(record.kind),
        )?;
        self.inner
            .recv_window
            .lock()
            .expect("replay mutex")
            .check_and_record(opened.packet_no)?;
        self.dispatch(record, &mut admission)
    }

    /// Feeds an envelope and reports what the engine did with it.
    ///
    /// This is the additive, packet-preserving summary of [`Self::feed`]: `feed`
    /// keeps its `Result` contract, and [`Self::feed_lossy`] is the same
    /// classification with the transport's "keep the session alive" answer
    /// attached. A caller that needs to distinguish *authentic* from *fresh* — for
    /// example a §5.3 recovery receipt — uses this instead of the `bool`.
    ///
    /// A duplicate is a drop with the same bounded signal-class notice
    /// [`Self::feed_lossy`] has always queued, so a caller that migrates from one
    /// entry point to the other keeps exactly the notification behaviour it had.
    pub fn feed_outcome(&self, envelope: &[u8]) -> FeedOutcome {
        match self.feed(envelope) {
            Ok(()) => FeedOutcome::Fresh,
            Err(error) => {
                let outcome = FeedOutcome::of_error(&error);
                if let SessionError::Replay(ReplayError::Duplicate(packet_no)) = error {
                    self.note_duplicate(packet_no);
                }
                outcome
            }
        }
    }

    /// Feeds an envelope, treating a transport replay as a drop.
    ///
    /// A duplicated envelope is normal on a lossy carrier, so a carrier task
    /// wants to ignore it and keep the session alive. Returns whether the
    /// envelope was authentic: `false` means it was forged or malformed, which
    /// the caller should count rather than ignore. A full event FIFO is reported
    /// as authentic-but-not-processed (`true`) rather than as a forgery, and its
    /// duplicate notice is refused explicitly (logged) when even the signal
    /// reserve is exhausted. The answer is [`FeedOutcome::is_authentic`] of the
    /// same classification [`Self::feed_outcome`] reports.
    pub fn feed_lossy(&self, envelope: &[u8]) -> bool {
        self.feed_outcome(envelope).is_authentic()
    }

    /// Queues §4.2's bounded `Dropped` notice for a replayed envelope.
    ///
    /// Best effort by design: a consumer that has stopped draining must not make
    /// the session fail, so an exhausted signal reserve logs instead of dropping
    /// the session. Both public feed entry points route here, so the notice exists
    /// exactly once per replayed envelope whichever one the caller uses.
    fn note_duplicate(&self, packet_no: u64) {
        if !self
            .inner
            .events
            .fifo()
            .push_best_effort(EventClass::Signal, SessionEvent::Dropped { packet_no })
        {
            tracing::warn!(
                packet_no,
                "session event fifo signal reserve is full; duplicate notice not queued"
            );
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
    /// The budget is taken before the envelope is sealed, so a refusal consumes no
    /// `packet_no` (E2): the seal allocates an irreversible one, and a caller is
    /// expected to retry a `QueueFull`. Charging the predicted envelope first also
    /// keeps the original property that a caller queueing several records can
    /// reserve for all of them before any becomes visible; [`Self::send_data`]
    /// relies on that, because a payload refused part-way must leave no prefix
    /// behind.
    pub fn send(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        let plaintext = self.encode_record(kind, metadata, payload)?;
        let predicted_len = sealed_envelope_len(plaintext.len());
        let permit = self.reserve(kind, predicted_len)?;
        // Refuse ordinary staging before allocating the irreversible nonce.
        // Open retains its existing business admission and 32-stream window.
        let liability = if is_bulk(kind) || kind == MessageKind::Open {
            None
        } else {
            Some(self.stage_ordinary_control(predicted_len)?)
        };
        let envelope = self.inner.submission.seal_legacy(&plaintext)?;
        debug_assert_eq!(
            envelope.len(),
            sealed_envelope_len(plaintext.len()),
            "the queue charge must predict the real envelope"
        );
        // No stream: this entry point is for records that are not part of a stream's
        // byte stream (a handshake, a `Ping`, an `Open`), so there is nothing for
        // §7.5's rotation to be fair about. Provenance is explicitly LEGACY: this
        // byte path takes no budget debit, exposure step or physical attempt.
        self.enqueue_with(
            kind,
            envelope,
            permit,
            None,
            OutboundProvenance::legacy(kind),
            None,
            liability,
        )
    }

    /// Encodes one message without sealing it.
    ///
    /// R15 section 6.8 adds the *only* padding production point in the shipped
    /// code: the record this function builds. The wire already carried
    /// `padding_len`, so nothing about the record format, the AEAD, the nonce, the
    /// replay window or the retransmit identity changes here. A recovery gets
    /// a fresh envelope but keeps the original record's byte declaration.
    ///
    /// The sample is clamped to the room left below
    /// [`MAX_RECORD_PLAINTEXT`] and is charged against the shared extra-byte
    /// budget first: a sample the budget cannot fund becomes zero, which is the
    /// design's "budget short → no padding, business unaffected" rule rather than
    /// a failure of the record.
    fn encode_record(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, SessionError> {
        self.encode_with_padding(kind, metadata, payload, None)
    }

    fn encode_with_padding(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
        original: Option<&BusinessRecord>,
    ) -> Result<Vec<u8>, SessionError> {
        let mut record = if payload.is_empty() && !kind.carries_payload() {
            Record::new(kind, metadata)
        } else {
            Record::with_payload(kind, metadata, payload)
        };
        let policy = self.inner.config.padding;
        if policy.is_enabled() || original.is_some() {
            // `encoded_len` validates the payload against the kind's own bound, so
            // it is the same admission the encoder would apply; the room below it
            // is what padding may occupy.
            let base = record.encoded_len()?;
            let room = MAX_RECORD_PLAINTEXT.saturating_sub(base);
            // Recovery is charged against the immutable original length. Never
            // sample a larger amount after the extra-byte budget refills. Pay
            // for the original padding again or omit it without delaying data.
            // The latter keeps the conservative original recovery debit.
            let sample = match original {
                None => usize::from(policy.sample_for(base)).min(room),
                Some(record) => record
                    .payload_bytes()
                    .checked_sub(base as u64)
                    .filter(|&pad| pad <= u64::from(policy.max_bytes()) && pad <= room as u64)
                    .ok_or(SessionError::RecoveryLengthMismatch)?
                    as usize,
            };
            if sample > 0 {
                let funded = self
                    .inner
                    .config
                    .extra_budget
                    .as_ref()
                    .is_some_and(|budget| budget.try_charge(sample as u64));
                if funded {
                    record.padding_len = sample as u16;
                    if let Some(observation) = self.inner.config.padding_observation.as_ref() {
                        observation.record(sample as u16);
                    }
                } else if let Some(observation) = self.inner.config.padding_observation.as_ref() {
                    observation.record_unfunded();
                }
            }
        }
        Ok(record.encode()?)
    }

    /// Encodes, seals, and returns one envelope without taking any budget.
    ///
    /// Test-only: every production producer now charges the queue budget *before* it
    /// seals, so a refused retry consumes no packet number (E2). The tests keep this
    /// seam to forge an authenticated envelope that must reach a peer without
    /// occupying the sender's queue (replay, over-credit and gap fixtures).
    ///
    /// Failed sealing/reservation can irreversibly consume a packet number;
    /// encryption is neither physical submission nor authenticated receipt.
    /// Typed identity, protected-span/genesis-gap and backend admission remain
    /// required before this compatibility path can be called accounted.
    #[cfg(test)]
    fn seal_message(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, SessionError> {
        let plaintext = self.encode_record(kind, metadata, payload)?;
        self.inner.submission.seal_legacy(&plaintext)
    }

    /// Seals and queues ONE typed business envelope whose identity the engine
    /// creates and retains.
    ///
    /// The kind must be ordered business traffic; `Open`/`Progress`/keepalives are
    /// refused rather than silently accounting them as business. The resulting
    /// [`Outbound`] carries `OutboundProvenance::Business` and an owned
    /// [`PreparedOutbound`] the carrier starts through the submission authority.
    pub fn send_business(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
        stream: Option<u64>,
    ) -> Result<(), SessionError> {
        let lane = business_lane(kind).ok_or(SessionError::WrongLane {
            kind,
            expected: "ordered business",
        })?;
        let plaintext = self.encode_record(kind, metadata, payload)?;
        let record = self
            .inner
            .submission
            .new_business_record(plaintext.len() as u64);
        // Charge the queue before `prepare` allocates the irreversible packet number
        // (E2): a `QueueFull` must be a zero-consumption refusal.
        let permit = self.reserve(kind, sealed_envelope_len(plaintext.len()))?;
        let prepared = self.inner.submission.prepare(&record, lane, &plaintext)?;
        debug_assert_eq!(
            prepared.bytes().len(),
            sealed_envelope_len(plaintext.len()),
            "the queue charge must predict the real envelope"
        );
        self.enqueue(
            kind,
            Vec::new(),
            permit,
            stream,
            OutboundProvenance::Business { record, lane },
            Some(prepared),
        )
    }

    /// Seals and queues ONE legal recovery of an already-retained business
    /// original.
    ///
    /// The identity is the caller's existing [`BusinessRecord`], the cached envelope
    /// is new, and exactly one recovery selection is spent (never refunded). This is
    /// the only way a re-sent block is produced: a repeat never mints a second
    /// business identity for the same bytes.
    fn send_business_recovery(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
        stream: Option<u64>,
        record: &BusinessRecord,
    ) -> Result<(), SessionError> {
        let lane = business_lane(kind).ok_or(SessionError::WrongLane {
            kind,
            expected: "ordered business",
        })?;
        let plaintext = self.encode_with_padding(kind, metadata, payload, Some(record))?;
        // Budget first, then the irreversible allocation (E2); a refused recovery
        // selection must not also burn a packet number.
        let permit = self.reserve(kind, sealed_envelope_len(plaintext.len()))?;
        let prepared = self.inner.submission.recover(record, lane, &plaintext)?;
        debug_assert_eq!(
            prepared.bytes().len(),
            sealed_envelope_len(plaintext.len()),
            "the queue charge must predict the real envelope"
        );
        self.enqueue(
            kind,
            Vec::new(),
            permit,
            stream,
            OutboundProvenance::Business {
                record: record.clone(),
                lane,
            },
            Some(prepared),
        )
    }

    /// Seals and queues ONE typed true-control envelope with its own reserve.
    ///
    /// A business kind is refused here; ordered payload traffic must go through
    /// [`Self::send_business`] so it cannot spend control's reserve.
    pub fn send_control_typed(
        &self,
        kind: MessageKind,
        metadata: Canonical,
        payload: Vec<u8>,
        stream: Option<u64>,
    ) -> Result<(), SessionError> {
        if business_lane(kind).is_some() {
            return Err(SessionError::WrongLane {
                kind,
                expected: "true control",
            });
        }
        let plaintext = self.encode_record(kind, metadata, payload)?;
        // Same ordering rule as the business producers (E2): charge the queue first,
        // so a refusal does not burn the control instance's packet number.
        let permit = self.reserve(kind, sealed_envelope_len(plaintext.len()))?;
        // Ordinary staging is also fallible: reserve it before sealing, just like
        // the legacy control path. The RAII lease is returned on preparation error.
        let liability = Some(self.stage_ordinary_control(sealed_envelope_len(plaintext.len()))?);
        let prepared = self.inner.submission.prepare_control(&plaintext)?;
        debug_assert_eq!(
            prepared.bytes().len(),
            sealed_envelope_len(plaintext.len()),
            "the queue charge must predict the real envelope"
        );
        self.enqueue_with(
            kind,
            Vec::new(),
            permit,
            stream,
            OutboundProvenance::Control,
            Some(prepared),
            liability,
        )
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
        provenance: OutboundProvenance,
        prepared: Option<PreparedInstance>,
    ) -> Result<(), SessionError> {
        self.enqueue_with(kind, envelope, permit, stream, provenance, prepared, None)
    }

    /// [`Self::enqueue`] with an attached staged-liability release.
    ///
    /// The release rides the real outbound envelope, so the shared snapshot
    /// instance slot and its charged control bytes are returned only when the
    /// carrier's last reference is dropped — not when the record is queued. A
    /// failed queue push drops the envelope, returning both immediately.
    #[allow(clippy::too_many_arguments)]
    fn enqueue_with(
        &self,
        kind: MessageKind,
        envelope: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
        stream: Option<u64>,
        provenance: OutboundProvenance,
        prepared: Option<PreparedInstance>,
        liability: Option<LiabilityStagedRelease>,
    ) -> Result<(), SessionError> {
        // R17 N2: from this instant the prepared identity is visible to a carrier,
        // so its later drop is the real staged-slot release a refused producer is
        // waiting for. An instance dropped before this point (a failed reserve, an
        // abandoned preparation) still frees its slot but must not wake queue
        // waiters for a release no producer could have observed.
        if let Some(prepared) = prepared.as_ref() {
            prepared.note_queued();
        }
        let outbound = Outbound {
            envelope,
            provenance,
            prepared,
            _permit: Some(BudgetPermit {
                _permit: permit,
                capacity: Arc::clone(&self.inner.capacity),
            }),
            is_bulk: is_bulk(kind),
            _liability: liability,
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
    ) -> Result<tokio::sync::OwnedSemaphorePermit, SessionError> {
        let count = u32::try_from(bytes).map_err(|_| SessionError::QueueFull {
            lane: if is_bulk(kind) { "data" } else { "control" },
            budget: MAX_ENVELOPE_BYTES,
        })?;
        let data = Arc::clone(&self.inner.data_budget);
        let (first, second, lane, budget) = if is_bulk(kind) {
            (
                data,
                None,
                "data",
                self.inner.config.data_budget_bytes() as usize,
            )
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
    /// whatever is left, including nothing. A zero floor is for a caller that can
    /// really use a partial window; the receiving side of an `Open` uses the
    /// protocol's fixed initial credit as its floor, because a stream that cannot
    /// accept those bytes would turn the peer's legal data into a violation.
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
        let plaintext = self.encode_record(kind, metadata, payload)?;
        let permit = self.reserve(kind, sealed_envelope_len(plaintext.len()))?;
        let envelope = self.inner.submission.seal_legacy(&plaintext)?;
        debug_assert_eq!(
            envelope.len(),
            sealed_envelope_len(plaintext.len()),
            "the queue charge must predict the real envelope"
        );
        self.enqueue(
            kind,
            envelope,
            permit,
            Some(stream_id),
            OutboundProvenance::legacy(kind),
            None,
        )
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
        // Reserve the responsibility slot before creating Core state or allocating
        // flow budget. If the independent bounded pool is full, this Open must fail
        // before it can reach a caller that may dial a target.
        self.liability_on_local_open(stream_id)?;
        // Charge the flow window before installing anything: an `Open` that cannot
        // be afforded has to fail here, because once the peer has a stream id the
        // only remaining honest answer would be a `Reset`, which costs a round trip
        // and leaves the peer's idempotency table holding a tombstone.
        let (window, reservation) =
            match self.grant_flow_window(self.inner.config.flow_window, MIN_FLOW_WINDOW_BYTES) {
                Ok(grant) => grant,
                Err(error) => {
                    self.liability_on_local_open_cancelled(stream_id);
                    return Err(error);
                }
            };
        {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            if streams.len() >= self.inner.config.max_streams {
                let count = streams.len();
                drop(streams);
                drop(reservation);
                self.liability_on_local_open_cancelled(stream_id);
                return Err(SessionError::TooManyStreams(count));
            }
            streams.insert(stream_id, StreamEntry::new(window, reservation));
        }
        // The stream state this side just installed, in its own sequence (R10
        // D5-b): a later phase for the same id is necessarily after it.
        self.note_phase(stream_id, StreamPhase::Created);
        let fields = OpenFields {
            request_id,
            stream_id,
            proto,
            destination,
            via,
        };
        if let Err(error) = self.send_control(MessageKind::Open, fields.to_canonical()) {
            // The peer never received a queued Open. Release its speculative
            // stream/window, including when terminal preparation wins this race.
            let removed = self
                .inner
                .streams
                .lock()
                .expect("streams mutex")
                .remove(&stream_id);
            drop(removed); // Permit release/wakes outside the streams mutex.
            self.liability_on_local_open_cancelled(stream_id);
            return Err(error);
        }
        Ok((stream_id, request_id))
    }

    /// Sends `OpenResult`, and `Ready` when the open succeeded.
    ///
    /// Section 7.1 requires the success to be reported only after both receive
    /// halves are installed, so `Ready` is sent as part of the same operation
    /// rather than left to the caller to remember.
    pub fn send_open_result(&self, fields: &OpenResultFields) -> Result<(), SessionError> {
        self.send_tagged_control(
            MessageKind::OpenResult,
            fields.to_canonical(),
            fields.stream_id,
        )?;
        if fields.status == OpenStatus::Ok {
            self.send_ready(fields.stream_id)?;
        } else {
            self.close_stream(fields.stream_id);
        }
        self.liability_on_open_result(fields.stream_id, fields.status == OpenStatus::Ok);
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

    /// The typed producer for `OpenResult` (and `Ready` when it succeeded).
    ///
    /// Same ordering and settlement semantics as [`Self::send_open_result`], but the
    /// answer and the readiness record carry engine-minted business identities and
    /// cached envelopes, so the Hub route accounts for the records that create a
    /// stream instead of pushing raw bytes around them.
    pub fn send_open_result_business(&self, fields: &OpenResultFields) -> Result<(), SessionError> {
        self.send_business(
            MessageKind::OpenResult,
            fields.to_canonical(),
            Vec::new(),
            Some(fields.stream_id),
        )?;
        if fields.status == OpenStatus::Ok {
            self.send_ready_business(fields.stream_id)?;
        } else {
            self.close_stream(fields.stream_id);
        }
        self.liability_on_open_result(fields.stream_id, fields.status == OpenStatus::Ok);
        Ok(())
    }

    /// The typed producer for `Ready`.
    pub fn send_ready_business(&self, stream_id: u64) -> Result<(), SessionError> {
        self.send_business(
            MessageKind::Ready,
            ReadyFields { stream_id }.to_canonical(),
            Vec::new(),
            Some(stream_id),
        )
    }

    /// The typed producer for `Fin`, with [`Self::send_fin`]'s half-close rule.
    ///
    /// Only the first `Fin` for a stream is queued; a repeat reports the offset that
    /// was already declared without inventing a second business identity.
    ///
    /// Latch only after enqueue. A full staging cache or a full history with
    /// an expiry refuses this single record before packet allocation. Leave
    /// those refusals retryable, with no Fin counted. Other errors remain
    /// terminal. The lock serialises claim and send across concurrent callers.
    pub fn send_fin_business(&self, stream_id: u64) -> Result<u64, SessionError> {
        let _attempt = self.inner.fin_attempt.lock().expect("fin attempt mutex");
        let final_offset = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            if entry.fin_sent {
                return Ok(entry.send_offset);
            }
            entry.send_offset
        };
        let queued = self.send_business(
            MessageKind::Fin,
            FinFields {
                stream_id,
                final_offset,
            }
            .to_canonical(),
            Vec::new(),
            Some(stream_id),
        );
        match queued {
            Ok(()) => {
                let mut streams = self.inner.streams.lock().expect("streams mutex");
                if let Some(entry) = streams.get_mut(&stream_id) {
                    entry.fin_sent = true;
                }
                drop(streams); // Phase note and counter outside the streams mutex.
                self.inner.fins_sent.fetch_add(1, Ordering::AcqRel);
                self.note_phase(stream_id, StreamPhase::FinSent);
                // The Fin is really queued: latch the typed responsibility, whose
                // frontier is the committed sent prefix.
                self.liability_on_fin(stream_id);
                Ok(final_offset)
            }
            Err(error) => {
                if !error.is_retryable_stream_submission() {
                    let mut streams = self.inner.streams.lock().expect("streams mutex");
                    if let Some(entry) = streams.get_mut(&stream_id) {
                        entry.fin_sent = true;
                    }
                }
                Err(error)
            }
        }
    }

    /// The typed producer for one `Datagram` record.
    ///
    /// A datagram belongs to no stream, so it is tagged as untagged business: it
    /// keeps the ordered business FIFO but does not rotate a stream's lane.
    pub fn send_datagram_business(
        &self,
        metadata: Canonical,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        self.send_business(MessageKind::Datagram, metadata, payload, None)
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
    /// A refusal leaves *nothing* behind. The queue budget is taken before any
    /// sealed envelope allocates an irreversible `packet_no`, and before
    /// `send_offset` or the retention buffer move, so a caller that retries cannot
    /// create a gap, a duplicate or a burned packet number, and a caller that gives
    /// up cannot leave a block retained that never went out.
    pub fn send_data(&self, stream_id: u64, payload: &[u8]) -> Result<usize, SessionError> {
        self.send_data_inner(stream_id, payload, false)
    }

    /// The typed engine producer for ordered stream `Data`.
    ///
    /// It is `send_data` with the same credit, retention and offset semantics, but
    /// every chunk is minted as a retained [`BusinessRecord`] and sealed through the
    /// accepted submission authority, so a Hub carrier can start the exact cached
    /// envelope and account for it. The alternative — sealing the same bytes as
    /// legacy output and wrapping them later — is exactly the "raw byte shortcut"
    /// the accepted contract forbids.
    ///
    /// The returned count has the same meaning as [`Self::send_data`]'s.
    pub fn send_data_business(
        &self,
        stream_id: u64,
        payload: &[u8],
    ) -> Result<usize, SessionError> {
        self.send_data_inner(stream_id, payload, true)
    }

    fn send_data_inner(
        &self,
        stream_id: u64,
        payload: &[u8],
        typed: bool,
    ) -> Result<usize, SessionError> {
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
        let mut take = budget.min(payload.len());

        // Phase 1: encode every chunk and mint its retained identity, but allocate no
        // packet number yet. Encoding is pure (padding is budgeted separately), so a
        // failure here leaves the stream exactly as it was.
        struct PlannedChunk {
            record: Option<BusinessRecord>,
            plaintext: Vec<u8>,
        }
        let mut planned_chunks: Vec<PlannedChunk> =
            Vec::with_capacity(take.div_ceil(MAX_TCP_PAYLOAD));
        let mut chunk_offset = offset;
        let mut planned: Vec<(u64, usize)> = Vec::new();
        let mut done = 0usize;
        while done < take {
            let chunk_len = (take - done).min(MAX_TCP_PAYLOAD);
            let fields = DataFields {
                stream_id,
                offset: chunk_offset,
            };
            let metadata = fields.to_canonical();
            let plaintext = self.encode_record(
                MessageKind::Data,
                metadata,
                payload[done..done + chunk_len].to_vec(),
            )?;
            let record = typed.then(|| {
                // One retained identity per framed record: the engine is the only
                // place that knows the encoded record's real length, so the
                // declaration covers exactly what the carrier must write.
                self.inner
                    .submission
                    .new_business_record(plaintext.len() as u64)
            });
            planned_chunks.push(PlannedChunk { record, plaintext });
            planned.push((chunk_offset, chunk_len));
            chunk_offset += chunk_len as u64;
            done += chunk_len;
        }

        // Phase 2: take the queue budget for all of them before any becomes visible
        // and before any packet number exists. A failure drops the permits already
        // taken, so the lane is exactly as full as it was; because no seal has run
        // yet, that `QueueFull` retry burns no packet number (E2).
        let mut permits = Vec::with_capacity(planned_chunks.len());
        for chunk in &planned_chunks {
            permits.push(self.reserve(
                MessageKind::Data,
                sealed_envelope_len(chunk.plaintext.len()),
            )?);
        }

        // Phase 3: seal/prepare with the budget already held. Only now is the
        // irrevocable `packet_no` allocated, and nothing below can refuse on the
        // queue.
        let mut chunks: Vec<DataChunk> = Vec::with_capacity(planned_chunks.len());
        for chunk in planned_chunks {
            match chunk.record {
                Some(record) => {
                    let prepared = match self.inner.submission.prepare(
                        &record,
                        BusinessLane::Data,
                        &chunk.plaintext,
                    ) {
                        Ok(prepared) => prepared,
                        // Commit an already prepared prefix exactly once. Dropping
                        // and retrying it would burn packet numbers on each poll.
                        Err(
                            SubmissionError::StagingFull
                            | SubmissionError::Budget(BudgetAdmissionError::HistoryFull {
                                recheck_at: Some(_),
                            }),
                        ) if !chunks.is_empty() => {
                            take = (planned[chunks.len()].0 - offset) as usize;
                            planned.truncate(chunks.len());
                            permits.truncate(chunks.len());
                            break;
                        }
                        Err(error) => return Err(error.into()),
                    };
                    debug_assert_eq!(
                        prepared.bytes().len(),
                        sealed_envelope_len(chunk.plaintext.len()),
                        "the queue charge must predict the real envelope"
                    );
                    chunks.push(DataChunk::Typed { record, prepared });
                }
                None => {
                    let envelope = self.inner.submission.seal_legacy(&chunk.plaintext)?;
                    debug_assert_eq!(
                        envelope.len(),
                        sealed_envelope_len(chunk.plaintext.len()),
                        "the queue charge must predict the real envelope"
                    );
                    chunks.push(DataChunk::Legacy(envelope));
                }
            }
        }

        // Commit. Retention and `send_offset` move together with the queueing, and
        // `send_data` holds the stream lock for the whole commit so a concurrent
        // caller cannot allocate the same offsets.
        {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            let entry = streams
                .get_mut(&stream_id)
                .ok_or(SessionError::UnknownStream(stream_id))?;
            for (index, (chunk_offset, chunk_len)) in planned.iter().enumerate() {
                let start = (*chunk_offset - offset) as usize;
                let record = match &chunks[index] {
                    DataChunk::Typed { record, .. } => Some(record.clone()),
                    DataChunk::Legacy(_) => None,
                };
                // Retention is a required commit side effect in every profile;
                // debug_assert! must only check the result, not perform it.
                let retained =
                    entry.retain_typed(*chunk_offset, &payload[start..start + chunk_len], record);
                debug_assert!(retained, "the room was checked before sealing");
            }
            entry.send_offset = offset + take as u64;
        }
        for (chunk, permit) in chunks.into_iter().zip(permits) {
            match chunk {
                DataChunk::Legacy(envelope) => {
                    self.enqueue(
                        MessageKind::Data,
                        envelope,
                        permit,
                        Some(stream_id),
                        OutboundProvenance::legacy(MessageKind::Data),
                        None,
                    )?;
                }
                DataChunk::Typed { record, prepared } => {
                    self.enqueue(
                        MessageKind::Data,
                        Vec::new(),
                        permit,
                        Some(stream_id),
                        OutboundProvenance::Business {
                            record,
                            lane: BusinessLane::Data,
                        },
                        Some(prepared),
                    )?;
                }
            }
        }
        // Every chunk is sealed, retained, reserved and queued: only now is `take`
        // the committed sent prefix the responsibility pool may claim.
        self.liability_on_sent(stream_id, take as u64);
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
    pub fn retransmit_from(
        &self,
        stream_id: u64,
        received_offset: u64,
    ) -> Result<usize, SessionError> {
        let now = Instant::now();
        // Read outside the stream lock: the measurement has its own mutexes, and the
        // stream table must not be held across them.
        let seed = self.retransmit_timeout();
        // Decide which blocks to re-send, then release the lock before sealing:
        // sealing allocates a `packet_no` and reserves queue budget, and holding
        // the stream table across that would serialise unrelated streams.
        let blocks: Vec<(u64, Vec<u8>, Option<BusinessRecord>)> = {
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
                    picked.push((block.offset, block.payload.clone(), block.record.clone()));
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
        for (offset, block, record) in blocks {
            let fields = DataFields { stream_id, offset };
            // A re-send is this stream's data, so it queues on this stream's rotation
            // entry: otherwise a recovered stream's replacement bytes could be served
            // ahead of another stream's already-queued records on every attempt.
            match record {
                // A typed block keeps its exact original identity: the recovery
                // spends one selection and seals a NEW cached envelope, and it never
                // mints a second business identity for the same bytes.
                Some(record) => self.send_business_recovery(
                    MessageKind::Data,
                    fields.to_canonical(),
                    block,
                    Some(stream_id),
                    &record,
                )?,
                None => {
                    self.send_tagged_data(
                        MessageKind::Data,
                        fields.to_canonical(),
                        block,
                        stream_id,
                    )?;
                }
            }
            resent += 1;
        }
        Ok(resent)
    }

    /// Sends `Fin` carrying the final offset.
    pub fn send_fin(&self, stream_id: u64) -> Result<u64, SessionError> {
        let _attempt = self.inner.fin_attempt.lock().expect("fin attempt mutex");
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
        self.note_phase(stream_id, StreamPhase::FinSent);
        self.liability_on_fin(stream_id);
        Ok(final_offset)
    }

    /// Sends `Reset` and forgets the stream, even if the carrier queue is closed.
    pub fn send_reset(&self, stream_id: u64, reason: ResetReason) -> Result<(), SessionError> {
        self.send_reset_impl(stream_id, reason, "")
    }

    /// Observation-only variant of [`Self::send_reset`].
    ///
    /// It performs exactly the same teardown (carrier admission, counters,
    /// liability terminal, local notice, `close_stream`) and additionally records
    /// `cause` — a short static tag naming the engine caller — beside the reason
    /// in the bounded lifecycle trace's `ResetSent` event. It grants no permission,
    /// refunds nothing and is consulted by no decision; it exists so a reset that
    /// is admitted after a stream retired can be attributed from native evidence
    /// instead of inferred.
    pub fn send_reset_observed(
        &self,
        stream_id: u64,
        reason: ResetReason,
        cause: &'static str,
    ) -> Result<(), SessionError> {
        self.send_reset_impl(stream_id, reason, cause)
    }

    fn send_reset_impl(
        &self,
        stream_id: u64,
        reason: ResetReason,
        cause: &'static str,
    ) -> Result<(), SessionError> {
        let fields = ResetFields { stream_id, reason };
        let diagnostic = std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some();
        if diagnostic {
            eprintln!("WSNET_A1_CLOSE_DIAG event=reset_attempt side=session_engine callsite=SessionHandle::send_reset_impl reason={reason:?} stream_id={stream_id} monotonic={:?}", std::time::Instant::now());
        }
        let sent = self.send_control(MessageKind::Reset, fields.to_canonical());
        if diagnostic {
            eprintln!("WSNET_A1_CLOSE_DIAG event=reset_admission side=session_engine callsite=SessionHandle::send_reset_impl reason={reason:?} stream_id={stream_id} admitted={} error={:?} monotonic={:?}", sent.is_ok(), sent.as_ref().err(), std::time::Instant::now());
        }
        // Counted only when the control lane really accepted the record, so the
        // figure means "the peer was told", not "a teardown was attempted".
        if sent.is_ok() {
            self.inner.resets_sent.fetch_add(1, Ordering::AcqRel);
            // Recorded before `close_stream` so the trace shows teardown-start
            // before retirement for the same stream, which is the order the reset
            // path really performs (R10 D2/D5-b).
            self.note_phase_reset(stream_id, reason, cause);
            // A queued terminal Reset becomes an unacknowledged typed terminal;
            // only the peer's settled cut may retire it.
            self.liability_on_reset_sent(stream_id);
        }
        // Local teardown is not conditional on carrier admission: otherwise a full
        // or closed control lane leaves the reader waiting and its flow-window
        // reservation pinned forever. Publish the same terminal event the receive
        // path would publish so local stream drivers can stop as well.
        //
        // The notice's slot is reserved BEFORE the stream state changes, so the
        // admission decision cannot be made after a state modification. If the
        // bounded signal reserve is already full (a consumer that has stopped
        // draining), the teardown still happens and the refusal is logged — the
        // local reader learns from the queue/stream state instead of hanging.
        let notice = self.inner.events.fifo().reserve_signal();
        // R18O repair: a `Reset` the control lane accepted is the peer-visible terminal
        // that licenses a carrier to discard its sealed uplink bytes for this stream; a
        // refused one leaves the peer with no terminal signal, so the teardown stays
        // `Unproven` and a carrier keeps those bytes.
        let retirement = if sent.is_ok() {
            StreamRetirement::ResetQueued
        } else {
            StreamRetirement::Unproven
        };
        self.close_stream_with(stream_id, retirement);
        match notice {
            Some(slot) => slot.queue(SessionEvent::Reset(fields)),
            None => tracing::warn!(
                stream_id,
                "session event fifo signal reserve is full; local reset notice not queued"
            ),
        }
        sent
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
    pub fn send_cancel_candidate(
        &self,
        candidate_group_id: [u8; 16],
        attempt_id: [u8; 16],
    ) -> Result<(), SessionError> {
        self.send_control(
            MessageKind::CancelCandidate,
            CancelCandidateFields {
                candidate_group_id,
                attempt_id,
            }
            .to_canonical(),
        )
    }

    /// Sends `Ping`, starting a round-trip measurement.
    pub fn send_ping(&self) -> Result<(), SessionError> {
        // Recorded before the send so the measurement includes the queueing time a
        // saturated carrier would add — that delay is part of this session's actual
        // round trip, and excluding it would understate the timeout.
        let mut sent = self.inner.ping_sent_at.lock().expect("ping mutex");
        let sent_at = Instant::now();
        self.send_control(MessageKind::Ping, crate::message::empty_metadata())?;
        // §7.5's deadline is about a control record reaching the peer, so the
        // enqueue instant is taken only once the control lane really accepted it.
        *self
            .inner
            .ping_enqueued_at
            .lock()
            .expect("ping enqueue mutex") = Some(Instant::now());
        // Publish the sample only for an admitted Ping. Keeping the lock across
        // admission also prevents a concurrent Pong from consuming a half-written
        // measurement; a refusal preserves any earlier outstanding round trip.
        *sent = Some(sent_at);
        Ok(())
    }

    /// Folds one `Ping`/`Pong` round trip into the smoothed estimate.
    fn note_pong(&self) {
        let sent = self.inner.ping_sent_at.lock().expect("ping mutex").take();
        let Some(sent) = sent else {
            // An unsolicited `Pong`: no round trip to measure.
            return;
        };
        let sample = sent.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.inner.rtt_samples.fetch_add(1, Ordering::AcqRel);
        *self.inner.pong_observed_at.lock().expect("pong mutex") = Some(Instant::now());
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

    // -----------------------------------------------------------------------
    // Liability contract: typed send/receive wiring of one session direction.
    //
    // The engine owns the *typed* proof state only: the challenger proof clock
    // of this direction, the receiver of the peer attestor's frozen-cut
    // snapshots, the per-stream delivery-debt book and the dual-capability gate.
    // The responsibility pool, the shared snapshot staging window and the
    // control-byte budget stay with the driver that owns the real streams,
    // queues and carrier references, because only that owner can release a
    // staged instance at the true last reference.
    // -----------------------------------------------------------------------

    /// The liability epoch derived from this session's shared `session_epoch`.
    pub fn liability_epoch(&self) -> u64 {
        self.inner.liability.lock().expect("liability mutex").epoch
    }

    /// Installs the accepted `AuthOk`/`HelloOk` capability lists as the gate.
    ///
    /// Activity needs **both** lists to carry **both** mandatory capabilities;
    /// a half-gated peer is refused rather than silently downgraded to the
    /// legacy path. Returns whether liability is now active.
    pub fn liability_activate(
        &self,
        authok_capabilities: Vec<String>,
        hello_capabilities: Vec<String>,
    ) -> bool {
        let gate = LiabilityGate::new(authok_capabilities, hello_capabilities);
        let active = gate.liability_active();
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        rt.receiver.activate(active);
        rt.gate = Some(gate);
        active
    }

    /// Whether the dual-capability gate activated liability on this session.
    pub fn liability_active(&self) -> bool {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .receiver
            .liability_active()
    }

    /// R2: records one observable business event on this endpoint.
    ///
    /// Both endpoint drivers call this from their single event-dispatch entry
    /// after classifying with [`SessionEvent::is_business_activity`]. Control
    /// traffic is intentionally not passed here.
    pub fn liability_note_business_activity(&self) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let now = rt.now_ms();
        rt.phase.note_business(now);
    }

    /// R2: the phase this endpoint's liability clock is currently in.
    ///
    /// `Active` keeps the original 2 s / 12 s proof deadlines. `Idle` is only
    /// reached after a full `IDLE_ENTER_MS` of no business activity with no
    /// outstanding round, no pending control message **and no live typed
    /// business state** (responsibility pool / active delivery debt). The state
    /// predicate is refreshed here rather than only on the tick so every phase
    /// reader — Node driver, Hub supervisor and the wasm browser exit — sees the
    /// same answer even if it does not call `liability_tick()` first.
    pub fn liability_phase(&self) -> LiabilityPhase {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let now = rt.now_ms();
        let state_active = rt.business_state_active();
        rt.phase.set_business_state_active(state_active);
        rt.phase.phase_at(now)
    }

    /// R2: read-only diagnostic for the typed business-state predicate that
    /// pins the liability clock to `Active`.
    pub fn liability_business_state_active(&self) -> bool {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .business_state_active()
    }

    /// R2 C0 counterexample only: pin one endpoint to a fixed phase so a test
    /// can build the *broken* deployment where the two ends disagree. Production
    /// code must never call this — see `LiabilityPhaseTracker::force`.
    #[doc(hidden)]
    pub fn liability_force_phase(&self, phase: Option<LiabilityPhase>) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        rt.phase.force(phase);
    }

    /// Read-only view of the C0 override, for diagnostics.
    #[doc(hidden)]
    pub fn liability_forced_phase(&self) -> Option<LiabilityPhase> {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .phase
            .forced()
    }

    /// Whether business `Ready` may proceed under the strict liability gate.
    pub fn liability_ready_allowed(&self) -> bool {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .gate
            .as_ref()
            .map(LiabilityGate::business_ready_allowed)
            .unwrap_or(false)
    }

    /// Completes the gate with the accepted `HelloOk` list.
    ///
    /// The `AuthOk` list was installed earlier; `Ready` is allowed only when both
    /// accepted lists carry both mandatory capabilities. Returns whether liability
    /// is active afterwards.
    pub fn liability_confirm_hello(&self, hello_capabilities: Vec<String>) -> bool {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let authok = rt
            .gate
            .as_ref()
            .map(|gate| gate.authok_capabilities.clone())
            .unwrap_or_default();
        let gate = LiabilityGate::new(authok, hello_capabilities);
        let active = gate.liability_active();
        rt.receiver.activate(active);
        rt.gate = Some(gate);
        active
    }

    /// Whether the strict gate was installed on this session at all.
    pub fn liability_gate_installed(&self) -> bool {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .gate
            .is_some()
    }

    /// Whether new `Open` admission is blocked by the proof state (2 s due or
    /// 12 s expiry). Accepted responsibilities and data are never wiped by this.
    pub fn liability_blocks_new_open(&self) -> bool {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let now = rt.now_ms();
        let _ = rt.proof.advance(now);
        rt.proof.blocks_new_open()
    }

    /// This session's monotone liability clock, in milliseconds since creation.
    pub fn liability_now_ms(&self) -> u64 {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .now_ms()
    }

    /// Strict Ready gate: an explicit refusal when the two accepted lists do not
    /// both carry both capabilities. Never a silent legacy fallback.
    pub fn liability_require_ready(&self) -> Result<(), LiabilityError> {
        match self
            .inner
            .liability
            .lock()
            .expect("liability mutex")
            .gate
            .as_ref()
        {
            Some(gate) => gate.require_liability(),
            None => Err(LiabilityError::Unavailable("gate_not_installed")),
        }
    }

    fn note_liability_malformed(&self) {
        if let Ok(mut rt) = self.inner.liability.lock() {
            rt.malformed_total = rt.malformed_total.saturating_add(1);
        }
    }

    /// Count of authenticated-but-malformed liability records refused whole.
    pub fn liability_malformed_total(&self) -> u64 {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .malformed_total
    }

    /// Sends the typed proof request (`Ping` with the strict shape).
    pub fn liability_send_ping(&self, fields: &PingFields) -> Result<(), SessionError> {
        self.send_control_typed(MessageKind::Ping, fields.to_canonical(), Vec::new(), None)
    }

    /// Sends one typed liability record on `Pong` (PAGE/COMMIT/UNAVAILABLE).
    ///
    /// `PongFields::Legacy` is the empty keepalive and is routed to
    /// [`Self::send_pong`] so the legacy byte shape never changes.
    pub fn liability_send_pong(&self, fields: &PongFields) -> Result<(), SessionError> {
        if matches!(fields, PongFields::Legacy) {
            return self.send_pong();
        }
        self.send_control_typed(MessageKind::Pong, fields.to_canonical(), Vec::new(), None)
    }

    /// Issues a fresh proof round, sends its `Ping`, and returns the typed fields
    /// the peer must echo in its COMMIT/UNAVAILABLE.
    ///
    /// The 2 s due and 12 s expiry are absolute and start at this call; no Data,
    /// other stream, partial proof, retransmit or attachment change may extend
    /// them. The cut/seen fields are this receiver's last applied and settled
    /// cuts, so the same record also acknowledges the peer's snapshot.
    pub fn liability_issue_round(
        &self,
        now_ms: u64,
        kind: IssueKind,
    ) -> Result<PingFields, LiabilityError> {
        let fields = {
            let mut rt = self.inner.liability.lock().expect("liability mutex");
            if !rt.receiver.liability_active() {
                return Err(LiabilityError::Unavailable("liability_inactive"));
            }
            let challenge = Challenge::fresh();
            let round = rt.proof.issue_round(now_ms, challenge, kind)?;
            rt.receiver.ack_fields(challenge, round)
        };
        if let Err(error) = self.liability_send_ping(&fields) {
            // The challenge never reached the wire. Its 2 s/12 s clock must not run:
            // a record this endpoint could not queue says nothing about the peer, so
            // arming the deadline would let local control-lane backpressure expire a
            // healthy session. Withdraw the round and let the next tick retry.
            {
                let mut rt = self.inner.liability.lock().expect("liability mutex");
                rt.proof.abort_unsent_round();
            }
            tracing::debug!(
                %error,
                "withdrew an unsent proof round; the challenge never reached the control lane"
            );
            return Err(LiabilityError::Unavailable("control_send_refused"));
        }
        tracing::debug!(
            round = fields.round,
            cut = fields.cut,
            seen = fields.seen,
            "issued a proof round"
        );
        Ok(fields)
    }

    /// Re-sends the outstanding round's authenticated challenge, unchanged.
    ///
    /// The attestor side emits a frozen cut through the shared staged-instance cap
    /// a few records at a time, and a cut with more rows than that cap needs more
    /// than one pump. The only pump is the peer's challenge, and the challenger
    /// cannot issue a second round while one is in flight, so without a bounded
    /// re-send a large snapshot would stall until the 12 s expiry closed a healthy
    /// session. Re-sending the same round/challenge/cut/seen starts no new round,
    /// cannot move the 2 s/12 s deadlines, and the peer's reply is exactly the
    /// COMMIT the first request would have produced.
    pub fn liability_retry_round(&self, now_ms: u64) -> Result<(), LiabilityError> {
        let fields = {
            let mut rt = self.inner.liability.lock().expect("liability mutex");
            if rt.proof.advance(now_ms) {
                return Err(LiabilityError::Unavailable("proof_expired"));
            }
            let (round, challenge, _, _) = rt
                .proof
                .current_meta()
                .ok_or(LiabilityError::Unavailable("no_round"))?;
            if rt
                .last_retry_at
                .is_some_and(|last| now_ms < last.saturating_add(crate::liability::PROMPT_MIN_MS))
            {
                return Err(LiabilityError::Unavailable("retry_gate"));
            }
            rt.last_retry_at = Some(now_ms);
            rt.receiver.ack_fields(challenge, round)
        };
        self.liability_send_ping(&fields)
            .map_err(|_| LiabilityError::Unavailable("control_send_refused"))?;
        tracing::debug!(
            round = fields.round,
            cut = fields.cut,
            seen = fields.seen,
            "re-sent the outstanding proof round"
        );
        Ok(())
    }

    /// The `PingFields` that acknowledge the current round, if one is in flight.
    pub fn liability_ack_fields(&self) -> Option<PingFields> {
        let rt = self.inner.liability.lock().expect("liability mutex");
        let (round, challenge, _, _) = rt.proof.current_meta()?;
        Some(rt.receiver.ack_fields(challenge, round))
    }

    /// The proof round currently in flight.
    pub fn liability_current_round(&self) -> Option<u64> {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .proof
            .current_round()
    }

    /// Read-only numeric sample of the attestor sender's own bounded state.
    ///
    /// This is the observable "no third cut was allocated, no UNAVAILABLE or
    /// empty COMMIT was fabricated" figure: it reads the sender's existing cut
    /// counter/retention, with no table created and no staged resource touched.
    pub fn liability_sender_probe(&self) -> crate::liability::SenderProbe {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .sender
            .probe()
    }

    /// The first cut a held terminal must be covered by, if this id is terminal.
    ///
    /// Read-only: it names the existing `pending_cut` the pool already keeps, so
    /// "an older cut's acknowledgement did not retire it" is a number comparison
    /// instead of an inference. Returns `None` for live/absent ids.
    pub fn liability_terminal_pending_cut(&self, stream_id: u64) -> Option<u64> {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .pool
            .get(stream_id)
            .and_then(|entry| entry.term)
            .map(|term| term.pending_cut)
    }

    /// Advances every liability clock to `now_ms` and reports what the driver
    /// must act on. Called from a driver tick and before any typed decision, so
    /// event/tick order cannot change the 2 s/12 s/10 s outcomes.
    pub fn liability_tick(&self, now_ms: u64) -> LiabilityTick {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let proof_expired = rt.proof.advance(now_ms);
        let degraded = rt.proof.degraded;
        let blocks_new_open = rt.proof.blocks_new_open();
        let _ = rt.receiver.advance(now_ms);
        let expired_debts = rt.debt.tick(now_ms);
        let current_round = rt.proof.current_round();
        // R2: the phase criterion is refreshed from the same typed facts the
        // clock just advanced, so a round in flight or an unstaged frozen cut
        // keeps the endpoint Active until the proof really settles.
        let pending_control = rt.attest_restart;
        let state_active = rt.business_state_active();
        rt.phase.set_outstanding_round(current_round.is_some());
        rt.phase.set_pending_control(pending_control);
        rt.phase.set_business_state_active(state_active);
        LiabilityTick {
            proof_expired,
            degraded,
            blocks_new_open,
            expired_debts,
            current_round,
        }
    }

    /// Records contiguous local delivery of one stream's bytes.
    ///
    /// This is the only progress authority for typed obligations: partial
    /// arrival, another stream's progress, an omission or a retransmit never
    /// satisfies an obligation, and only a contiguous same-stream advance may
    /// refresh a debt's stall anchor (and never at or past its deadline).
    pub fn liability_note_delivered(&self, stream_id: u64, contiguous_end: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let now = rt.now_ms();
        rt.receiver.note_delivered(stream_id, contiguous_end);
        rt.debt.on_contiguous_progress(stream_id, now);
        let delivered = rt
            .receiver
            .delivered_end
            .get(&stream_id)
            .copied()
            .unwrap_or(0);
        let satisfied = rt
            .receiver
            .applied
            .get(&stream_id)
            .or_else(|| rt.receiver.retained_absent.get(&stream_id))
            .map(|ob| data_responsibility_met(ob, delivered))
            .unwrap_or(true);
        if satisfied {
            rt.debt.clear(stream_id);
        }
    }

    /// Applies terminal takeovers the peer proved to the local streams.
    ///
    /// Returns `(stream_id, kind, frontier)` for every applied terminal the local
    /// driver has not consumed yet. A `TermFin` whose contiguous receive prefix
    /// is short remains pending in this bounded responsibility slot; re-check it
    /// after same-stream delivery progress and on the driver's liability tick.
    /// Once the prefix covers `frontier` (bytes queued for a slow application are
    /// already received), deliver Fin in stream order and then call
    /// [`Self::liability_consume_terminal`]. A Reset terminal remains an explicit
    /// peer failure and is not delayed waiting for data.
    pub fn liability_takeover_terminals(&self) -> Vec<(u64, RowKind, u64)> {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .receiver
            .takeover_terminals()
    }

    /// Records that the local driver really ended the stream for a takeover.
    pub fn liability_consume_terminal(&self, stream_id: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        rt.receiver.mark_terminal_consumed(stream_id);
        rt.debt.clear(stream_id);
    }

    /// The contiguous receive prefix this endpoint really took in for one stream.
    ///
    /// It is the only "did the bytes arrive" authority a takeover may consult:
    /// bytes queued for a slow local application are already received, so they
    /// are not missing.
    pub fn liability_delivered(&self, stream_id: u64) -> u64 {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .receiver
            .delivered_end
            .get(&stream_id)
            .copied()
            .unwrap_or(0)
    }

    /// Read-only numeric snapshot of the actual applied receiver obligation and
    /// its existing per-stream debt clock. The inner optional tuple is
    /// (first_debt_at_ms, last_contiguous_at_ms, deadline_ms, expired, cleared).
    pub fn liability_debt_snapshot(&self, stream_id: u64) -> Option<LiabilityDebtSnapshot> {
        let rt = self.inner.liability.lock().expect("liability mutex");
        let obligation = rt
            .receiver
            .applied
            .get(&stream_id)
            .or_else(|| rt.receiver.retained_absent.get(&stream_id))?;
        let row_cut = rt
            .receiver
            .applied_at_cut
            .get(&stream_id)
            .or_else(|| rt.receiver.retained_at_cut.get(&stream_id))
            .copied()?;
        let delivered = rt
            .receiver
            .delivered_end
            .get(&stream_id)
            .copied()
            .unwrap_or(0);
        let clock = rt.debt.clock(stream_id).map(|clock| {
            (
                clock.first_debt_at,
                clock.last_contiguous_at,
                clock.deadline(),
                clock.expired,
                clock.cleared,
            )
        });
        Some((
            rt.receiver.applied_cut,
            row_cut,
            obligation.frontier,
            delivered,
            clock,
        ))
    }

    /// The receiver's latest complete applied cut, independent of whether any
    /// per-stream obligation remains active. Read-only evidence for baseline/new-cut comparisons.
    pub fn liability_applied_cut(&self) -> u64 {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .receiver
            .applied_cut
    }

    /// Clears one stream's debt because its typed obligation is satisfied (the
    /// terminal was applied, or the local stream ended).
    pub fn liability_clear_debt(&self, stream_id: u64) {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .debt
            .clear(stream_id);
    }

    /// Explicitly fails every active debt (proof expiry / epoch change) and
    /// returns the ids so the driver can reset exactly those streams.
    pub fn liability_fail_scope(&self) -> Vec<u64> {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        rt.proof.fail_scope();
        rt.receiver.activate(false);
        rt.debt.fail_all_active()
    }

    /// Read-only liability counters for evidence.
    /// Reads actual liability staging and core staged occupancy without granting
    /// any capability or creating a shadow counter.
    pub fn liability_ownership_snapshot(&self) -> LiabilityOwnershipSnapshot {
        let (
            staged_snapshot_instances,
            staged_ordinary_control_instances,
            staged_total_instances,
            queued_control_bytes,
        ) = {
            let resources = self
                .inner
                .liability_resources
                .lock()
                .expect("liability resources mutex");
            (
                resources.staging.snapshot_used(),
                resources.staging.ordinary_used(),
                resources.staging.occupied(),
                resources.budget.queued(),
            )
        };
        let core = &self.inner.submission;
        LiabilityOwnershipSnapshot {
            staged_snapshot_instances,
            staged_ordinary_control_instances,
            staged_total_instances,
            queued_control_bytes,
            core_live_business_identities: core.live_business_instances(),
            core_live_control_identities: core.live_control_instances(),
            core_business_capacity: core.staged_business_capacity(),
            core_control_capacity: core.staged_control_capacity(),
        }
    }

    pub fn liability_counters(&self) -> LiabilityCounters {
        let rt = self.inner.liability.lock().expect("liability mutex");
        LiabilityCounters {
            malformed_total: rt.malformed_total,
            completed_rounds: rt.proof.completed_rounds,
            expired_rounds: rt.proof.expired_rounds,
            late_rounds: rt.proof.late_rounds,
            stale_proofs: rt.proof.stale_proofs,
            applied_total: rt.receiver.applied_total,
            matched_incomplete: rt.receiver.matched_incomplete,
            unavailable_total: rt.receiver.unavailable_total,
            active_debts: rt.debt.len(),
        }
    }

    // -----------------------------------------------------------------------
    // Responsibility pool: updated at the engine's real commit edges only.
    // -----------------------------------------------------------------------

    fn local_parity_ok(&self, stream_id: u64) -> bool {
        stream_id % 2 == self.inner.config.side.first_stream_id() % 2
    }

    fn liability_on_local_open(&self, stream_id: u64) -> Result<(), SessionError> {
        let parity = self.local_parity_ok(stream_id);
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        match rt.pool.local_open(stream_id, parity) {
            Ok(()) => {
                rt.pool.check();
                Ok(())
            }
            Err(OpenErr::Capacity | OpenErr::ProofUnavailable) => {
                Err(SessionError::LiabilityPoolFull)
            }
            Err(_) => Err(SessionError::LiabilityPoolFull),
        }
    }

    fn liability_on_local_open_cancelled(&self, stream_id: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let _ = rt.pool.cancel_local_pending(stream_id);
    }

    fn liability_on_peer_open(&self, stream_id: u64) -> Result<(), OpenErr> {
        let parity = !self.local_parity_ok(stream_id);
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        rt.pool.recv_open(stream_id, parity)?;
        rt.pool.check();
        Ok(())
    }

    /// The peer's `OpenResult{Ok}` really reached this side: the locally initiated
    /// stream becomes active, so its committed prefix can be claimed from now on.
    /// Without this the row would stay `Opening` (and its clause unclaimable) while
    /// the stream was already transferring, which is exactly how a lost prefix could
    /// stay invisible to the peer's debt clock.
    fn liability_on_open_result_received(&self, stream_id: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let _ = rt.pool.activate(stream_id);
        rt.pool.check();
    }

    fn liability_on_open_result(&self, stream_id: u64, ok: bool) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        if ok {
            let _ = rt.pool.activate(stream_id);
        } else {
            let _ = rt.pool.fail_entry(stream_id);
        }
    }

    /// Books the bytes a `send_data` call really committed (seal + retain +
    /// reserve + enqueue all succeeded). A refused or partial send never reaches
    /// this edge, so the row's offset is the committed prefix, not a request.
    fn liability_on_sent(&self, stream_id: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let _ = rt.pool.commit_live_sent(stream_id, bytes);
        rt.pool.check();
    }

    fn liability_on_fin(&self, stream_id: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let _ = rt.pool.latch_fin(stream_id);
        rt.pool.check();
    }

    /// Transfers a fully completed two-sided FIN into the bounded terminal hold.
    /// The cut is the next one not yet frozen, so an already-active snapshot cannot
    /// acknowledge this newly created terminal by accident.
    fn liability_on_normal_fin_close(&self, stream_id: u64, end: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let matches_committed_fin = rt.pool.get(stream_id).is_some_and(|entry| {
            entry.state == crate::liability::ResState::Closing
                && entry.term.is_none()
                && entry.live.is_some_and(|live| live.fin && live.sent == end)
        });
        if matches_committed_fin {
            let now = rt.now_ms();
            let pending_cut = rt.sender.next_cut();
            let _ = rt
                .pool
                .move_to_terminal(stream_id, RowKind::TermFin, end, now, pending_cut);
            rt.pool.check();
        }
    }

    /// A terminal `Reset` was really queued: the id moves to an unacknowledged
    /// terminal that only the peer's settled cut may retire.
    fn liability_on_reset_sent(&self, stream_id: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let now = rt.now_ms();
        let end = rt
            .pool
            .get(stream_id)
            .and_then(|entry| entry.live)
            .map(|live| live.sent)
            .unwrap_or(0);
        let pending_cut = rt.sender.next_cut();
        let _ = rt
            .pool
            .move_to_terminal(stream_id, RowKind::TermReset, end, now, pending_cut);
        rt.debt.clear(stream_id);
    }

    /// The peer reset the stream: its send responsibility is explicitly failed,
    /// never silently retired as if the bytes had been acknowledged.
    fn liability_on_reset_received(&self, stream_id: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let _ = rt.pool.fail_entry(stream_id);
        rt.debt.clear(stream_id);
    }

    /// Read-only typed responsibility rows of this endpoint's pool.
    pub fn liability_pool_rows(&self) -> Vec<LiabRow> {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .pool
            .rows()
    }

    /// How many ids this endpoint's responsibility pool currently holds.
    pub fn liability_pool_len(&self) -> usize {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .pool
            .len()
    }

    /// Read-only numeric counters of this endpoint's responsibility pool.
    ///
    /// The pool is the single admission table for pending/active/terminal
    /// responsibilities. These are its own existing counters and its real
    /// occupancy, so a capacity/eviction claim can be checked against admission
    /// refusals and the high-water mark instead of inferred from stream counts.
    /// Nothing here reserves, refuses, retires or evicts anything.
    pub fn liability_pool_counters(&self) -> LiabilityPoolCounters {
        let rt = self.inner.liability.lock().expect("liability mutex");
        LiabilityPoolCounters {
            held: rt.pool.len(),
            retired: rt.pool.retired,
            open_local_rejects: rt.pool.open_local_rejects,
            open_peer_rejects: rt.pool.open_peer_rejects,
            local_pending_cancelled: rt.pool.local_pending_cancelled,
            failed_unresolved: rt.pool.failed_unresolved,
            capacity_peak: rt.pool.capacity_peak,
        }
    }

    /// The numeric sizes of this endpoint's applied-receiver tables (read-only).
    ///
    /// See [`crate::liability::ReceiverTableSizes`]: lengths and watermarks of
    /// already-owned bounded tables, with no table created, dropped or mutated.
    pub fn liability_receiver_table_sizes(&self) -> crate::liability::ReceiverTableSizes {
        self.inner
            .liability
            .lock()
            .expect("liability mutex")
            .receiver
            .table_sizes()
    }

    /// Acquires a real ordinary-control slot and charges the shared control-byte
    /// ledger. The returned release is transferred to the actual outbound owner.
    fn stage_ordinary_control(&self, bytes: usize) -> Result<LiabilityStagedRelease, SessionError> {
        let mut resources = self
            .inner
            .liability_resources
            .lock()
            .expect("liability resources mutex");
        let mut lease = resources
            .staging
            .acquire_ordinary()
            .map_err(SessionError::ControlStagingFull)?;
        if let Err(reason) = resources.budget.charge(bytes, false) {
            resources.staging.release(lease);
            return Err(SessionError::ControlStagingFull(reason));
        }
        lease.set_bytes(bytes);
        drop(resources);
        Ok(LiabilityStagedRelease {
            resources: Arc::clone(&self.inner.liability_resources),
            lease,
            bytes,
        })
    }

    /// Sends one attestor record with its staged-instance release attached to the
    /// real outbound envelope.
    fn send_control_liability(
        &self,
        fields: PongFields,
        release: LiabilityStagedRelease,
    ) -> Result<(), SessionError> {
        if matches!(fields, PongFields::Legacy) {
            return Err(SessionError::WrongLane {
                kind: MessageKind::Pong,
                expected: "typed liability",
            });
        }
        let plaintext = self.encode_record(MessageKind::Pong, fields.to_canonical(), Vec::new())?;
        // Budget first, then the irreversible allocation (E2).
        let permit = self.reserve(MessageKind::Pong, sealed_envelope_len(plaintext.len()))?;
        let prepared = self.inner.submission.prepare_control(&plaintext)?;
        debug_assert_eq!(
            prepared.bytes().len(),
            sealed_envelope_len(plaintext.len()),
            "the queue charge must predict the real envelope"
        );
        self.enqueue_with(
            MessageKind::Pong,
            Vec::new(),
            permit,
            None,
            OutboundProvenance::Control,
            Some(prepared),
            Some(release),
        )
    }

    /// Attestor side: answers one peer challenge with the frozen-cut snapshot of
    /// this endpoint's responsibility pool.
    ///
    /// One record is staged and queued per iteration; the staged instance and its
    /// charged control bytes stay held by the real outbound envelope until the
    /// carrier drops it, so at most the approved `<= 2` shared instances can be in
    /// flight. A full window returns `Ok(())` with the cursor kept for the next
    /// pump (the peer's round then simply cannot complete yet — it will retry or
    /// degrade honestly). A staging/queue refusal after the cursor advanced aborts
    /// the cut with a real UNAVAILABLE on the next pump; a UNAVAILABLE that cannot
    /// be staged is retried, never replaced by a free fallback.
    pub fn liability_service_attestor(
        &self,
        _now_ms: u64,
        ping: &PingFields,
    ) -> Result<(), &'static str> {
        // One record per lock window: the liability mutex is released before the
        // record is queued, because queueing may drop a failed envelope and a
        // `LiabilityStagedRelease::Drop` must be able to take that same mutex.
        for _ in 0..(crate::liability::MAX_SNAPSHOT_PAGES + 2) {
            enum Step {
                Send(PongFields, StagedLease, bool),
                Restart,
                Finished(&'static str),
                Refused(&'static str),
            }
            let step = {
                let mut guard = self.inner.liability.lock().expect("liability mutex");
                let rt = &mut *guard;
                let mut resources = self
                    .inner
                    .liability_resources
                    .lock()
                    .expect("liability resources mutex");
                if !rt.receiver.liability_active() {
                    return Err("liability_inactive");
                }
                let epoch = rt.epoch;
                // The peer's Ping is also the acknowledgment of what it applied:
                // only its settled cut retires this side's unacknowledged
                // terminals (no ACK deadline, no 30 s/40 s takeover).
                let _retired = try_retire_terminals(
                    &mut rt.pool,
                    &PeerAck {
                        epoch,
                        cut: ping.cut,
                        seen: ping.seen,
                    },
                );
                let staged = if rt.attest_restart {
                    let LiabilityResources { staging, budget } = &mut *resources;
                    Some(
                        rt.sender
                            .abort(staging, budget, &ping.challenge, ping.round),
                    )
                } else {
                    if rt.sender.active_cut().is_none() {
                        if resources.staging.snapshot_used() > 0 {
                            // Earlier records of a previous cut are still held by
                            // the carrier: the single frozen-cut rule forbids
                            // starting another one.
                            let held = resources.staging.snapshot_used();
                            drop(resources);
                            drop(guard);
                            tracing::debug!(
                                held,
                                "attestor waits for the carrier to release an earlier cut; no proof can be staged yet"
                            );
                            return Ok(());
                        }
                        let rows = rt.pool.rows();
                        rt.sender
                            .begin(rows, &resources.staging)
                            .map_err(|_| "snapshot_begin_refused")?;
                    }
                    let LiabilityResources { staging, budget } = &mut *resources;
                    Some(
                        rt.sender
                            .stage_next(staging, budget, &ping.challenge, ping.round),
                    )
                };
                match staged {
                    Some(Ok((fields, lease))) => {
                        let complete = matches!(fields, PongFields::Commit(_));
                        if matches!(fields, PongFields::Unavailable(_)) {
                            rt.attest_restart = false;
                        }
                        Step::Send(fields, lease, complete)
                    }
                    Some(Err(reason)) => {
                        if rt.attest_restart {
                            Step::Refused("attest_unavailable_would_block")
                        } else {
                            match reason {
                                // The shared window or the real control byte
                                // budget is full: stop and resume on the next
                                // pump. Not a drop and not a fallback.
                                "snapshot_instance_cap"
                                | "control_staged_full"
                                | "snapshot_queue_reserve"
                                | "control_queue_full"
                                | "snapshot_lease_held" => Step::Finished(reason),
                                _ => {
                                    rt.attest_restart = true;
                                    Step::Restart
                                }
                            }
                        }
                    }
                    None => Step::Restart,
                }
            };
            match step {
                Step::Send(fields, lease, complete) => {
                    let release = LiabilityStagedRelease {
                        resources: Arc::clone(&self.inner.liability_resources),
                        lease,
                        bytes: lease.bytes(),
                    };
                    if self.send_control_liability(fields, release).is_err() {
                        // Nothing may silently disappear after the cursor moved:
                        // the next pump aborts the cut with a real UNAVAILABLE.
                        if let Ok(mut guard) = self.inner.liability.lock() {
                            guard.attest_restart = true;
                        }
                        return Err("attest_record_queue_refused");
                    }
                    if complete {
                        return Ok(());
                    }
                }
                Step::Finished(reason) => {
                    tracing::debug!(
                        reason,
                        "attestor could stage no further proof record yet; the round cannot complete"
                    );
                    return Ok(());
                }
                Step::Restart => return Err("attest_restart"),
                Step::Refused(reason) => return Err(reason),
            }
        }
        Ok(())
    }

    /// Decodes and applies one inbound `Pong` metadata record against the typed
    /// liability state, queueing the observable events.
    ///
    /// The receiver candidate/snapshot identity validation happens here, in the
    /// engine, before the driver can see the record: a page for a stale cut, a
    /// wrong snapshot id or an incomplete COMMIT changes no applied obligation.
    fn dispatch_liability_pong(
        &self,
        metadata: Canonical,
        admission: &mut EventAdmission<'_>,
    ) -> Result<(), SessionError> {
        let fields = match PongFields::decode(&metadata) {
            Ok(fields) => fields,
            Err(LiabilityError::Malformed(reason)) => {
                self.note_liability_malformed();
                return Err(SessionError::LiabilitySchema(reason));
            }
            Err(LiabilityError::Unavailable(reason)) => {
                return Err(SessionError::LiabilitySchema(reason));
            }
        };
        match fields {
            PongFields::Legacy => {
                self.note_pong();
                admission.push(SessionEvent::Pong);
            }
            PongFields::Page(page) => {
                {
                    let mut rt = self.inner.liability.lock().expect("liability mutex");
                    let now = rt.now_ms();
                    let epoch = rt.epoch;
                    let _verdict = rt.receiver.on_page(now, epoch, &page);
                }
                admission.push(SessionEvent::LiabilityPong(PongFields::Page(page)));
            }
            PongFields::Unavailable(unavailable) => {
                {
                    let mut rt = self.inner.liability.lock().expect("liability mutex");
                    let now = rt.now_ms();
                    let epoch = rt.epoch;
                    let _verdict = rt.receiver.on_unavailable(now, epoch, &unavailable);
                }
                admission.push(SessionEvent::LiabilityPong(PongFields::Unavailable(
                    unavailable,
                )));
                admission.push(SessionEvent::LiabilityProofUnavailable);
            }
            PongFields::Commit(commit) => {
                // This answers a typed proof challenge, never the independent
                // legacy Ping measured by note_pong. Applying the proof must not
                // claim that a different, possibly withheld Ping reached the peer.
                let (verdict, now) = {
                    let mut rt = self.inner.liability.lock().expect("liability mutex");
                    let now = rt.now_ms();
                    let epoch = rt.epoch;
                    let verdict = rt.receiver.on_commit(now, epoch, &commit);
                    if matches!(verdict, CommitVerdict::Applied { .. }) {
                        // The receiver already applied atomically; the proof
                        // clock consumes the matching round and rejects a
                        // stale challenge/round without reopening the snapshot.
                        let _ = rt.proof.apply_complete(
                            now,
                            epoch,
                            &commit.challenge,
                            commit.round,
                            commit.cut,
                        );
                    }
                    (verdict, now)
                };
                admission.push(SessionEvent::LiabilityPong(PongFields::Commit(commit)));
                match verdict {
                    CommitVerdict::Applied { round, cut } => {
                        self.reconcile_liability_debts(now, cut);
                        admission.push(SessionEvent::LiabilityProofApplied { round, cut });
                    }
                    CommitVerdict::MatchedIncomplete { missing } => {
                        admission.push(SessionEvent::LiabilityProofIncomplete { missing });
                    }
                    CommitVerdict::Rejected(_) => {}
                }
            }
        }
        Ok(())
    }

    /// Arms/clears per-stream debt from the obligations of the applied cut.
    ///
    /// Only a complete proof that claims responsibility the local side has not
    /// delivered can arm a debt; a claimed prefix at or below contiguous local
    /// delivery clears it. An omission from a later complete cut is retained by
    /// the receiver and never clears the earlier debt.
    fn reconcile_liability_debts(&self, now: u64, cut: u64) {
        let mut rt = self.inner.liability.lock().expect("liability mutex");
        let delivered = rt.receiver.delivered_end.clone();
        let armed: Vec<(u64, u64, bool)> = rt
            .receiver
            .applied
            .iter()
            .map(|(stream_id, ob)| {
                let end = delivered.get(stream_id).copied().unwrap_or(0);
                (*stream_id, end, data_responsibility_met(ob, end))
            })
            .chain(rt.receiver.retained_absent.iter().map(|(stream_id, ob)| {
                let end = delivered.get(stream_id).copied().unwrap_or(0);
                (*stream_id, end, data_responsibility_met(ob, end))
            }))
            .collect();
        for (stream_id, _end, satisfied) in armed {
            if satisfied {
                rt.debt.clear(stream_id);
            } else {
                rt.debt.observe_debt(stream_id, now, cut);
            }
        }
        // A taken-over terminal is held until the local driver consumes it; a
        // later complete cut does not forget it and there is no time-based
        // takeover deadline.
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
    pub fn send_datagram(&self, metadata: Canonical, payload: Vec<u8>) -> Result<(), SessionError> {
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
    /// The coalescing state is released only once the record is really queued. A
    /// refusal (a full data/control lane or a full ordinary-control staging window)
    /// is a *deferral*: the bytes stay recorded as outstanding, so the next
    /// [`Self::flush_progress`] tick sends one cumulative record instead. Dropping the
    /// record instead would not merely delay a grant — it would delete the only thing
    /// that raises the peer's send limit (§7.5), and a reader that has already
    /// consumed everything it received and is now waiting for the bytes that grant
    /// would have released could never be woken again. For the same reason a
    /// transient refusal is not reported as an error: `Ok(None)` says "coalesced, not
    /// sent yet", which is the truth, and it keeps a caller that treats `Err` as
    /// "tear the leg down" (the relay bridge and the Hub exit both do) from resetting
    /// a healthy stream over a temporarily full control lane. Only a terminal
    /// condition stays `Err`.
    ///
    /// Returns the fields when a record was actually sent, so a caller can tell
    /// "coalesced" from "sent" without watching the queue.
    pub fn consume(
        &self,
        stream_id: u64,
        bytes: u64,
    ) -> Result<Option<ProgressFields>, SessionError> {
        let (fields, grant, send_now) = {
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
                .get_or_insert_with(Instant::now);
            let send_now = entry.progress_unsent_bytes >= PROGRESS_COALESCE_BYTES as u64
                || since.elapsed() >= Duration::from_millis(PROGRESS_COALESCE_MS);
            let fields = ProgressFields {
                stream_id,
                received_offset: entry.credit.received(),
                consumed_offset: entry.credit.consumed(),
                limit_offset: entry.credit.limit(),
            };
            (fields, grant, send_now)
        };
        if !send_now {
            return Ok(None);
        }
        match self.send_control(MessageKind::Progress, fields.to_canonical()) {
            Ok(()) => {
                self.release_sent_progress(stream_id, grant);
                Ok(Some(fields))
            }
            // A transient refusal defers the cumulative grant to the tick; it is not
            // an error and it loses nothing.
            Err(error @ (SessionError::QueueFull { .. } | SessionError::ControlStagingFull(_))) => {
                tracing::debug!(
                    stream_id,
                    %error,
                    "a coalesced Progress was refused; its credit stays deferred for the tick"
                );
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Releases the coalescing state one queued `Progress` record has carried.
    ///
    /// `grant` is exactly the credit that record included, so consumption that landed
    /// while it was being queued is not dropped: the remainder stays outstanding and
    /// the next tick carries it.
    fn release_sent_progress(&self, stream_id: u64, grant: u64) {
        let mut streams = self.inner.streams.lock().expect("streams mutex");
        let Some(entry) = streams.get_mut(&stream_id) else {
            return;
        };
        entry.progress_unsent_bytes = entry.progress_unsent_bytes.saturating_sub(grant);
        if entry.progress_unsent_bytes == 0 {
            entry.progress_pending_since = None;
        } else {
            // Re-arm: that remainder arrived after the record was sampled.
            entry.progress_pending_since = Some(Instant::now());
        }
    }

    /// Sends every coalesced `Progress` whose window has closed (§7.5).
    ///
    /// The drivers call this on their periodic tick. It is also what §7.5 asks for
    /// during recovery — a cumulative refresh every 500 ms — because a stream that is
    /// being re-sent has a reader that is waiting rather than consuming, so the
    /// consumption-driven path above would never fire.
    ///
    /// A refusal is not an error: control's reserve can be spent, and the next tick
    /// tries again. That only holds if the state survives the refusal, so it is
    /// cleared per stream *after* its record is queued — never up front. Clearing it
    /// early is a lost credit grant, not a deferred one: `consume` has already
    /// returned and will not fire again for a reader that consumed everything it has.
    ///
    /// Returns how many records went out.
    pub fn flush_progress(&self) -> usize {
        let due: Vec<(u64, ProgressFields, u64)> = {
            let mut streams = self.inner.streams.lock().expect("streams mutex");
            streams
                .iter_mut()
                .filter_map(|(stream_id, entry)| {
                    let since = entry.progress_pending_since?;
                    if since.elapsed() < Duration::from_millis(PROGRESS_COALESCE_MS) {
                        return None;
                    }
                    Some((
                        *stream_id,
                        ProgressFields {
                            stream_id: *stream_id,
                            received_offset: entry.credit.received(),
                            consumed_offset: entry.credit.consumed(),
                            limit_offset: entry.credit.limit(),
                        },
                        entry.progress_unsent_bytes,
                    ))
                })
                .collect()
        };
        let mut sent = 0;
        for (stream_id, fields, grant) in due {
            match self.send_control(MessageKind::Progress, fields.to_canonical()) {
                Ok(()) => {
                    sent += 1;
                    self.release_sent_progress(stream_id, grant);
                }
                Err(error) => {
                    // The remaining streams keep their state armed, so a later tick
                    // still carries their cumulative grants.
                    tracing::debug!(
                        stream_id,
                        %error,
                        sent,
                        "a coalesced Progress was refused on the tick; the grant stays deferred"
                    );
                    break;
                }
            }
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

    /// The ids of the live streams, ascending (R08 F1, read-only).
    ///
    /// The engine is the single owner of the live stream set, so this is the honest
    /// way for an observer to enumerate per-stream figures without a second registry
    /// that could disagree with it. It allocates a `Vec` bounded by the configured
    /// concurrent-stream cap and grants nothing.
    pub fn stream_ids(&self) -> Vec<u64> {
        let streams = self.inner.streams.lock().expect("streams mutex");
        let mut ids: Vec<u64> = streams.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// One live stream's numeric send/receive figures (R08 F1, read-only).
    ///
    /// `None` once the stream is gone, which is the fact a release claim needs:
    /// a snapshot of numbers exists only while the engine still owns the entry.
    pub fn stream_numbers(&self, stream_id: u64) -> Option<StreamNumbers> {
        let streams = self.inner.streams.lock().expect("streams mutex");
        streams.get(&stream_id).map(|entry| StreamNumbers {
            stream_id,
            send_offset: entry.send_offset,
            send_limit: entry.send_limit,
            peer_received: entry.peer_received,
            received_offset: entry.credit.received(),
            consumed_offset: entry.credit.consumed(),
            limit_offset: entry.credit.limit(),
            retransmit_bytes: entry.retransmit.bytes as u64,
            reorder_bytes: entry.recv.buffered() as u64,
        })
    }

    /// Forgets a stream's state.
    ///
    /// This is the plain local teardown: the stream is forgotten and the peer is told
    /// nothing terminal (R18O repair). A carrier that still owns sealed uplink bytes for
    /// the stream reads [`Self::stream_retirement_evidence`] rather than treating this as
    /// "the receiver is gone".
    pub fn close_stream(&self, stream_id: u64) {
        self.close_stream_with(stream_id, StreamRetirement::Unproven);
    }

    /// [`Self::close_stream`] with the peer-visible terminal that caused it (R18O repair).
    ///
    /// `retirement` is recorded **after** the stream state is gone, so an observer that
    /// wakes on the retirement edge and then reads the evidence cannot see a proof that
    /// the stream still exists. Only the first record for a stream id is kept: a later
    /// teardown of the same (already forgotten) id cannot weaken a proof the engine
    /// already published.
    fn close_stream_with(&self, stream_id: u64, retirement: StreamRetirement) {
        // Serialize with both Fin producers: a close cannot observe a half-latched
        // send-side FIN between Core state and the pool's committed FIN edge.
        let _attempt = self.inner.fin_attempt.lock().expect("fin attempt mutex");
        let normal_fin = {
            let streams = self.inner.streams.lock().expect("streams mutex");
            streams.get(&stream_id).and_then(|entry| {
                let fully_received = entry.fin_received.is_some_and(|final_offset| {
                    entry.credit.consumed() >= final_offset
                        && entry.credit.received() >= final_offset
                });
                (entry.fin_sent && fully_received).then_some(entry.send_offset)
            })
        };
        if let Some(final_offset) = normal_fin {
            self.liability_on_normal_fin_close(stream_id, final_offset);
        }
        self.inner
            .streams
            .lock()
            .expect("streams mutex")
            .remove(&stream_id);
        let retired = self.inner.close_stream_calls.fetch_add(1, Ordering::AcqRel) + 1;
        // Publish the retirement edge only after the state is really gone (R18O): an
        // observer that still owns this stream's business bytes wakes here, re-reads
        // the live set and decides for itself. The published value is the release-edge
        // count, not a claim about any business byte.
        self.inner.stream_retirement.send_replace(retired);
        // R18O repair: the *how* behind that edge, bounded and read-only. Recorded after
        // the state is gone and the edge is published, so a reader woken by the edge sees
        // exactly the stream set and the evidence that belong together.
        self.note_stream_retirement(stream_id, retirement);
        // The release edge itself, in the session's own sequence (R10 D5-b/D2).
        self.note_phase(stream_id, StreamPhase::Retired);
    }

    /// Records how one stream ended, keeping the first (strongest) record per id
    /// (R18O repair).
    ///
    /// Bounded: the oldest record is evicted when the fixed table is full. Eviction only
    /// removes a release proof, so a carrier keeps its sealed bytes; it can never make a
    /// release possible.
    fn note_stream_retirement(&self, stream_id: u64, retirement: StreamRetirement) {
        let mut evidence = self
            .inner
            .retirement_evidence
            .lock()
            .expect("retirement evidence mutex");
        if evidence.iter().any(|(id, _)| *id == stream_id) {
            return;
        }
        if evidence.len() >= STREAM_RETIREMENT_EVIDENCE_SLOTS {
            evidence.pop_front();
        }
        evidence.push_back((stream_id, retirement));
    }

    /// How one forgotten stream ended, if the engine still remembers (R18O repair,
    /// read-only).
    ///
    /// `None` means there is no record: the stream was never retired in this session, or
    /// its record has been evicted by the fixed bound. Both answer "not provably gone",
    /// so a caller that owns sealed uplink bytes for it keeps them.
    pub fn stream_retirement_evidence(&self, stream_id: u64) -> Option<StreamRetirement> {
        let evidence = self
            .inner
            .retirement_evidence
            .lock()
            .expect("retirement evidence mutex");
        evidence
            .iter()
            .find(|(id, _)| *id == stream_id)
            .map(|(_, retirement)| *retirement)
    }

    /// Records that a stream's owning half was dropped while the stream was still
    /// unfinished, so the owner-side cancellation of section 7.2 was published for it
    /// (R08 R-4/R-5).
    ///
    /// Diagnostic only, and deliberately separate from [`Self::close_stream`]: the
    /// cancellation itself is performed by the caller through [`Self::send_reset`],
    /// which is best-effort on a dead carrier, whereas this count names the owner-side
    /// decision. It grants and refunds nothing.
    pub fn note_owner_cancel(&self) {
        self.inner.owner_cancels.fetch_add(1, Ordering::AcqRel);
    }

    /// The session's read-only stream lifecycle counters (R08 F1 release exit).
    ///
    /// `close_stream_calls` is the release edge count, `resets_sent`/`fins_sent`
    /// are the two terminal events of section 7.2 and `owner_cancels` counts the
    /// owner-side cancellations. Read-only: nothing in the engine consults them, and
    /// they grant no budget, credit or admission.
    pub fn stream_lifecycle_counts(&self) -> StreamLifecycleCounts {
        StreamLifecycleCounts {
            close_stream_calls: self.inner.close_stream_calls.load(Ordering::Acquire),
            resets_sent: self.inner.resets_sent.load(Ordering::Acquire),
            fins_sent: self.inner.fins_sent.load(Ordering::Acquire),
            owner_cancels: self.inner.owner_cancels.load(Ordering::Acquire),
            open_results_ok: self.inner.open_results_ok.load(Ordering::Acquire),
            ready_events: self.inner.ready_events.load(Ordering::Acquire),
        }
    }

    /// Records one phase edge in the session's bounded, numeric-only ring
    /// (R10 D5-b).
    ///
    /// Every call site is an edge the engine already performs; the record is
    /// published after the edge's own state change and is consulted by no engine
    /// decision, no admission path, no budget and no recovery transaction. The lock
    /// is a short `std::sync::Mutex` held across a fixed 32-slot write only — no
    /// `await`, no callback, no strong session reference.
    fn note_phase(&self, stream_id: u64, phase: StreamPhase) {
        if let Ok(mut ring) = self.inner.phase_trace.lock() {
            ring.record(stream_id, phase, None, "");
        }
    }

    /// Records a `ResetSent` edge together with the reason it already carries and
    /// the caller tag supplied by the reset path (R06 post-retirement Reset
    /// attribution).
    ///
    /// This is the same fixed 32-slot ring write as every other phase edge: no
    /// new state, no growth and no engine decision reads it. It only makes the
    /// bounded trace self-describing instead of forcing a reader of a repeated
    /// admission to guess which caller produced it.
    fn note_phase_reset(&self, stream_id: u64, reason: ResetReason, cause: &'static str) {
        if let Ok(mut ring) = self.inner.phase_trace.lock() {
            ring.record(stream_id, StreamPhase::ResetSent, Some(reason), cause);
        }
    }

    /// The session's bounded read-only phase trace (R10 D5-b).
    ///
    /// `entries` holds at most [`PHASE_TRACE_SLOTS`] of the most recent phase events
    /// in the session's own monotone sequence and `overflow` counts the records the
    /// ring dropped. The snapshot grants nothing, resumes nothing and never grows:
    /// a consumer that needs a longer sequence must read sooner or split the
    /// observation, not ask for a bigger cap.
    pub fn stream_phase_trace(&self) -> StreamPhaseTrace {
        match self.inner.phase_trace.lock() {
            Ok(ring) => ring.snapshot(),
            Err(_) => StreamPhaseTrace::default(),
        }
    }

    /// The most recent retained phase event for one stream, if the ring still holds
    /// it (R10 D5-c).
    ///
    /// This is the per-stream association the `Ready` total cannot give: the
    /// returned event's `stream_id` is the engine's own id, so a caller can say
    /// *which* leg reached `Ready` instead of reading a session-wide total as if it
    /// belonged to one leg. `None` means the stream never appeared in the retained
    /// window (or was closed long enough ago to be evicted), never "not ready".
    pub fn stream_phase(&self, stream_id: u64) -> Option<StreamPhaseEvent> {
        match self.inner.phase_trace.lock() {
            Ok(ring) => ring.last_for(stream_id),
            Err(_) => None,
        }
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
    ///
    /// R17 N2: the *business staging cache* is a second bounded resource with a
    /// second release event. A carrier hand-off returns the queue permit when it
    /// takes the envelope (`PreparedOutbound::into_instance`) but frees the staged
    /// identity only when the instance is dropped, which for a started attempt is
    /// after the physical write. Registering on both sources keeps the existing
    /// waiters correct: a caller refused with `SubmissionError::StagingFull` is
    /// woken whichever release eventually happens, and re-reads the count either
    /// way (a stale wake is harmless). Both registrations are notification only.
    pub fn register_queue_waker(&self, cx: &mut std::task::Context<'_>) {
        self.inner.capacity.register(cx);
        self.inner.submission.register_staging_waker(cx);
    }

    /// Streams whose receive gap has outlived `timeout`.
    ///
    /// §7.3 gives recovery a deadline: "乱序缺口超过 10 秒或缓冲上限无法恢复则
    /// Reset". Without this the receiver simply waits, and because the design
    /// never retransmits on demand, a record lost by a carrier leaves the
    /// application hanging instead of failing.
    pub fn stalled_streams(&self, now: Instant, timeout: std::time::Duration) -> Vec<u64> {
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

    /// Dispatches one decoded record, queueing its events through the record's
    /// already-reserved event admission.
    fn dispatch(
        &self,
        record: Record,
        admission: &mut EventAdmission<'_>,
    ) -> Result<(), SessionError> {
        use MessageKind::*;
        match record.kind {
            Ping => {
                // A non-empty metadata object is the typed proof request; the
                // empty legacy keepalive stays the unit `Ping` event and is
                // never evidence. An authenticated shape outside the strict
                // schema is refused whole: no proof/debt/responsibility moves.
                match PingFields::decode(&record.metadata) {
                    Ok(None) => {
                        admission.push(SessionEvent::Ping);
                    }
                    Ok(Some(fields)) => {
                        admission.push(SessionEvent::LiabilityPing(fields));
                    }
                    Err(LiabilityError::Malformed(reason)) => {
                        self.note_liability_malformed();
                        return Err(SessionError::LiabilitySchema(reason));
                    }
                    Err(LiabilityError::Unavailable(reason)) => {
                        return Err(SessionError::LiabilitySchema(reason));
                    }
                }
            }
            Pong => {
                self.dispatch_liability_pong(record.metadata, admission)?;
            }
            Hello => {
                let fields = HelloFields::from_canonical(&record.metadata)?;
                admission.push(SessionEvent::Hello(fields));
            }
            HelloOk => {
                let fields = HelloOkFields::from_canonical(&record.metadata)?;
                // Strict Ready gate: when a gate was installed (the node installs
                // the AuthOk list before Hello), both accepted lists must carry
                // both mandatory capabilities. A peer that lacks them is refused
                // explicitly and never silently downgraded to the legacy path.
                if self.liability_gate_installed()
                    && !self.liability_confirm_hello(fields.capabilities.clone())
                {
                    let _ = self.send_bye("liability capabilities are not available on this peer");
                    self.set_state(SessionState::Closed);
                    return Err(SessionError::NotReady);
                }
                self.set_state(SessionState::Ready);
                admission.push(SessionEvent::HelloOk(fields));
            }
            Open => {
                let fields = OpenFields::from_canonical(&record.metadata)?;
                if self.state() != SessionState::Ready {
                    // Section 5.3: HelloOk is the business barrier, so an early
                    // Open is reset rather than half-installed.
                    self.send_reset_observed(
                        fields.stream_id,
                        ResetReason::ProtocolError,
                        "engine_open_before_ready",
                    )
                    .ok();
                    return Err(SessionError::NotReady);
                }
                // A new inbound `Open` is funded honestly or refused honestly, before
                // any side effect. The peer's sender may send the protocol's fixed
                // initial credit before any `Progress`, and `OpenResult`/`Ready`
                // carry no credit, so a stream installed with less than that would
                // turn the peer's *legal* bytes into a `CreditExceeded` protocol
                // violation and a `Reset`. Never install such a stream: answer with a
                // judgeable `OpenResult{Refused}` the initiator can act on instead.
                //
                // A repeated `Open` for an already installed peer id is idempotent
                // and charges nothing new, so it must stay admissible even when the
                // ledger happens to be full.
                let already_installed = self
                    .inner
                    .streams
                    .lock()
                    .expect("streams mutex")
                    .contains_key(&fields.stream_id);
                let funded = if already_installed {
                    None
                } else {
                    // The initial credit this side's stream entry would grant if the
                    // ledger were empty; funding less than this cannot be honest.
                    let initial_credit = STREAM_INITIAL_CREDIT.min(self.inner.config.flow_window);
                    match self.grant_flow_window(self.inner.config.flow_window, initial_credit) {
                        Ok((window, reservation)) => Some((window, reservation)),
                        Err(SessionError::SessionWindowExhausted {
                            requested,
                            available,
                        }) => {
                            tracing::debug!(
                                stream_id = fields.stream_id,
                                requested,
                                available,
                                initial_credit,
                                "refusing an inbound Open the session ledger cannot fund"
                            );
                            self.send_open_result(&OpenResultFields {
                                request_id: fields.request_id,
                                stream_id: fields.stream_id,
                                status: OpenStatus::Refused,
                                detail:
                                    "session flow window cannot fund the stream's initial credit"
                                        .to_string(),
                            })?;
                            return Ok(());
                        }
                        Err(error) => return Err(error),
                    }
                };
                // Responsibility admission follows the funding decision, so a pool
                // refusal releases the window it did not need. Capacity is an
                // ordinary refusal, returned directly to the initiator and never
                // exposed as a half-installed stream. Repeated Opens remain harmless:
                // an admitted peer id is idempotently recognized by the pool; a
                // refused id repeats the same deterministic refusal without dialing.
                if let Err(error) = self.liability_on_peer_open(fields.stream_id) {
                    drop(funded);
                    match error {
                        OpenErr::Capacity | OpenErr::ProofUnavailable => {
                            self.send_open_result(&OpenResultFields {
                                request_id: fields.request_id,
                                stream_id: fields.stream_id,
                                status: OpenStatus::Refused,
                                detail: "session liability capacity unavailable".to_string(),
                            })?;
                        }
                        _ => self.send_reset_observed(
                            fields.stream_id,
                            ResetReason::ProtocolError,
                            "engine_open_install_failed",
                        )?,
                    }
                } else {
                    if let Some((window, reservation)) = funded {
                        let newly_installed = {
                            let mut streams = self.inner.streams.lock().expect("streams mutex");
                            let newly_installed = !streams.contains_key(&fields.stream_id);
                            streams
                                .entry(fields.stream_id)
                                .or_insert_with(|| StreamEntry::new(window, reservation));
                            newly_installed
                        };
                        if newly_installed {
                            self.note_phase(fields.stream_id, StreamPhase::Created);
                        }
                    }
                    admission.push(SessionEvent::Open(fields));
                }
            }
            OpenResult => {
                let fields = OpenResultFields::from_canonical(&record.metadata)?;
                if fields.status == OpenStatus::Ok {
                    // The answer really reached this side's consumer: the trigger
                    // point of `StreamLifecycleCounts::open_results_ok` (R10 D5-a).
                    self.inner.open_results_ok.fetch_add(1, Ordering::AcqRel);
                    self.note_phase(fields.stream_id, StreamPhase::OpenResultOk);
                    self.liability_on_open_result_received(fields.stream_id);
                } else {
                    self.note_phase(fields.stream_id, StreamPhase::OpenResultFailed);
                    self.close_stream(fields.stream_id);
                }
                admission.push(SessionEvent::OpenResult(fields));
            }
            QueryResult => {
                let fields = OpenResultFields::from_canonical(&record.metadata)?;
                admission.push(SessionEvent::QueryResult(fields));
            }
            Ready => {
                let fields = ReadyFields::from_canonical(&record.metadata)?;
                // The per-leg readiness record really reached this side's consumer:
                // the trigger point of `StreamLifecycleCounts::ready_events` and of
                // the per-stream `StreamPhase::Ready` association (R10 D5-a/c).
                self.inner.ready_events.fetch_add(1, Ordering::AcqRel);
                self.note_phase(fields.stream_id, StreamPhase::Ready);
                admission.push(SessionEvent::Ready(fields));
            }
            Data => {
                let fields = DataFields::from_canonical(&record.metadata)?;
                let stream_id = fields.stream_id;
                match self.deliver_data(fields, record.payload, admission) {
                    Ok(()) => {}
                    // §7.3 / T08: a conflicting overlap or an overflow is a peer
                    // protocol violation, not the carrier's ordinary loss. The stream's
                    // byte reassembly can no longer be trusted, so it is reset
                    // explicitly rather than discarded: dropping it would leave the
                    // reader waiting on a stream whose peer clearly disagrees about the
                    // bytes, and logging it would hide the disagreement from the
                    // application.
                    Err(
                        error @ SessionError::Stream(
                            StreamError::ConflictingOverlap { .. }
                            | StreamError::ReorderOverflow { .. }
                            | StreamError::TooManyBlocks { .. }
                            | StreamError::TooFarAhead { .. }
                            | StreamError::OffsetOverflow
                            | StreamError::CreditExceeded { .. },
                        ),
                    ) => {
                        if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                            eprintln!("A1_TERMINAL event=stream_error node={} side={:?} sid={:?} stream={stream_id} error={error:?} progress={:?} at={:?}", self.inner.config.node_id, self.inner.config.side, self.inner.config.session_id, self.progress_fields(stream_id), Instant::now());
                        }
                        // `send_reset` also forgets the stream locally, so the reader
                        // observes a close instead of a hang.
                        let _ = self.send_reset_observed(
                            stream_id,
                            ResetReason::ProtocolError,
                            "engine_stream_error",
                        );
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
            Datagram => {
                admission.push(SessionEvent::Datagram {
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
                            entry.gap_since.or_else(|| Some(Instant::now()))
                        } else {
                            None
                        };
                    }
                }
                admission.push(SessionEvent::Fin(fields));
            }
            Reset => {
                let fields = ResetFields::from_canonical(&record.metadata)?;
                // R18O repair: the peer's own terminal event ends both directions of the
                // stream (§7.2), so it is the strongest release proof a carrier can get
                // for sealed uplink bytes it still holds.
                self.close_stream_with(fields.stream_id, StreamRetirement::PeerReset);
                self.liability_on_reset_received(fields.stream_id);
                admission.push(SessionEvent::Reset(fields));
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
                    let _ = self.send_reset_observed(
                        fields.stream_id,
                        ResetReason::ProtocolError,
                        "engine_credit_violation",
                    );
                    return Ok(());
                }
                admission.push(SessionEvent::Progress(fields));
            }
            Resume => {
                let fields = ResumeFields::from_canonical(&record.metadata)?;
                // The engine owns the retained blocks, but it does not decide that a
                // recovery should happen: section 7.3 ties recovery to the same-Hub
                // session state that the driver tracks, and to a recovery window
                // only the receiver can measure. The driver answers by calling
                // `retransmit_from` with this offset, which keeps the observable
                // behaviour of both sides identical.
                admission.push(SessionEvent::Resume(fields));
            }
            CancelCandidate => {
                let fields = CancelCandidateFields::from_canonical(&record.metadata)?;
                admission.push(SessionEvent::CancelCandidate(fields));
            }
            Bye => {
                let fields = ByeFields::from_canonical(&record.metadata)?;
                // Terminal class, from this record's own reservation: the session's
                // one `StateChanged(Closed)` and the `Bye` are admitted even when
                // the ordinary capacity is exhausted.
                self.transition(SessionState::Closed, Some(&mut *admission));
                if !admission.push_terminal(SessionEvent::Bye(fields)) {
                    return Err(SessionError::EventsBackpressure {
                        class: "terminal",
                        queued: self.inner.events.fifo().class_len(EventClass::Terminal),
                        capacity: self
                            .inner
                            .events
                            .fifo()
                            .class_capacity(EventClass::Terminal),
                    });
                }
            }
            PeerList => {
                admission.push(SessionEvent::PeerList(record.metadata.clone()));
            }
            Auth | AuthOk => {
                // The bootstrap runs before a session engine exists, so seeing
                // one here means the peer is confused about which session it is
                // on. Section 5.3 makes that terminal rather than ignorable.
                self.transition(SessionState::Closed, Some(&mut *admission));
                if !admission.push_terminal(SessionEvent::Bye(ByeFields {
                    reason: "unexpected bootstrap message".into(),
                })) {
                    return Err(SessionError::EventsBackpressure {
                        class: "terminal",
                        queued: self.inner.events.fifo().class_len(EventClass::Terminal),
                        capacity: self
                            .inner
                            .events
                            .fifo()
                            .class_capacity(EventClass::Terminal),
                    });
                }
            }
        }
        Ok(())
    }

    fn deliver_data(
        &self,
        fields: DataFields,
        payload: Vec<u8>,
        admission: &mut EventAdmission<'_>,
    ) -> Result<(), SessionError> {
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
            entry.gap_since.or_else(|| Some(Instant::now()))
        } else {
            None
        };
        // Publish while the stream lock still serializes receive-offset insertion.
        // Otherwise two concurrent carriers could release adjacent in-order blocks
        // under this lock, then enqueue them in the opposite order after unlocking;
        // byte-stream consumers would append the later block first.
        for (offset, bytes) in delivered {
            // The record reserved 1 + REORDER_MAX_BLOCKS ordinary slots, which is
            // exactly the most one `insert_offsets` can release, so every block
            // below has a slot. A refusal here would mean the reservation was
            // under-provisioned; report it instead of losing the bytes silently.
            if !admission.push(SessionEvent::Data {
                stream_id: fields.stream_id,
                offset,
                payload: bytes,
            }) {
                return Err(SessionError::EventsBackpressure {
                    class: "ordinary",
                    queued: self.inner.events.fifo().class_len(EventClass::Ordinary),
                    capacity: self
                        .inner
                        .events
                        .fifo()
                        .class_capacity(EventClass::Ordinary),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_crypto::Psk;
    use wsnet_protocol::PROTOCOL_VERSION;

    #[test]
    fn a_refused_ping_does_not_create_a_round_trip_sample() {
        let mut node = Session::new(node_config(), keys());
        let mut hub = Session::new(hub_config(), keys());
        let mut owners = Vec::new();
        for _ in 0..crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            node.handle
                .send_control(MessageKind::Ping, crate::message::empty_metadata())
                .unwrap();
            owners.push(node.outbound.try_recv().unwrap().into_payload());
        }
        assert!(matches!(
            node.handle.send_ping(),
            Err(SessionError::ControlStagingFull(_))
        ));
        assert!(node.handle.ping_enqueued_at().is_none());
        hub.handle.send_pong().unwrap();
        let pong = hub.outbound.try_recv().unwrap();
        assert!(node.handle.feed_lossy(pong.as_bytes()));
        assert_eq!(node.handle.rtt_samples(), 0);
        assert!(node.handle.pong_observed_at().is_none());
        drop(owners);
        node.handle.send_ping().unwrap();
        assert!(node.handle.ping_enqueued_at().is_some());
    }

    #[test]
    fn a_proof_commit_cannot_complete_an_unanswered_legacy_round_trip() {
        let mut node = Session::new(node_config(), keys());
        let mut hub = Session::new(hub_config(), keys());
        let caps = crate::liability::LIABILITY_REQUIRED_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_string())
            .collect::<Vec<_>>();
        assert!(node.handle.liability_activate(caps.clone(), caps.clone()));
        assert!(hub.handle.liability_activate(caps.clone(), caps));
        node.handle.send_ping().unwrap();
        let unanswered = node.outbound.try_recv().unwrap();
        let challenge = node
            .handle
            .liability_issue_round(0, IssueKind::Prompt)
            .unwrap();
        let typed_ping = node.outbound.try_recv().unwrap();
        assert!(hub.handle.feed_lossy(typed_ping.as_bytes()));
        let received = std::iter::from_fn(|| hub.events.try_recv().ok())
            .find_map(|event| match event {
                SessionEvent::LiabilityPing(fields) => Some(fields),
                _ => None,
            })
            .unwrap();
        assert_eq!(received, challenge);
        hub.handle.liability_service_attestor(0, &received).unwrap();
        while let Ok(envelope) = hub.outbound.try_recv() {
            assert!(node.handle.feed_lossy(envelope.as_bytes()));
        }
        assert_eq!(node.handle.liability_counters().completed_rounds, 1);
        assert_eq!(
            node.handle.rtt_samples(),
            0,
            "proof is a different Ping's answer"
        );
        assert!(node.handle.pong_observed_at().is_none());
        assert!(hub.handle.feed_lossy(unanswered.as_bytes()));
        hub.handle.send_pong().unwrap();
        let pong = hub.outbound.try_recv().unwrap();
        assert!(node.handle.feed_lossy(pong.as_bytes()));
        assert_eq!(node.handle.rtt_samples(), 1);
        assert!(node.handle.pong_observed_at().is_some());
    }

    #[test]
    fn carrier_payload_preserves_control_and_all_ordered_business_lanes() {
        let mut controls = Vec::new();
        for kind in [MessageKind::Ping, MessageKind::Pong] {
            let mut outbound = Outbound::tagged(1, false);
            outbound.provenance = OutboundProvenance::legacy(kind);
            let payload = outbound.into_payload();
            assert!(payload.is_control());
            controls.push(payload);
        }
        assert!(OutboundPayload::encoded(vec![1], controls.clone()).is_control());
        assert!(!OutboundPayload::encoded(vec![1], Vec::new()).is_control());
        for kind in [
            MessageKind::Data,
            MessageKind::Datagram,
            MessageKind::Fin,
            MessageKind::OpenResult,
            MessageKind::Ready,
        ] {
            let mut outbound = Outbound::tagged(2, false);
            outbound.provenance = OutboundProvenance::legacy(kind);
            let payload = outbound.into_payload();
            assert!(
                !payload.is_control(),
                "{kind:?} must keep business ordering"
            );
            assert!(!payload.clone().is_control());
            let mut mixed = controls.clone();
            mixed.push(payload);
            assert!(!OutboundPayload::encoded(vec![1, 2], mixed).is_control());
        }
    }

    fn psk() -> Psk {
        Psk::from_bytes([0x21; 32])
    }

    fn drain_events(session: &mut Session) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        while let Ok(event) = session.events.try_recv() {
            events.push(event);
        }
        events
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

    #[cfg(feature = "length-privacy")]
    #[test]
    fn grouped_records_preserve_data_in_both_directions_with_and_without_budget() {
        let kind = MessageKind::Data;
        let meta = DataFields {
            stream_id: 1,
            offset: 0,
        }
        .to_canonical();
        let overhead = Record::with_payload(kind, meta.clone(), vec![0])
            .encoded_len()
            .unwrap()
            - 1;
        for config in [node_config(), hub_config()] {
            for limit in [1, 4096] {
                let observation = Arc::new(PaddingObservation::new());
                let mut cfg = config.clone();
                cfg.padding = PaddingPolicy::grouped(512).unwrap();
                cfg.padding_observation = Some(Arc::clone(&observation));
                cfg.extra_budget = Some(Arc::new(crate::ExtraBudget::new(limit)));
                let session = Session::new(cfg, keys());
                let mut total = 0;
                // Both sizes are in [128,255]. Each needs at least 31 bytes.
                for base in [160, 224].into_iter().cycle().take(8) {
                    let payload = vec![base as u8; base - overhead];
                    let encoded = session
                        .handle
                        .encode_record(kind, meta.clone(), payload.clone())
                        .unwrap();
                    let decoded = Record::decode(&encoded).unwrap();
                    assert_eq!(decoded.payload, payload);
                    assert_eq!(decoded.metadata, meta);
                    assert_eq!(encoded.len(), base + usize::from(decoded.padding_len));
                    total += u64::from(decoded.padding_len);
                    if limit == 1 {
                        assert_eq!(encoded.len(), base);
                    } else {
                        assert!((255..=640).contains(&encoded.len()));
                    }
                }
                assert!(total <= limit);
                assert_eq!(observation.produced_bytes(), total);
                assert_eq!(observation.padded_records(), if limit == 1 { 0 } else { 8 });
                assert_eq!(
                    observation.unfunded_samples(),
                    if limit == 1 { 8 } else { 0 }
                );
            }
        }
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

    #[tokio::test]
    async fn terminal_submission_core_is_shared_and_cannot_be_reopened() {
        let mut session = Session::new(node_config(), keys());
        let handle = session.handle.clone();
        let clone = handle.clone();
        assert!(Arc::ptr_eq(
            &handle.inner.submission,
            &clone.inner.submission
        ));
        let mut closed = clone.subscribe_submission_closed();
        handle.set_state(SessionState::Ready);
        handle.send_ping().unwrap();
        assert_eq!(clone.next_packet_no(), Some(1));
        session.outbound.try_recv().unwrap();
        handle.set_state(SessionState::Closed);
        closed.changed().await.unwrap();
        assert!(*closed.borrow_and_update());
        clone.set_state(SessionState::Ready);
        assert_eq!(clone.state(), SessionState::Closed);
        assert!(matches!(clone.send_ping(), Err(SessionError::Closed)));
        assert_eq!(handle.next_packet_no(), Some(1));
        assert!(session.outbound.try_recv().is_err());
        let mut transitions = Vec::new();
        while let Ok(event) = session.events.try_recv() {
            if let SessionEvent::StateChanged(state) = event {
                transitions.push(state);
            }
        }
        assert_eq!(transitions, vec![SessionState::Ready, SessionState::Closed]);
        assert!(!closed.has_changed().unwrap());
    }

    #[test]
    fn failed_open_releases_speculative_stream_and_flow_window() {
        for terminal in [false, true] {
            let mut config = node_config();
            if !terminal {
                config.control_queue_bytes = 1;
                config.queue_window_bytes = Some(1); // Control also tries data first.
            }
            let session = Session::new(config, keys());
            let handle = session.handle.clone();
            if terminal {
                handle.set_state(SessionState::Closed);
            }
            let before = handle.flow_window_available();
            for _ in 0..4 {
                let error = handle
                    .open(
                        Destination::service("client-a", "web"),
                        Vec::new(),
                        Proto::Tcp,
                        [1; 16],
                    )
                    .unwrap_err();
                if terminal {
                    assert!(matches!(error, SessionError::Closed));
                } else {
                    assert!(matches!(error, SessionError::QueueFull { .. }));
                }
                assert_eq!(handle.stream_count(), 0);
                assert_eq!(handle.flow_window_available(), before);
            }
        }
    }

    #[test]
    fn concurrent_lifecycle_events_end_with_closed() {
        // Stress is supplementary; the state mutex serializes BOTH mutation and
        // event enqueue. Deterministic close-publication ordering is tested in Core.
        for _ in 0..64 {
            let mut session = Session::new(node_config(), keys());
            let ready = session.handle.clone();
            let closed = session.handle.clone();
            let start = Arc::new(std::sync::Barrier::new(2));
            let worker = {
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    ready.set_state(SessionState::Ready);
                })
            };
            start.wait();
            closed.set_state(SessionState::Closed);
            worker.join().unwrap();
            let mut transitions = Vec::new();
            while let Ok(event) = session.events.try_recv() {
                if let SessionEvent::StateChanged(state) = event {
                    transitions.push(state);
                }
            }
            assert_eq!(transitions.last(), Some(&SessionState::Closed));
            assert_eq!(session.handle.state(), SessionState::Closed);
            assert!(*session.handle.subscribe_submission_closed().borrow());
        }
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

    /// R18O repair: the engine records **how** a stream was forgotten, and only a
    /// peer-visible terminal licenses discarding the sealed uplink bytes a carrier still
    /// owns for it.
    ///
    /// The three cases are exactly the ones the node's POST park discriminates on:
    ///
    /// * a plain local close — the owner's clean two-way end (`ended_cleanly ->
    ///   close_stream`), the open/ready failure path or a deadline — is `Unproven`, so a
    ///   carrier keeps the bytes;
    /// * this side's `Reset` that the control lane accepted is `ResetQueued`, so the peer
    ///   will be told explicitly;
    /// * the peer's own `Reset` is `PeerReset`, the peer declaring the stream dead.
    ///
    /// A stream that never existed (or whose bound-sized evidence record has been
    /// evicted) answers `None`, which is likewise not a release proof.
    #[tokio::test]
    async fn stream_retirement_evidence_separates_peer_visible_terminals_from_plain_close() {
        async fn open_stream(node: &SessionHandle, hub: &SessionHandle) -> u64 {
            let (stream_id, _) = node
                .open(
                    Destination::service("client-a", "web"),
                    Vec::new(),
                    Proto::Tcp,
                    [1u8; 16],
                )
                .unwrap();
            wait_for(|| hub.offsets(stream_id).is_some()).await;
            stream_id
        }

        let (node, hub, _pump) = pair();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);

        // 1. Plain local close: the engine forgets the stream, the peer is told nothing.
        let plain = open_stream(&node, &hub).await;
        node.close_stream(plain);
        assert_eq!(
            node.stream_retirement_evidence(plain),
            Some(StreamRetirement::Unproven)
        );
        assert!(
            !StreamRetirement::Unproven.is_peer_terminal(),
            "local forgetting is not a peer-visible terminal"
        );

        // 2. This side's accepted Reset: the control lane will deliver the terminal.
        let mine = open_stream(&node, &hub).await;
        node.send_reset(mine, ResetReason::Canceled)
            .expect("the reset is admitted");
        assert_eq!(
            node.stream_retirement_evidence(mine),
            Some(StreamRetirement::ResetQueued)
        );
        assert!(StreamRetirement::ResetQueued.is_peer_terminal());

        // 3. The peer's Reset: the peer declared the stream dead itself.
        let peers = open_stream(&node, &hub).await;
        hub.send_reset(peers, ResetReason::Canceled)
            .expect("the peer reset is admitted");
        wait_for(|| node.offsets(peers).is_none()).await;
        assert_eq!(
            node.stream_retirement_evidence(peers),
            Some(StreamRetirement::PeerReset)
        );
        assert!(StreamRetirement::PeerReset.is_peer_terminal());

        // A stream the engine never retired has no evidence at all, which is not a proof.
        assert_eq!(node.stream_retirement_evidence(u64::MAX - 1), None);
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

        let now = Instant::now();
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
        let gapped = Instant::now();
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

    /// Authenticated but contradictory DATA must fail only its stream with Reset.
    ///
    /// The records are sealed by the paired node with the real session key; this
    /// proves the protocol-error path runs after authentication rather than treating
    /// malformed carrier bytes as a peer violation. Valid in-order data is accepted
    /// first, while overlap conflict, excessive reordering and offset overflow each
    /// produce a Reset and leave the session usable.
    #[tokio::test]
    async fn authenticated_data_conflict_reorder_and_overflow_reset_only_the_stream() {
        let node = Session::new(node_config(), keys());
        let hub = Session::new(hub_config(), keys());
        let mut node_session = node;
        let mut hub_session = hub;
        let node_handle = node_session.handle.clone();
        let hub_handle = hub_session.handle.clone();
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);

        async fn open_stream(
            node: &SessionHandle,
            node_session: &mut Session,
            hub: &SessionHandle,
        ) -> u64 {
            let (stream_id, _) = node
                .open(
                    Destination::address("example.com", 443),
                    vec![],
                    Proto::Tcp,
                    [7u8; 16],
                )
                .unwrap();
            let open = node_session.outbound.try_recv().expect("the Open envelope");
            assert!(
                hub.feed_lossy(open.as_bytes()),
                "the authenticated Open is accepted"
            );
            stream_id
        }

        fn authenticated_data(
            sender: &SessionHandle,
            stream_id: u64,
            offset: u64,
            bytes: &[u8],
        ) -> Vec<u8> {
            sender
                .seal_message(
                    MessageKind::Data,
                    DataFields { stream_id, offset }.to_canonical(),
                    bytes.to_vec(),
                )
                .expect("seal an authenticated DATA record")
        }

        fn assert_protocol_reset(session: &mut Session, stream_id: u64) {
            assert_eq!(
                session.handle.stream_count(),
                0,
                "the bad stream is removed"
            );
            assert!(
                drain_events(session).into_iter().any(|event| matches!(
                    event,
                    SessionEvent::Reset(ResetFields {
                        stream_id: reset_id,
                        reason: ResetReason::ProtocolError,
                    }) if reset_id == stream_id
                )),
                "the local stream driver must observe ProtocolError Reset"
            );
            let reset = session.outbound.try_recv().expect("the peer-facing Reset");
            assert!(!reset.is_bulk(), "Reset must use the control lane");
        }

        // A matching in-order prefix remains valid; only the conflicting overlap
        // tears down this stream.
        let stream_id = open_stream(&node_handle, &mut node_session, &hub_handle).await;
        let valid = authenticated_data(&node_handle, stream_id, 0, b"abc");
        assert!(hub_handle.feed_lossy(&valid));
        assert!(drain_events(&mut hub_session).into_iter().any(|event| matches!(event, SessionEvent::Data { stream_id: id, payload, .. } if id == stream_id && payload == b"abc")));
        let conflict = authenticated_data(&node_handle, stream_id, 2, b"XY");
        assert!(hub_handle.feed_lossy(&conflict));
        assert_protocol_reset(&mut hub_session, stream_id);

        // Fill the bounded out-of-order budget with individually valid Data
        // records; the last authenticated block crosses the buffer limit.
        let stream_id = open_stream(&node_handle, &mut node_session, &hub_handle).await;
        for block in 0..9u64 {
            let offset = 1 + block * wsnet_limits::MAX_TCP_PAYLOAD as u64;
            let excessive_reorder = authenticated_data(
                &node_handle,
                stream_id,
                offset,
                &vec![b'x'; wsnet_limits::MAX_TCP_PAYLOAD],
            );
            assert!(hub_handle.feed_lossy(&excessive_reorder));
        }
        assert_protocol_reset(&mut hub_session, stream_id);

        // checked offset + payload arithmetic rejects u64 wraparound.
        let stream_id = open_stream(&node_handle, &mut node_session, &hub_handle).await;
        let overflow = authenticated_data(&node_handle, stream_id, u64::MAX, b"x");
        assert!(hub_handle.feed_lossy(&overflow));
        assert_protocol_reset(&mut hub_session, stream_id);

        // Other streams in the same authenticated session remain available.
        let healthy = open_stream(&node_handle, &mut node_session, &hub_handle).await;
        assert_eq!(node_handle.send_data(healthy, b"still-alive").unwrap(), 11);
        let data = node_session.outbound.try_recv().expect("the valid DATA");
        assert!(hub_handle.feed_lossy(data.as_bytes()));
        assert_eq!(hub_handle.stream_count(), 1);
        assert!(drain_events(&mut hub_session).into_iter().any(|event| matches!(event, SessionEvent::Data { stream_id: id, payload, .. } if id == healthy && payload == b"still-alive")));

        // A valid authenticated Fin remains a normal stream event, not an overly
        // broad reason to send Reset after handling malformed DATA on other streams.
        assert_eq!(node_handle.send_fin(healthy).unwrap(), 11);
        let fin = node_session.outbound.try_recv().expect("the valid Fin");
        assert!(hub_handle.feed_lossy(fin.as_bytes()));
        assert_eq!(hub_handle.stream_count(), 1);
        assert!(drain_events(&mut hub_session).into_iter().any(
            |event| matches!(event, SessionEvent::Fin(fields) if fields.stream_id == healthy)
        ));
    }

    /// A validly authenticated record that exceeds its granted window resets the
    /// stream rather than poisoning the whole session or silently widening credit.
    #[tokio::test]
    async fn authenticated_credit_violation_resets_the_stream() {
        let mut node_config = node_config();
        let mut hub_config = hub_config();
        node_config.flow_window = 16;
        hub_config.flow_window = 16;
        let node = Session::new(node_config, keys());
        let hub = Session::new(hub_config, keys());
        let mut node_session = node;
        let mut hub_session = hub;
        let node_handle = node_session.handle.clone();
        let hub_handle = hub_session.handle.clone();
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [9u8; 16],
            )
            .unwrap();
        let open = node_session.outbound.try_recv().expect("the Open envelope");
        assert!(hub_handle.feed_lossy(open.as_bytes()));
        assert_eq!(hub_handle.flow_window(stream_id), Some(16));
        let too_much = node_handle
            .seal_message(
                MessageKind::Data,
                DataFields {
                    stream_id,
                    offset: 0,
                }
                .to_canonical(),
                vec![0x5a; 17],
            )
            .expect("seal the authenticated over-credit record");
        assert!(hub_handle.feed_lossy(&too_much));
        assert_eq!(hub_handle.stream_count(), 0);
        assert!(drain_events(&mut hub_session).into_iter().any(|event| matches!(
            event,
            SessionEvent::Reset(ResetFields { stream_id: id, reason: ResetReason::ProtocolError }) if id == stream_id
        )));
        let reset = hub_session
            .outbound
            .try_recv()
            .expect("the peer-facing Reset");
        assert!(!reset.is_bulk());
    }

    /// Failed Reset delivery must still wake local readers and return stream budget.
    #[test]
    fn reset_control_failure_still_closes_the_local_stream() {
        let session = Session::new(node_config(), keys());
        let handle = session.handle.clone();
        handle.set_state(SessionState::Ready);
        let ledger_before = handle.flow_window_available();
        let (stream_id, _) = handle
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [3u8; 16],
            )
            .unwrap();
        assert_eq!(handle.stream_count(), 1);
        assert!(handle.flow_window_available() < ledger_before);

        // Closing the outbound receiver simulates an irrecoverably failed carrier;
        // the queue send will fail after cleanup is still required locally.
        let Session {
            mut events,
            outbound,
            ..
        } = session;
        drop(outbound);
        assert!(handle
            .send_reset(stream_id, ResetReason::ProtocolError)
            .is_err());
        assert_eq!(handle.stream_count(), 0, "stream slot must be released");
        assert_eq!(
            handle.flow_window_available(),
            ledger_before,
            "flow permits must return"
        );
        assert!(std::iter::from_fn(|| events.try_recv().ok()).any(|event| matches!(
            event,
            SessionEvent::Reset(ResetFields { stream_id: id, reason: ResetReason::ProtocolError }) if id == stream_id
        )), "a local reader must receive the terminal Reset even without a carrier");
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
        let open = node_session.outbound.try_recv().expect("the Open envelope");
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
                .stalled_streams(Instant::now() + timeout, timeout)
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
        let stalled_at = Instant::now();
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
            node_handle
                .progress_fields(stream_id)
                .unwrap()
                .consumed_offset,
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

    /// R18R: a coalesced `Progress` that cannot be queued right now is **deferred**,
    /// not discarded.
    ///
    /// The credit the record carries is cumulative and it is the only thing that
    /// raises the peer's send limit (§7.5), so losing it is not a missing
    /// optimisation: a stream whose reader has finished consuming and is now waiting
    /// for the bytes that grant would have released can never be woken again — the
    /// deadlock this repo already documents for a full *data* lane, reached through
    /// the ordinary-control staging instead. Here every ordinary-control slot is held
    /// by a queued `Ping` owner (the same admission the shipped `ControlStagingFull`
    /// path uses), so the immediate send is refused. Once a slot is returned, the
    /// driver tick must still carry the whole cumulative grant out.
    ///
    /// The deferred-state retention is what is pinned; the exact return value of the
    /// refused call is allowed to be either the honest deferral (`Ok(None)`) or the
    /// underlying staging refusal, because neither of those is the property at stake —
    /// the property is that the tick still delivers the credit afterwards.
    #[tokio::test]
    async fn a_refused_progress_is_deferred_and_the_tick_still_delivers_it() {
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

        // A grant at the coalescing size arrives, so the next consume wants to send
        // the record immediately rather than waiting for the tick.
        hub_handle
            .send_data(stream_id, &vec![0x63; PROGRESS_COALESCE_BYTES])
            .unwrap();
        let burst: Vec<Outbound> =
            std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect();
        assert!(!burst.is_empty());
        for envelope in &burst {
            assert!(node_handle.feed_lossy(envelope.as_bytes()));
        }

        // Every ordinary-control slot is held by a real queued owner, which is exactly
        // the state that makes `send_control(Progress)` refuse.
        let mut owners = Vec::new();
        for _ in 0..crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            node_handle
                .send_ping()
                .expect("a control record fits the reserve before it is full");
            owners.push(
                node_session
                    .outbound
                    .try_recv()
                    .expect("queued control owner"),
            );
        }
        assert_eq!(
            node_handle
                .liability_ownership_snapshot()
                .staged_ordinary_control_instances,
            crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS,
            "the staging must really be full before the refusal below is meaningful"
        );

        let refused = node_handle.consume(stream_id, PROGRESS_COALESCE_BYTES as u64);
        assert!(
            matches!(refused, Ok(None)),
            "a refused immediate send is reported as \"coalesced, not sent yet\", never as a \
             fatal error a caller would tear a healthy stream down for: {refused:?}"
        );
        assert!(
            node_session.outbound.try_recv().is_err(),
            "a refused Progress must not leave a half-queued record behind"
        );

        // A slot returns. Nothing consumes more bytes — the reader is waiting for the
        // credit this very grant carries — so only the deferred state can save it.
        drop(owners.remove(0));
        tokio::time::sleep(Duration::from_millis(PROGRESS_COALESCE_MS + 20)).await;
        assert_eq!(
            node_handle.flush_progress(),
            1,
            "the tick must deliver the deferred cumulative grant instead of losing it"
        );
        let envelope = node_session
            .outbound
            .try_recv()
            .expect("the deferred Progress envelope");
        assert!(
            !envelope.is_bulk(),
            "Progress is control: the data lane is not involved"
        );
        assert_eq!(
            node_handle
                .progress_fields(stream_id)
                .unwrap()
                .consumed_offset,
            PROGRESS_COALESCE_BYTES as u64,
            "the delivered record carries what the application consumed"
        );
        assert_eq!(
            node_handle.flush_progress(),
            0,
            "a delivered grant is not re-sent forever"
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
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [2u8; 16],
            )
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
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [5u8; 16],
            )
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
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [6u8; 16],
            )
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
        assert!(
            node_handle.flow_window_available() < ledger,
            "the stream holds a window"
        );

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
            .open(
                Destination::address("example.com", 443),
                vec![],
                Proto::Tcp,
                [7u8; 16],
            )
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
        assert_eq!(
            granted, share,
            "the open streams must account for the whole share"
        );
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

    /// An inbound `Open` the session ledger cannot fund is refused, not clamped.
    ///
    /// The receiving side must not install a stream whose initial credit it cannot
    /// grant: `OpenResult`/`Ready` carry no credit, so the peer's sender would keep
    /// sending the protocol's fixed initial credit and this side would answer legal
    /// data with `Reset(ProtocolError)`. The honest answer is a judgeable refusal
    /// with no side effect — no Core stream (so no target can be dialed), no
    /// responsibility slot, no ledger spend, no Reset — and it is deterministic
    /// when the same `Open` repeats. Capacity returning makes the very same `Open`
    /// installable, which is what "refused, not tombstoned" means.
    #[test]
    fn an_unfunded_inbound_open_is_refused_without_a_core_stream_or_reset() {
        // Three whole windows fit. The hub's own ledger has room for four local
        // opens, so the fourth `Open` really reaches this side.
        let window = FLOW_WINDOW_BYTES;
        let mut node_session = Session::new(
            SessionConfig {
                session_window_bytes: CONTROL_QUEUE_BYTES as u64 + 3 * window,
                ..node_config()
            },
            keys(),
        );
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);

        let mut opens = Vec::new();
        for n in 0..4u8 {
            let mut request_id = [0u8; 16];
            request_id[0] = n;
            let (stream_id, _) = hub
                .open(
                    Destination::address("example.test", 80),
                    vec![],
                    Proto::Tcp,
                    request_id,
                )
                .expect("the hub's own ledger has room for four opens");
            opens.push((
                stream_id,
                hub_session
                    .outbound
                    .try_recv()
                    .expect("the hub's Open envelope"),
            ));
        }
        for (_, envelope) in opens.iter().take(3) {
            node.feed(envelope.as_bytes())
                .expect("a funded Open installs");
        }
        assert_eq!(node.stream_count(), 3, "three funded windows are installed");
        assert_eq!(node.flow_window_available(), 0);
        let pool_before = node.liability_pool_counters();

        let (refused_id, refused_envelope) = &opens[3];
        node.feed(refused_envelope.as_bytes())
            .expect("the unfunded Open is answered, not dropped");
        assert_eq!(
            node.stream_count(),
            3,
            "an unfunded inbound Open installs no Core stream (so no target can be dialed)"
        );
        assert!(
            std::iter::from_fn(|| node_session.events.try_recv().ok()).all(|event| !matches!(
                event,
                SessionEvent::Open(fields) if fields.stream_id == *refused_id
            )),
            "the owner never sees an Open event for the refused stream"
        );
        assert_eq!(
            node.liability_pool_counters(),
            pool_before,
            "a funding refusal must not occupy a responsibility slot"
        );
        assert_eq!(
            node.flow_window_available(),
            0,
            "a refusal spends no window"
        );
        assert_eq!(
            node.stream_lifecycle_counts().resets_sent,
            0,
            "a funding answer is not a protocol violation"
        );

        // The initiator can act on the refusal: it is a real `OpenResult{Refused}`.
        let refusal = node_session
            .outbound
            .try_recv()
            .expect("the honest refusal envelope");
        hub.feed(refusal.as_bytes())
            .expect("the initiator consumes it");
        let judged = std::iter::from_fn(|| hub_session.events.try_recv().ok()).any(|event| {
            matches!(
                event,
                SessionEvent::OpenResult(ref fields)
                    if fields.stream_id == *refused_id && fields.status == OpenStatus::Refused
            )
        });
        assert!(judged, "the refusal must be a judgeable OpenResult");
        assert!(
            node_session.outbound.try_recv().is_err(),
            "exactly one answer"
        );

        // Repeatable: another unfunded `Open` (a fresh wire record, so replay does
        // not interfere) gets the same deterministic refusal and changes nothing —
        // no second charge, no tombstone, no Reset.
        let (second_refused_id, second_refused_envelope) = {
            let (stream_id, _) = hub
                .open(
                    Destination::address("example.test", 80),
                    vec![],
                    Proto::Tcp,
                    [9u8; 16],
                )
                .expect("the hub's own ledger still has room");
            (
                stream_id,
                hub_session
                    .outbound
                    .try_recv()
                    .expect("the second Open envelope"),
            )
        };
        node.feed(second_refused_envelope.as_bytes())
            .expect("a repeated unfunded Open is answered again");
        assert_eq!(node.stream_count(), 3);
        assert_eq!(node.flow_window_available(), 0);
        assert_eq!(node.liability_pool_counters(), pool_before);
        assert_eq!(node.stream_lifecycle_counts().resets_sent, 0);
        let second_refusal = node_session
            .outbound
            .try_recv()
            .expect("the second refusal envelope");
        hub.feed(second_refusal.as_bytes())
            .expect("the second refusal is consumable");
        assert!(
            std::iter::from_fn(|| hub_session.events.try_recv().ok()).any(|event| {
                matches!(
                    event,
                    SessionEvent::OpenResult(ref fields)
                        if fields.stream_id == second_refused_id
                            && fields.status == OpenStatus::Refused
                )
            })
        );
        assert!(node_session.outbound.try_recv().is_err());

        // Capacity returning makes a new `Open` fundable: the refusal was a
        // capacity answer, not a permanent tombstone.
        node.close_stream(opens[0].0);
        assert_eq!(node.flow_window_available(), window);
        let (funded_id, funded_envelope) = {
            let (stream_id, _) = hub
                .open(
                    Destination::address("example.test", 80),
                    vec![],
                    Proto::Tcp,
                    [10u8; 16],
                )
                .expect("the hub's own ledger still has room");
            (
                stream_id,
                hub_session
                    .outbound
                    .try_recv()
                    .expect("the now-funded Open envelope"),
            )
        };
        node.feed(funded_envelope.as_bytes())
            .expect("now funded, the Open installs");
        assert_eq!(node.stream_count(), 3);
        assert_eq!(node.flow_window_available(), 0);
        assert_eq!(
            node.flow_window(funded_id),
            Some(window),
            "the newly funded stream holds its full window"
        );
    }

    #[test]
    fn hello_ok_lifts_the_business_barrier() {
        let session = Session::new(node_config(), keys());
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
        // 2 since TRAFFIC.md section 6 item 6: the envelope did not change, but
        // a v1 peer reads a carrier text frame as a record and fails deep in the
        // decoder. Refusing at the handshake is the honest failure.
        assert_eq!(PROTOCOL_VERSION, 2);
    }

    // --- R17 N1: a refused Fin is zero-consumption and retryable ---------------

    /// R17 N1: a `Fin` refused by a full business staging cache must stay
    /// retryable and must not report a half-close it never queued.
    ///
    /// The engine used to latch `fin_sent` before preparing the record, so this
    /// refusal left a declaration behind and every later call answered `Ok` with
    /// no `Fin` on the wire. Here the refusal is repeated (proving the latch is
    /// untouched, not merely that the first call failed), a real staging slot is
    /// then released through the carrier's production order, and the retry must
    /// queue exactly one `Fin` whose `final_offset` the peer really receives.
    #[test]
    fn a_refused_fin_is_retryable_and_queued_exactly_once() {
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        let mut hub = Session::new(hub_config(), keys());
        let hub_handle = hub.handle.clone();
        hub_handle.set_state(SessionState::Ready);
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [9u8; 16])
            .unwrap();
        // `Open` is a control record: give the peer the stream first, then the
        // node queue holds business records only.
        let open = session.outbound.try_recv().expect("the Open record");
        let open_bytes = open.as_bytes().to_vec();
        drop(open);
        let _ = hub_handle.feed_lossy(&open_bytes);

        let staged = node.submission().staged_business_capacity();
        let chunk = vec![0x61u8; 1024];
        for _ in 0..staged {
            assert_eq!(
                node.send_data_business(stream_id, &chunk).unwrap(),
                chunk.len(),
                "every record must fit the peer's initial credit"
            );
        }
        assert_eq!(
            node.submission().live_business_instances(),
            staged,
            "the case must bind the staging cache, not another budget"
        );
        let lifecycle_before = node.stream_lifecycle_counts();
        let offsets_before = node.offsets(stream_id).unwrap();
        let packet_no_before = node.next_packet_no();

        // The refusal is honest: no latch, no lifecycle edge, no offset move and
        // no packet-number allocation (the counting check precedes mint/reserve).
        let first = node.send_fin_business(stream_id).unwrap_err();
        assert!(
            matches!(
                first,
                SessionError::Submission(SubmissionError::StagingFull)
            ),
            "the refusal must be the transient staging one, got {first:?}"
        );
        assert_eq!(
            node.stream_lifecycle_counts().fins_sent,
            lifecycle_before.fins_sent,
            "a refused Fin must not declare a lifecycle edge"
        );
        assert_eq!(
            node.offsets(stream_id),
            Some(offsets_before),
            "a refused Fin must not move the send offset"
        );
        assert_eq!(
            node.next_packet_no(),
            packet_no_before,
            "the counting refusal must not allocate or burn a packet number"
        );
        assert_eq!(
            node.submission().live_business_instances(),
            staged,
            "the refusal must consume no staged identity"
        );
        // A retry is a fresh attempt, not a silent `Ok` from a poisoned latch.
        let second = node.send_fin_business(stream_id).unwrap_err();
        assert!(
            matches!(
                second,
                SessionError::Submission(SubmissionError::StagingFull)
            ),
            "a latched refusal would answer Ok here; got {second:?}"
        );

        // Release one real staging slot in the carrier's production order. The
        // queue permit returns at `into_instance`, the physical attempt happens
        // in `start`, and dropping the started attempt frees the staged identity.
        let mut queued: Vec<Outbound> = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            queued.push(envelope);
        }
        assert_eq!(
            queued.len(),
            staged,
            "the queue must hold every staged business record"
        );
        let released = queued.remove(0);
        let released_bytes = released.as_bytes().to_vec();
        let prepared = released.into_prepared().expect("business record");
        let instance = prepared.into_instance();
        let mut sink = RecordingSink {
            outcome: RawStart::Accepted,
            seen: Vec::new(),
        };
        let receipt = node.submission().start(instance, &mut sink);
        assert_eq!(
            receipt.outcome,
            StartOutcome::Accepted,
            "the scripted sink accepts the physical start"
        );
        drop(receipt);
        assert_eq!(
            node.submission().live_business_instances(),
            staged - 1,
            "dropping the started attempt must free exactly one staging slot"
        );

        // The retry now really queues the Fin.
        let offset = node.send_fin_business(stream_id).unwrap();
        assert_eq!(offset, offsets_before.0, "Fin names the declared offset");
        assert_eq!(
            node.stream_lifecycle_counts().fins_sent,
            lifecycle_before.fins_sent + 1,
            "exactly one Fin lifecycle edge"
        );
        // Idempotent repeat: same offset, no second record, no second edge.
        assert_eq!(node.send_fin_business(stream_id).unwrap(), offset);
        assert_eq!(
            node.stream_lifecycle_counts().fins_sent,
            lifecycle_before.fins_sent + 1
        );

        let mut tail: Vec<Outbound> = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            tail.push(envelope);
        }
        assert_eq!(
            tail.len(),
            1,
            "the retry must queue exactly one record (the Fin)"
        );
        assert!(
            matches!(
                tail[0].provenance(),
                OutboundProvenance::Business {
                    lane: BusinessLane::Fin,
                    ..
                }
            ),
            "the queued record must be the Fin"
        );

        // Hand every record to the peer in wire order: the released record's
        // bytes, the records still queued locally, then the Fin.
        let _ = hub_handle.feed_lossy(&released_bytes);
        for envelope in &queued {
            let _ = hub_handle.feed_lossy(envelope.as_bytes());
        }
        let _ = hub_handle.feed_lossy(tail[0].as_bytes());
        let mut fin_events = 0usize;
        let mut peer_final_offset = None;
        while let Ok(event) = hub.events.try_recv() {
            if let SessionEvent::Fin(fields) = event {
                fin_events += 1;
                peer_final_offset = Some(fields.final_offset);
            }
        }
        assert_eq!(fin_events, 1, "the peer must see exactly one Fin");
        assert_eq!(peer_final_offset, Some(offset));
        assert_eq!(
            hub_handle.offsets(stream_id).map(|offsets| offsets.2),
            Some(offset),
            "the peer must receive every byte the Fin declares"
        );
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

    #[test]
    fn last_staging_slot_commits_the_prepared_prefix_without_burning_retries() {
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        let mut peer = Session::new(hub_config(), keys());
        node.set_state(SessionState::Ready);
        peer.handle.set_state(SessionState::Ready);
        let (id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [9; 16])
            .unwrap();
        assert!(peer
            .handle
            .feed_lossy(session.outbound.try_recv().unwrap().as_bytes()));
        let capacity = node.submission().staged_business_capacity();
        for _ in 1..capacity {
            assert_eq!(node.send_data_business(id, b"x").unwrap(), 1);
        }
        let first_packet = node.next_packet_no().unwrap();
        let mut pending = vec![0x41; MAX_TCP_PAYLOAD];
        pending.extend_from_slice(b"tail");
        let mut expected = vec![b'x'; capacity - 1];
        expected.extend_from_slice(&pending);
        for _ in 0..2 {
            assert_eq!(
                push_pending_business(&node, id, &mut pending),
                PushOutcome::Backpressure
            );
            assert_eq!(pending, b"tail");
            assert_eq!(node.next_packet_no(), Some(first_packet + 1));
            assert_eq!(node.offsets(id).unwrap().0, (expected.len() - 4) as u64);
            assert_eq!(node.submission().live_business_instances(), capacity);
        }
        let mut sink = RecordingSink {
            outcome: RawStart::Accepted,
            seen: Vec::new(),
        };
        let mut forward = |item: Outbound| {
            let data = item.as_bytes().to_vec();
            let instance = item.into_prepared().unwrap().into_instance();
            assert_eq!(
                node.submission().start(instance, &mut sink).outcome,
                StartOutcome::Accepted
            );
            assert!(peer.handle.feed_lossy(&data));
        };
        forward(session.outbound.try_recv().unwrap());
        assert_eq!(
            push_pending_business(&node, id, &mut pending),
            PushOutcome::Drained
        );
        assert!(pending.is_empty());
        assert_eq!(node.next_packet_no(), Some(first_packet + 2));
        assert_eq!(node.offsets(id).unwrap().0, expected.len() as u64);
        while let Ok(item) = session.outbound.try_recv() {
            forward(item);
        }
        let mut received = Vec::new();
        for event in drain_events(&mut peer) {
            if let SessionEvent::Data { payload, .. } = event {
                received.extend_from_slice(&payload);
            }
        }
        assert_eq!(received, expected);
        assert_eq!(node.submission().live_business_instances(), 0);
    }

    #[test]
    fn full_history_preserves_pending_bytes_and_retries_fin_once_after_expiry() {
        let mut session = Session::new(budgeted_config(Side::Node, 4096, 1024), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [9; 16])
            .unwrap();
        drop(session.outbound.try_recv().unwrap());
        let core = node.submission();
        let capacity = core.snapshot().history_capacity;
        assert!(capacity > 0);
        let start = Instant::now();
        let mut sink = RecordingSink {
            outcome: RawStart::Accepted,
            seen: Vec::new(),
        };
        // Advance a distinct timestamp per real start. No staged item or
        // carrier permit is held when we hit the bounded history.
        for index in 0..capacity {
            core.set_test_clock(Some(start + Duration::from_millis(index as u64)));
            assert_eq!(node.send_data_business(id, b"x").unwrap(), 1);
            let queued = session.outbound.try_recv().unwrap();
            let instance = queued.into_prepared().unwrap().into_instance();
            assert_eq!(
                core.start(instance, &mut sink).outcome,
                StartOutcome::Accepted
            );
        }
        core.set_test_clock(Some(start + Duration::from_secs(1)));
        let before = core.snapshot();
        assert_eq!(before.history_len, capacity);
        assert_eq!(core.live_business_instances(), 0);
        let packet = node.next_packet_no();
        let mut pending = b"tail".to_vec();
        for _ in 0..2 {
            assert_eq!(
                push_pending_business(&node, id, &mut pending),
                PushOutcome::Backpressure
            );
            assert_eq!(pending, b"tail");
            assert!(matches!(
                node.send_fin_business(id),
                Err(SessionError::Submission(SubmissionError::Budget(
                    BudgetAdmissionError::HistoryFull {
                        recheck_at: Some(_)
                    }
                )))
            ));
            assert_eq!(node.next_packet_no(), packet);
            assert_eq!(node.offsets(id).unwrap().0, capacity as u64);
            assert_eq!(node.stream_lifecycle_counts().fins_sent, 0);
            assert_eq!(core.snapshot(), before);
            assert!(session.outbound.try_recv().is_err());
        }
        core.set_test_clock(before.next_change_at);
        assert_eq!(
            push_pending_business(&node, id, &mut pending),
            PushOutcome::Drained
        );
        assert!(pending.is_empty());
        let offset = capacity as u64 + 4;
        assert_eq!(node.send_fin_business(id).unwrap(), offset);
        assert_eq!(node.send_fin_business(id).unwrap(), offset);
        assert_eq!(node.stream_lifecycle_counts().fins_sent, 1);
        assert_eq!(node.next_packet_no(), Some(packet.unwrap() + 2));
        assert!(!SessionError::Submission(SubmissionError::Budget(
            BudgetAdmissionError::HistoryFull { recheck_at: None }
        ))
        .is_retryable_stream_submission());
        assert!(!SessionError::Submission(SubmissionError::Budget(
            BudgetAdmissionError::AllowanceExhausted {
                recheck_at: before.next_change_at
            }
        ))
        .is_retryable_stream_submission());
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

    /// E2 (R18 Post892): a refused queue-budget retry must consume no `packet_no`.
    ///
    /// The retry that exposed this is the Hub exit's refused push:
    /// `push_pending_business` is synchronous, so a `QueueFull` refusal is handed
    /// back to a caller that waits for the queue release and retries — at most once
    /// per its 250 ms safety-net wake, i.e. four times a second. A
    /// sealed-then-reserved producer burned one irreversible `packet_no` on every
    /// one of those retries (the instance drop rolls the budget back but cannot roll
    /// the allocator back), so a stream that was only congested, never broken, could
    /// walk the direction's allocation frontier towards `REPLAY_MAX_FORWARD_JUMP`;
    /// the retry then turns into `ForwardGapExceeded` -> `push` `Failed` -> stream
    /// `Reset`. Charging the queue budget first makes the refusal zero-consumption,
    /// which is the property this test pins for both the data record and the
    /// half-close.
    #[test]
    fn a_refused_queue_budget_retry_consumes_no_packet_number() {
        let mut session = Session::new(budgeted_config(Side::Node, 4096, 1024), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        // Give the Open's lane budget back, so the case starts from a known queue.
        while session.outbound.try_recv().is_ok() {}
        let before = node.next_packet_no().expect("the allocator is live");
        let mut accepted = 0u64;
        let mut refused = 0u64;
        for _ in 0..16 {
            match node.send_data_business(stream_id, &[0x5Au8; 1024]) {
                Ok(take) => {
                    assert_eq!(take, 1024, "the whole chunk must fit the retention floor");
                    accepted += 1;
                }
                Err(SessionError::QueueFull { lane, .. }) => {
                    assert_eq!(lane, "data", "the case must exercise the queue budget");
                    refused += 1;
                }
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
        }
        assert!(accepted > 0, "the data lane never accepted a record");
        assert!(refused > 0, "the data lane never reached its budget");
        assert_eq!(
            node.next_packet_no(),
            Some(before + accepted),
            "each accepted record allocates exactly one packet_no and each refused \
             retry must allocate none: accepted={accepted}, refused={refused}"
        );
        // The reviewer's own measure: the submission authority counts an abandoned
        // allocation as `burned`. Pre-fix every refused retry incremented it; the fix
        // must leave it at exactly zero even though 14 pushes were refused.
        assert_eq!(
            node.submission().exposure_snapshot().2,
            0,
            "no allocation may be burned by a queue-budget refusal: refused={refused}"
        );

        // The half-close is the Hub exit's other refused push. A `QueueFull` is
        // terminal for the half-close, so the retry loop is not its shape; it still
        // must not burn a number for a record that never reached the queue. The data
        // lane is narrowed to a single byte here so the Fin's own envelope (a few
        // dozen bytes) is the record that cannot be afforded: `business_available`
        // stays true, and the `Open` still goes out on control's reserve.
        let mut fin_session = Session::new(budgeted_config(Side::Node, 1025, 1024), keys());
        let fin_node = fin_session.handle.clone();
        fin_node.set_state(SessionState::Ready);
        let (fin_stream, _) = fin_node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        while fin_session.outbound.try_recv().is_ok() {}
        let before_fin = fin_node.next_packet_no();
        let fin_refusal = fin_node.send_fin_business(fin_stream).unwrap_err();
        assert!(
            matches!(&fin_refusal, SessionError::QueueFull { lane, .. } if *lane == "data"),
            "a data lane that cannot afford the Fin must refuse it: {fin_refusal:?}"
        );
        assert_eq!(
            fin_node.next_packet_no(),
            before_fin,
            "a refused Fin must not burn a packet_no either"
        );
    }

    #[test]
    fn refused_typed_control_preserves_packet_number() {
        let mut session = Session::new(node_config(), keys());
        let handle = session.handle.clone();
        let mut owners = Vec::new();
        for _ in 0..crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            handle
                .send_control_typed(
                    MessageKind::Ping,
                    crate::message::empty_metadata(),
                    Vec::new(),
                    None,
                )
                .unwrap();
            owners.push(session.outbound.try_recv().unwrap());
        }
        let before = handle.next_packet_no();
        for _ in 0..20 {
            assert!(matches!(
                handle.send_control_typed(
                    MessageKind::Ping,
                    crate::message::empty_metadata(),
                    Vec::new(),
                    None,
                ),
                Err(SessionError::ControlStagingFull(_))
            ));
        }
        assert_eq!(
            handle.next_packet_no(),
            before,
            "refusal must precede sealing"
        );
        drop(owners);
        handle
            .send_control_typed(
                MessageKind::Ping,
                crate::message::empty_metadata(),
                Vec::new(),
                None,
            )
            .unwrap();
        assert_eq!(handle.next_packet_no(), before.map(|number| number + 1));
    }

    #[test]
    fn refused_legacy_control_preserves_packet_number() {
        let mut session = Session::new(node_config(), keys());
        let handle = session.handle.clone();
        let mut owners = Vec::new();
        for _ in 0..crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            handle.send_pong().unwrap();
            owners.push(session.outbound.try_recv().unwrap());
        }
        let before = handle.next_packet_no();
        for _ in 0..20 {
            assert!(matches!(
                handle.send_pong(),
                Err(SessionError::ControlStagingFull(_))
            ));
        }
        assert_eq!(
            handle.next_packet_no(),
            before,
            "refusal must precede sealing"
        );
        drop(owners);
        handle.send_pong().unwrap();
        assert_eq!(handle.next_packet_no(), before.map(|number| number + 1));
    }

    #[test]
    fn ordinary_control_admission_is_shared_and_released_by_the_outbound_owner() {
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        let mut owners = Vec::new();
        for index in 0..crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            if index == 0 {
                node.send_control_typed(
                    MessageKind::Ping,
                    crate::message::empty_metadata(),
                    Vec::new(),
                    None,
                )
                .expect("typed control should consume one shared staging slot");
            } else {
                node.send_ping()
                    .expect("legacy control should consume one shared staging slot");
            }
            owners.push(session.outbound.try_recv().expect("queued control owner"));
        }
        let snapshot = node.liability_ownership_snapshot();
        assert_eq!(
            snapshot.staged_ordinary_control_instances,
            crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS
        );
        assert_eq!(
            snapshot.staged_total_instances,
            crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS
        );
        assert!(matches!(
            node.send_control_typed(
                MessageKind::Ping,
                crate::message::empty_metadata(),
                Vec::new(),
                None,
            ),
            Err(SessionError::ControlStagingFull(_))
        ));

        drop(owners.remove(0));
        node.send_control_typed(
            MessageKind::Ping,
            crate::message::empty_metadata(),
            Vec::new(),
            None,
        )
        .expect("dropping the final outbound owner returns its slot");
        assert_eq!(
            node.liability_ownership_snapshot()
                .staged_ordinary_control_instances,
            crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS
        );

        let payload = session
            .outbound
            .try_recv()
            .expect("replacement outbound owner")
            .into_payload();
        let payload_clone = payload.clone();
        drop(payload);
        assert_eq!(
            node.liability_ownership_snapshot()
                .staged_ordinary_control_instances,
            crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS
        );
        drop(payload_clone);
        assert_eq!(
            node.liability_ownership_snapshot()
                .staged_ordinary_control_instances,
            crate::liability::ORDINARY_CONTROL_RESERVE_SLOTS - 1
        );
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
        node.send_ping()
            .expect("a keepalive must survive a full data lane");
        node.send_reset(stream_id, ResetReason::ProtocolError)
            .expect("a Reset must survive a full data lane");
    }

    /// Control's reserve is a ledger of its own, pinned with the data lane unable to
    /// afford a single record.
    ///
    /// The test above is weaker than it reads, and measurably so: a refusal only
    /// proves the leftover data budget is smaller than the record that was refused,
    /// and filling with 1 KiB records can leave hundreds of bytes — more than a `Ping`
    /// needs. Deleting the fallback to `control_budget` in `SessionHandle::reserve`
    /// left every one of the 192 engine tests green (`r08-e4-mutationB-control-reserve-2`).
    /// Here the reserved control queue is wider than the whole carrier lane, so the data
    /// budget derives to zero and nothing at all fits there: the reserve is the only
    /// ledger that *can* pay, and the assertions below pin both halves — control is
    /// still admitted, and it is charged to the reserve byte-for-byte rather than to
    /// the data lane.
    #[test]
    fn the_control_reserve_pays_when_the_data_lane_cannot_afford_a_record() {
        let mut config = budgeted_config(Side::Node, 65536, 4096);
        config.queue_window_bytes = Some(1);
        let mut session = Session::new(config, keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        assert_eq!(
            session.handle.inner.data_budget.available_permits(),
            0,
            "the fixture's data lane must be unable to afford any record"
        );

        let reserve_before = session.handle.inner.control_budget.available_permits();
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("an Open is control: the reserve must pay when the data lane cannot");
        let data_error = node
            .send_data(stream_id, &[0u8; 1])
            .expect_err("one byte of data budget cannot afford a data record");
        assert!(
            matches!(&data_error, SessionError::QueueFull { lane, .. } if *lane == "data"),
            "the data lane must refuse on its own budget: {data_error:?}"
        );
        node.send_ping()
            .expect("a keepalive must be paid by control's own reserve");

        // Exact accounting, read before the queue is drained: draining is what returns
        // the permits, so the figures have to be taken while the records are queued.
        let reserve_after = session.handle.inner.control_budget.available_permits();
        assert!(
            reserve_after < reserve_before,
            "the reserve must have paid for the two control records"
        );
        let mut control_bytes = 0usize;
        let mut control_records = 0usize;
        while let Ok(envelope) = session.outbound.try_recv() {
            assert!(
                !envelope.is_bulk(),
                "an `Open` and a `Ping` are both control"
            );
            control_bytes += envelope.as_bytes().len();
            control_records += 1;
        }
        assert_eq!(control_records, 2, "both control records must be queued");
        assert_eq!(
            reserve_before - reserve_after,
            control_bytes,
            "the reserve must be charged exactly the control bytes"
        );
        assert_eq!(
            session.handle.inner.data_budget.available_permits(),
            0,
            "control must not have spent the data lane"
        );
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
    /// The payload lane is byte-fair, not merely turn-fair (DESIGN §6.8).
    ///
    /// A per-envelope rotation still lets a large flow dominate: a stream with a
    /// burst of records is served once per record while a stream with one record is
    /// served once, which is right only when records have the same size. The lane
    /// therefore credits each stream one byte quantum per pass, and the observable
    /// consequence is that a stream whose whole queue fits inside one quantum is
    /// served *before* the next stream is visited at all.
    ///
    /// Thirty 1 KiB records (30 KiB, well under one quantum) must therefore all be
    /// served before the second stream's first record. A per-turn scheduler would
    /// interleave them `1 2 1 2 …`, which is exactly what this pins.
    ///
    /// The test drives [`OutboundSender::send_on_stream`] against the real queue
    /// rather than the private scheduler, so what it pins is the lane a carrier
    /// actually drains.
    #[test]
    fn the_payload_lane_serves_a_whole_quantum_before_the_next_streams_turn() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..30 {
            sender
                .send_on_stream(1, Outbound::sized(b'a', 1024, true))
                .expect("the lane is open");
        }
        sender
            .send_on_stream(2, Outbound::sized(b'b', 1024, true))
            .expect("the lane is open");

        let mut order = Vec::new();
        let mut bytes = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
            bytes.push(envelope.as_bytes().len());
        }
        assert_eq!(order.len(), 31, "every queued record must be served");
        assert_eq!(
            order.iter().position(|tag| *tag == b'b'),
            Some(30),
            "the second stream's turn must wait for the first stream's whole quantum"
        );
        assert_eq!(
            bytes.iter().take(30).sum::<usize>(),
            30 * 1024,
            "byte service, not envelope count, is what the pass spends"
        );
    }

    /// A stream whose queue exceeds one quantum is served in bounded passes.
    ///
    /// This is the other half of byte fairness: the lane may not drain a large flow
    /// to completion before serving anyone else. Ten 64 KiB records are ~640 KiB, so
    /// the first pass can afford only `quantum / 64 KiB` of them; the short stream
    /// must be served inside that same pass sequence rather than after the whole
    /// burst.
    #[test]
    fn a_stream_larger_than_one_quantum_is_served_in_bounded_passes() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..10 {
            sender
                .send_on_stream(11, Outbound::sized(b'p', 64 * 1024, true))
                .expect("the lane is open");
        }
        sender
            .send_on_stream(13, Outbound::sized(b'q', 1024, true))
            .expect("the lane is open");

        let mut order = Vec::new();
        let mut first_pass_bytes = 0usize;
        while let Ok(envelope) = queue.try_recv() {
            let tag = envelope.as_bytes()[0];
            let len = envelope.as_bytes().len();
            if tag == b'q' {
                break;
            }
            first_pass_bytes += len;
            order.push(tag);
        }
        assert!(
            first_pass_bytes < 10 * 64 * 1024,
            "the large stream must not drain completely before the short one is served"
        );
        assert!(
            first_pass_bytes <= DATA_LANE_QUANTUM_BYTES,
            "one pass must not spend more than a quantum: {first_pass_bytes}"
        );
        assert!(
            first_pass_bytes + 64 * 1024 > DATA_LANE_QUANTUM_BYTES,
            "the pass must spend its whole quantum before yielding: {first_pass_bytes}"
        );
        assert!(
            order.iter().all(|tag| *tag == b'p'),
            "order within the stream"
        );
    }

    /// R08 F1: the data lane reports the rotation entry each served record was queued
    /// under, so a carrier can hold one entry's order while it serves another.
    ///
    /// The tag is the producer's own `stream_id` from [`OutboundSender::send_on_stream`]
    /// and the shared unnamed entry for an untagged bulk send; nothing else is exposed
    /// and no budget, credit or ordering decision reads it. A carrier that had to parse
    /// the sealed envelope to recover this would be inventing a wire dependency, so the
    /// tag is asserted here against the real lane a carrier drains.
    #[test]
    fn the_payload_lane_reports_the_entry_it_served() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..2 {
            sender
                .send_on_stream(7, Outbound::sized(b'a', 64, true))
                .expect("the lane is open");
        }
        sender
            .send_on_stream(9, Outbound::sized(b'b', 64, true))
            .expect("the lane is open");
        // An untagged bulk send is the shared "unnamed" entry, not a fabricated id.
        sender
            .send(Outbound::sized(b'c', 64, true))
            .expect("the lane is open");
        // Control shares the same reportable shape: `None`, because it rotates nothing,
        // and the queue still serves it before any bulk record.
        sender
            .send(Outbound::sized(b'k', 8, false))
            .expect("the lane is open");
        let control = queue.try_recv().expect("the control record comes first");
        assert_eq!(control.as_bytes()[0], b'k');

        let (_control, mut data) = queue.split();
        let mut seen = Vec::new();
        while let Ok((entry, envelope)) = data.try_recv_tagged() {
            seen.push((entry, envelope.as_bytes()[0]));
        }
        assert_eq!(
            seen,
            vec![
                (Some(7), b'a'),
                (Some(7), b'a'),
                (Some(9), b'b'),
                (None, b'c')
            ],
            "the lane must report each record's own rotation entry, in service order"
        );
    }

    /// One stream's records stay in their own order, whatever else is queued.
    ///
    /// This is the constraint that makes the rotation legal at all: §7.2 orders `Data`,
    /// `Fin` and the `Ready` that readies them against one stream's byte stream, so a
    /// scheduler that reordered *within* a stream would trade one bug for another.
    /// Both streams' queues fit inside one quantum, so each is served as a block and
    /// the bytes inside each block keep their enqueue order.
    #[test]
    fn a_streams_own_records_keep_their_order() {
        let (sender, mut queue) = outbound_lanes();
        for tag in *b"abc" {
            sender
                .send_on_stream(4, Outbound::sized(tag, 4096, true))
                .expect("the lane is open");
            sender
                .send_on_stream(6, Outbound::sized(tag.to_ascii_uppercase(), 4096, true))
                .expect("the lane is open");
        }

        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order, b"abcABC",
            "each stream keeps its own order across the byte-fair passes"
        );
    }

    /// Two equally loaded streams each get a turn within one quantum.
    ///
    /// Both queues are far below one quantum, so the first pass serves the first
    /// stream and then the second: neither stream is starved, and the pass boundary
    /// is the quantum rather than a single envelope.
    #[test]
    fn the_payload_lane_serves_both_waiting_streams_within_one_quantum() {
        let (sender, mut queue) = outbound_lanes();
        for _ in 0..3 {
            sender
                .send_on_stream(7, Outbound::sized(b'x', 2048, true))
                .expect("the lane is open");
            sender
                .send_on_stream(9, Outbound::sized(b'y', 2048, true))
                .expect("the lane is open");
        }
        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order, b"xxxyyy",
            "both streams are served inside the first pass, neither starving"
        );
    }

    /// A payload record that names no stream still takes a turn and keeps its order.
    ///
    /// The engine tags every stream-bound payload record (`Data`, `Fin`,
    /// `OpenResult`, `Ready`), so this entry is what remains for a producer that writes
    /// straight to the lane through [`OutboundSender::send`] — a datagram, whose ordering
    /// against other streams §7.4 does not constrain, or a caller holding pre-sealed
    /// bytes. It is a rotation entry rather than a bypass, so such records keep their own
    /// arrival order and cannot overtake a stream that was already waiting.
    #[test]
    fn an_unnamed_payload_record_takes_its_turn_and_keeps_its_place() {
        let (sender, mut queue) = outbound_lanes();
        sender
            .send_on_stream(3, Outbound::sized(b'a', 1024, true))
            .expect("the lane is open");
        sender
            .send(Outbound::sized(b'f', 1024, true))
            .expect("the lane is open");
        sender
            .send(Outbound::sized(b'g', 1024, true))
            .expect("the lane is open");
        sender
            .send_on_stream(3, Outbound::sized(b'b', 1024, true))
            .expect("the lane is open");

        let mut order = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            order.push(envelope.as_bytes()[0]);
        }
        assert_eq!(
            order, b"abfg",
            "the unnamed entry is a rotation entry of its own: it keeps its arrival \
             order and the stream's records keep theirs"
        );
    }

    /// [`SessionHandle::queue_residency`] reports each bounded pool and returns to
    /// its baseline when the owner is released.
    ///
    /// This is the engine half of R08's residence account: the numbers have to be the
    /// pools' real current values (not the configured caps), and a normal stream
    /// teardown has to bring every one of them back — which is what makes "the
    /// queue holds what it says it holds" checkable instead of a claim.
    #[test]
    fn queue_residency_tracks_the_bounded_pools_and_returns_to_baseline() {
        let mut config = node_config();
        config.session_window_bytes = 256 * 1024;
        let mut session = Session::new(config, keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);

        let baseline = node.queue_residency();
        assert_eq!(baseline.data_queued_bytes, 0);
        assert_eq!(baseline.control_queued_bytes, 0);
        assert_eq!(baseline.flow_granted_bytes, 0);
        assert_eq!(baseline.retransmit_bytes, 0);
        assert_eq!(baseline.reorder_bytes, 0);
        assert_eq!(baseline.streams, 0);
        assert!(
            baseline.event_slots_used >= 1,
            "the Ready transition queued its notification, and the snapshot counts it"
        );
        assert!(
            baseline.event_slots_capacity > 0,
            "the event FIFO's bound is fixed at construction"
        );
        // The two per-stream pools are bounded by the configured stream cap, not by
        // how many streams happen to be open: this is what lets a caller build a
        // finite engine bound without assuming a live stream count.
        assert!(baseline.max_streams > 0, "the configured stream cap");
        assert_eq!(
            baseline.retransmit_capacity_bytes,
            baseline.max_streams as u64 * RETRANSMIT_BUFFER_BYTES as u64,
            "retransmit capacity = stream cap × the per-stream §7.3 hold"
        );
        assert_eq!(
            baseline.reorder_capacity_bytes,
            baseline.max_streams as u64 * REORDER_BUFFER_BYTES as u64,
            "reorder capacity = stream cap × the per-direction §7.3 total"
        );
        // The EventFifo payload is an explicit conservative allowance, and the whole
        // engine figure is sealed pools + that allowance (never a byte measurement).
        assert_eq!(
            baseline.event_bytes_upper_bound(),
            baseline.event_slots_capacity as u64 * wsnet_limits::MAX_CARRIER_RECORD as u64,
            "the FIFO allowance is the shipped slot cap × the largest legal record"
        );
        assert_eq!(
            baseline.resident_bytes_upper_bound(),
            baseline.sealed_bytes_upper_bound() + baseline.event_bytes_upper_bound(),
            "the engine-owned ceiling includes the EventFifo allowance"
        );
        assert_eq!(
            baseline.observed_resident_bytes_upper_bound(),
            baseline.event_slots_used as u64 * wsnet_limits::MAX_CARRIER_RECORD as u64,
            "with no sealed bytes, the observed sample is the observed slots' allowance"
        );

        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("the session admits the Open");
        let opened = node.queue_residency();
        assert_eq!(opened.streams, 1);
        assert!(
            opened.flow_granted_bytes > 0,
            "opening a stream charges its window to the session ledger"
        );
        assert!(
            opened.data_queued_bytes + opened.control_queued_bytes > 0,
            "the queued Open holds lane budget until a carrier writes it"
        );

        while session.outbound.try_recv().is_ok() {}
        let drained = node.queue_residency();
        assert_eq!(
            drained.data_queued_bytes + drained.control_queued_bytes,
            0,
            "writing the Open returns its lane permit"
        );
        assert_eq!(drained.control_queued_bytes, 0);
        assert_eq!(drained.flow_granted_bytes, opened.flow_granted_bytes);

        node.send_data(stream_id, &[7u8; 8192])
            .expect("the data fits the granted window");
        let with_data = node.queue_residency();
        assert!(with_data.data_queued_bytes > 0, "the data record is queued");
        assert!(
            with_data.retransmit_bytes >= 8192,
            "the unacknowledged block is retained for recovery"
        );

        while session.outbound.try_recv().is_ok() {}
        let written = node.queue_residency();
        assert_eq!(written.data_queued_bytes, 0, "the carrier wrote the record");
        assert!(
            written.retransmit_bytes >= 8192,
            "retention lasts until authenticated progress, not until the write"
        );

        node.close_stream(stream_id);
        let closed = node.queue_residency();
        assert_eq!(closed.streams, 0);
        assert_eq!(closed.flow_granted_bytes, 0, "the flow window is returned");
        assert_eq!(closed.retransmit_bytes, 0);
        assert_eq!(closed.reorder_bytes, 0);
        assert_eq!(closed.data_queued_bytes, 0);
        assert_eq!(closed.event_slots_used, baseline.event_slots_used);
    }

    /// R18O: `close_stream` publishes the retirement edge exactly when the engine has
    /// forgotten the stream, so a carrier that still owns that stream's business bytes
    /// can be woken by the release itself instead of waiting for a submission-budget
    /// change that may never come (`AllowanceExhausted { recheck_at: None }`).
    #[tokio::test]
    async fn closing_a_stream_wakes_the_retirement_observer() {
        let mut config = node_config();
        config.session_window_bytes = 256 * 1024;
        let session = Session::new(config, keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let mut retired = node.subscribe_stream_retirement();
        assert!(
            !retired.has_changed().expect("the observer channel is open"),
            "no stream has retired yet"
        );
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("the session admits the Open");
        assert!(
            node.stream_numbers(stream_id).is_some(),
            "the engine owns the live stream before the release"
        );
        node.close_stream(stream_id);
        assert!(
            node.stream_numbers(stream_id).is_none(),
            "the engine has forgotten the stream the observer will be told about"
        );
        tokio::time::timeout(Duration::from_secs(1), retired.changed())
            .await
            .expect("close_stream must publish the retirement edge")
            .expect("the observer channel stays open");
    }

    #[cfg(feature = "test-stream-receipt")]
    #[test]
    fn final_stream_evidence_only_copies_real_edges_after_last_drop() {
        let session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let probe = node.owner_probe();
        let (id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("admit stream");
        let live = node.stream_phase_trace();
        assert!(live.entries.iter().any(|e| e.stream_id == id));
        drop(session);
        assert!(probe.final_stream_evidence().is_none());
        drop(node);
        // Dropping an unclosed stream must not manufacture a Retired edge.
        assert_eq!(probe.final_stream_evidence(), Some((&live, 0, 1)));
    }

    /// The owner probe is non-owning: a deliberately held core owner keeps every
    /// endpoint open, and only a *natural* last drop — never a manual clear or a
    /// cache reset — flips the receipt (R10 E2-d negative control).
    ///
    /// The probe itself is also required to be harmless: it stays readable across
    /// the release and cannot postpone it.
    #[test]
    fn owner_probe_reports_no_release_while_an_owner_is_alive() {
        let mut config = node_config();
        config.session_window_bytes = 256 * 1024;
        let session = Session::new(config, keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("the session admits the Open");
        node.send_data(stream_id, &[7u8; 8192])
            .expect("the data fits the granted window");

        let probe = node.owner_probe();
        let live = probe.bytes_in_use();
        assert!(
            live.0 > 0,
            "the queued data record really holds lane budget: {live:?}"
        );
        let residency = node.queue_residency();
        assert_eq!(
            live.0 + live.1,
            residency.data_queued_bytes + residency.control_queued_bytes,
            "the probe reads the engine's own queue_residency figures, not a copy"
        );
        assert!(
            probe.fifo_slots_at_producer_drop().is_none(),
            "no producer drop has happened, so no drop-edge snapshot exists"
        );
        assert!(!probe.inner_fields_dropped());
        assert!(!probe.fifo_deallocated());
        assert!(!probe.all_owners_released());

        // A deliberately held core owner: this `SessionHandle` clone is a real
        // strong owner of `Inner`, and the probe must still report not-released
        // while it lives, with the real figures unchanged.
        let held = node.clone();
        assert!(
            !probe.all_owners_released(),
            "a held SessionHandle owns Inner"
        );
        assert!(!probe.inner_fields_dropped());
        assert_eq!(
            probe.bytes_in_use(),
            live,
            "the held owner's bytes are real"
        );
        drop(held);
        assert!(
            !probe.all_owners_released(),
            "the Session's own queue/event halves still own their endpoints"
        );

        // Only natural drops follow. The raw `Session` owns the outbound queue
        // receiver and the event consumer half; dropping it returns the lane
        // permits even though `Inner` is still alive, which is exactly why the
        // release verdict needs the after-fields receipt as well.
        let observed_slots = probe
            .fifo_slots_at_producer_drop()
            .unwrap_or_else(|| node.queue_residency().event_slots_used);
        assert!(observed_slots > 0, "the fixture queues at least one event");
        drop(session);
        let after_queue = probe.bytes_in_use();
        assert_eq!(
            after_queue.0 + after_queue.1,
            0,
            "dropping the queue receiver really returned the lane permits"
        );
        assert!(
            after_queue.2 > 0,
            "the open stream's granted window is still owned by Inner: {after_queue:?}"
        );
        assert!(
            !probe.all_owners_released(),
            "zero lane bytes alone is not a release: the last owner still holds Inner"
        );
        assert!(!probe.inner_fields_dropped());

        drop(node);
        assert_eq!(
            probe.fifo_slots_at_producer_drop(),
            Some(observed_slots),
            "the drop-edge snapshot is the real slot count, never a fabricated zero"
        );
        assert_eq!(
            probe
                .fifo_queued_at_producer_drop()
                .map(|queued| queued.iter().sum::<usize>()),
            Some(observed_slots),
            "the per-class queued copy agrees with the observed slot count"
        );
        assert_eq!(
            probe.bytes_in_use(),
            (0, 0, 0),
            "every real permit returned"
        );
        assert!(probe.fifo_deallocated(), "the Weak no longer upgrades");
        assert!(
            probe.inner_fields_dropped(),
            "the after-fields receipt fired"
        );
        assert!(probe.all_owners_released());
        // Still readable after the release: the probe did not extend any owner.
        assert_eq!(probe.session_epoch(), node_config().session_epoch);
    }

    /// The receipt is scoped to one session and one epoch: a probe never reports
    /// another session's numbers, and another session's drop never publishes into
    /// this receipt (R10 E2-d isolation).
    #[test]
    fn owner_probe_is_scoped_to_its_own_session_and_epoch() {
        let mut config_a = budgeted_config(Side::Node, 64 * 1024, 4096);
        config_a.session_id = [3u8; 16];
        config_a.session_epoch = [4u8; 16];
        let mut config_b = budgeted_config(Side::Node, 64 * 1024, 4096);
        config_b.session_id = [5u8; 16];
        config_b.session_epoch = [6u8; 16];
        let session_a = Session::new(config_a, keys());
        let session_b = Session::new(config_b, keys());
        let node_a = session_a.handle.clone();
        let node_b = session_b.handle.clone();
        node_a.set_state(SessionState::Ready);
        node_b.set_state(SessionState::Ready);
        let (stream_b, _) = node_b
            .open(Destination::address("b", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("the second session admits its own Open");
        node_b
            .send_data(stream_b, &[9u8; 4096])
            .expect("the second session's data is queued");

        let probe_a = node_a.owner_probe();
        let probe_b = node_b.owner_probe();
        assert_eq!(probe_a.session_id(), [3u8; 16]);
        assert_eq!(probe_a.session_epoch(), [4u8; 16]);
        assert_eq!(probe_b.session_id(), [5u8; 16]);
        assert_eq!(probe_b.session_epoch(), [6u8; 16]);
        assert_ne!(probe_a.session_epoch(), probe_b.session_epoch());
        assert_eq!(
            probe_a.bytes_in_use(),
            (0, 0, 0),
            "session A holds nothing, so B's queued bytes can never appear here"
        );
        let b_live = probe_b.bytes_in_use();
        assert!(
            b_live.0 + b_live.1 > 0,
            "session B's own probe sees B's real held bytes: {b_live:?}"
        );

        drop(session_b);
        drop(node_b);
        assert_eq!(probe_a.bytes_in_use(), (0, 0, 0));
        assert!(
            probe_a.fifo_slots_at_producer_drop().is_none(),
            "B's drop edge never publishes into A's receipt"
        );
        assert!(!probe_a.all_owners_released());

        drop(session_a);
        drop(node_a);
        assert!(
            probe_a.all_owners_released(),
            "A's own owners really released"
        );
    }

    /// The E1 sum is over the pools that really hold bytes, and it must not inflate
    /// itself with the credit ledger.
    ///
    /// This is the assertion that gives `sealed_bytes_upper_bound` a meaning: a session
    /// whose window is fully granted but whose queues are empty has a bound of exactly
    /// zero. A version that folded `flow_granted_bytes` in — the tempting way to make a
    /// "residence" figure look substantial — reports megabytes there instead, which is
    /// the credit-as-memory masquerade the account exists to prevent.
    #[test]
    fn the_sealed_byte_bound_sums_owned_pools_and_excludes_granted_credit() {
        let mut session = Session::new(budgeted_config(Side::Node, 8 * 1024 * 1024, 65536), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .expect("the session admits the Open");
        while session.outbound.try_recv().is_ok() {}

        // A granted window with nothing queued: credit is not residence.
        let granted_only = node.queue_residency();
        assert!(
            granted_only.flow_granted_bytes > 0,
            "the fixture must actually grant a window: {granted_only:?}"
        );
        assert_eq!(
            granted_only.sealed_bytes_upper_bound(),
            0,
            "granted credit is not held bytes: {granted_only:?}"
        );

        // With records held, the bound is exactly the four byte pools and nothing else.
        node.send_data(stream_id, &[7u8; 8192])
            .expect("the data fits the granted window");
        let with_data = node.queue_residency();
        assert!(with_data.data_queued_bytes > 0);
        assert!(with_data.retransmit_bytes >= 8192);
        assert_eq!(
            with_data.sealed_bytes_upper_bound(),
            with_data.data_queued_bytes
                + with_data.control_queued_bytes
                + with_data.retransmit_bytes
                + with_data.reorder_bytes,
            "the bound is the sum of the four owned pools: {with_data:?}"
        );
        assert!(
            with_data.sealed_bytes_upper_bound() < wsnet_limits::SESSION_WINDOW_BYTES,
            "the bound must stay inside the session's own window: {with_data:?}"
        );
        // The EventFifo payload is *not* silently zero: the engine-owned ceiling adds
        // the explicit slot allowance on top of the sealed pools, and it stays a sum
        // of shipped caps rather than a measured RSS.
        assert!(
            with_data.event_slots_capacity > 0 && with_data.event_bytes_upper_bound() > 0,
            "the FIFO payload allowance is part of the engine account: {with_data:?}"
        );
        assert_eq!(
            with_data.resident_bytes_upper_bound(),
            with_data.sealed_bytes_upper_bound() + with_data.event_bytes_upper_bound(),
            "the engine ceiling is exactly sealed pools plus the FIFO allowance: {with_data:?}"
        );

        // Retained recovery bytes are still held after the write, and the bound follows.
        while session.outbound.try_recv().is_ok() {}
        let written = node.queue_residency();
        assert_eq!(written.data_queued_bytes, 0);
        assert_eq!(
            written.sealed_bytes_upper_bound(),
            written.retransmit_bytes,
            "the retained block is what remains owned: {written:?}"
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
            served, b"zzz",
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
        let mut session = Session::new(budgeted_config(Side::Node, 65536, 512), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);

        // Small control messages fit in the data lane, so the reserve stays whole.
        // This legacy assertion is about the core control reserve, not about holding
        // 16 ordinary liability records at once; model a bounded carrier handoff so
        // each real outbound owner is released before producing the next Ping.
        for _ in 0..16 {
            node.send_ping().unwrap();
            let handed_off = session.outbound.try_recv().expect("queued Ping");
            let _owned_payload = handed_off.into_payload();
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
        while session.handle.send_data(stream_id, &[0u8; 512]).is_ok() {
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
            handle.inner.submission.context(),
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
            total += hub.retransmit_from(stream_id, 0).expect("a valid request");
            while hub_session.outbound.try_recv().is_ok() {}
        }
        assert_eq!(
            total, RETRANSMIT_MAX_ATTEMPTS as usize,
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
            hub.retransmit_from(stream_id, 0).expect("a valid request"),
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
        let expected: Vec<u8> = (0..RETRANSMIT_BUFFER_BYTES)
            .map(|index| ((index * 31 + (index / MAX_TCP_PAYLOAD) * 71) % 256) as u8)
            .collect();
        let accepted = node
            .send_data(stream_id, &expected)
            .expect("the initial credit covers the whole buffer");
        assert_eq!(accepted, RETRANSMIT_BUFFER_BYTES);
        // Deliberately lose every original in transit: none reaches the receiver,
        // and no cumulative ACK can release even the oldest retained block.
        let mut original_packets = Vec::new();
        while let Ok(envelope) = node_session.outbound.try_recv() {
            original_packets.push(u64::from_be_bytes(
                envelope.as_bytes()[17..25].try_into().unwrap(),
            ));
        }
        assert!(drain_events(&mut hub_session)
            .into_iter()
            .all(|event| !matches!(event, SessionEvent::Data { .. })));
        assert_eq!(
            node.offsets(stream_id).map(|o| o.0),
            Some(RETRANSMIT_BUFFER_BYTES as u64)
        );

        // Credit, but no acknowledgement: every block is still the sender's
        // responsibility, so there is no room for another.
        grant_credit_without_acknowledging(
            &hub,
            &mut hub_session,
            &node,
            stream_id,
            4 * 1024 * 1024,
        );
        assert!(
            node.offsets(stream_id).expect("the stream exists").1 > RETRANSMIT_BUFFER_BYTES as u64,
            "the grant must have raised the limit, or this test is not about retention"
        );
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
        // Engine-only full-buffer recovery: this does NOT assert that a real
        // carrier is entitled to transmit 256 KiB under the recovery budget.
        // Record count alone misses an oldest block overwritten by newer bytes.
        let mut restored = Vec::new();
        let mut replay_packets = Vec::new();
        while let Ok(envelope) = node_session.outbound.try_recv() {
            let packet = u64::from_be_bytes(envelope.as_bytes()[17..25].try_into().unwrap());
            assert!(
                !original_packets.contains(&packet),
                "replay reused an original packet number"
            );
            assert!(
                !replay_packets.contains(&packet),
                "replay duplicated a packet number"
            );
            replay_packets.push(packet);
            assert!(
                hub.feed_lossy(envelope.as_bytes()),
                "retained replay must authenticate"
            );
            for event in drain_events(&mut hub_session) {
                match event {
                    SessionEvent::Data {
                        stream_id: id,
                        offset,
                        payload,
                    } => {
                        assert_eq!(id, stream_id);
                        assert_eq!(
                            offset as usize,
                            restored.len(),
                            "retained replay skipped or duplicated an offset"
                        );
                        assert!(!payload.is_empty() && payload.len() <= MAX_TCP_PAYLOAD);
                        let end = restored.len() + payload.len();
                        assert!(end <= expected.len());
                        assert_eq!(
                            payload,
                            expected[restored.len()..end],
                            "oldest unacknowledged prefix or later retained block changed at offset {offset}"
                        );
                        restored.extend_from_slice(&payload);
                    }
                    SessionEvent::Reset { .. } => panic!("retained replay reset the stream"),
                    _ => {}
                }
            }
        }
        assert_eq!(replay_packets.len(), expected_blocks);
        assert_eq!(
            restored, expected,
            "full retained recovery did not reconstruct every byte"
        );
        eprintln!("R06 ENGINE-only retention: unacknowledged_bytes={}, replay_blocks={}, oldest_offset=0, exact_restored_bytes={}, fresh_packets={}, configured_flow_window=4194304; no real-carrier budget claim",
            RETRANSMIT_BUFFER_BYTES, expected_blocks, restored.len(), replay_packets.len());
    }

    /// A refusal is a no-op: nothing is queued, nothing is retained, and the send
    /// offset does not move.
    #[tokio::test]
    async fn a_refused_send_leaves_the_stream_untouched() {
        let (node, hub, mut node_session, mut hub_session, stream_id) = wide_window_pair();

        node.send_data(stream_id, &vec![1u8; RETRANSMIT_BUFFER_BYTES])
            .expect("the initial credit covers the whole buffer");
        while node_session.outbound.try_recv().is_ok() {}
        grant_credit_without_acknowledging(
            &hub,
            &mut hub_session,
            &node,
            stream_id,
            4 * 1024 * 1024,
        );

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
        grant_credit_without_acknowledging(
            &hub,
            &mut hub_session,
            &node,
            stream_id,
            4 * 1024 * 1024,
        );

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

    /// The typed submission classification and the engine's frozen lane split
    /// must never disagree about whether a kind is ordered business or true
    /// control — for EVERY kind, including zero-payload Fin/OpenResult/Ready.
    #[test]
    fn typed_traffic_class_matches_the_engine_lane_split_for_every_kind() {
        use crate::recovery_budget::submission::{traffic_class, TrafficClass};
        for kind in MessageKind::ALL {
            assert_eq!(
                matches!(traffic_class(kind), TrafficClass::Business(_)),
                is_bulk(kind),
                "lane classification diverged for {kind:?}"
            );
        }
    }

    // A raw-outcome sink for the typed-accounting tests: records what reached the
    // carrier and reports the scripted classification.
    use crate::recovery_budget::submission::{AuditedSink, RawStart, StartOutcome};

    #[derive(Debug)]
    struct RecordingSink {
        outcome: RawStart,
        seen: Vec<Vec<u8>>,
    }

    impl AuditedSink for RecordingSink {
        fn start(&mut self, envelope: &[u8]) -> RawStart {
            self.seen.push(envelope.to_vec());
            self.outcome
        }
    }

    /// The typed engine path must hand a carrier an accounted item whose identity
    /// the ENGINE created and retained — not a bare `Vec<u8>` a carrier could
    /// re-wrap with an invented identity.
    #[test]
    fn typed_engine_business_envelope_carries_engine_created_identity() {
        use crate::message::empty_metadata;

        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<Outbound>();
        assert_send_sync_static::<PreparedOutbound>();

        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        assert!(node.business_submission_available());
        assert_eq!(node.submission_initialization_error(), None);
        node.send_business(MessageKind::Data, empty_metadata(), vec![7u8; 32], Some(1))
            .expect("typed business send");
        let outbound = session.outbound.try_recv().expect("the typed envelope");
        assert!(outbound.is_bulk());
        let provenance = outbound.provenance();
        assert!(provenance.is_accounted() && !provenance.is_legacy());
        assert_eq!(provenance.lane(), Some(BusinessLane::Data));
        let record = outbound
            .record()
            .expect("the engine minted the identity")
            .clone();
        assert!(
            !record.is_submitted(),
            "queued is not yet physically submitted"
        );
        let declared_bytes = record.payload_bytes();
        assert!(
            declared_bytes >= 32,
            "the declaration covers the encoded record the carrier must write"
        );
        let bytes = outbound.as_bytes().to_vec();
        let prepared = outbound.into_prepared().expect("owned prepared item");
        assert_eq!(prepared.record().unwrap().id(), record.id());
        assert_eq!(prepared.lane(), Some(BusinessLane::Data));
        assert_eq!(&prepared.bytes()[..], &bytes[..]);
        assert_eq!(prepared.generation(), node.current_sender_generation());
        assert!(!node.submission_revoked(prepared.generation(), prepared.attempt()));
        assert_eq!(
            node.submission().snapshot().original_payload,
            declared_bytes
        );
        let instance = prepared.into_instance();
        assert_eq!(instance.packet_no(), 0);
        // Dropping an unstarted instance rolls the pre-reserve back: a queued
        // envelope is not a committed physical attempt.
        drop(instance);
        assert_eq!(node.submission().snapshot().original_payload, 0);
        assert_eq!(node.submission().attempts(), 0);
        assert!(!record.is_submitted());
    }

    /// The typed producer is the same `Data` path with a retained identity: both
    /// producers must agree on credit, retention and the send offset, and differ
    /// only in whether the envelope carries an accounted business original. That is
    /// what lets the Hub switch its live exits over without changing the wire bytes.
    #[test]
    fn typed_and_legacy_data_producers_agree_on_offsets_and_differ_in_identity() {
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [3u8; 16])
            .unwrap();
        while session.outbound.try_recv().is_ok() {}

        assert_eq!(node.send_data_business(stream_id, b"hello").unwrap(), 5);
        let typed = session.outbound.try_recv().expect("the typed Data record");
        assert!(matches!(
            typed.provenance(),
            OutboundProvenance::Business {
                lane: BusinessLane::Data,
                ..
            }
        ));
        let typed_record = typed.record().expect("retained identity").clone();
        assert_eq!(node.offsets(stream_id).map(|offsets| offsets.0), Some(5));
        // The queue holds no committed attempt yet: an enqueued identity is not a
        // physical start.
        assert_eq!(node.submission().attempts(), 0);

        assert_eq!(node.send_data(stream_id, b"world").unwrap(), 5);
        let legacy = session.outbound.try_recv().expect("the legacy Data record");
        assert!(
            legacy.provenance().is_legacy(),
            "the compatibility producer stays explicitly unaccounted"
        );
        assert!(legacy.record().is_none());
        assert_eq!(
            node.offsets(stream_id).map(|offsets| offsets.0),
            Some(10),
            "both producers advance the same stream offset by exactly what was queued"
        );
        // The typed identity is an original of this direction, not a foreign or
        // synthetic record, and the legacy send minted nothing.
        assert!(
            typed_record.payload_bytes() >= 5,
            "the declaration covers the encoded record the carrier must write"
        );
        assert!(!typed_record.is_submitted());
        assert_eq!(node.submission().snapshot().recovery_spent, 0);
    }

    #[cfg(feature = "length-privacy")]
    #[test]
    fn typed_recovery_never_grows_beyond_the_original_padding_charge() {
        for (fund_first, fund_retry) in [(false, true), (true, true), (true, false)] {
            let budget = Arc::new(crate::ExtraBudget::new(4096));
            let mut cfg = node_config();
            cfg.padding = PaddingPolicy::grouped(512).unwrap();
            cfg.extra_budget = Some(Arc::clone(&budget));
            let mut session = Session::new(cfg, keys());
            let node = session.handle.clone();
            node.set_state(SessionState::Ready);
            let (id, _) = node
                .open(Destination::address("a", 1), vec![], Proto::Tcp, [4; 16])
                .unwrap();
            while session.outbound.try_recv().is_ok() {}
            let meta = DataFields {
                stream_id: id,
                offset: 0,
            }
            .to_canonical();
            let overhead = Record::with_payload(MessageKind::Data, meta, vec![0])
                .encoded_len()
                .unwrap()
                - 1;
            let payload = vec![9; 160 - overhead];
            if !fund_first {
                assert!(budget.try_charge(budget.available_in_window()));
            }
            assert_eq!(
                node.send_data_business(id, &payload).unwrap(),
                payload.len()
            );
            let first = session.outbound.try_recv().unwrap();
            let original = first.record().unwrap().clone();
            let declared = original.payload_bytes() as usize;
            assert_eq!(declared > 160, fund_first);
            assert_eq!(first.as_bytes().len(), sealed_envelope_len(declared));
            if !fund_first {
                std::thread::sleep(Duration::from_millis(1050));
                assert_eq!(budget.available_in_window(), 4096);
            }
            if !fund_retry {
                assert!(budget.try_charge(budget.available_in_window()));
            }
            let before = budget.spent_in_window();
            assert_eq!(node.retransmit_from(id, 0).unwrap(), 1);
            let retry = session.outbound.try_recv().unwrap();
            assert!(original.same_original(retry.record().unwrap()));
            assert_eq!(node.submission().snapshot().recovery_spent, 1);
            let expected = if fund_retry { declared } else { 160 };
            assert_eq!(retry.as_bytes().len(), sealed_envelope_len(expected));
            assert_eq!(budget.spent_in_window(), before + (expected - 160) as u64);
            assert_ne!(first.as_bytes(), retry.as_bytes());
        }
    }

    /// A legal recovery of a typed block re-sends the SAME original: the retained
    /// identity is preserved, the cached envelope is new, and exactly one recovery
    /// selection is spent.
    #[test]
    fn typed_recovery_keeps_the_original_identity_and_spends_one_selection() {
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [4u8; 16])
            .unwrap();
        while session.outbound.try_recv().is_ok() {}

        assert_eq!(
            node.send_data_business(stream_id, b"recover me").unwrap(),
            10
        );
        let original = session.outbound.try_recv().expect("the first attempt");
        let record = original.record().expect("retained identity").clone();
        let first_bytes = original.as_bytes().to_vec();
        let record_id = record.id();

        let resent = node
            .retransmit_from(stream_id, 0)
            .expect("a legal recovery");
        assert_eq!(resent, 1, "the retained block is re-sent once");
        let recovered = session.outbound.try_recv().expect("the recovered record");
        assert!(matches!(
            recovered.provenance(),
            OutboundProvenance::Business {
                lane: BusinessLane::Data,
                ..
            }
        ));
        assert_eq!(
            recovered.record().expect("the identity survives").id(),
            record_id,
            "a legal recovery must not mint a second business identity"
        );
        assert_eq!(
            node.submission().snapshot().recovery_spent,
            1,
            "exactly one never-refundable recovery selection is spent"
        );
        assert_ne!(
            recovered.as_bytes(),
            &first_bytes[..],
            "the recovered envelope is a new record, not a replayed one"
        );
    }

    /// The compatibility byte path stays explicit: a carrier must be able to tell
    /// that it holds no accounted identity instead of assuming one.
    #[test]
    fn legacy_byte_path_reports_unaccounted_provenance() {
        use crate::message::empty_metadata;
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        node.send_control(MessageKind::Ping, empty_metadata())
            .unwrap();
        let outbound = session.outbound.try_recv().expect("the legacy Ping");
        assert!(outbound.provenance().is_legacy());
        assert!(!outbound.provenance().is_accounted());
        assert_eq!(outbound.provenance().lane(), None);
        assert!(outbound.record().is_none());
        assert!(
            outbound.into_prepared().is_none(),
            "a bare legacy envelope has no accounted identity to hand over"
        );
        assert_eq!(node.submission().attempts(), 0);
        assert_eq!(node.submission().snapshot().original_payload, 0);

        // A legacy payload-lane byte still records its lane, without claiming
        // accounting: no budget debit, no attempt.
        node.set_state(SessionState::Ready);
        let (stream_id, _) = node
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [1u8; 16])
            .unwrap();
        while session.outbound.try_recv().is_ok() {}
        node.send_data(stream_id, &[0u8; 16]).unwrap();
        let data = session.outbound.try_recv().expect("the legacy Data record");
        assert!(data.provenance().is_legacy());
        assert_eq!(data.provenance().lane(), Some(BusinessLane::Data));
        assert!(data.is_bulk());
        assert_eq!(node.submission().snapshot().original_payload, 0);
        assert_eq!(node.submission().attempts(), 0);
    }

    /// The typed constructors cannot smuggle a message onto the wrong ledger.
    #[test]
    fn typed_lane_constructors_refuse_the_other_lane() {
        use crate::message::empty_metadata;
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        assert!(matches!(
            node.send_business(MessageKind::Progress, empty_metadata(), Vec::new(), None),
            Err(SessionError::WrongLane { .. })
        ));
        assert!(matches!(
            node.send_control_typed(MessageKind::Data, empty_metadata(), vec![1], Some(1)),
            Err(SessionError::WrongLane { .. })
        ));
        node.send_control_typed(MessageKind::Ping, empty_metadata(), Vec::new(), None)
            .unwrap();
        let outbound = session
            .outbound
            .try_recv()
            .expect("the typed control envelope");
        assert!(!outbound.is_bulk());
        assert!(outbound.provenance().is_accounted());
        assert_eq!(outbound.provenance().lane(), None);
        assert!(outbound.record().is_none());
        let mut sink = RecordingSink {
            outcome: RawStart::Accepted,
            seen: Vec::new(),
        };
        let prepared = outbound.into_prepared().expect("typed control is owned");
        assert_eq!(prepared.lane(), None);
        // This fixture intentionally needs the raw submission API, so split the
        // private owner only inside the engine test module and keep both guards
        // alive until every submission assertion has observed the start.
        let PreparedOutbound {
            instance,
            _permit,
            _liability,
            ..
        } = prepared;
        let receipt = node.submission().start(instance, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert_eq!(
            receipt.charge,
            crate::recovery_budget::SubmissionCharge::default()
        );
        assert_eq!(sink.seen.len(), 1);
        assert_eq!(node.submission().attempts(), 1);
        assert_eq!(node.submission().snapshot().original_payload, 0);
    }

    /// Cancellation is shared between the engine handle and the submission gate: a
    /// rebind opens a new generation without resetting budget or packet numbers, and
    /// holding an old envelope cannot revive a revoked capability.
    #[test]
    fn engine_generation_cancellation_is_shared_with_the_submission_gate() {
        use crate::message::empty_metadata;
        let mut session = Session::new(node_config(), keys());
        let node = session.handle.clone();
        node.send_business(MessageKind::Data, empty_metadata(), vec![1u8; 8], Some(1))
            .unwrap();
        let outbound = session.outbound.try_recv().unwrap();
        let prepared = outbound.into_prepared().unwrap();
        let generation = prepared.generation();
        let attempt = prepared.attempt();
        let declared_bytes = prepared.record().unwrap().payload_bytes();
        assert!(node.cancel_sender_generation(generation));
        assert!(!node.cancel_sender_generation(generation), "idempotent");
        assert!(node.submission_revoked(generation, attempt));
        assert!(matches!(
            node.send_business(MessageKind::Data, empty_metadata(), vec![1u8; 8], Some(1)),
            Err(SessionError::Submission(SubmissionError::Revoked))
        ));
        let next_before = node.next_packet_no();
        let instance = prepared.into_instance();
        assert_eq!(
            node.submission().snapshot().original_payload,
            declared_bytes
        );
        drop(instance);
        let after = node.submission().snapshot();
        assert_eq!(
            after.original_payload, 0,
            "the refused capability charges nothing"
        );
        assert_eq!(
            after.initial_remaining,
            crate::recovery_budget::RECOVERY_LIFETIME_BYTES
        );
        assert_eq!(node.submission().attempts(), 0);
        assert_eq!(
            node.next_packet_no(),
            next_before,
            "cancelling resets no counter"
        );
        // A rebind opens a fresh, uncancelled generation that may send again, and it
        // resets neither the budget nor the packet-number space.
        let fresh_generation = node.begin_sender_generation();
        assert_ne!(fresh_generation, generation);
        let before = node.submission().snapshot();
        node.send_business(MessageKind::Data, empty_metadata(), vec![1u8; 8], Some(1))
            .unwrap();
        let recovered = session.outbound.try_recv().unwrap();
        assert!(recovered.provenance().is_accounted());
        assert_eq!(
            node.submission().snapshot().original_payload,
            before.original_payload + declared_bytes
        );
        assert_eq!(
            recovered.into_prepared().unwrap().generation(),
            fresh_generation
        );
    }

    // --- bounded ordered event FIFO -----------------------------------------

    /// A session whose data budget cannot hold one event slot still admits the
    /// fixed floor, so these tests exercise the floor without feeding 4096 records.
    fn floor_capacity_hub() -> SessionConfig {
        let mut config = hub_config();
        config.session_window_bytes = CONTROL_QUEUE_BYTES as u64;
        config
    }

    /// Seals one `Ping` on `node` and takes its envelope, keeping the outbound
    /// budget free for the next one.
    fn take_ping(session: &mut Session, node: &SessionHandle) -> Bytes {
        node.send_ping().expect("a keepalive");
        session
            .outbound
            .try_recv()
            .expect("the Ping envelope")
            .into_payload()
            .into_bytes()
    }

    /// The bounded FIFO refuses an authenticated record *before* the replay window
    /// records its packet number, so the refusal is real backpressure rather than
    /// data loss: the very same envelope is deliverable after the consumer drains.
    #[test]
    fn a_full_event_fifo_refuses_the_record_before_registering_its_packet() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(floor_capacity_hub(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        let capacity = hub_session.events.capacity();
        assert_eq!(
            capacity, EVENT_ORDINARY_FLOOR,
            "a degenerate window still admits the fixed floor"
        );

        for _ in 0..capacity {
            let envelope = take_ping(&mut node_session, &node);
            hub.feed(&envelope).expect("room for the fixed floor");
        }
        assert_eq!(hub_session.events.ordinary_len(), capacity);
        assert_eq!(hub_session.events.len(), capacity);

        // One more authenticated record is refused as explicit backpressure.
        let extra = take_ping(&mut node_session, &node);
        match hub.feed(&extra) {
            Err(SessionError::EventsBackpressure {
                class,
                queued,
                capacity: reported,
            }) => {
                assert_eq!(class, "ordinary");
                assert_eq!(queued, capacity);
                assert_eq!(reported, capacity);
            }
            other => panic!("expected ordinary event backpressure, got {other:?}"),
        }

        // The refused packet was never registered, so redelivering it works.
        assert!(matches!(
            hub_session.events.try_recv(),
            Ok(SessionEvent::Ping)
        ));
        hub.feed(&extra)
            .expect("the refused envelope is still deliverable after a drain");

        // Nothing was lost, duplicated or coalesced: exactly the accepted records
        // are queued, in order.
        let drained: Vec<SessionEvent> =
            std::iter::from_fn(|| hub_session.events.try_recv().ok()).collect();
        assert_eq!(drained.len(), capacity);
        assert!(drained
            .iter()
            .all(|event| matches!(event, SessionEvent::Ping)));
        assert_eq!(hub_session.events.len(), 0);
    }

    /// A terminal notification has its own reserve: it is admitted and announced
    /// while every ordinary slot is held, it is not coalesced with anything, and it
    /// keeps its position at the end of the single ordered FIFO.
    #[test]
    fn a_terminal_notice_is_admitted_and_ordered_while_ordinary_is_full() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(floor_capacity_hub(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        let capacity = hub_session.events.capacity();
        for _ in 0..capacity {
            let envelope = take_ping(&mut node_session, &node);
            hub.feed(&envelope).unwrap();
        }
        assert_eq!(hub_session.events.ordinary_len(), capacity);

        // A peer `Bye` arrives into a FIFO whose ordinary class is full: the
        // closure and the `Bye` itself are terminal events and still enter.
        node.send_bye("done").unwrap();
        let bye = node_session
            .outbound
            .try_recv()
            .unwrap()
            .into_payload()
            .into_bytes();
        hub.feed(&bye)
            .expect("a terminal record is admitted while ordinary is full");
        assert_eq!(hub.state(), SessionState::Closed);
        assert_eq!(hub_session.events.terminal_len(), 2);
        assert_eq!(
            hub_session.events.ordinary_len(),
            capacity,
            "admitting the terminal notice must not clear or evict business events"
        );

        let drained: Vec<SessionEvent> =
            std::iter::from_fn(|| hub_session.events.try_recv().ok()).collect();
        assert_eq!(drained.len(), capacity + 2);
        assert!(drained[..capacity]
            .iter()
            .all(|event| matches!(event, SessionEvent::Ping)));
        assert_eq!(
            drained
                .iter()
                .filter(|event| matches!(event, SessionEvent::StateChanged(_)))
                .count(),
            1,
            "state notifications are never coalesced or invented"
        );
        assert!(matches!(
            &drained[capacity],
            SessionEvent::StateChanged(SessionState::Closed)
        ));
        assert!(matches!(&drained[capacity + 1], SessionEvent::Bye(_)));

        // Close is absorbing and the terminal queue is empty again.
        hub.set_state(SessionState::Ready);
        assert_eq!(hub.state(), SessionState::Closed);
        assert_eq!(hub_session.events.len(), 0);
    }

    /// When even the small signal reserve is full, a non-terminal transition is
    /// *deferred*, not dropped: the mirror does not move and no event is queued
    /// that would claim a change that did not happen. The terminal class is
    /// separate, so close still works.
    #[test]
    fn a_full_signal_reserve_defers_a_transition_instead_of_dropping_it() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();

        let ping = take_ping(&mut node_session, &node);
        hub.feed(&ping).unwrap();
        // The same authenticated envelope again is a transport replay: each one
        // queues one bounded `Dropped` notice into the signal class.
        for _ in 0..EVENT_SIGNAL_SLOTS {
            assert!(hub.feed_lossy(&ping), "a replay is not a forgery");
        }
        assert_eq!(hub_session.events.signal_len(), EVENT_SIGNAL_SLOTS);

        let before = hub.state();
        hub.set_state(SessionState::Ready);
        assert_eq!(
            hub.state(),
            before,
            "a refused notification must not move the lifecycle mirror"
        );
        let drained: Vec<SessionEvent> =
            std::iter::from_fn(|| hub_session.events.try_recv().ok()).collect();
        assert_eq!(drained.len(), 1 + EVENT_SIGNAL_SLOTS);
        assert!(
            drained
                .iter()
                .all(|event| !matches!(event, SessionEvent::StateChanged(_))),
            "the deferred transition must not appear as a queued event"
        );

        // Terminal, by contrast, is its own class and is still admitted.
        hub.set_state(SessionState::Closed);
        assert_eq!(hub.state(), SessionState::Closed);
        assert!(matches!(
            hub_session.events.try_recv(),
            Ok(SessionEvent::StateChanged(SessionState::Closed))
        ));
    }

    /// The additive feed outcome separates *authentic* from *fresh*: the same
    /// envelope fed twice is `Fresh` then `Duplicate`, a forged envelope is
    /// `Unauthentic`, and `feed_lossy` keeps its contract (authentic ⇒ `true`)
    /// together with the bounded `Dropped` notice — exactly one per replayed
    /// envelope, from the same classification and the same notice site.
    #[test]
    fn feed_outcome_separates_a_fresh_record_from_a_replay() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();

        let ping = take_ping(&mut node_session, &node);
        assert_eq!(
            hub.feed_outcome(&ping),
            FeedOutcome::Fresh,
            "the first delivery is admitted for the first time"
        );
        let notices = |events: &mut SessionEvents| {
            std::iter::from_fn(|| events.try_recv().ok())
                .filter(|event| matches!(event, SessionEvent::Dropped { .. }))
                .count()
        };
        assert_eq!(
            notices(&mut hub_session.events),
            0,
            "a fresh admission is not a drop"
        );

        assert_eq!(
            hub.feed_outcome(&ping),
            FeedOutcome::Duplicate,
            "the same packet number again is an authentic replay, not news"
        );
        assert_eq!(
            notices(&mut hub_session.events),
            1,
            "the replayed envelope queues exactly one bounded notice"
        );
        // `feed_lossy` still answers for a carrier task, on the same
        // classification and with the same notice.
        assert!(hub.feed_lossy(&ping), "a replay is not a forgery");
        assert_eq!(
            notices(&mut hub_session.events),
            1,
            "one duplicate notice per replayed envelope, whichever entry point is used"
        );

        // A forged envelope is neither authentic nor fresh.
        assert_eq!(hub.feed_outcome(&[0u8; 8]), FeedOutcome::Unauthentic);
        assert!(
            !hub.feed_lossy(&[0u8; 8]),
            "a forgery is still counted, not ignored"
        );
        assert_eq!(
            notices(&mut hub_session.events),
            0,
            "a forgery queues no duplicate notice"
        );
    }

    /// A full signal reserve does not make local teardown conditional: the stream is
    /// forgotten anyway, the refusal is logged, and the terminal class is untouched.
    #[test]
    fn a_full_signal_reserve_still_tears_the_stream_down() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        hub.set_state(SessionState::Ready);
        let (stream_id, _) = hub
            .open(Destination::address("a", 1), vec![], Proto::Tcp, [3u8; 16])
            .expect("the hub side opens a stream");
        while hub_session.outbound.try_recv().is_ok() {}
        // Start from an empty signal class so the count below is unambiguous.
        while hub_session.events.try_recv().is_ok() {}
        assert_eq!(hub.stream_count(), 1);

        // Fill the signal class with duplicate notices.
        let ping = take_ping(&mut node_session, &node);
        hub.feed(&ping).unwrap();
        for _ in 0..EVENT_SIGNAL_SLOTS {
            assert!(hub.feed_lossy(&ping));
        }
        assert_eq!(hub_session.events.signal_len(), EVENT_SIGNAL_SLOTS);

        // The carrier write may fail or succeed; the local teardown must happen
        // either way, which is what this test asserts.
        let _ = hub.send_reset(stream_id, ResetReason::ProtocolError);
        assert_eq!(
            hub.stream_count(),
            0,
            "the stream is forgotten even when its notice cannot be queued"
        );
        let notices: Vec<SessionEvent> = std::iter::from_fn(|| hub_session.events.try_recv().ok())
            .filter(|event| matches!(event, SessionEvent::Reset(_)))
            .collect();
        assert!(
            notices.is_empty(),
            "the refused notice is not queued late or duplicated elsewhere"
        );

        // The terminal class is a separate reserve: close still announces itself.
        hub.set_state(SessionState::Closed);
        assert!(std::iter::from_fn(|| hub_session.events.try_recv().ok())
            .any(|event| matches!(event, SessionEvent::StateChanged(SessionState::Closed))));
    }

    /// Dropping the last session handle closes the FIFO: a consumer drains what was
    /// accepted and then observes end-of-stream, exactly as a closed channel does.
    #[tokio::test]
    async fn dropping_the_last_session_handle_closes_the_event_fifo() {
        // A REAL inbound Ping: `send_ping` only queues outbound and never produces an
        // inbound event, so the peer seals the keepalive and this session feeds it.
        let mut peer = Session::new(hub_config(), keys());
        let peer_handle = peer.handle.clone();
        let envelope = take_ping(&mut peer, &peer_handle);
        let session = Session::new(node_config(), keys());
        session
            .handle
            .feed(&envelope)
            .expect("the inbound Ping is admitted");
        assert_eq!(session.events.ordinary_len(), 1);
        // Full destructuring is deliberate: the cloned handle must be the ONLY
        // strong reference to the session when it is dropped. The outbound queue
        // stays bound (not `_`) because it belongs to the session being torn down.
        let Session {
            handle,
            mut events,
            outbound: _outbound,
        } = session;
        assert!(!events.is_closed());

        drop(handle);
        assert!(matches!(events.try_recv(), Ok(SessionEvent::Ping)));
        assert_eq!(
            events.recv().await,
            None,
            "a dropped producer ends the consumer after the accepted events"
        );
        assert!(events.is_closed());
    }

    /// A consumer waiting in `recv` is woken by a queued event without the producer
    /// holding any lock while it wakes.
    #[tokio::test]
    async fn a_waiting_consumer_is_woken_by_a_queued_event() {
        let mut node_session = Session::new(node_config(), keys());
        let hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        let mut events = hub_session.events;

        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = tx.send(events.recv().await);
        });
        tokio::task::yield_now().await;

        let envelope = take_ping(&mut node_session, &node);
        hub.feed(&envelope).unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .expect("the waiting consumer is woken")
            .expect("the waiting task reports");
        assert!(matches!(event, Some(SessionEvent::Ping)));
    }

    /// Closing the session from one thread while another feeds a record never
    /// reorders or duplicates the closure notice, and never panics on the shared
    /// lifecycle/event locks.
    #[test]
    fn a_close_racing_an_inbound_record_announces_the_closure_exactly_once() {
        for _ in 0..64 {
            let mut node_session = Session::new(node_config(), keys());
            let mut hub_session = Session::new(hub_config(), keys());
            let node = node_session.handle.clone();
            let hub = hub_session.handle.clone();
            let envelope = take_ping(&mut node_session, &node);

            let feeder = {
                let hub = hub.clone();
                std::thread::spawn(move || {
                    let _ = hub.feed(&envelope);
                })
            };
            hub.set_state(SessionState::Closed);
            feeder.join().expect("the feeder does not panic");

            let transitions: Vec<SessionEvent> =
                std::iter::from_fn(|| hub_session.events.try_recv().ok())
                    .filter(|event| matches!(event, SessionEvent::StateChanged(_)))
                    .collect();
            assert_eq!(
                transitions,
                vec![SessionEvent::StateChanged(SessionState::Closed)],
                "exactly one closure notice, never coalesced with another state"
            );
            assert_eq!(hub.state(), SessionState::Closed);
        }
    }

    /// The typed outbound path does not share the event FIFO's admission, so a full
    /// event queue cannot block or misaccount a typed business send.
    #[test]
    fn typed_business_send_is_unaffected_by_a_full_event_fifo() {
        use crate::message::empty_metadata;
        let mut node_session = Session::new(node_config(), keys());
        let hub_session = Session::new(floor_capacity_hub(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        let capacity = hub_session.events.capacity();
        for _ in 0..capacity {
            let envelope = take_ping(&mut node_session, &node);
            hub.feed(&envelope).unwrap();
        }

        let mut source = Session::new(node_config(), keys());
        let source_handle = source.handle.clone();
        source_handle
            .send_business(MessageKind::Data, empty_metadata(), vec![9u8; 4], Some(1))
            .expect("the typed path is not gated by the event FIFO");
        let outbound = source.outbound.try_recv().expect("the typed envelope");
        assert!(outbound.provenance().is_accounted());
        assert_eq!(outbound.provenance().lane(), Some(BusinessLane::Data));
        let declared = outbound.record().unwrap().payload_bytes();
        assert_eq!(
            source_handle.submission().snapshot().original_payload,
            declared
        );
    }

    #[test]
    fn two_sided_fin_close_becomes_an_unacknowledged_terminal() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);

        let (stream_id, _) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [31u8; 16],
            )
            .unwrap();
        let open = node_session.outbound.try_recv().expect("the Open envelope");
        hub.feed(open.as_bytes()).unwrap();
        let fields = std::iter::from_fn(|| hub_session.events.try_recv().ok())
            .find_map(|event| match event {
                SessionEvent::Open(fields) => Some(fields),
                _ => None,
            })
            .expect("the Open reaches the application event queue");
        hub.send_open_result_business(&OpenResultFields {
            request_id: fields.request_id,
            stream_id,
            status: OpenStatus::Ok,
            detail: String::new(),
        })
        .unwrap();
        while let Ok(envelope) = hub_session.outbound.try_recv() {
            node.feed(envelope.as_bytes()).unwrap();
        }

        node.send_fin_business(stream_id).unwrap();
        while let Ok(envelope) = node_session.outbound.try_recv() {
            hub.feed(envelope.as_bytes()).unwrap();
        }
        assert_eq!(
            hub.stream_count(),
            1,
            "one-sided FIN must not close the reverse direction"
        );
        hub.send_data(stream_id, b"pong").unwrap();
        let data = hub_session
            .outbound
            .try_recv()
            .expect("reverse-direction DATA");
        node.feed(data.as_bytes()).unwrap();
        node.consume(stream_id, 4).unwrap();

        hub.send_fin_business(stream_id).unwrap();
        while let Ok(envelope) = hub_session.outbound.try_recv() {
            node.feed(envelope.as_bytes()).unwrap();
        }
        assert_eq!(
            node.stream_count(),
            1,
            "FIN alone does not release runtime state"
        );
        assert_eq!(
            hub.stream_count(),
            1,
            "FIN alone does not release runtime state"
        );

        node.close_stream(stream_id);
        hub.close_stream(stream_id);
        for (handle, expected_end) in [(&node, 0), (&hub, 4)] {
            let rt = handle.inner.liability.lock().unwrap();
            let entry = rt.pool.get(stream_id).expect("responsibility is retained");
            assert_eq!(entry.state, crate::liability::ResState::TerminalAck);
            let term = entry.term.expect("normal close is TermFin");
            assert_eq!(term.kind, RowKind::TermFin);
            assert_eq!(term.end, expected_end);
            assert!(
                term.pending_cut > 0,
                "a future covering snapshot is required"
            );
        }
    }

    #[test]
    fn acknowledged_terminals_reuse_one_authenticated_session_past_pool_capacity() {
        fn drain(from: &mut Session, to: &SessionHandle) -> usize {
            let mut delivered = 0;
            while let Ok(envelope) = from.outbound.try_recv() {
                to.feed(envelope.as_bytes())
                    .expect("authenticated peer record");
                delivered += 1;
            }
            delivered
        }

        fn answer_challenge(
            initiator: &mut Session,
            initiator_handle: &SessionHandle,
            attestor: &mut Session,
            attestor_handle: &SessionHandle,
            now: u64,
        ) {
            let ping = initiator_handle
                .liability_issue_round(now, IssueKind::Prompt)
                .expect("issue current authenticated challenge");
            assert_eq!(drain(initiator, attestor_handle), 1, "Ping reaches peer");
            let received_ping = std::iter::from_fn(|| attestor.events.try_recv().ok())
                .find_map(|event| match event {
                    SessionEvent::LiabilityPing(fields) => Some(fields),
                    _ => None,
                })
                .expect("the peer decrypted the actual typed Ping");
            assert_eq!(received_ping, ping, "Ping identity is not fabricated");
            attestor_handle
                .liability_service_attestor(now, &received_ping)
                .expect("production Session attestor path emits PAGE/COMMIT");
            let pages_and_commit = drain(attestor, initiator_handle);
            assert!(
                pages_and_commit >= 2,
                "actual encrypted PAGE and COMMIT delivered"
            );
            let proof_events =
                std::iter::from_fn(|| initiator.events.try_recv().ok()).collect::<Vec<_>>();
            let receiver = {
                let rt = initiator_handle
                    .inner
                    .liability
                    .lock()
                    .expect("liability mutex");
                (rt.receiver.applied_cut, rt.receiver.test_state_counts())
            };
            assert!(proof_events.iter().any(|event| {
                matches!(event, SessionEvent::LiabilityProofApplied { .. })
            }), "peer verification and atomic application completed at synthetic now={now}; events={proof_events:?}; counters={:?}; receiver: applied_cut={} {}", initiator_handle.liability_counters(), receiver.0, receiver.1);
            // Exercise the actual bounded takeover-consumption authority: the
            // settled cut cannot advance over an unconsumed terminal obligation.
            for (stream_id, kind, frontier) in initiator_handle.liability_takeover_terminals() {
                assert_eq!(kind, RowKind::TermFin);
                assert!(initiator_handle.liability_delivered(stream_id) >= frontier);
                initiator_handle.liability_consume_terminal(stream_id);
            }
        }

        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        let caps = crate::liability::LIABILITY_REQUIRED_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_string())
            .collect::<Vec<_>>();
        assert!(node.liability_activate(caps.clone(), caps.clone()));
        assert!(hub.liability_activate(caps.clone(), caps));

        for generation in 0..(crate::liability::POOL_CAP + 1) {
            let now = generation as u64 * 5_000;
            let (stream_id, _) = node
                .open(
                    Destination::service("client-a", "web"),
                    Vec::new(),
                    Proto::Tcp,
                    [generation as u8; 16],
                )
                .expect("retired slot admits next same-session Open");
            assert_eq!(drain(&mut node_session, &hub), 1, "Open is carried once");
            let fields = std::iter::from_fn(|| hub_session.events.try_recv().ok())
                .find_map(|event| match event {
                    SessionEvent::Open(fields) => Some(fields),
                    _ => None,
                })
                .expect("peer Open reaches admission path");
            hub.send_open_result_business(&OpenResultFields {
                request_id: fields.request_id,
                stream_id,
                status: OpenStatus::Ok,
                detail: String::new(),
            })
            .expect("peer accepts each Open once");
            assert!(
                drain(&mut hub_session, &node) >= 1,
                "OpenResult reaches initiator"
            );
            assert!(
                std::iter::from_fn(|| node_session.events.try_recv().ok()).any(|event| {
                    matches!(event, SessionEvent::OpenResult(fields)
                    if fields.stream_id == stream_id && fields.status == OpenStatus::Ok)
                }),
                "one successful admission for each generation"
            );

            node.send_fin_business(stream_id).expect("initiator FIN");
            assert_eq!(drain(&mut node_session, &hub), 1);
            hub.send_fin_business(stream_id).expect("peer FIN");
            assert_eq!(drain(&mut hub_session, &node), 1);
            node.close_stream(stream_id);
            hub.close_stream(stream_id);
            assert!(node
                .liability_pool_rows()
                .iter()
                .any(|row| row.stream_id == stream_id));
            assert!(hub
                .liability_pool_rows()
                .iter()
                .any(|row| row.stream_id == stream_id));

            // First real PAGE/COMMIT proves Node's TermFin to Hub; Hub's next real
            // settled-cut Ping then reaches Node's production attestor and retires it.
            answer_challenge(&mut hub_session, &hub, &mut node_session, &node, now + 1);
            let ack = hub
                .liability_issue_round(now + 1_001, IssueKind::Prompt)
                .expect("fresh round carries the receiver's settled cut");
            assert_eq!(drain(&mut hub_session, &node), 1);
            let received_ack = std::iter::from_fn(|| node_session.events.try_recv().ok())
                .find_map(|event| match event {
                    SessionEvent::LiabilityPing(fields) => Some(fields),
                    _ => None,
                })
                .expect("source receives encrypted same-session acknowledgment Ping");
            assert_eq!(received_ack, ack);
            node.liability_service_attestor(now + 1_001, &received_ack)
                .expect("source on_ping path processes settled-cut acknowledgment");
            assert!(
                drain(&mut node_session, &hub) >= 1,
                "ack Ping receives actual response (empty cut may be COMMIT-only)"
            );
            assert!(
                std::iter::from_fn(|| hub_session.events.try_recv().ok())
                    .any(|event| { matches!(event, SessionEvent::LiabilityProofApplied { .. }) }),
                "acknowledgment exchange completes its own current proof"
            );
            assert!(
                !node
                    .liability_pool_rows()
                    .iter()
                    .any(|row| row.stream_id == stream_id),
                "only the actual current settled-cut ACK retires this terminal"
            );
            assert_eq!(
                node.liability_pool_len(),
                0,
                "acknowledged terminal immediately restores the one shared slot"
            );

            // Symmetric proof and ACK retire Hub's terminal too, so the peer's
            // single 256-entry pool remains bounded throughout the >256 sequence.
            answer_challenge(
                &mut node_session,
                &node,
                &mut hub_session,
                &hub,
                now + 2_001,
            );
            let reverse_ack = node
                .liability_issue_round(now + 3_001, IssueKind::Prompt)
                .expect("fresh reciprocal settled-cut Ping");
            assert_eq!(drain(&mut node_session, &hub), 1);
            let received_reverse_ack = std::iter::from_fn(|| hub_session.events.try_recv().ok())
                .find_map(|event| match event {
                    SessionEvent::LiabilityPing(fields) => Some(fields),
                    _ => None,
                })
                .expect("peer receives actual reciprocal Ping");
            assert_eq!(received_reverse_ack, reverse_ack);
            hub.liability_service_attestor(now + 3_001, &received_reverse_ack)
                .expect("peer processes reciprocal settled-cut ACK");
            assert!(
                drain(&mut hub_session, &node) >= 1,
                "reciprocal ACK gets real response (empty cut may be COMMIT-only)"
            );
            assert!(
                std::iter::from_fn(|| node_session.events.try_recv().ok())
                    .any(|event| { matches!(event, SessionEvent::LiabilityProofApplied { .. }) }),
                "reciprocal acknowledgment round is fully applied"
            );
            assert!(!hub
                .liability_pool_rows()
                .iter()
                .any(|row| row.stream_id == stream_id));
            assert_eq!(hub.liability_pool_len(), 0);
        }
        assert_eq!(
            node.stream_lifecycle_counts().open_results_ok,
            (crate::liability::POOL_CAP + 1) as u64,
            "more than the exact pool capacity were admitted on this one session"
        );
        assert!(
            node_session.outbound.try_recv().is_err(),
            "session queue is drained after the final proof"
        );
    }

    #[test]
    fn applied_terminal_consumption_survives_same_identity_complete_proof() {
        fn drain(from: &mut Session, to: &SessionHandle) -> usize {
            let mut delivered = 0;
            while let Ok(envelope) = from.outbound.try_recv() {
                to.feed(envelope.as_bytes())
                    .expect("authenticated peer record");
                delivered += 1;
            }
            delivered
        }

        fn deliver_ping(
            from: &mut Session,
            to_session: &mut Session,
            to: &SessionHandle,
            expected: &crate::liability::PingFields,
        ) {
            assert_eq!(drain(from, to), 1, "one actual Ping reaches the attestor");
            let received = std::iter::from_fn(|| to_session.events.try_recv().ok())
                .find_map(|event| match event {
                    SessionEvent::LiabilityPing(fields) => Some(fields),
                    _ => None,
                })
                .expect("peer decrypts the actual typed Ping");
            assert_eq!(&received, expected, "challenge identity is preserved");
        }

        fn apply_reply(
            attestor_session: &mut Session,
            attestor: &SessionHandle,
            receiver_session: &mut Session,
            receiver: &SessionHandle,
            ping: &crate::liability::PingFields,
            now: u64,
        ) {
            let mut delivered = 0;
            let mut applied = false;
            let mut record_kinds = Vec::new();
            for _ in 0..(crate::liability::MAX_SNAPSHOT_PAGES + 2) {
                attestor
                    .liability_service_attestor(now, ping)
                    .expect("production attestor emits PAGE/COMMIT");
                delivered += drain(attestor_session, receiver);
                let events = std::iter::from_fn(|| receiver_session.events.try_recv().ok())
                    .collect::<Vec<_>>();
                for event in &events {
                    match event {
                        SessionEvent::LiabilityPong(crate::liability::PongFields::Page(_)) => {
                            record_kinds.push("PAGE");
                        }
                        SessionEvent::LiabilityPong(crate::liability::PongFields::Commit(_)) => {
                            record_kinds.push("COMMIT");
                        }
                        SessionEvent::LiabilityPong(crate::liability::PongFields::Unavailable(
                            _,
                        )) => record_kinds.push("UNAVAILABLE"),
                        _ => {}
                    }
                }
                applied = events
                    .iter()
                    .any(|event| matches!(event, SessionEvent::LiabilityProofApplied { .. }));
                if applied {
                    break;
                }
                assert!(delivered > 0, "attestor pump made no proof progress");
            }
            assert!(
                record_kinds.contains(&"PAGE") && record_kinds.contains(&"COMMIT"),
                "actual encrypted PAGE/COMMIT required; round={} records={record_kinds:?}, delivered={delivered}, sender_rows={:?}",
                ping.round,
                attestor.liability_pool_rows()
            );
            assert!(
                applied,
                "peer verifies and atomically applies the complete proof"
            );
        }

        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        let caps = crate::liability::LIABILITY_REQUIRED_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_string())
            .collect::<Vec<_>>();
        assert!(node.liability_activate(caps.clone(), caps.clone()));
        assert!(hub.liability_activate(caps.clone(), caps));

        let (stream_id, _) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [0x5au8; 16],
            )
            .expect("open real stream through SessionHandle");
        assert_eq!(drain(&mut node_session, &hub), 1);
        let opened = std::iter::from_fn(|| hub_session.events.try_recv().ok())
            .find_map(|event| match event {
                SessionEvent::Open(fields) => Some(fields),
                _ => None,
            })
            .expect("peer receives actual Open");
        hub.send_open_result_business(&OpenResultFields {
            request_id: opened.request_id,
            stream_id,
            status: OpenStatus::Ok,
            detail: String::new(),
        })
        .expect("peer accepts the stream");
        assert!(drain(&mut hub_session, &node) >= 1);
        assert!(
            std::iter::from_fn(|| node_session.events.try_recv().ok()).any(|event| {
                matches!(event, SessionEvent::OpenResult(fields)
                if fields.stream_id == stream_id && fields.status == OpenStatus::Ok)
            })
        );
        node.send_fin_business(stream_id)
            .expect("actual sender FIN");
        assert_eq!(drain(&mut node_session, &hub), 1);
        hub.send_fin_business(stream_id)
            .expect("actual reciprocal FIN");
        assert_eq!(drain(&mut hub_session, &node), 1);
        node.close_stream(stream_id);
        hub.close_stream(stream_id);

        let terminal = node
            .liability_pool_rows()
            .into_iter()
            .find(|row| row.stream_id == stream_id)
            .expect("real stream close creates a sender responsibility row");
        assert_eq!(terminal.kind, RowKind::TermFin);

        let first = hub
            .liability_issue_round(1, IssueKind::Prompt)
            .expect("issue actual first challenge");
        deliver_ping(&mut hub_session, &mut node_session, &node, &first);
        apply_reply(&mut node_session, &node, &mut hub_session, &hub, &first, 1);
        assert_eq!(
            hub.liability_takeover_terminals(),
            vec![(stream_id, RowKind::TermFin, terminal.offset)],
            "the complete proof arms the real terminal takeover"
        );

        // Queue the next authenticated challenge while the terminal is still
        // unconsumed, then consume before delivering its complete duplicate cut.
        // The old settled watermark must not retire the source row first.
        let second = hub
            .liability_issue_round(1_001, IssueKind::Prompt)
            .expect("issue a fresh current challenge before consumption");
        assert_eq!(
            second.seen, 0,
            "unconsumed terminal blocks settled watermark"
        );
        hub.liability_consume_terminal(stream_id);
        assert!(
            hub.liability_takeover_terminals().is_empty(),
            "local consumer has released the applied terminal"
        );
        deliver_ping(&mut hub_session, &mut node_session, &node, &second);
        assert!(node.liability_pool_rows().contains(&terminal));
        apply_reply(
            &mut node_session,
            &node,
            &mut hub_session,
            &hub,
            &second,
            1_001,
        );
        assert!(
            hub.liability_takeover_terminals().is_empty(),
            "a later complete cut carrying the consumed terminal identity must not re-arm it"
        );

        // Separate unconsumed control: duplicate complete proofs before local
        // consumption must leave its takeover reliable and outstanding.
        let (control_stream_id, _) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [0x5bu8; 16],
            )
            .expect("open second real stream through SessionHandle");
        assert_eq!(drain(&mut node_session, &hub), 1);
        let opened = std::iter::from_fn(|| hub_session.events.try_recv().ok())
            .find_map(|event| match event {
                SessionEvent::Open(fields) => Some(fields),
                _ => None,
            })
            .expect("peer receives second actual Open");
        hub.send_open_result_business(&OpenResultFields {
            request_id: opened.request_id,
            stream_id: control_stream_id,
            status: OpenStatus::Ok,
            detail: String::new(),
        })
        .expect("peer accepts the second stream");
        assert!(drain(&mut hub_session, &node) >= 1);
        assert!(
            std::iter::from_fn(|| node_session.events.try_recv().ok()).any(|event| {
                matches!(event, SessionEvent::OpenResult(fields)
                if fields.stream_id == control_stream_id && fields.status == OpenStatus::Ok)
            })
        );
        node.send_fin_business(control_stream_id)
            .expect("actual sender FIN on control stream");
        assert_eq!(drain(&mut node_session, &hub), 1);
        hub.send_fin_business(control_stream_id)
            .expect("actual reciprocal FIN on control stream");
        assert_eq!(drain(&mut hub_session, &node), 1);
        node.close_stream(control_stream_id);
        hub.close_stream(control_stream_id);
        let control_terminal = node
            .liability_pool_rows()
            .into_iter()
            .find(|row| row.stream_id == control_stream_id)
            .expect("second real stream close creates a sender responsibility row");
        assert_eq!(control_terminal.kind, RowKind::TermFin);

        let third = hub
            .liability_issue_round(2_001, IssueKind::Prompt)
            .expect("issue challenge for control terminal");
        deliver_ping(&mut hub_session, &mut node_session, &node, &third);
        assert!(node.liability_pool_rows().contains(&control_terminal));
        apply_reply(
            &mut node_session,
            &node,
            &mut hub_session,
            &hub,
            &third,
            2_001,
        );
        assert_eq!(
            hub.liability_takeover_terminals(),
            vec![(control_stream_id, RowKind::TermFin, control_terminal.offset)],
            "first complete proof arms the second terminal takeover"
        );
        let fourth = hub
            .liability_issue_round(3_001, IssueKind::Prompt)
            .expect("issue duplicate challenge before control consumption");
        assert_eq!(fourth.seen, third.seen);
        deliver_ping(&mut hub_session, &mut node_session, &node, &fourth);
        apply_reply(
            &mut node_session,
            &node,
            &mut hub_session,
            &hub,
            &fourth,
            3_001,
        );
        assert_eq!(
            hub.liability_takeover_terminals(),
            vec![(control_stream_id, RowKind::TermFin, control_terminal.offset)],
            "duplicate complete proofs before consumption preserve takeover"
        );
        hub.liability_consume_terminal(control_stream_id);
        assert!(hub.liability_takeover_terminals().is_empty());
    }

    #[test]
    fn local_open_refuses_a_full_liability_pool_before_core_or_outbound() {
        let mut session = Session::new(node_config(), keys());
        let handle = session.handle.clone();
        handle.set_state(SessionState::Ready);
        {
            let mut rt = handle.inner.liability.lock().unwrap();
            for index in 0..256u64 {
                assert_eq!(rt.pool.local_open(10_001 + index * 2, true), Ok(()));
            }
        }
        assert!(matches!(
            handle.open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [32u8; 16],
            ),
            Err(SessionError::LiabilityPoolFull)
        ));
        assert_eq!(handle.stream_count(), 0);
        assert!(
            session.outbound.try_recv().is_err(),
            "no Open reaches the carrier"
        );
    }

    #[test]
    fn peer_open_refuses_a_full_liability_pool_without_core_or_open_event() {
        let mut node_session = Session::new(node_config(), keys());
        let mut hub_session = Session::new(hub_config(), keys());
        let node = node_session.handle.clone();
        let hub = hub_session.handle.clone();
        node.set_state(SessionState::Ready);
        hub.set_state(SessionState::Ready);
        {
            let mut rt = hub.inner.liability.lock().unwrap();
            for index in 0..256u64 {
                assert_eq!(rt.pool.recv_open(10_000 + index * 2, true), Ok(()));
            }
        }
        let (stream_id, _) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [33u8; 16],
            )
            .unwrap();
        let open = node_session.outbound.try_recv().expect("the Open envelope");
        hub.feed(open.as_bytes()).unwrap();
        assert_eq!(hub.stream_count(), 0, "no Core stream can trigger a dial");
        assert!(std::iter::from_fn(|| hub_session.events.try_recv().ok())
            .all(|event| !matches!(event, SessionEvent::Open(_))));
        let refusal = hub_session.outbound.try_recv().expect("capacity refusal");
        node.feed(refusal.as_bytes()).unwrap();
        assert!(
            std::iter::from_fn(|| node_session.events.try_recv().ok()).any(|event| {
                matches!(event, SessionEvent::OpenResult(fields)
                if fields.stream_id == stream_id && fields.status == OpenStatus::Refused)
            })
        );
    }
}
