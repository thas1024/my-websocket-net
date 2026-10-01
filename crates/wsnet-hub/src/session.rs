//! One Hub-side session: the engine plus the downlink fan-out (DESIGN.md sections 4.4, 6.3).
//!
//! A carrier never owns session state. `POST /m`, `GET /e`, and `GET /w` all feed
//! *sealed envelopes* into the same [`SessionHandle`] and read replies from the
//! same downlink channel, which is what lets section 6.3's rule that a stream id
//! survives a carrier switch hold: the engine's `packet_no` counters, replay
//! window, and stream table are per session, not per connection.
//!
//! Everything the engine produces is pushed to a [`tokio::sync::broadcast`]
//! channel instead of a single queue. The reason is section 4.4 and section 6.2
//! together: several carriers may be active at once (a POST response, an SSE
//! subscription, a WebSocket), and any of them may carry the next downlink record.
//! A fan-out channel gives each carrier its own cursor, so a record delivered on
//! one carrier is not *lost* for the others; delivery is not confirmation anyway
//! (section 7.3), and the receiver's replay window (section 4.2) drops duplicates.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{broadcast, mpsc};
use wsnet_crypto::SessionKeys;
use wsnet_limits::{
    MAX_IN_FLIGHT_RECORDS, MAX_POST_BATCH_BYTES, MAX_POST_BATCH_RECORDS,
    RETRANSMIT_TIMEOUT_MIN_MS, SESSION_WINDOW_BYTES,
};
use wsnet_operation::{
    Admit, OperationConfig, OperationError, OperationHash, OperationState, OperationTable, Outcome,
};
use wsnet_session::{OpenStatus, SessionEvent, SessionHandle, SessionState};

use crate::hub::Clock;

/// How often a session looks for a receive gap worth asking about (§7.3).
///
/// A gap that deserves a `Resume` has stood for hundreds of milliseconds by
/// definition, so looking more often than this would only put a stream scan on the
/// per-record receive path.
const RECOVERY_CHECK_INTERVAL_MS: u64 = 250;

/// Capacity of one session's downlink fan-out.
///
/// Section 4.2's scheduler bound is 4_096 in-flight sealed records; a carrier that
/// falls further behind than this is dropped from the fan-out (see `Lagged`), and
/// section 7.3's recovery is what is supposed to notice, not a shared queue that
/// silently grows.
pub(crate) const DOWNLINK_CAPACITY: usize = 256;

/// A Hub-side session.
pub(crate) struct SessionEntry {
    /// Routing label, never a bearer credential.
    pub(crate) session_id: [u8; 16],
    /// Key epoch the session authenticated with.
    pub(crate) epoch: [u8; 16],
    /// Node that owns the session.
    pub(crate) node_id: String,
    /// Key generation the node presented.
    pub(crate) key_id: String,
    /// Absolute session expiry, UTC Unix seconds.
    pub(crate) expires_at: i64,
    /// The three derived keys; shared so carriers can verify binding proofs.
    pub(crate) keys: Arc<SessionKeys>,
    /// The engine.
    pub(crate) handle: SessionHandle,
    /// Downlink fan-out for every bound carrier.
    pub(crate) downlink: broadcast::Sender<Vec<u8>>,
    /// Set once the session has been torn down.
    pub(crate) closed: AtomicBool,
    /// Section 5.2's at-most-once table for this session's business operations.
    ///
    /// It lives on the session rather than on the Hub because §5.2 scopes a
    /// `request_id` to one Hub *and epoch*, and a session is exactly one epoch.
    /// The decisive case is a retry: a node whose `Open` answer was lost resends
    /// the same `request_id` (with a fresh stream id and packet number), and the
    /// target must not be dialled a second time. The table is also what answers
    /// `QueryResult` instead of the Hub guessing.
    operations: Mutex<OperationTable>,
    /// The session's own clock, so every caller that settles an operation reads
    /// the same monotonic origin the table was filled in with.
    clock: Clock,
    /// Capabilities this peer and the Hub agreed on, as negotiated in `Hello`.
    ///
    /// Kept on the session because a capability is a property of the *peer*, and the
    /// Hub has to consult it when it plans a route: §7.4's route-bound datagram
    /// metadata may only be handed to a peer that negotiated it, and the Hub is the
    /// only place that can see both ends of a route at once.
    capabilities: Mutex<Vec<String>>,
    pump: Mutex<Pump>,
}

struct Pump {
    events: mpsc::UnboundedReceiver<SessionEvent>,
    /// Control first (§7.5): the Hub's downlink fan-out drains this, so a queued
    /// `Progress` or `Reset` is published ahead of bulk data.
    outbound: wsnet_session::OutboundQueue,
    /// One event sink per live stream task, keyed by stream id.
    ///
    /// Section 7.1 gives every leg of a stream its own local mapping, so the
    /// engine's events have to reach the task that owns the target socket rather
    /// than the session's business logic. Section 8 is why this table exists at
    /// all: an unknown stream is refused, so the table is also the authority on
    /// which stream ids are live.
    streams: HashMap<u64, mpsc::UnboundedSender<SessionEvent>>,
    /// Generation counter for SSE ownership.
    next_sse_generation: u64,
    /// The generation that currently owns the single SSE subscription (4.4).
    sse_owner: Option<u64>,
    /// Generation counter for WebSocket ownership.
    next_ws_generation: u64,
    /// The generation that currently owns the session's WebSocket carrier.
    ///
    /// Section 4.4 gives a session one SSE subscription, and section 6.2's model is
    /// that several carriers may be active at once and any of them may carry the
    /// next downlink record. A bound `GET /w` is therefore *not* necessarily the
    /// session's only socket: a liveness probe presents the same `BindProof` and
    /// must be able to come and go without ending the session it is checking. Only
    /// the owner's end closes the session, exactly as the SSE owner's does.
    ws_owner: Option<u64>,
    /// Envelopes produced while no carrier was subscribed, retained for the next
    /// authenticated POST poll. Broadcast is fan-out, not storage: `send` returns
    /// the value if there are no receivers, and discarding it here made the
    /// response-only fallback lose asynchronous target data.
    post_pending: VecDeque<Vec<u8>>,
    /// Wire bytes held in `post_pending`, including each four-byte POST prefix.
    post_pending_bytes: usize,
    /// Set when the bounded fallback queue cannot retain another record. The Hub
    /// closes this session on its next request instead of silently claiming that
    /// an unbounded amount of data was delivered.
    post_overflowed: bool,
    /// Coarse millis, at the last look for a receive gap (§7.3).
    ///
    /// The check is per record received, and it costs a scan of the session's
    /// streams, so it is throttled: a gap that is worth a `Resume` has stood for
    /// hundreds of milliseconds by definition, and looking more often than that
    /// would only add a lock to the receive path.
    last_recovery_check_ms: u64,
}

impl Pump {
    /// Retains one sealed record for a later POST response, within the session
    /// budget. Returns whether it was retained.
    fn retain_post(&mut self, envelope: Vec<u8>) -> bool {
        let framed = envelope.len() + 4;
        if self.post_pending.len() >= MAX_IN_FLIGHT_RECORDS as usize
            || self.post_pending_bytes.saturating_add(framed) > SESSION_WINDOW_BYTES as usize
        {
            self.post_overflowed = true;
            return false;
        }
        self.post_pending_bytes += framed;
        self.post_pending.push_back(envelope);
        true
    }
}

impl SessionEntry {
    /// Wraps the parts of a freshly authenticated session.
    pub(crate) fn new(
        session_id: [u8; 16],
        epoch: [u8; 16],
        node_id: String,
        key_id: String,
        expires_at: i64,
        keys: Arc<SessionKeys>,
        session: wsnet_session::Session,
    ) -> Self {
        let (downlink, _) = broadcast::channel(DOWNLINK_CAPACITY);
        SessionEntry {
            session_id,
            epoch,
            node_id,
            key_id,
            expires_at,
            keys,
            handle: session.handle,
            downlink,
            closed: AtomicBool::new(false),
            operations: Mutex::new(OperationTable::new(OperationConfig::default())),
            clock: Clock::new(),
            capabilities: Mutex::new(Vec::new()),
            pump: Mutex::new(Pump {
                events: session.events,
                outbound: session.outbound,
                streams: HashMap::new(),
                next_sse_generation: 0,
                sse_owner: None,
                next_ws_generation: 0,
                ws_owner: None,
                post_pending: VecDeque::new(),
                post_pending_bytes: 0,
                post_overflowed: false,
                last_recovery_check_ms: 0,
            }),
        }
    }

    /// Records the capabilities this peer negotiated in `Hello`.
    ///
    /// The list is replaced rather than merged: a `Hello` is the whole statement, and
    /// a second one on the same session is a re-registration, not a union.
    pub(crate) fn set_capabilities(&self, capabilities: Vec<String>) {
        *self
            .capabilities
            .lock()
            .expect("capabilities mutex") = capabilities;
    }

    /// Whether this peer agreed to `capability`.
    ///
    /// A session that has not sent a `Hello` yet has an empty list, so a route that
    /// needs a capability is refused rather than assumed — the conservative direction
    /// for a check whose failure mode is handing a peer a record it cannot read.
    pub(crate) fn has_capability(&self, capability: &str) -> bool {
        self.capabilities
            .lock()
            .expect("capabilities mutex")
            .iter()
            .any(|known| known == capability)
    }

    /// Asks the peer to re-send what a receive gap on this session is missing
    /// (section 7.3).
    ///
    /// The node side runs this on a timer. The Hub has no standing per-session loop
    /// — its sessions are driven by carrier requests — so it asks on the events
    /// that can *reveal* a gap, which is not a shortcut: a gap is only knowable once
    /// a later record arrives, and that arrival is exactly such an event. A gap with
    /// no later record is indistinguishable from a stream that simply went quiet,
    /// and §7.3's deadline turns that into an explicit `Reset` rather than a hang.
    ///
    /// Nothing is counted here: the re-send budget belongs to the side that owns the
    /// retained blocks, and the engine enforces it there.
    pub(crate) fn resume_stalled_streams(&self) {
        let now = self.clock.now().monotonic_ms;
        {
            let mut pump = self.pump.lock().expect("pump mutex");
            if now.saturating_sub(pump.last_recovery_check_ms) < RECOVERY_CHECK_INTERVAL_MS {
                return;
            }
            pump.last_recovery_check_ms = now;
        }
        let stalled = self.handle.stalled_streams(
            std::time::Instant::now(),
            std::time::Duration::from_millis(RETRANSMIT_TIMEOUT_MIN_MS),
        );
        if stalled.is_empty() {
            return;
        }
        for stream_id in stalled {
            let Ok(progress) = self.handle.progress_fields(stream_id) else {
                continue;
            };
            match self
                .handle
                .send_resume(stream_id, progress.received_offset)
            {
                Ok(()) => tracing::debug!(
                    session = %hex::encode(self.session_id),
                    stream_id,
                    received_offset = progress.received_offset,
                    "asking the peer to re-send a gap"
                ),
                Err(error) => tracing::debug!(
                    session = %hex::encode(self.session_id),
                    stream_id,
                    %error,
                    "cannot ask for a re-send"
                ),
            }
        }
        self.flush_outbound();
    }

    /// Whether the session has been torn down.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Arbitrates one inbound `Open` against §5.2's at-most-once table.
    ///
    /// Returns what the caller must do: execute the operation, do nothing
    /// because an identical one is already in flight, or answer from the cached
    /// outcome. Advancing the table's clock first is what retires results and
    /// fails timed-out operations, so a retry that arrives very late is told the
    /// operation is over rather than being allowed to run it again.
    pub(crate) fn begin_open(
        &self,
        request_id: [u8; 16],
        hash: OperationHash,
    ) -> Result<Admit, OperationError> {
        let now_ms = self.clock.now().monotonic_ms;
        let mut operations = self.operations.lock().expect("operation mutex");
        let _ = operations.tick(now_ms);
        operations.begin(request_id, hash, now_ms)
    }

    /// Settles one operation with the answer the peer was given.
    ///
    /// Every terminal `OpenResult` passes through here, including a success:
    /// §5.2's guarantee is about *execution*, so what matters is that a settled
    /// record exists for the retry to find, not that the stream is still alive.
    pub(crate) fn settle_open(&self, request_id: [u8; 16], status: OpenStatus, detail: &str) {
        let now_ms = self.clock.now().monotonic_ms;
        let outcome = encode_outcome(status, detail);
        let _ = self
            .operations
            .lock()
            .expect("operation mutex")
            .settle(request_id, outcome, now_ms);
    }

    /// Looks up one operation for a `QueryResult` (§5.2).
    pub(crate) fn query_open(&self, request_id: &[u8; 16]) -> Option<OperationState> {
        let now_ms = self.clock.now().monotonic_ms;
        let mut operations = self.operations.lock().expect("operation mutex");
        let _ = operations.tick(now_ms);
        operations.query(request_id).cloned()
    }

    /// Takes ownership of the single SSE subscription (section 4.4).
    ///
    /// Section 4.4 requires that replacing a subscription switches the owner
    /// atomically before the old subscription is closed, so a stale stream cannot
    /// clear the new owner. Handing out a fresh generation and storing
    /// it atomically is exactly that: the previous stream notices that its own
    /// generation is no longer current and ends, while the new one is already the
    /// owner.
    pub(crate) fn claim_sse_owner(&self) -> u64 {
        let mut pump = self.pump.lock().expect("pump mutex");
        pump.next_sse_generation = pump.next_sse_generation.wrapping_add(1);
        let generation = pump.next_sse_generation;
        pump.sse_owner = Some(generation);
        generation
    }

    /// Whether `generation` still owns the SSE subscription.
    pub(crate) fn owns_sse(&self, generation: u64) -> bool {
        let pump = self.pump.lock().expect("pump mutex");
        pump.sse_owner == Some(generation)
    }

    /// Takes ownership of the session's WebSocket carrier.
    ///
    /// A bound `GET /w` becomes the owner, and every later bound upgrade replaces
    /// it. Ownership is what decides whether the socket's end tears the session
    /// down: a liveness probe or a replacement carrier must be able to end without
    /// taking the session with it, which is the same rule section 4.4 applies to
    /// the SSE subscription.
    pub(crate) fn claim_ws_owner(&self) -> u64 {
        let mut pump = self.pump.lock().expect("pump mutex");
        pump.next_ws_generation = pump.next_ws_generation.wrapping_add(1);
        let generation = pump.next_ws_generation;
        pump.ws_owner = Some(generation);
        generation
    }

    /// Whether `generation` still owns the WebSocket carrier.
    pub(crate) fn owns_ws(&self, generation: u64) -> bool {
        let pump = self.pump.lock().expect("pump mutex");
        pump.ws_owner == Some(generation)
    }

    /// Claims one stream id for a stream task, and reports whether it was free.
    ///
    /// Section 4.2 forbids reusing a stream id, so a second task for the same id
    /// would be a second dial for one stream; the caller must refuse instead.
    pub(crate) fn claim_stream(
        &self,
        stream_id: u64,
        sink: mpsc::UnboundedSender<SessionEvent>,
    ) -> bool {
        let mut pump = self.pump.lock().expect("pump mutex");
        if pump.streams.contains_key(&stream_id) {
            return false;
        }
        pump.streams.insert(stream_id, sink);
        true
    }

    /// Forgets a stream task's sink once the stream is over.
    pub(crate) fn unregister_stream(&self, stream_id: u64) {
        self.pump
            .lock()
            .expect("pump mutex")
            .streams
            .remove(&stream_id);
    }

    /// Hands one engine event to the stream task that owns it.
    ///
    /// `false` means no task owns this stream, which section 8 makes an explicit
    /// refusal rather than something to create on demand.
    pub(crate) fn route_stream_event(&self, stream_id: u64, event: SessionEvent) -> bool {
        let pump = self.pump.lock().expect("pump mutex");
        match pump.streams.get(&stream_id) {
            Some(sink) => sink.send(event).is_ok(),
            None => false,
        }
    }

    /// Drops every stream task's sink, which ends the task and frees its socket.
    ///
    /// Section 5.3 makes an unreachable peer's resources the local side's
    /// problem, so tearing a session down must not leave an egress socket
    /// behind; a task whose sink is gone sees the channel close and returns.
    pub(crate) fn close_streams(&self) {
        self.pump.lock().expect("pump mutex").streams.clear();
    }

    /// Number of live stream tasks, for diagnostics and tests.
    pub(crate) fn live_streams(&self) -> usize {
        self.pump.lock().expect("pump mutex").streams.len()
    }
}

/// What one pump round did, so the caller can pump until quiescent.
pub(crate) struct PumpRound {
    /// Events handed to the caller this round.
    pub(crate) events: Vec<SessionEvent>,
}

impl SessionEntry {
    /// Moves everything the engine has produced so far to the downlink fan-out and
    /// returns the events that need arbitrating.
    pub(crate) fn drain(&self) -> PumpRound {
        let mut pump = self.pump.lock().expect("pump mutex");
        Self::flush_locked(&self.downlink, &mut pump);
        let mut events = Vec::new();
        while let Ok(event) = pump.events.try_recv() {
            events.push(event);
        }
        PumpRound { events }
    }

    /// Moves queued envelopes to the downlink fan-out without touching events.
    ///
    /// A stream task produces work outside the session's carrier loop, so it has
    /// to be able to publish its own records; section 6.2's fan-out is what makes
    /// that safe, because every carrier keeps its own cursor.
    pub(crate) fn flush_outbound(&self) {
        let mut pump = self.pump.lock().expect("pump mutex");
        Self::flush_locked(&self.downlink, &mut pump);
    }

    fn flush_locked(downlink: &broadcast::Sender<Vec<u8>>, pump: &mut Pump) {
        while let Ok(envelope) = pump.outbound.try_recv() {
            // The queue permit is released here rather than held: the downlink is a
            // fan-out whose subscribers are carrier tasks that write next, and a
            // `broadcast` cannot carry a value that is already accounted for. What
            // section 7.5 bounds is the session's own queue, which is this channel.
            match downlink.send(envelope.into_vec()) {
                Ok(_) => {}
                // No carrier is subscribed at this instant. A broadcast send is
                // fan-out, not storage: dropping the value here is exactly how the
                // response-only fallback used to lose asynchronous target data, so
                // the record is retained for the next authenticated POST poll.
                Err(broadcast::error::SendError(envelope)) => {
                    pump.retain_post(envelope);
                }
            }
        }
    }

    /// Retains one already-sealed record for the next authenticated POST poll.
    ///
    /// Returns whether it was retained. Section 7.5's session budget is a limit
    /// rather than a hint, so exceeding it is recorded as an explicit overflow:
    /// the next carrier request fails the session instead of quietly discarding
    /// records and letting the peer believe they were delivered.
    pub(crate) fn retain_post(&self, envelope: Vec<u8>) -> bool {
        self.pump.lock().expect("pump mutex").retain_post(envelope)
    }

    /// Takes up to one bounded POST batch of retained records, oldest first.
    pub(crate) fn take_retained_post(&self, batch: &mut Vec<Vec<u8>>, wire_bytes: &mut usize) {
        let mut pump = self.pump.lock().expect("pump mutex");
        while batch.len() < MAX_POST_BATCH_RECORDS {
            let Some(front) = pump.post_pending.front() else {
                return;
            };
            let framed = front.len() + 4;
            if wire_bytes.saturating_add(framed) > MAX_POST_BATCH_BYTES {
                return;
            }
            let Some(envelope) = pump.post_pending.pop_front() else {
                return;
            };
            pump.post_pending_bytes -= framed;
            *wire_bytes += framed;
            batch.push(envelope);
        }
    }

    /// Whether the retained-POST budget was exceeded.
    pub(crate) fn retained_post_overflowed(&self) -> bool {
        self.pump.lock().expect("pump mutex").post_overflowed
    }

    /// Whether the engine still needs arbitrating after a drain.
    pub(crate) fn needs_pump(&self) -> bool {
        let pump = self.pump.lock().expect("pump mutex");
        !pump.events.is_empty() || !pump.outbound.is_empty()
    }
}

impl core::fmt::Debug for SessionEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionEntry")
            .field("session_id", &hex::encode(self.session_id))
            .field("node_id", &self.node_id)
            .field("key_id", &self.key_id)
            .field("state", &self.handle.state())
            .field("streams", &self.handle.stream_count())
            .field("closed", &self.is_closed())
            .finish()
    }
}

/// Encodes the answer one operation settled with (§5.2).
///
/// A `Complete` outcome means the operation succeeded: a retry may not be given
/// the same stream, so the status alone would be misleading and the success is
/// carried in the variant instead. Every refusal keeps its own status and
/// detail, which is what makes a retried failure deterministic.
fn encode_outcome(status: OpenStatus, detail: &str) -> Outcome {
    let mut bytes = status.as_str().as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend_from_slice(detail.as_bytes());
    if status == OpenStatus::Ok {
        Outcome::Complete(bytes)
    } else {
        Outcome::Failed(bytes)
    }
}

/// Decodes the status and detail an operation settled with.
fn decode_outcome(bytes: &[u8]) -> (OpenStatus, String) {
    let text = String::from_utf8_lossy(bytes);
    match text.split_once('\n') {
        Some((status, detail)) => (
            OpenStatus::parse(status).unwrap_or(OpenStatus::Conflict),
            detail.to_string(),
        ),
        // The `tick` timeout is the one outcome this crate writes itself, so an
        // unrecognised encoding is reported as an unknown outcome rather than
        // as a success.
        None => (OpenStatus::Timeout, text.into_owned()),
    }
}

/// The answer a retried `Open` receives for a cached outcome (§5.2).
///
/// A cached *success* is deliberately not replayed as a success: §7.1 gives a
/// stream to one leg, so handing a retry the same stream id would mean two
/// callers on one socket. Reporting a conflict is what makes the retry
/// at-most-once, which is the guarantee §5.2 actually makes.
pub(crate) fn retry_answer(outcome: &Outcome) -> (OpenStatus, String) {
    match outcome {
        Outcome::Complete(_) => (
            OpenStatus::Conflict,
            "this operation already completed; a retry must not re-execute it".to_string(),
        ),
        Outcome::Failed(bytes) => decode_outcome(bytes),
    }
}

/// The answer a `QueryResult` receives for a settled operation (§5.2).///
/// This differs from [`retry_answer`] on purpose. A query names the stream the
/// client originally opened — that is the only id it kept — so replaying the
/// real outcome is both honest and safe: the Hub still knows that stream, and
/// re-answering `Ok` re-sends `Ready` for it. A retry, by contrast, arrives with
/// a *new* stream id that the Hub never opened, so a cached success may not be
/// replayed onto it.
pub(crate) fn query_answer(outcome: &Outcome) -> (OpenStatus, String) {
    match outcome {
        Outcome::Complete(bytes) | Outcome::Failed(bytes) => decode_outcome(bytes),
    }
}

/// Convenience for the lifecycle state, used in diagnostics.
pub(crate) fn state_name(state: SessionState) -> &'static str {
    match state {
        SessionState::Offline => "offline",
        SessionState::Authenticating => "authenticating",
        SessionState::Binding => "binding",
        SessionState::HelloPending => "hello-pending",
        SessionState::Ready => "ready",
        SessionState::Degraded => "degraded",
        SessionState::Closed => "closed",
    }
}

/// A shared, cloneable handle to a session.
pub(crate) type SharedSession = Arc<SessionEntry>;

/// The session table.
#[derive(Debug, Default)]
pub(crate) struct Sessions {
    entries: Mutex<std::collections::HashMap<[u8; 16], SharedSession>>,
}

impl Sessions {
    /// An empty table.
    pub(crate) fn new() -> Self {
        Sessions::default()
    }

    /// Inserts a session, replacing any earlier entry with the same id.
    pub(crate) fn insert(&self, entry: SharedSession) {
        self.entries
            .lock()
            .expect("session mutex")
            .insert(entry.session_id, entry);
    }

    /// Looks a session up by its routing label.
    pub(crate) fn get(&self, session_id: &[u8; 16]) -> Option<SharedSession> {
        self.entries
            .lock()
            .expect("session mutex")
            .get(session_id)
            .cloned()
    }

    /// Removes a session, but only when the epoch still matches.
    ///
    /// The epoch guard is section 5.5's rule applied to the session table: a late
    /// teardown from an old session must not remove the session that replaced it.
    pub(crate) fn remove_if_epoch(&self, session_id: &[u8; 16], epoch: &[u8; 16]) -> bool {
        let mut entries = self.entries.lock().expect("session mutex");
        match entries.get(session_id) {
            Some(entry) if entry.epoch == *epoch => {
                entries.remove(session_id);
                true
            }
            _ => false,
        }
    }

    /// Number of live sessions.
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().expect("session mutex").len()
    }

    /// Every live session, cloned for a caller that must fan one record out to all
    /// of them (section 8's `PeerList`).
    ///
    /// The lock is released before the returned vector is used, so a broadcast
    /// never holds the session table while it sends.
    pub(crate) fn snapshot(&self) -> Vec<SharedSession> {
        self.entries
            .lock()
            .expect("session mutex")
            .values()
            .cloned()
            .collect()
    }

    /// Sessions whose absolute expiry has passed.
    pub(crate) fn expired(&self, now_wall_secs: i64) -> Vec<SharedSession> {
        self.entries
            .lock()
            .expect("session mutex")
            .values()
            .filter(|entry| entry.expires_at < now_wall_secs)
            .cloned()
            .collect()
    }
}
