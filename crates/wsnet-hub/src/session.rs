//! One Hub-side session: the engine plus the downlink fan-out (DESIGN.md sections 4.4, 6.3).
//!
//! A carrier never owns session state. `POST /m`, `GET /api/stream`, and `GET /w` all feed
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{broadcast, mpsc, watch};
use wsnet_crypto::SessionKeys;
use wsnet_limits::{
    MAX_CARRIER_RECORD, MAX_HTTP_BODY, MAX_IN_FLIGHT_DATA_POSTS, MAX_IN_FLIGHT_RECORDS,
    MAX_POST_BATCH_BYTES, MAX_POST_BATCH_RECORDS, MAX_UNAUTH_CONNECTIONS_PER_IP,
    RETRANSMIT_TIMEOUT_MIN_MS, SESSION_WINDOW_BYTES,
};
use wsnet_operation::{
    Admit, OperationConfig, OperationError, OperationHash, OperationState, OperationTable, Outcome,
};
use wsnet_session::{
    AttemptId, OpenStatus, OutboundPayload, SessionEvent, SessionHandle, SessionState,
};

use crate::business::{
    is_accounted_business, BacklogItem, BusinessBacklog, RouteAuthority, RouteKind, RouteNomination,
};
use crate::hub::Clock;

/// How often a session looks for a receive gap worth asking about (搂7.3).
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

/// Concurrent authenticated data-POST subscribers one session admits.
///
/// §6.7 states the in-flight data POST bound as `MAX_IN_FLIGHT_DATA_POSTS` **per
/// carrier set**, and a session can host more than one set: §5.3's recovery binds a
/// replacement carrier *on the same session*, and each shipped set is §7.5's pair of
/// loops (`spawn_post_carrier` spawns a control lane and a data lane) plus the
/// authenticated liveness probe the supervisor runs on the session. So the session
/// enforces the sum over the sets it can host, each term named from shipped code:
///
/// | owner | count | shipped source |
/// | --- | --- | --- |
/// | `POST /m` loops of one carrier set | `MAX_IN_FLIGHT_DATA_POSTS` = 2 | §6.7; `wsnet_node::http::spawn_post_carrier` |
/// | carrier sets live during §5.3 re-bind | 2 | old set still draining + replacement |
/// | set-acceptance `POST /m` probes | 1 per set = 2 | `HttpTransport::bind` calls `health()` before it spawns its lanes |
/// | supervisor §5.5 liveness probe | 1 | `HubSession::health_check` → `HttpTransport::health` |
///
/// This is a **conservative sum of named upper bounds**, not a measured peak: the
/// acceptance probe runs before that set's lanes exist, so no interleaving reaches
/// every term at once. Before R08 repair-3 the number did not exist at all — the
/// constant above was unused and every authenticated POST could `downlink.subscribe()`
/// without limit, so `receiver_count()` was an observation rather than a bound. A POST
/// that cannot get one of these slots is refused with the deployment's ordinary
/// failure appearance and never subscribes.
pub const DATA_POST_CARRIER_SETS: usize = 2;
/// `POST /m` loops one shipped carrier set runs (§7.5's control + data pair).
pub const DATA_POST_LANES_PER_SET: usize = MAX_IN_FLIGHT_DATA_POSTS;
/// One `POST /m` set-acceptance probe per `bind()` (§5.5): `HttpTransport::bind`
/// performs one authenticated empty POST before it reports any carrier attached.
pub const DATA_POST_PROBES_PER_SET: usize = 1;
/// The supervisor's periodic §5.5 liveness probe on the live session
/// (`HubSession::health_check` → `HttpTransport::health`).
pub const DATA_POST_SUPERVISOR_PROBES: usize = 1;
/// The enforced session-wide data-POST subscriber bound: sets × (lanes + acceptance
/// probe), plus the supervisor's own probe.
pub const DATA_POST_SUBSCRIBER_SLOTS: usize = DATA_POST_CARRIER_SETS
    * (DATA_POST_LANES_PER_SET + DATA_POST_PROBES_PER_SET)
    + DATA_POST_SUPERVISOR_PROBES;

/// The enforced control (WebSocket/SSE) subscriber bound: the three WebSocket owner
/// generations of §4.4 plus the bound liveness probes, and the same for the SSE owner.
pub const CONTROL_OWNER_GENERATIONS: usize = 3;
/// The bound `GET /w` liveness probes §4.4 allows to be admitted without owning.
pub const CONTROL_LIVENESS_PROBES: usize = 2;
/// Concurrent control (WebSocket/SSE) subscriber slots.
///
/// This is an **admission** limit, not an estimate of how many carriers exist: every
/// `downlink.subscribe()` on a control path must hold one of these slots
/// ([`SessionEntry::admit_control_subscriber`]), and a carrier that cannot get one is
/// closed, so the receiver count is finite by construction. The number covers §4.4's
/// genuine owners with their replacement overlap: one bootstrap WebSocket owner, one
/// replacement, one superseded predecessor still draining its receiver; the same
/// three for the SSE owner; plus two slots for a bound liveness probe (`GET /w` with a
/// `BindProof`), which is admitted but never owns the session. Data POSTs have their
/// own independent budget, so a saturated POST poll cannot consume these control
/// slots.
pub const CONTROL_SUBSCRIBER_SLOTS: usize = 2 * CONTROL_OWNER_GENERATIONS + CONTROL_LIVENESS_PROBES;

/// The whole downlink-subscriber admission bound of one session.
///
/// Data POSTs and control have separate budgets, so a saturated data POST poll
/// cannot consume the control slots a WebSocket or SSE owner needs.
pub const DOWNLINK_SUBSCRIBER_CAPACITY: usize =
    DATA_POST_SUBSCRIBER_SLOTS + CONTROL_SUBSCRIBER_SLOTS;

/// Which admission class one downlink subscriber holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubscriberClass {
    /// An authenticated POST request's fan-out receiver.
    DataPost,
    /// A WebSocket or SSE carrier's fan-out receiver.
    Control,
}

/// The typed classification of one physical carrier start.
///
/// Mirrors the core's own `StartOutcome` plus the transport-not-writable state the
/// adapters distinguish, so the Hub's observation is of the *actual* classification
/// rather than of a JSON flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PhysicalStart {
    /// The bytes were accepted by the transport.
    Accepted,
    /// The handoff happened but the frame may not have left; charged, never refunded.
    Uncertain,
    /// Nothing was written, so the instance stays retryable.
    NotStarted,
    /// The native transport was not writable; nothing was written.
    TransportPending,
}

/// One admitted downlink subscriber; dropping it releases the slot.
///
/// Holding the session `Arc` is deliberate: the permit must outlive the
/// `broadcast::Receiver` it guards, or the slot could be released while the receiver
/// still clones records. It creates no cycle — the session never owns a permit.
#[derive(Debug)]
pub(crate) struct DownlinkSubscriberPermit {
    entry: SharedSession,
    class: SubscriberClass,
}

impl Drop for DownlinkSubscriberPermit {
    fn drop(&mut self) {
        self.entry.release_subscriber(self.class);
    }
}

/// Hub-side record and byte owners of one session, as current numbers.
///
/// R08's residence account needs the Hub's own pools — not only the engine's — and
/// every field here is read from an existing counter under one pump lock. Nothing
/// in this value is a decision: it grants, reserves, refunds and advances nothing,
/// and it carries no permit, ticket, callback or session reference.
///
/// Two honest boundaries are explicit rather than implied. `downlink_records` is
/// the shared fan-out ring's current record count and `downlink_capacity` its
/// fixed record bound, so the ring's retention is visible *and* shared with its
/// subscribers instead of being counted per carrier. `sse_owner`/`ws_owner` are
/// §4.4's 0/1 owner flags, not carrier counts, so this is not a connection count.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SessionResidency {
    /// Records retained for the next authenticated POST poll.
    pub post_pending_items: usize,
    /// Framed wire bytes those records hold, prefixes included.
    pub post_pending_bytes: usize,
    /// Accounted business items the single-owner backlog holds.
    pub backlog_items: usize,
    /// Framed wire bytes the accounted business backlog holds.
    pub backlog_wire_bytes: usize,
    /// Live stream tasks with a registered event sink.
    pub stream_slots: usize,
    /// Records the downlink broadcast ring currently holds (shared fan-out).
    pub downlink_records: usize,
    /// The ring's fixed record bound.
    pub downlink_capacity: usize,
    /// Whether a current SSE subscription owns the session (§4.4).
    pub sse_owner: bool,
    /// Whether a current WebSocket owns the session (§4.4).
    pub ws_owner: bool,
    /// Live receivers subscribed to this session's downlink ring, right now.
    ///
    /// The ring is a `tokio::sync::broadcast` channel: the ring itself stores one
    /// copy of a record, and each receiver that takes it gets its own clone. This is
    /// the *observed* count, and after R08 repair-3 it is also bounded: every
    /// `downlink.subscribe()` is preceded by [`DownlinkSubscriberPermit`] admission
    /// (`data_post_subscribers < DATA_POST_SUBSCRIBER_SLOTS`,
    /// `control_subscribers < CONTROL_SUBSCRIBER_SLOTS`), so
    /// `downlink_subscriber_capacity` is a real enforced ceiling rather than an
    /// assumed carrier count.
    pub downlink_receivers: usize,
    /// The largest single record the ring can hold (`MAX_CARRIER_RECORD`).
    ///
    /// Reported next to `downlink_capacity` so a caller can compute the ring's own
    /// byte bound from shipped numbers rather than from an assumed record size.
    pub downlink_max_record_bytes: usize,
    /// Authenticated POST subscribers admitted right now (data class).
    pub data_post_subscribers: usize,
    /// Control (WebSocket/SSE) subscribers admitted right now.
    pub control_subscribers: usize,
    /// The enforced admission bound on `data_post_subscribers + control_subscribers`.
    ///
    /// R08's fan-out copy factor uses this, not the live count: the admission is
    /// what makes the number finite.
    pub downlink_subscriber_capacity: usize,
    /// Application-owned bytes the admitted POST requests may hold in the HTTP
    /// framework's request-body buffer, `DATA_POST_SUBSCRIBER_SLOTS × MAX_HTTP_BODY`.
    ///
    /// The body is read before the binding proof can be verified, so this is the
    /// request phase's own bound; the aggregate of *unauthenticated* body reads stays
    /// inside §9.2's per-source budget and is R13's scope, which this account does
    /// not expand or silently exclude.
    pub post_request_body_capacity_bytes: usize,
    /// Per-source pre-authentication request-body ceiling, from §9.2's
    /// `MAX_UNAUTH_CONNECTIONS_PER_IP × MAX_HTTP_BODY`.
    ///
    /// A POST body is read before the binding proof can be verified, so no session
    /// exists yet to charge it to. This is the finite bound R08 can state for that
    /// phase from shipped constants; the request is still capped at `MAX_HTTP_BODY`,
    /// so no single body is unbounded. The **cross-source** aggregate of concurrent
    /// pre-auth bodies is R13's stated scope (source-bucket cardinality and lifetime,
    /// DESIGN §9.2) and is named here rather than silently excluded from the account.
    pub preauth_request_body_per_source_bytes: usize,
    /// Cumulative physical starts the session's carriers classified as `Accepted`.
    pub physical_starts_accepted: u64,
    /// Cumulative physical starts classified as `Uncertain` (charged, never refunded).
    pub physical_starts_uncertain: u64,
    /// Cumulative physical starts classified as `NotStarted` (nothing was written).
    pub physical_starts_not_started: u64,
    /// Cumulative starts refused because the native transport was not writable.
    pub physical_starts_transport_pending: u64,
    /// Started POST bodies whose unstarted copies returned to the backlog because the
    /// route was superseded, cancelled or dropped before their first DATA.
    pub unstarted_bodies_requeued: u64,
}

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
    /// Authentication attempt that owns this session candidate.
    pub(crate) attempt_id: [u8; 16],
    /// Group that arbitrates candidate attempts.
    pub(crate) candidate_group_id: [u8; 16],
    /// Absolute session expiry, UTC Unix seconds.
    pub(crate) expires_at: i64,
    /// The three derived keys; shared so carriers can verify binding proofs.
    pub(crate) keys: Arc<SessionKeys>,
    /// The engine.
    pub(crate) handle: SessionHandle,
    /// Downlink fan-out for every bound carrier.
    pub(crate) downlink: broadcast::Sender<OutboundPayload>,
    /// Set once the session has been torn down.
    pub(crate) closed: AtomicBool,
    /// One coalesced legacy Pong intent; no envelope or staging owner until admitted.
    pending_pong: Mutex<bool>,
    /// Section 5.2's at-most-once table for this session's business operations.
    ///
    /// It lives on the session rather than on the Hub because 搂5.2 scopes a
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
    /// Hub has to consult it when it plans a route: 搂7.4's route-bound datagram
    /// metadata may only be handed to a peer that negotiated it, and the Hub is the
    /// only place that can see both ends of a route at once.
    capabilities: Mutex<Vec<String>>,
    /// Serializes each complete drain-and-dispatch cycle for this session.
    ///
    /// `pump` protects only the event receiver itself; it must be released before
    /// Hub dispatch because routing a stream event locks `pump` again. Keeping this
    /// distinct lock across `drain` and event dispatch preserves the Session FIFO
    /// order when concurrent carriers call `feed_records`.
    pub(crate) dispatch: Mutex<()>,
    /// Advances only after an accepted Resume actually enqueues retained data.
    pub(crate) resume_dispatch_generation: AtomicU64,
    #[cfg(test)]
    pub(crate) after_drain_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pump: Mutex<Pump>,
    /// Cumulative typed physical-start classifications (read-only observation).
    ///
    /// Plain atomic counters so recording one classified start never takes the pump
    /// lock: the native start path runs outside every Hub lock by contract, and a
    /// per-frame lock there would be both a hot-path cost and a lock-order hazard.
    /// They are counts only — no ticket, permit, key or callback is exposed.
    physical_starts_accepted: AtomicU64,
    physical_starts_uncertain: AtomicU64,
    physical_starts_not_started: AtomicU64,
    physical_starts_transport_pending: AtomicU64,
    /// Started POST bodies whose unstarted copies returned to the backlog because the
    /// route was superseded, cancelled or dropped before their first DATA.
    unstarted_bodies_requeued: AtomicU64,
}

struct Pump {
    events: wsnet_session::SessionEvents,
    /// Control first (搂7.5): the Hub's downlink fan-out drains this, so a queued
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
    /// The legs this session still has installed, in the order they were
    /// installed (R10 F1/G1).
    ///
    /// Section 7.1 gives every leg of a stream its own local mapping, and section
    /// 5.3 makes an unreachable peer's resources the local side's problem — so a
    /// session that is torn down with legs still installed must release each of
    /// them through the engine's own release edge, and the honest order for that
    /// is the reverse of the order the mappings were really installed. A numeric
    /// order would not be that order: ids are allocated per direction, so the
    /// numbers say nothing about which leg was opened first.
    ///
    /// Entries are pushed by [`SessionEntry::claim_stream`] only when the leg was
    /// really installed, and removed again by
    /// [`SessionEntry::unregister_stream`], which every owner already calls as it
    /// releases its own leg; the record therefore holds exactly the legs that are
    /// still live, bounded by the session's concurrent-stream cap.
    installed_streams: Vec<u64>,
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
    /// Latest no-owner carrier grace deadline.
    carrier_grace_until: Option<tokio::time::Instant>,
    /// The deadline of the latest response-only POST carrier.
    post_active_until: Option<tokio::time::Instant>,
    /// Coalesces delayed close tasks for this session.
    close_timer_armed: bool,
    /// Envelopes produced while no carrier was subscribed, retained for the next
    /// authenticated POST poll. Broadcast is fan-out, not storage: `send` returns
    /// the value if there are no receivers, and discarding it here made the
    /// response-only fallback lose asynchronous target data.
    post_pending: VecDeque<OutboundPayload>,
    /// Wire bytes held in `post_pending`, including each four-byte POST prefix.
    post_pending_bytes: usize,
    /// Set when the bounded fallback queue cannot retain another record. The Hub
    /// closes this session on its next request instead of silently claiming that
    /// an unbounded amount of data was delivered.
    post_overflowed: bool,
    /// Coarse millis, at the last look for a receive gap (搂7.3).
    ///
    /// The check is per record received, and it costs a scan of the session's
    /// streams, so it is throttled: a gap that is worth a `Resume` has stood for
    /// hundreds of milliseconds by definition, and looking more often than that
    /// would only add a lock to the receive path.
    last_recovery_check_ms: u64,
    /// Accounted business items this session owns and has not delivered.
    ///
    /// It is the single owner of every typed business envelope: a `Queued` item
    /// still holds the engine queue permit it arrived with, and a `Retry` item is
    /// the same immutable identity after a definite refusal. Its bound is the
    /// frozen session window (`MAX_IN_FLIGHT_RECORDS` / `SESSION_WINDOW_BYTES`),
    /// so this is an ownership ledger, not a place to hide unbounded retention.
    backlog: BusinessBacklog,
    /// The single nominated ready carrier generation (sections 4.4, 6.2).
    routes: RouteAuthority,
    /// Publishes one route-readiness version when a new owned item arrives or
    /// ownership moves.
    ///
    /// It is a `watch` channel rather than a `Notify`: every subscribed carrier
    /// keeps its own version cursor, so a wake published for the route can never
    /// be consumed by a stale carrier, and the channel holds one version rather
    /// than growing with traffic.
    readiness: watch::Sender<u64>,
    /// Admitted authenticated-POST downlink subscribers (data class).
    data_post_subscribers: usize,
    /// Admitted control (WebSocket/SSE) downlink subscribers.
    control_subscribers: usize,
}

impl Pump {
    /// Retains one sealed record for a later POST response, within the session
    /// budget. Returns whether it was retained.
    fn retain_post(&mut self, envelope: OutboundPayload) -> bool {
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
    ///
    /// The nine arguments are the independent parts of ONE authenticated session:
    /// its identity, its lease, its keys and the engine handle. Grouping them into
    /// a single-use aggregate would not remove an input or add an invariant, so the
    /// arity is this constructor's own shape rather than a crate-wide style. The
    /// exemption is intentionally scoped to this function only, has zero runtime
    /// effect, and the style refactor is owned by R13.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        session_id: [u8; 16],
        epoch: [u8; 16],
        node_id: String,
        key_id: String,
        attempt_id: [u8; 16],
        candidate_group_id: [u8; 16],
        expires_at: i64,
        keys: Arc<SessionKeys>,
        session: wsnet_session::Session,
    ) -> Self {
        let (downlink, _) = broadcast::channel(DOWNLINK_CAPACITY);
        // The initial receiver is dropped: carriers subscribe through
        // `SessionEntry::route_readiness`, and `send_modify` publishes even when no
        // receiver exists yet, so a session with no carrier cannot lose a wake it
        // will need later.
        let (readiness, _) = watch::channel(0u64);
        SessionEntry {
            session_id,
            epoch,
            node_id,
            key_id,
            attempt_id,
            candidate_group_id,
            expires_at,
            keys,
            handle: session.handle,
            downlink,
            closed: AtomicBool::new(false),
            pending_pong: Mutex::new(false),
            operations: Mutex::new(OperationTable::new(OperationConfig::default())),
            clock: Clock::new(),
            capabilities: Mutex::new(Vec::new()),
            dispatch: Mutex::new(()),
            resume_dispatch_generation: AtomicU64::new(0),
            #[cfg(test)]
            after_drain_hook: Mutex::new(None),
            pump: Mutex::new(Pump {
                events: session.events,
                outbound: session.outbound,
                streams: HashMap::new(),
                installed_streams: Vec::new(),
                next_sse_generation: 0,
                sse_owner: None,
                next_ws_generation: 0,
                ws_owner: None,
                carrier_grace_until: None,
                post_active_until: None,
                close_timer_armed: false,
                post_pending: VecDeque::new(),
                post_pending_bytes: 0,
                post_overflowed: false,
                last_recovery_check_ms: 0,
                backlog: BusinessBacklog::default(),
                routes: RouteAuthority::default(),
                readiness,
                data_post_subscribers: 0,
                control_subscribers: 0,
            }),
            physical_starts_accepted: AtomicU64::new(0),
            physical_starts_uncertain: AtomicU64::new(0),
            physical_starts_not_started: AtomicU64::new(0),
            physical_starts_transport_pending: AtomicU64::new(0),
            unstarted_bodies_requeued: AtomicU64::new(0),
        }
    }

    /// Records the capabilities this peer negotiated in `Hello`.
    ///
    /// The list is replaced rather than merged: a `Hello` is the whole statement, and
    /// a second one on the same session is a re-registration, not a union.
    pub(crate) fn set_capabilities(&self, capabilities: Vec<String>) {
        *self.capabilities.lock().expect("capabilities mutex") = capabilities;
    }

    /// Whether this peer agreed to `capability`.
    ///
    /// A session that has not sent a `Hello` yet has an empty list, so a route that
    /// needs a capability is refused rather than assumed 鈥?the conservative direction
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
    /// 鈥?its sessions are driven by carrier requests 鈥?so it asks on the events
    /// that can *reveal* a gap, which is not a shortcut: a gap is only knowable once
    /// a later record arrives, and that arrival is exactly such an event. A gap with
    /// no later record is indistinguishable from a stream that simply went quiet,
    /// and 搂7.3's deadline turns that into an explicit `Reset` rather than a hang.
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
            match self.handle.send_resume(stream_id, progress.received_offset) {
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

    /// Arbitrates one inbound `Open` against 搂5.2's at-most-once table.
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
    /// 搂5.2's guarantee is about *execution*, so what matters is that a settled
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

    /// Looks up one operation for a `QueryResult` (搂5.2).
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
    pub(crate) fn claim_sse_owner(&self) -> Option<u64> {
        let mut pump = self.pump.lock().expect("pump mutex");
        if self.is_closed() {
            return None;
        }
        pump.next_sse_generation = pump.next_sse_generation.wrapping_add(1);
        let generation = pump.next_sse_generation;
        pump.sse_owner = Some(generation);
        pump.carrier_grace_until = None;
        Some(generation)
    }

    /// Whether `generation` still owns the SSE subscription.
    pub(crate) fn owns_sse(&self, generation: u64) -> bool {
        let pump = self.pump.lock().expect("pump mutex");
        pump.sse_owner == Some(generation)
    }

    /// Releases an SSE owner only if its generation is still current.
    pub(crate) fn release_sse_owner(&self, generation: u64) -> bool {
        let mut pump = self.pump.lock().expect("pump mutex");
        if pump.sse_owner != Some(generation) {
            return false;
        }
        pump.sse_owner = None;
        pump.carrier_grace_until = Some(
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(wsnet_limits::CARRIER_GRACE_SECS),
        );
        true
    }

    /// Takes ownership of the session's WebSocket carrier.
    ///
    /// A bound `GET /w` becomes the owner, and every later bound upgrade replaces
    /// it. Ownership is what decides whether the socket's end tears the session
    /// down: a liveness probe or a replacement carrier must be able to end without
    /// taking the session with it, which is the same rule section 4.4 applies to
    /// the SSE subscription.
    pub(crate) fn claim_ws_owner(&self) -> Option<u64> {
        let mut pump = self.pump.lock().expect("pump mutex");
        if self.is_closed() {
            return None;
        }
        pump.next_ws_generation = pump.next_ws_generation.wrapping_add(1);
        let generation = pump.next_ws_generation;
        pump.ws_owner = Some(generation);
        pump.carrier_grace_until = None;
        Some(generation)
    }

    /// Whether `generation` still owns the WebSocket carrier.
    ///
    /// Test-only: the owner loop releases by generation through
    /// [`Self::release_ws_owner`], and the aggregate counters read
    /// [`Self::carrier_owner_flags`]; no production path asks this question, so the
    /// predicate exists for the generation-arbitration tests. The observability it
    /// supports is preserved, not deleted.
    #[cfg(test)]
    pub(crate) fn owns_ws(&self, generation: u64) -> bool {
        let pump = self.pump.lock().expect("pump mutex");
        pump.ws_owner == Some(generation)
    }

    /// Current WebSocket/SSE ownership flags read under the shared pump lock.
    pub(crate) fn carrier_owner_flags(&self) -> (bool, bool) {
        let pump = self.pump.lock().expect("pump mutex");
        (pump.ws_owner.is_some(), pump.sse_owner.is_some())
    }

    /// Releases the WebSocket owner only if its generation has not been replaced.
    pub(crate) fn release_ws_owner(&self, generation: u64) -> bool {
        let mut pump = self.pump.lock().expect("pump mutex");
        if pump.ws_owner != Some(generation) {
            return false;
        }
        pump.ws_owner = None;
        pump.carrier_grace_until = Some(
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(wsnet_limits::CARRIER_GRACE_SECS),
        );
        true
    }

    /// Refreshes the grace deadline when authenticated POST traffic keeps the session alive.
    pub(crate) fn note_post_carrier(&self) -> bool {
        let mut pump = self.pump.lock().expect("pump mutex");
        if self.is_closed() {
            return false;
        }
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(wsnet_limits::CARRIER_GRACE_SECS);
        pump.post_active_until = Some(deadline);
        pump.carrier_grace_until = Some(deadline);
        true
    }

    /// Admits one downlink subscriber of `class`, or refuses when its class is full.
    ///
    /// Every `downlink.subscribe()` must be preceded by this (or its typed wrappers
    /// below) and keep the returned permit for at least as long as its
    /// `broadcast::Receiver`. That is what turns `receiver_count()` from an
    /// observation into a consequence of a finite admission bound.
    fn admit_subscriber(
        self: &Arc<Self>,
        class: SubscriberClass,
    ) -> Option<DownlinkSubscriberPermit> {
        let mut pump = self.pump.lock().expect("pump mutex");
        if self.is_closed() {
            return None;
        }
        let (used, capacity) = match class {
            SubscriberClass::DataPost => {
                (&mut pump.data_post_subscribers, DATA_POST_SUBSCRIBER_SLOTS)
            }
            SubscriberClass::Control => (&mut pump.control_subscribers, CONTROL_SUBSCRIBER_SLOTS),
        };
        if *used >= capacity {
            return None;
        }
        *used += 1;
        drop(pump);
        Some(DownlinkSubscriberPermit {
            entry: Arc::clone(self),
            class,
        })
    }

    /// Admits one authenticated POST subscriber (data class).
    pub(crate) fn admit_data_post_subscriber(self: &Arc<Self>) -> Option<DownlinkSubscriberPermit> {
        self.admit_subscriber(SubscriberClass::DataPost)
    }

    /// Admits one WebSocket or SSE subscriber (control class).
    ///
    /// The control budget is independent of the data POST budget, so a saturated POST
    /// poll cannot starve the WebSocket/SSE owner of its receiver.
    pub(crate) fn admit_control_subscriber(self: &Arc<Self>) -> Option<DownlinkSubscriberPermit> {
        self.admit_subscriber(SubscriberClass::Control)
    }

    /// Releases one subscriber slot; called only from [`DownlinkSubscriberPermit`].
    fn release_subscriber(&self, class: SubscriberClass) {
        let mut pump = self.pump.lock().expect("pump mutex");
        match class {
            SubscriberClass::DataPost => {
                pump.data_post_subscribers = pump.data_post_subscribers.saturating_sub(1);
            }
            SubscriberClass::Control => {
                pump.control_subscribers = pump.control_subscribers.saturating_sub(1);
            }
        }
    }

    /// Records one physical-start classification from the actual typed outcome.
    ///
    /// Called by the carrier adapters after the core has classified a start; it takes
    /// no lock and changes no accounting.
    pub(crate) fn note_physical_start(&self, outcome: PhysicalStart) {
        let counter = match outcome {
            PhysicalStart::Accepted => &self.physical_starts_accepted,
            PhysicalStart::Uncertain => &self.physical_starts_uncertain,
            PhysicalStart::NotStarted => &self.physical_starts_not_started,
            PhysicalStart::TransportPending => &self.physical_starts_transport_pending,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that a started POST body returned its unstarted copies to the backlog.
    pub(crate) fn note_unstarted_body_requeued(&self) {
        self.unstarted_bodies_requeued
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Arms one delayed-close task per session, regardless of POST poll rate.
    pub(crate) fn arm_close_timer(&self) -> bool {
        let mut pump = self.pump.lock().expect("pump mutex");
        if self.is_closed() || pump.close_timer_armed {
            return false;
        }
        pump.close_timer_armed = true;
        true
    }

    /// Closes an ownerless session after the latest owner/grace/POST deadline.
    pub(crate) fn mark_closed_if_idle(&self) -> Option<std::time::Duration> {
        let mut pump = self.pump.lock().expect("pump mutex");
        if self.is_closed() {
            return Some(std::time::Duration::ZERO);
        }
        if pump.ws_owner.is_some() || pump.sse_owner.is_some() {
            pump.close_timer_armed = false;
            return None;
        }
        let now = tokio::time::Instant::now();
        let deadline = pump
            .carrier_grace_until
            .into_iter()
            .chain(pump.post_active_until)
            .max();
        let remaining = deadline
            .map(|deadline| deadline.saturating_duration_since(now))
            .unwrap_or(std::time::Duration::ZERO);
        if remaining.is_zero() {
            if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                eprintln!("WSNET_A1_CLOSE_DIAG event=ownerless_session_close side=hub callsite=SessionEntry::mark_closed_if_idle reason=ownerless_grace_expired ws_owner={:?} sse_owner={:?} deadline={deadline:?} remaining={remaining:?} monotonic={:?}", pump.ws_owner, pump.sse_owner, std::time::Instant::now());
            }
            self.closed.store(true, Ordering::SeqCst);
        }
        Some(remaining)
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
        // R10 F1/G1: the installation order is the authority a reverse teardown
        // needs, and it is not the stream ids: ids are allocated per direction, so
        // their numeric order says nothing about which leg was installed first.
        pump.installed_streams.push(stream_id);
        true
    }

    /// Forgets a stream task's sink once the stream is over.
    ///
    /// The leg's own owner calls this as it releases the leg, so the installation
    /// record stops naming a leg whose local release already happened (R10 F1/G1);
    /// the session's own teardown must not release it a second time.
    pub(crate) fn unregister_stream(&self, stream_id: u64) {
        let mut pump = self.pump.lock().expect("pump mutex");
        pump.streams.remove(&stream_id);
        if let Some(position) = pump
            .installed_streams
            .iter()
            .rposition(|installed| *installed == stream_id)
        {
            pump.installed_streams.remove(position);
        }
    }

    /// Releases every leg this session still has installed, through the engine's
    /// own release edge, in the strict reverse of the installation order (R10 F1/G1).
    ///
    /// Section 5.3 tears a session down without waiting for its peer, and section
    /// 7.1 gives every leg its own local mapping, so a teardown that only dropped
    /// the stream tasks would leave each leg's engine state — its flow window, its
    /// retained blocks, its send/receive offsets — owned by nobody. The release is
    /// the engine's existing [`SessionHandle::close_stream`], called exactly once
    /// per installed leg, and the order is the reverse of the order the legs were
    /// really installed: the later-installed downstream leg goes first and the
    /// earlier upstream leg last, so the per-leg record shows a LIFO teardown
    /// rather than an unordered one.
    ///
    /// The record is taken under the pump lock and the locks are released before
    /// any engine call, so no Hub lock is held across the release. Nothing is
    /// fabricated here: the phases the engine records are the ones its own
    /// `close_stream` publishes, and no counter, budget or deadline is touched.
    pub(crate) fn release_installed_streams_reverse(&self) {
        let installed: Vec<u64> = {
            let mut pump = self.pump.lock().expect("pump mutex");
            std::mem::take(&mut pump.installed_streams)
        };
        if !installed.is_empty() {
            tracing::debug!(
                session = %hex::encode(self.session_id),
                legs = installed.len(),
                "releasing this session's installed legs in reverse installation order"
            );
        }
        for stream_id in installed.into_iter().rev() {
            self.handle.close_stream(stream_id);
        }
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

/// Publishes one route-readiness version to every carrier subscribed to a session.
///
/// The session used to share a single `Notify`: `notify_waiters` woke every
/// carrier parked at that instant, and the `notify_one` that followed stored the
/// session's ONLY permit for whichever task polled `notified()` first. A carrier
/// that no longer owns delivery — a superseded socket, a bootstrap socket, an
/// unproven bound probe — could consume that permit while the owner was between
/// its backlog check and its own park, and the owner then had no bounded wake
/// left: the acknowledged record sat in the FIFO until unrelated traffic
/// happened to arrive. That is a delivery stall, not a race later traffic is
/// allowed to repair.
///
/// A `watch` version is per subscriber: every carrier keeps its own cursor, so a
/// wake published for the owner cannot be consumed by a stale one, and a carrier
/// that subscribes before it re-checks its backlog observes a publication that
/// lands while it is checking. `send_modify` publishes unconditionally, so the
/// wake never depends on the counter having changed and cannot be lost to a
/// wrapping add.
///
/// This publishes readiness only: it grants no admission, no ownership and no
/// budget, and every woken carrier re-runs the same authoritative checks it would
/// have run on any other wake.
fn publish_route_wake(readiness: &watch::Sender<u64>) {
    readiness.send_modify(|version| *version = version.wrapping_add(1));
}

/// One carrier's own readiness cursor on a session's route watch.
///
/// Subscribing snapshots the current version, and [`Self::changed`] resolves only
/// for a publication that happens after the last snapshot. Two carriers therefore
/// cannot consume one another's wake, which is the whole reason the session's
/// readiness is a `watch` channel. [`Self::mark_seen`] takes a fresh snapshot
/// just before a backlog re-check: anything published after that snapshot is
/// still observed by the following `changed`, and anything published before it is
/// already visible to the re-check that comes next.
///
/// The handle owns no session back-reference, so a parked carrier cannot keep a
/// session or the Hub alive.
pub(crate) struct RouteReadiness(watch::Receiver<u64>);

impl RouteReadiness {
    /// Takes a fresh snapshot, marking everything published so far as observed.
    pub(crate) fn mark_seen(&mut self) {
        self.0.borrow_and_update();
    }

    /// Waits for a version published after the last snapshot.
    ///
    /// `Err` means the session (the sender) is gone, so the caller should treat
    /// this as terminal rather than waiting again. Cancel safe: dropping the
    /// future in a `select!` loses no publication.
    pub(crate) async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.0.changed().await
    }
}

impl SessionEntry {
    /// Answers a Ping, retaining only one intent if real control owners block admission.
    /// Returns whether the existing Hub supervisor must retry it.
    pub(crate) fn answer_ping(&self) -> bool {
        *self.pending_pong.lock().expect("pending pong mutex") = true;
        self.retry_pending_pong()
    }

    pub(crate) fn retry_pending_pong(&self) -> bool {
        let mut pending = self.pending_pong.lock().expect("pending pong mutex");
        if self.is_closed() {
            *pending = false;
        }
        if !*pending {
            return false;
        }
        match self.handle.send_pong() {
            Ok(()) => *pending = false,
            Err(
                wsnet_session::SessionError::QueueFull { .. }
                | wsnet_session::SessionError::ControlStagingFull(_),
            ) => {}
            Err(error) => {
                *pending = false;
                tracing::debug!(%error, "cannot answer Ping");
            }
        }
        let retry = *pending;
        drop(pending);
        if !retry {
            self.flush_outbound();
        }
        retry
    }

    /// Moves everything the engine has produced so far to the downlink fan-out and
    /// returns the events that need arbitrating.
    pub(crate) fn drain(&self) -> PumpRound {
        let mut pump = self.pump.lock().expect("pump mutex");
        let wake = self.flush_locked(&mut pump);
        let mut events = Vec::new();
        while let Ok(event) = pump.events.try_recv() {
            events.push(event);
        }
        drop(pump);
        if let Some(wake) = wake {
            // The wake is published with no pump/queue lock held.
            publish_route_wake(&wake);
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
        let wake = self.flush_locked(&mut pump);
        drop(pump);
        if let Some(wake) = wake {
            // Outside the lock: a woken carrier must not re-enter this mutex.
            publish_route_wake(&wake);
        }
    }

    /// Routes one engine envelope to the lane that owns it.
    ///
    /// Accounted *business* envelopes take the single-owner backlog in
    /// [`Self::backlog`]: one copy, one nominated route, no second parked copy.
    /// Legacy byte output and true control keep the existing fan-out, because this
    /// slice must not re-route the lanes the shipped engine send paths still use;
    /// control stays on its own independent lane either way.
    ///
    /// Returns the route readiness handle to publish once the caller has released
    /// the lock.
    fn flush_locked(&self, pump: &mut Pump) -> Option<watch::Sender<u64>> {
        let mut wake = None;
        while let Ok(envelope) = pump.outbound.try_recv() {
            if is_accounted_business(envelope.provenance()) {
                match envelope.into_prepared() {
                    Some(prepared) => {
                        if !pump.backlog.push(BacklogItem::Queued(prepared)) {
                            tracing::warn!(
                                session = %hex::encode(self.session_id),
                                "accounted business backlog is full; the session must fail"
                            );
                        }
                        // Cloning the readiness handle is not a session
                        // back-reference; the publication itself happens after
                        // unlock.
                        wake = Some(pump.readiness.clone());
                        continue;
                    }
                    None => {
                        // The engine always pairs accounted provenance with an owned
                        // prepared instance; a value that does not is a wiring bug
                        // rather than a record to deliver unaccounted.
                        tracing::warn!(
                            session = %hex::encode(self.session_id),
                            "an accounted business envelope carried no owned identity"
                        );
                        continue;
                    }
                }
            }
            // The queue permit is released here rather than held: the downlink is a
            // fan-out whose subscribers are carrier tasks that write next, and a
            // `broadcast` cannot carry a value that is already accounted for. What
            // section 7.5 bounds is the session's own queue, which is this channel.
            match self.downlink.send(envelope.into_payload()) {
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
        wake
    }

    /// Retains one already-sealed record for the next authenticated POST poll.
    ///
    /// Returns whether it was retained. Section 7.5's session budget is a limit
    /// rather than a hint, so exceeding it is recorded as an explicit overflow:
    /// the next carrier request fails the session instead of quietly discarding
    /// records and letting the peer believe they were delivered.
    pub(crate) fn retain_post(&self, envelope: OutboundPayload) -> bool {
        self.pump.lock().expect("pump mutex").retain_post(envelope)
    }

    /// Takes up to one bounded POST batch of retained records, oldest first.
    pub(crate) fn take_retained_post(
        &self,
        batch: &mut Vec<OutboundPayload>,
        wire_bytes: &mut usize,
    ) {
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

    /// Whether the accounted business backlog exceeded its frozen bound.
    pub(crate) fn accounted_backlog_overflowed(&self) -> bool {
        self.pump
            .lock()
            .expect("pump mutex")
            .backlog
            .is_overflowed()
    }

    /// How many accounted business items this session still owns.
    ///
    /// Read-only: production asks [`Self::accounted_backlog_is_empty`] before it
    /// nominates a response route, so this counter is a ledger observation for the
    /// backlog/ownership and R08 residence readings rather than a delivery decision.
    pub(crate) fn accounted_backlog_len(&self) -> usize {
        self.pump.lock().expect("pump mutex").backlog.len()
    }

    /// Whether no accounted business item is waiting.
    pub(crate) fn accounted_backlog_is_empty(&self) -> bool {
        self.pump.lock().expect("pump mutex").backlog.is_empty()
    }

    /// Framed wire bytes owned by the accounted business backlog.
    ///
    /// Read-only: the frozen bound is enforced inside the backlog itself, so this
    /// accessor is a ledger observation for the tests and the R08 residence
    /// snapshot, never an admission input.
    pub(crate) fn accounted_backlog_bytes(&self) -> usize {
        self.pump.lock().expect("pump mutex").backlog.wire_bytes()
    }

    /// Framework-byte and record owners of this session that the Hub itself holds.
    ///
    /// This is the Hub half of R08's residence account: every field is a current
    /// value read from an existing counter under one pump lock, so it grants,
    /// reserves, refunds and advances nothing. The fan-out itself (`downlink`) is a
    /// `broadcast` ring of [`DOWNLINK_CAPACITY`] records shared with its
    /// subscribers, and `post_pending` is the independently bounded response-only
    /// queue; `subscriber_records` reports the ring's own record count so the
    /// shared ring's retention is visible instead of implied. `sse_owner` and
    /// `ws_owner` are the 0/1 owner flags of §4.4, not carriers.
    pub(crate) fn residency_snapshot(&self) -> SessionResidency {
        let (
            post_pending_items,
            post_pending_bytes,
            stream_slots,
            sse_owner,
            ws_owner,
            data_post_subscribers,
            control_subscribers,
        ) = {
            let pump = self.pump.lock().expect("pump mutex");
            (
                pump.post_pending.len(),
                pump.post_pending_bytes,
                pump.streams.len(),
                pump.sse_owner.is_some(),
                pump.ws_owner.is_some(),
                pump.data_post_subscribers,
                pump.control_subscribers,
            )
        };
        SessionResidency {
            post_pending_items,
            post_pending_bytes,
            // Through the ledger accessors rather than the private fields, so the
            // numbers a caller sees are exactly the ones the existing counters
            // report. Each call takes the pump lock on its own: the result is a
            // reading of several pools, not one atomic total, which the type's
            // documentation states.
            backlog_items: self.accounted_backlog_len(),
            backlog_wire_bytes: self.accounted_backlog_bytes(),
            stream_slots,
            downlink_records: self.downlink.len(),
            downlink_capacity: DOWNLINK_CAPACITY,
            // Observed, not assumed: the ring's record copies are per live receiver,
            // so the number of potential clones is read from the channel itself.
            downlink_receivers: self.downlink.receiver_count(),
            downlink_max_record_bytes: MAX_CARRIER_RECORD,
            sse_owner,
            ws_owner,
            data_post_subscribers,
            control_subscribers,
            downlink_subscriber_capacity: DOWNLINK_SUBSCRIBER_CAPACITY,
            post_request_body_capacity_bytes: DATA_POST_SUBSCRIBER_SLOTS
                .saturating_mul(MAX_HTTP_BODY),
            preauth_request_body_per_source_bytes: MAX_UNAUTH_CONNECTIONS_PER_IP
                .saturating_mul(MAX_HTTP_BODY),
            physical_starts_accepted: self.physical_starts_accepted.load(Ordering::Relaxed),
            physical_starts_uncertain: self.physical_starts_uncertain.load(Ordering::Relaxed),
            physical_starts_not_started: self.physical_starts_not_started.load(Ordering::Relaxed),
            physical_starts_transport_pending: self
                .physical_starts_transport_pending
                .load(Ordering::Relaxed),
            unstarted_bodies_requeued: self.unstarted_bodies_requeued.load(Ordering::Relaxed),
        }
    }

    /// Nominates this carrier as the session's single ready delivery route.
    ///
    /// Any earlier nomination is superseded in the same lock: the previous route
    /// observes that it is no longer current before it starts another item and
    /// hands back whatever it had already taken. The superseded route's own
    /// registered POST-batch capability is cancelled OUTSIDE this lock, on the
    /// accepted B sender gate, so its first DATA is refused with zero charge.
    pub(crate) fn nominate_route(&self, kind: RouteKind) -> RouteNomination {
        self.nominate_route_policy(kind, false)
            .expect("an unconditional route nomination succeeds")
    }

    /// An ordinary response takes only a free route. Switching healthy carriers
    /// can reorder a full flow window beyond the smaller receive reorder bound.
    /// Explicit binds and accepted recovery requests use force nomination instead.
    pub(crate) fn nominate_post_response(&self) -> Option<RouteNomination> {
        self.nominate_route_policy(RouteKind::PostResponse, true)
    }

    fn nominate_route_policy(
        &self,
        kind: RouteKind,
        only_if_free: bool,
    ) -> Option<RouteNomination> {
        let (nomination, superseded, wake) = {
            let mut pump = self.pump.lock().expect("pump mutex");
            if only_if_free && pump.routes.current().is_some() {
                return None;
            }
            let (nomination, superseded) = pump.routes.nominate(kind);
            tracing::trace!(
                session = %hex::encode(self.session_id),
                kind = nomination.kind().name(),
                generation = nomination.generation(),
                "nominated a single ready delivery route"
            );
            (nomination, superseded, pump.readiness.clone())
        };
        if let Some(attempt) = superseded {
            // Outside every Hub lock; cancellation is the core's own gate.
            self.handle.cancel_submission_attempt(attempt);
        }
        // A superseded route may be parked on this notification; waking it lets it
        // stop taking new items instead of draining another round. Published with
        // no pump lock held.
        publish_route_wake(&wake);
        Some(nomination)
    }

    /// Nominates `kind` only when no carrier currently owns delivery.
    ///
    /// A long-lived carrier (a WebSocket or a live SSE subscription) uses this to
    /// reclaim delivery after the route that superseded it has exited, without
    /// stealing an in-flight route. `None` means someone else owns delivery.
    pub(crate) fn acquire_route_if_free(&self, kind: RouteKind) -> Option<RouteNomination> {
        let (nomination, superseded, wake) = {
            let mut pump = self.pump.lock().expect("pump mutex");
            if pump.routes.current().is_some() {
                return None;
            }
            let (nomination, superseded) = pump.routes.nominate(kind);
            tracing::trace!(
                session = %hex::encode(self.session_id),
                kind = nomination.kind().name(),
                generation = nomination.generation(),
                "a ready carrier reclaimed the free delivery route"
            );
            (nomination, superseded, pump.readiness.clone())
        };
        if let Some(attempt) = superseded {
            self.handle.cancel_submission_attempt(attempt);
        }
        publish_route_wake(&wake);
        Some(nomination)
    }

    /// The shared route-ownership epoch signal, read by native start adapters
    /// inside the sender gate. It is a bare atomic handle, not a session
    /// back-reference.
    pub(crate) fn route_epoch_signal(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(self.pump.lock().expect("pump mutex").routes.signal())
    }

    /// Registers the frozen POST-batch capability that must be cancelled if
    /// `nomination` is superseded.
    ///
    /// A registration that lost the race cancels the batch immediately, so a
    /// superseded response can never reach its charged first DATA.
    pub(crate) fn register_route_cancel(&self, nomination: RouteNomination, attempt: AttemptId) {
        let registered = self
            .pump
            .lock()
            .expect("pump mutex")
            .routes
            .attach_cancel(nomination, attempt);
        if !registered {
            self.handle.cancel_submission_attempt(attempt);
        }
    }

    /// Whether `nomination` still owns delivery for this session.
    pub(crate) fn route_is_current(&self, nomination: RouteNomination) -> bool {
        self.pump
            .lock()
            .expect("pump mutex")
            .routes
            .is_current(nomination)
    }

    /// Releases `nomination` only if it is still the current one.
    pub(crate) fn release_route(&self, nomination: RouteNomination) -> bool {
        let (released, wake) = {
            let mut pump = self.pump.lock().expect("pump mutex");
            let released = pump.routes.release(nomination);
            (released, pump.readiness.clone())
        };
        if released {
            // A ready carrier waiting for a free route is woken after unlock.
            publish_route_wake(&wake);
        }
        released
    }

    /// The session's route wake, cloned for one carrier task.
    ///
    /// This carrier's own cursor on the session's route readiness watch.
    ///
    /// It is a bare `watch` receiver, not a session back-reference, so a waiting
    /// carrier task never keeps the Hub or the session alive. Subscribing happens
    /// BEFORE the caller's first backlog check, which is what closes the
    /// check-versus-park window: a publication that lands during the check bumps
    /// the version and is observed by the following [`RouteReadiness::changed`].
    pub(crate) fn route_readiness(&self) -> RouteReadiness {
        RouteReadiness(self.pump.lock().expect("pump mutex").readiness.subscribe())
    }

    /// Takes the oldest owned business item, if `nomination` is still current.
    ///
    /// The item is returned owned: the caller starts it AFTER this lock is
    /// released, so a native submission never runs under the Hub pump lock.
    pub(crate) fn take_accounted_item(&self, nomination: RouteNomination) -> Option<BacklogItem> {
        let mut pump = self.pump.lock().expect("pump mutex");
        if !pump.routes.is_current(nomination) {
            return None;
        }
        pump.backlog.pop_front()
    }

    /// Takes a bounded FIFO batch, if `nomination` is still current.
    pub(crate) fn take_accounted_batch(
        &self,
        nomination: RouteNomination,
        max_records: usize,
        max_bytes: usize,
    ) -> Vec<BacklogItem> {
        let mut pump = self.pump.lock().expect("pump mutex");
        if !pump.routes.is_current(nomination) {
            return Vec::new();
        }
        pump.backlog.take_front(max_records, max_bytes)
    }

    /// Hands one unstarted item back to the front of the backlog.
    pub(crate) fn requeue_accounted_front(&self, item: BacklogItem) {
        let wake = {
            let mut pump = self.pump.lock().expect("pump mutex");
            pump.backlog.push_front(item);
            pump.readiness.clone()
        };
        publish_route_wake(&wake);
    }

    /// Hands one definitely-refused item back WITHOUT waking the route.
    ///
    /// A refusal that is reported immediately after a take would otherwise
    /// re-notify the very carrier that just refused, and a full or revoked
    /// capability would spin the poll loop. The item still stays at the front of
    /// the FIFO and is retried on the next genuine wake (new traffic, a route
    /// change, the carrier's own keep-alive or a POST poll).
    pub(crate) fn requeue_accounted_front_quiet(&self, item: BacklogItem) {
        self.pump
            .lock()
            .expect("pump mutex")
            .backlog
            .push_front(item);
    }

    /// Hands an ordered run of unstarted items back, preserving FIFO order.
    pub(crate) fn requeue_accounted(&self, items: Vec<BacklogItem>) {
        let wake = {
            let mut pump = self.pump.lock().expect("pump mutex");
            for item in items.into_iter().rev() {
                pump.backlog.push_front(item);
            }
            pump.readiness.clone()
        };
        publish_route_wake(&wake);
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

/// Encodes the answer one operation settled with (搂5.2).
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

/// The answer a retried `Open` receives for a cached outcome (搂5.2).
///
/// A cached *success* is deliberately not replayed as a success: 搂7.1 gives a
/// stream to one leg, so handing a retry the same stream id would mean two
/// callers on one socket. Reporting a conflict is what makes the retry
/// at-most-once, which is the guarantee 搂5.2 actually makes.
pub(crate) fn retry_answer(outcome: &Outcome) -> (OpenStatus, String) {
    match outcome {
        Outcome::Complete(_) => (
            OpenStatus::Conflict,
            "this operation already completed; a retry must not re-execute it".to_string(),
        ),
        Outcome::Failed(bytes) => decode_outcome(bytes),
    }
}

/// The answer a `QueryResult` receives for a settled operation (搂5.2).///
/// This differs from [`retry_answer`] on purpose. A query names the stream the
/// client originally opened 鈥?that is the only id it kept 鈥?so replaying the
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

#[cfg(test)]
mod carrier_owner_tests {
    use super::*;
    use wsnet_crypto::Psk;
    use wsnet_session::{Session, SessionConfig, Side};

    fn entry() -> SessionEntry {
        let psk = Psk::from_bytes([7; 32]);
        let derive_keys = || SessionKeys::derive(&psk, b"auth", b"authok");
        let session_id = [1; 16];
        let epoch = [2; 16];
        let config = SessionConfig::new("hub-a", "node-a", session_id, epoch, Side::Hub);
        let session = Session::new(config, derive_keys());
        SessionEntry::new(
            session_id,
            epoch,
            "node-a".to_string(),
            "key-a".to_string(),
            [3; 16],
            [4; 16],
            1_900_000_000,
            Arc::new(derive_keys()),
            session,
        )
    }

    #[test]
    fn stale_sse_and_websocket_releases_cannot_clear_replacement_owners() {
        let entry = entry();
        let old_sse = entry.claim_sse_owner().expect("first SSE owner");
        let new_sse = entry.claim_sse_owner().expect("replacement SSE owner");
        assert!(!entry.release_sse_owner(old_sse));
        assert!(entry.owns_sse(new_sse));

        let old_ws = entry.claim_ws_owner().expect("first WS owner");
        let new_ws = entry.claim_ws_owner().expect("replacement WS owner");
        assert!(!entry.release_ws_owner(old_ws));
        assert!(entry.owns_ws(new_ws));

        assert!(entry.arm_close_timer());
        assert!(!entry.arm_close_timer(), "close timers must be coalesced");
        assert_eq!(entry.mark_closed_if_idle(), None);
        assert!(
            !entry.is_closed(),
            "stale releases must not close a live session"
        );

        assert!(entry.release_sse_owner(new_sse));
        assert!(entry.release_ws_owner(new_ws));
    }

    /// R10 F1/G1: a session releases every leg it still has installed through the
    /// engine's own release edge, in the strict reverse of the installation order.
    ///
    /// The ids are deliberately handed out in the *opposite* order to the
    /// installation order, because ids are allocated per direction: a numeric
    /// order would get this case backwards, which is exactly why the session
    /// records the order its legs were really installed in.
    #[test]
    fn installed_legs_are_released_in_the_reverse_of_their_installation_order() {
        let entry = entry();
        let (first_sink, _first_events) = mpsc::unbounded_channel();
        let (second_sink, _second_events) = mpsc::unbounded_channel();
        assert!(entry.claim_stream(2, first_sink), "the first leg installs");
        assert!(
            entry.claim_stream(1, second_sink),
            "the second leg installs"
        );
        // The authority is the installation order, not a numeric order.
        assert_eq!(
            entry.pump.lock().expect("pump mutex").installed_streams,
            vec![2, 1]
        );

        entry.release_installed_streams_reverse();

        let retired: Vec<u64> = entry
            .handle
            .stream_phase_trace()
            .entries
            .iter()
            .filter(|event| event.phase == wsnet_session::StreamPhase::Retired)
            .map(|event| event.stream_id)
            .collect();
        assert_eq!(
            retired,
            vec![1, 2],
            "the later-installed leg 1 must retire before the earlier-installed leg 2"
        );
        assert!(
            entry.handle.stream_ids().is_empty(),
            "no leg may stay installed after the reverse release"
        );
        assert_eq!(entry.handle.stream_lifecycle_counts().close_stream_calls, 2);
        assert!(entry
            .pump
            .lock()
            .expect("pump mutex")
            .installed_streams
            .is_empty());
    }

    /// A leg whose own owner already released it is not released a second time by
    /// the session's teardown (R10 F1/G1).
    #[test]
    fn a_leg_its_owner_already_released_is_not_released_again() {
        let entry = entry();
        let (first_sink, _first_events) = mpsc::unbounded_channel();
        let (second_sink, _second_events) = mpsc::unbounded_channel();
        assert!(entry.claim_stream(2, first_sink));
        assert!(entry.claim_stream(1, second_sink));
        entry.unregister_stream(1);

        entry.release_installed_streams_reverse();

        let retired: Vec<u64> = entry
            .handle
            .stream_phase_trace()
            .entries
            .iter()
            .filter(|event| event.phase == wsnet_session::StreamPhase::Retired)
            .map(|event| event.stream_id)
            .collect();
        assert_eq!(
            retired,
            vec![2],
            "only the leg that was still installed is released"
        );
        assert_eq!(entry.handle.stream_lifecycle_counts().close_stream_calls, 1);
    }
}

#[cfg(test)]
mod route_readiness_tests {
    use super::*;
    use std::pin::pin;
    use tokio::sync::Notify;
    use wsnet_crypto::Psk;
    use wsnet_protocol::MessageKind;
    use wsnet_session::{empty_metadata, Session, SessionConfig, Side};

    fn entry() -> SessionEntry {
        let psk = Psk::from_bytes([9; 32]);
        let derive_keys = || SessionKeys::derive(&psk, b"auth", b"authok");
        let session_id = [11; 16];
        let epoch = [12; 16];
        let config = SessionConfig::new("hub-a", "node-a", session_id, epoch, Side::Hub);
        let session = Session::new(config, derive_keys());
        SessionEntry::new(
            session_id,
            epoch,
            "node-a".to_string(),
            "key-a".to_string(),
            [13; 16],
            [14; 16],
            1_900_000_000,
            Arc::new(derive_keys()),
            session,
        )
    }

    /// The G3 discriminator, deterministic and bounded: one real owned business
    /// record, one publication, no other traffic.
    ///
    /// The owner has just finished a round whose drain found nothing, so it is
    /// between its backlog check and its park, when the Hub's own producer path
    /// mints the record and publishes readiness. A stale carrier of the same
    /// session is already parked. With the retired shared `Notify` that stale
    /// carrier's next poll consumed the session's only permit and the owner never
    /// woke; with the per-subscriber readiness watch the owner still wakes and
    /// drains the record, and no further publication or unrelated traffic is
    /// needed to make it happen.
    #[tokio::test]
    async fn a_stale_carrier_cannot_consume_the_owners_route_readiness() {
        let entry = entry();
        let nomination = entry.nominate_route(RouteKind::Ws);
        let mut owner = entry.route_readiness();
        let mut stale = entry.route_readiness();

        // The owner's snapshot is taken BEFORE the publication, exactly as its
        // `mark_seen` runs before its own empty drain and park.
        owner.mark_seen();
        assert!(
            entry.take_accounted_item(nomination).is_none(),
            "the interleave starts from an owner drain that found nothing"
        );
        // The stale carrier is parked on the same session when the record lands.
        let mut stale_wait = Box::pin(stale.changed());
        assert!(
            futures_util::poll!(stale_wait.as_mut()).is_pending(),
            "an idle stale carrier waits for readiness"
        );

        // The real producer path: one owned record, one readiness publication.
        entry
            .handle
            .send_business(
                MessageKind::Data,
                empty_metadata(),
                b"after-lost-wake".to_vec(),
                Some(1),
            )
            .expect("typed business is enqueued");
        entry.flush_outbound();

        // The stale carrier observes the publication first and re-checks its own
        // ownership; it is not the owner, so its next park must not consume the
        // owner's readiness.
        stale_wait
            .await
            .expect("the stale carrier observes the publication");
        stale.mark_seen();
        let mut stale_again = pin!(stale.changed());
        assert!(
            futures_util::poll!(stale_again.as_mut()).is_pending(),
            "a stale carrier must not observe or consume the owner's wake"
        );

        // The owner is woken by the publication it was between a check and a park
        // for, and still owns the fresh record. The publication is already
        // observable, so this is an immediate readiness and not a bounded wait.
        let mut owner_wait = pin!(owner.changed());
        assert!(
            futures_util::poll!(owner_wait.as_mut()).is_ready(),
            "the owner's readiness must survive a stale carrier's wake"
        );
        let item = entry
            .take_accounted_item(nomination)
            .expect("the owner still owns the fresh record");
        assert!(
            item.record().is_some(),
            "the drained item carries the owned business identity"
        );
        assert!(entry.accounted_backlog_is_empty());
    }

    /// The retired publication, pinned verbatim and used only by the witness below.
    fn retired_publish_route_wake(wake: &Notify) {
        wake.notify_waiters();
        wake.notify_one();
    }

    /// Boundary witness for the retired shared permit: why the per-subscriber watch
    /// is required.
    ///
    /// This is a bounded, deterministic statement about the primitive that was
    /// replaced, not a runtime reproduction of a production stall and not a
    /// mutation of the shipped source. It shows the exact G3 interleave: the
    /// publisher wakes every parked carrier and then stores its ONE permit, a
    /// stale carrier consumes that permit when it parks again, and the owner that
    /// registers only afterwards is left with no wake at all until unrelated
    /// traffic arrives.
    #[tokio::test]
    async fn the_retired_shared_permit_let_a_stale_carrier_take_the_owners_only_wake() {
        let shared = Notify::new();
        let mut stale = Box::pin(shared.notified());
        assert!(futures_util::poll!(stale.as_mut()).is_pending());

        retired_publish_route_wake(&shared);

        // The stale carrier is woken by the publication...
        stale.await;
        // ...and its next park takes the one stored permit, so the owner that
        // registers after the publication can never be woken by it.
        let mut stale_again = pin!(shared.notified());
        assert!(
            futures_util::poll!(stale_again.as_mut()).is_ready(),
            "the stale carrier consumes the stored permit"
        );
        let mut owner = pin!(shared.notified());
        assert!(
            futures_util::poll!(owner.as_mut()).is_pending(),
            "the owner is left with no wake until unrelated traffic"
        );
    }
}

#[cfg(test)]
mod downlink_subscriber_tests {
    use super::*;
    use wsnet_crypto::Psk;
    use wsnet_session::{Session, SessionConfig, Side};

    fn entry() -> SharedSession {
        let psk = Psk::from_bytes([21; 32]);
        let derive_keys = || SessionKeys::derive(&psk, b"auth", b"authok");
        let session_id = [21; 16];
        let epoch = [22; 16];
        let config = SessionConfig::new("hub-a", "node-a", session_id, epoch, Side::Hub);
        let session = Session::new(config, derive_keys());
        Arc::new(SessionEntry::new(
            session_id,
            epoch,
            "node-a".to_string(),
            "key-a".to_string(),
            [23; 16],
            [24; 16],
            1_900_000_000,
            Arc::new(derive_keys()),
            session,
        ))
    }

    /// R08 E1/E3: the downlink fan-out's copy factor is finite because admission is
    /// enforced, not because a test counted the receivers it happened to create.
    ///
    /// The two classes are independent, so a saturated data-POST poll can never
    /// consume the slots a WebSocket/SSE owner needs. The data class is the sum of the
    /// named owners of §6.7/§7.5/§5.3 (two carrier sets of `MAX_IN_FLIGHT_DATA_POSTS`
    /// loops each, plus their acceptance probes and the supervisor's liveness probe);
    /// the control class is the two owner generations plus the bound `GET /w` probes.
    /// Each permit returns exactly one slot on drop, which is what makes the receiver
    /// count a consequence of the bound rather than an observation of it.
    #[test]
    fn downlink_subscriber_admission_is_finite_classed_and_released() {
        let entry = entry();
        assert_eq!(DATA_POST_LANES_PER_SET, MAX_IN_FLIGHT_DATA_POSTS);
        assert_eq!(
            DATA_POST_SUBSCRIBER_SLOTS,
            DATA_POST_CARRIER_SETS * (DATA_POST_LANES_PER_SET + DATA_POST_PROBES_PER_SET)
                + DATA_POST_SUPERVISOR_PROBES
        );
        // Shipped constants, so state the containment at compile time: exactly as
        // strong as the runtime `assert!` was (it cannot be optimised out), with no
        // run-time assertion on constants. This is the same form the node side uses
        // (`carrier.rs`, `http.rs`, the R08 integration test).
        const _: () = assert!(
            DATA_POST_SUBSCRIBER_SLOTS >= MAX_IN_FLIGHT_DATA_POSTS,
            "one carrier set's §6.7 pair always fits"
        );
        assert_eq!(
            CONTROL_SUBSCRIBER_SLOTS,
            2 * CONTROL_OWNER_GENERATIONS + CONTROL_LIVENESS_PROBES
        );
        assert_eq!(
            CONTROL_OWNER_GENERATIONS, 3,
            "owner + replacement + superseded"
        );

        let mut data = Vec::new();
        for _ in 0..DATA_POST_SUBSCRIBER_SLOTS {
            data.push(entry.admit_data_post_subscriber().expect("a data slot"));
        }
        assert!(
            entry.admit_data_post_subscriber().is_none(),
            "the data class must refuse past its shipped bound"
        );

        // Control is independent of the data class.
        let mut control = Vec::new();
        for _ in 0..CONTROL_SUBSCRIBER_SLOTS {
            control.push(entry.admit_control_subscriber().expect("a control slot"));
        }
        assert!(
            entry.admit_control_subscriber().is_none(),
            "the control class must refuse past its derived bound"
        );

        let full = entry.residency_snapshot();
        assert_eq!(full.data_post_subscribers, DATA_POST_SUBSCRIBER_SLOTS);
        assert_eq!(full.control_subscribers, CONTROL_SUBSCRIBER_SLOTS);
        assert_eq!(
            full.downlink_subscriber_capacity,
            DOWNLINK_SUBSCRIBER_CAPACITY
        );
        assert_eq!(
            full.downlink_subscriber_capacity,
            DATA_POST_SUBSCRIBER_SLOTS + CONTROL_SUBSCRIBER_SLOTS
        );
        assert!(
            full.downlink_receivers <= full.downlink_subscriber_capacity,
            "the observed receiver count must sit inside the enforced admission bound"
        );
        // The request-phase bodies have their own shipped caps; a body is read before
        // the binding proof can be verified, so that phase is named per source.
        assert_eq!(
            full.post_request_body_capacity_bytes,
            DATA_POST_SUBSCRIBER_SLOTS * MAX_HTTP_BODY
        );
        assert_eq!(
            full.preauth_request_body_per_source_bytes,
            MAX_UNAUTH_CONNECTIONS_PER_IP * MAX_HTTP_BODY
        );

        // RAII: one drop returns exactly one slot, in its own class, and the returned
        // slot is immediately reusable by that class.
        data.pop();
        let after = entry.residency_snapshot();
        assert_eq!(
            after.data_post_subscribers,
            DATA_POST_SUBSCRIBER_SLOTS - 1,
            "dropping a permit returns its slot"
        );
        assert_eq!(after.control_subscribers, CONTROL_SUBSCRIBER_SLOTS);
        data.push(
            entry
                .admit_data_post_subscriber()
                .expect("the released slot is reusable"),
        );
        assert_eq!(
            entry.residency_snapshot().data_post_subscribers,
            DATA_POST_SUBSCRIBER_SLOTS,
            "the refilled class is full again"
        );
        assert!(
            entry.admit_data_post_subscriber().is_none(),
            "with every data slot held, the class refuses again"
        );
    }

    /// R08 E4: the start classification the residence snapshot reports comes from the
    /// core's actual outcome type and is purely additive.
    #[test]
    fn physical_start_and_requeue_counters_are_read_only_and_additive() {
        let entry = entry();
        let baseline = entry.residency_snapshot();
        assert_eq!(
            (
                baseline.physical_starts_accepted,
                baseline.physical_starts_uncertain,
                baseline.physical_starts_not_started,
                baseline.physical_starts_transport_pending,
                baseline.unstarted_bodies_requeued,
            ),
            (0, 0, 0, 0, 0),
            "a fresh session has no recorded physical starts"
        );

        entry.note_physical_start(PhysicalStart::Accepted);
        entry.note_physical_start(PhysicalStart::Uncertain);
        entry.note_physical_start(PhysicalStart::NotStarted);
        entry.note_physical_start(PhysicalStart::TransportPending);
        entry.note_unstarted_body_requeued();

        let after = entry.residency_snapshot();
        assert_eq!(
            (
                after.physical_starts_accepted,
                after.physical_starts_uncertain,
                after.physical_starts_not_started,
                after.physical_starts_transport_pending,
                after.unstarted_bodies_requeued,
            ),
            (1, 1, 1, 1, 1),
            "each classification counts exactly its own occurrence"
        );
        // Recording a start changes no accounting term.
        assert_eq!(after.post_pending_bytes, baseline.post_pending_bytes);
        assert_eq!(after.backlog_wire_bytes, baseline.backlog_wire_bytes);
        assert_eq!(after.downlink_records, baseline.downlink_records);
    }
}
