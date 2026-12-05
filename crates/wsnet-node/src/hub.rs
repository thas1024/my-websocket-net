//! One hub session: authentication, carriers, and the `Open` path.
//!
//! This module is where DESIGN.md sections 5.1 to 5.3 and 5.5 become code:
//!
//! * the `Auth`/`AuthOk` exchange of section 5.1 runs over the transport's
//!   bootstrap, and the `AuthOk` MAC is verified against the *offered* candidate
//!   before any key exists, so a response for a losing candidate is refused
//!   (section 6.7);
//! * the session keys are derived from both canonical halves (section 4.2), so
//!   the node and the Hub agree without either sending a key;
//! * `Hello` publishes the locally configured `[[services]]` and `HelloOk` is the
//!   business barrier (section 5.3) —an `Open` before it is refused rather than
//!   half-installed;
//! * a business `Open` is arbitrated by [`OperationTable`] on the caller side
//!   (section 5.2), so a retried `request_id` is answered from the cache instead
//!   of dialling a second target.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, Notify};
use tracing::{debug, info, warn};

use wsnet_crypto::Psk;
use wsnet_limits::{
    HANDSHAKE_TIMEOUT_MS, KEEPALIVE_INTERVAL_SECS, NO_CONTROL_PROGRESS_DEGRADED_MS,
    OPERATION_OPEN_TIMEOUT_SECS, RETRANSMIT_TIMEOUT_MIN_MS,
};
use wsnet_operation::{Admit, OperationConfig, OperationHash, OperationTable, Outcome};
use wsnet_protocol::PROTOCOL_VERSION;
use wsnet_protocol::{MessageKind, Record};
use wsnet_routing::{Destination, Proto};
use wsnet_session::engine::FeedOutcome;
use wsnet_session::{
    auth_mac, fresh_attempt_id, fresh_nonce, fresh_session_id, session_keys, verify_authok,
    AuthFields, HelloFields, IssueKind, LiabilityPhase, OpenFields, OpenResultFields, OpenStatus,
    Outbound, ResetReason, ServiceRegistration, Session, SessionConfig, SessionEvent,
    SessionHandle, SessionState, Side, IDLE_PING_MAX_SECS, IDLE_PING_MIN_SECS,
};

use crate::carrier::{
    CarrierIo, CarrierKind, CarrierRecord, InboundBudget, InboundCharge, InboundResidency,
};
use crate::endpoint::{
    BoundSession, CarrierAccounting, CarrierCancel, CarrierCancelGuard, HubEndpoint, HubTransport,
};
use crate::health::HealthTracker;
use crate::inbound::{self, InboundPolicy};
use crate::node::NodeError;
use crate::select::ServiceDirectory;
use crate::stream::{Delivered, SessionStream, StreamMsg};
use crate::{lock, now_ms, unix_seconds};

/// How long one bounded health round trip may take (DESIGN.md section 5.5).
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// How often the driver looks for receive gaps that outlived their deadline.
///
/// Well under the deadline itself, so the reset happens close to §7.3's ten
/// seconds rather than up to an interval late.
const STALL_CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// §7.3's recovery window for an out-of-order gap: "乱序缺口超过 10 秒或缓冲上限
/// 无法恢复则 Reset".
const REORDER_GAP_TIMEOUT: Duration = Duration::from_secs(10);

/// §7.5's keepalive interval, which is also the node's RTT probe.
///
/// The same `Ping`/`Pong` serves two purposes: it keeps the session observably alive,
/// and its round trip is the measurement §7.5's retransmit timeout is derived from
/// (`max(500ms, 2×smoothed_RTT)`). Without a sender the estimate never leaves its
/// floor, which is why this is wired to the design constant rather than left to a
/// caller.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(KEEPALIVE_INTERVAL_SECS);

/// How long to wait between recovery attempts for a degraded session (§5.3).
///
/// Non-zero on purpose: the attempt is an authentication-adjacent round trip to the
/// Hub, so a Hub that is refusing or unreachable must not be asked at the loop's
/// 500 ms tick rate for the whole grace.
const REBIND_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// How long an unanswered keepalive may stand before §5.3 calls it a black hole.
///
/// The design's own constant ([`NO_CONTROL_PROGRESS_DEGRADED_MS`]): the session may
/// spend exactly as long without control progress as the design allows before it stops
/// pretending to be healthy. It is deliberately *not* the keepalive interval, because
/// the two answer different questions — how often to probe, and how long to wait.
const BLACK_HOLE_AFTER: Duration = Duration::from_millis(NO_CONTROL_PROGRESS_DEGRADED_MS);

/// How often the liability clocks are advanced and a new proof round is issued.
///
/// Well under the 2 s due point, so the driver cannot be late on its own: the
/// clock decides the 2 s/12 s outcome, this only decides how promptly the driver
/// looks. It issues at most one round per [`wsnet_session::liability::PROMPT_MIN_MS`]
/// because that gate is in the engine, not here.
pub const LIABILITY_TICK_INTERVAL: Duration = Duration::from_millis(250);

/// R2: one independent 45–75 s keepalive sample for the Idle phase.
///
/// The bounds come from the real Chromium baseline (`max_idle 59–60 s`), **not**
/// from a verdict threshold. Each Ping takes its own sample, and the reconnect
/// backoff samples separately so the two sequences cannot share a phase.
/// This is a *legacy* Ping (`send_ping()`), never a liability challenge: a
/// liability Ping would pull the peer's attestor back into a 1 Hz answer loop.
fn jittered_idle_ping() -> Duration {
    use rand::Rng as _;
    let secs = rand::thread_rng().gen_range(IDLE_PING_MIN_SECS..=IDLE_PING_MAX_SECS);
    Duration::from_secs(secs)
}

/// How long an `Open` may stay unanswered before the client asks about it.
///
/// DESIGN.md §5.2 fixes the `Open` deadline at ten seconds and says the client
/// "可 QueryResult；收到有效结果才返回 SOCKS5 success".
const OPEN_QUERY_AFTER: Duration = Duration::from_secs(OPERATION_OPEN_TIMEOUT_SECS);

/// How long the client waits for the answer to that query before giving up.
///
/// §5.2's "结果未知" is the honest verdict once this expires: the operation may
/// have executed, and the client must not pretend it did not.
const OPEN_QUERY_GRACE: Duration = Duration::from_secs(5);

/// Everything the hub session asks its driver to do.
enum Command {
    /// Establish one stream.
    Open {
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        request_id: [u8; 16],
        reply: oneshot::Sender<Result<SessionStream, NodeError>>,
    },
    /// Feed sealed records that arrived outside a carrier.
    ///
    /// An authenticated health probe is an ordinary bound POST, so the Hub may
    /// answer it with the session's queued downlink and remove those records
    /// from its own queue. They are real bytes and have to enter the session
    /// like any other carrier delivery — **charged**, exactly as a carrier's own
    /// producer charges them, so the out-of-band path is not an unaccounted hole.
    Deliver(Vec<CarrierRecord>),
    /// The outcome of a re-bind attempt (§5.3's recovery inside one session).
    ///
    /// It comes back through the command channel rather than being awaited in the
    /// loop because binding a carrier is network I/O: awaiting it there would stall
    /// every other carrier's traffic for the duration, which is the opposite of what
    /// a degraded session needs.
    Rebound(Result<Vec<CarrierIo>, NodeError>),
    /// Send one §7.5 keepalive now instead of at the interval boundary.
    ///
    /// The driver's periodic keepalive and this command run the *same* body, so an
    /// on-demand probe measures the real control path rather than a second one.
    Ping,
    /// Stop the driver and release every carrier.
    Close,
}

/// One stream the driver is tracking.
struct StreamSlot {
    /// The stream's delivery queue. Each message carries the ingress charge of the
    /// payload it holds (R08 E2), so a charge lives until the consumer reads it.
    tx: mpsc::UnboundedSender<Delivered>,
    stream: Option<SessionStream>,
    reply: Option<oneshot::Sender<Result<SessionStream, NodeError>>>,
    request_id: [u8; 16],
    /// When the `Open` was sent, for §5.2's deadline.
    opened_at: std::time::Instant,
    /// When the follow-up `QueryResult` was sent, if it was.
    queried_at: Option<std::time::Instant>,
}

/// Section 7.5's two outbound byte budgets, as a deployment configured them.
///
/// A struct rather than two arguments because they are one decision: a window
/// without its control reserve is not a configuration anyone means to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBudgets {
    /// Per-stream flow-control window.
    pub flow_window: u64,
    /// Session-wide cap on sealed bytes queued for a carrier.
    pub session_window_bytes: u64,
    /// Control's reserved share of that window.
    pub control_queue_bytes: usize,
}

impl Default for SessionBudgets {
    fn default() -> Self {
        SessionBudgets {
            flow_window: wsnet_limits::FLOW_WINDOW_BYTES,
            session_window_bytes: wsnet_limits::SESSION_WINDOW_BYTES,
            control_queue_bytes: wsnet_limits::CONTROL_QUEUE_BYTES,
        }
    }
}

impl SessionBudgets {
    /// Reads the budgets a client configuration asked for.
    ///
    /// `[transport]` validation already refuses a reserve larger than the window,
    /// but this is a `pub` entry point, so the reserve is clamped here too rather
    /// than trusted: a caller that skipped validation must not be able to hand the
    /// data lane control's reserve.
    pub fn from_transport(transport: &wsnet_config::TransportSection) -> Self {
        SessionBudgets {
            flow_window: transport.flow_window_bytes,
            session_window_bytes: transport.session_window_bytes,
            control_queue_bytes: transport
                .control_reserve_bytes
                .min(usize::try_from(transport.session_window_bytes).unwrap_or(usize::MAX)),
        }
    }
}

/// Everything one node session is opened with, apart from where and how.
///
/// A struct because the list grew: identity, what the node publishes, what it
/// will accept, what it supports and section 7.5's budgets are one decision about
/// *what this session is*, and a seven-argument call obscures that.
#[derive(Debug, Clone)]
pub struct SessionParams {
    /// The node identity this session authenticates as.
    pub node_id: String,
    /// Services this node publishes.
    pub services: Vec<ServiceRegistration>,
    /// What an inbound `Open` may reach beyond those services.
    pub inbound_policy: InboundPolicy,
    /// Capabilities offered in `Auth`.
    pub capabilities: Vec<String>,
    /// Section 7.5's outbound byte budgets.
    pub budgets: SessionBudgets,
    /// §7.4's queue TTL, which is the budget a datagram leaving this node's exit
    /// may spend waiting, and therefore what its `remaining_ttl_ms` starts at.
    pub udp_queue_ttl: Duration,
    /// §5.3's carrier grace: how long the session may stay `Degraded` with no
    /// uplink before it is ended.
    ///
    /// This field exists because the deployment already had the setting and the
    /// node never read it. `[transport] resume_grace_secs` was parsed, validated,
    /// and then dropped on the floor, so §5.3's "grace 到期则停止接收该会话新流、
    /// 所有 pending 明确失败" was not implemented anywhere — a node whose uplink
    /// died stayed nominally `Ready` and every operation failed by timing out
    /// individually instead of the session failing once and visibly.
    pub resume_grace: Duration,
    /// R15 section 6.8's padding policy for this session's own seal path.
    ///
    /// Default disabled. Only the node ever sets it; a Hub-side engine keeps the
    /// default, so the first cut pads client-to-server records only.
    pub padding: wsnet_session::PaddingPolicy,
    /// R15's process-wide extra-byte budget this session's padding is charged to.
    pub extra_budget: Arc<wsnet_session::ExtraBudget>,
    /// R15's optional read-only padding observation; `None` counts nothing.
    pub padding_observation: Option<Arc<wsnet_session::PaddingObservation>>,
}

/// Read-only applied receiver cut and optional liability debt-clock snapshot.
pub type LiabilityDebtSnapshot = wsnet_session::LiabilityDebtSnapshot;

/// One live client session with a Hub.
pub struct HubSession {
    endpoint: HubEndpoint,
    handle: SessionHandle,
    commands: mpsc::UnboundedSender<Command>,
    directory: Arc<Mutex<ServiceDirectory>>,
    /// Woken whenever a `PeerList` is applied, so the node can re-evaluate the
    /// Local Forwards that depend on the directory.
    directory_changed: Arc<Notify>,
    operations: Arc<Mutex<OperationTable>>,
    health: Arc<Mutex<HealthTracker>>,
    gone: Arc<Notify>,
    closed: Arc<AtomicBool>,
    transport: Arc<dyn HubTransport>,
    bound: BoundSession,
    attempt_id: [u8; 16],
    candidate_group_id: [u8; 16],
    /// The session's bounded inbound ledger, kept here so its residence is
    /// observable without reaching into the driver task (R08 E1/E2).
    ///
    /// The same handle is bound into every carrier's [`CarrierAccounting`], so the
    /// producers charge the very ledger this session reports.
    ingress: InboundBudget,
    /// How many native carrier attachments this session has made in total
    /// (R08 F1 generation observation, read-only).
    ///
    /// This is the driver's own generation counter (§5.3), published as a plain
    /// number so "a new carrier generation really was bound" can be stated without
    /// reading a byte count or a `Pong`. It is a count of attachments, never of
    /// proof: an attachment is a transport fact, and it deliberately does not claim
    /// that the replacement authenticated anything.
    native_attachments: Arc<AtomicU64>,
    /// Records and bytes that arrived for a stream **before** this leg's Ready
    /// barrier lifted (R10 D4, read-only).
    ///
    /// The Ready gate holds a caller's stream until the leg's
    /// `MessageKind::Ready` dispatch, so any `Data`/`Fin` delivered to a stream
    /// whose reply is still pending is a real ordering violation: the bytes would
    /// already be queued for the application when it is finally handed the stream.
    /// The counters are incremented by the driver's own event path — the path that
    /// would have delivered them — so a zero reading is evidence about the real
    /// carrier rather than about a fixture. They grant and block nothing.
    early_records_before_ready: Arc<AtomicU64>,
    early_bytes_before_ready: Arc<AtomicU64>,
    /// Application handovers that happened *without* the stream's leg `Ready`
    /// having been dispatched (R10 D4, read-only invariant count).
    ///
    /// This is the gate's own violation detector and it is not a restatement of
    /// the branch that decides to wait: every handover re-reads the session's phase
    /// record and counts itself if the `Ready` dispatch has not happened yet. The
    /// number is zero exactly when no application ever received a stream before its
    /// leg became ready — the property the R10 E1 cases assert.
    ready_gate_bypasses: Arc<AtomicU64>,
    /// Most recent production receive-gap reset, with time for causal diagnostics.
    receive_gap_reset: Arc<Mutex<Option<(u64, Instant)>>>,
}

impl HubSession {
    /// Authenticates to `endpoint`, binds its carriers, and sends `Hello`.
    ///
    /// Returns while the session is still in `HelloPending`: DESIGN.md section
    /// 5.3 makes `HelloOk` the business barrier, and a caller that wants the
    /// barrier to have lifted calls [`HubSession::wait_ready`]. Splitting the two
    /// is what lets an `Open` before `HelloOk` be tested for the refusal it must
    /// produce rather than merely for a timeout.
    ///
    /// # Errors
    ///
    /// A malformed `AuthOk`, a MAC that does not verify, or a transport failure
    /// aborts the session before any carrier is bound.
    pub async fn connect(
        endpoint: HubEndpoint,
        psk: Psk,
        params: SessionParams,
        transport: Arc<dyn HubTransport>,
        fallback: Option<Arc<dyn HubTransport>>,
    ) -> Result<Arc<Self>, NodeError> {
        Self::connect_candidate(
            endpoint,
            psk,
            params,
            transport,
            fallback,
            fresh_session_id(),
            fresh_attempt_id(),
        )
        .await
    }

    /// Runs one independently authenticated candidate in a shared arbitration group.
    pub(crate) async fn connect_candidate(
        endpoint: HubEndpoint,
        psk: Psk,
        params: SessionParams,
        transport: Arc<dyn HubTransport>,
        fallback: Option<Arc<dyn HubTransport>>,
        candidate_group_id: [u8; 16],
        attempt_id: [u8; 16],
    ) -> Result<Arc<Self>, NodeError> {
        let SessionParams {
            node_id,
            services,
            inbound_policy,
            capabilities,
            budgets,
            udp_queue_ttl,
            resume_grace,
            padding,
            extra_budget,
            padding_observation,
        } = params;
        let auth = AuthFields {
            version: PROTOCOL_VERSION,
            hub_id: endpoint.hub_id.clone(),
            key_id: endpoint.key_id.clone(),
            node_id: node_id.clone(),
            attempt_id,
            candidate_group_id,
            ts: unix_seconds(),
            nonce: fresh_nonce(),
            capabilities: capabilities.clone(),
        };
        let offered_mac = auth_mac(&psk, &auth);
        // Sections 4.3 and 4.4: the bootstrap is an `Auth` *record*, carried in
        // the same framing as every other message. Sending bare metadata here
        // would be rejected as a malformed batch, because the Hub decodes the
        // body with the ordinary record path before it looks at the kind.
        let request = Record::new(MessageKind::Auth, auth.to_canonical(&offered_mac))
            .encode()
            .map_err(|error| NodeError::Hub {
                hub_id: endpoint.hub_id.clone(),
                detail: format!("cannot encode the Auth record: {error}"),
            })?;

        let response = tokio::time::timeout(
            Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            transport.authenticate(request),
        )
        .await
        .map_err(|_| NodeError::Hub {
            hub_id: endpoint.hub_id.clone(),
            detail: "the Auth bootstrap timed out".to_string(),
        })??;

        // The reply is an `AuthOk` record in the same framing.
        let reply = Record::decode(&response).map_err(|error| NodeError::Hub {
            hub_id: endpoint.hub_id.clone(),
            detail: format!("the Auth bootstrap reply is not a record: {error}"),
        })?;
        if reply.kind != MessageKind::AuthOk {
            return Err(NodeError::Hub {
                hub_id: endpoint.hub_id.clone(),
                detail: format!("expected AuthOk, got {}", reply.kind),
            });
        }
        // Section 6.7: a response for a losing candidate must not become the
        // owner of this session.
        let authok = verify_authok(&psk, &auth.attempt_id, &offered_mac, &reply.metadata)?;
        let remaining = authok.expires_at.saturating_sub(unix_seconds());
        let auth_deadline = (remaining > 0)
            .then(|| Instant::now().checked_add(Duration::from_secs(remaining as u64)))
            .flatten()
            .ok_or_else(|| NodeError::Hub {
                hub_id: endpoint.hub_id.clone(),
                detail: "AuthOk session lifetime is expired or unrepresentable".to_string(),
            })?;
        let keys = session_keys(&psk, &auth, &authok);
        let bound = BoundSession {
            hub_id: endpoint.hub_id.clone(),
            node_id: node_id.clone(),
            session_id: authok.session_id,
            session_epoch: authok.session_epoch,
            expires_at: authok.expires_at,
            bind_key: *keys.bind_key(),
        };
        let config = SessionConfig {
            // A's wiring: the parsed `[transport] * _window_bytes` keys really are
            // this session's budgets. The default document values are unchanged.
            flow_window: budgets.flow_window,
            session_window_bytes: budgets.session_window_bytes,
            control_queue_bytes: budgets.control_queue_bytes,
            // R15 section 6.8: the padding producer and the shared extra-byte
            // budget it is charged against. Default off; the Hub side of this
            // workspace never sets them, so only the client's seal path pads.
            padding,
            extra_budget: Some(extra_budget),
            padding_observation,
            ..SessionConfig::new(
                endpoint.hub_id.clone(),
                node_id,
                authok.session_id,
                authok.session_epoch,
                Side::Node,
            )
        };
        let session = Session::new(config, keys);
        let handle = session.handle.clone();
        // Strict liability gate, phase one: the accepted `AuthOk` list is installed
        // before `Hello` goes out; `HelloOk` completes it. A peer whose accepted
        // lists do not both carry both mandatory capabilities is refused at the
        // Ready barrier, never silently downgraded to the legacy path.
        handle.liability_activate(authok.capabilities.clone(), Vec::new());
        // Section 5.3 orders the lifecycle `Authenticating -> Binding ->
        // HelloPending`, and the driver only starts once the barrier state is
        // set, so a Hub that answers instantly cannot be observed as ready before
        // `Hello` was ever sent.
        handle.set_state(SessionState::Binding);

        // The session's inbound ledger exists BEFORE the first carrier binds, so
        // every shipped producer charges the same ledger this session reports and
        // a replacement carrier inherits it rather than starting a fresh one. Its
        // last 64 KiB is §7.5's control reserve, which no carrier producer is ever
        // granted, so an authenticated control record always finds room.
        let ingress = InboundBudget::session_default();
        // R10 E2-d: one termination signal for this session's carrier bindings.
        // Every producer task a binding spawns observes this session's terminal
        // state through it — the carrier plumbing below (whose fan-in task holds
        // each carrier's inbound half, the fact every shipped producer already
        // reads to conclude that its carrier is over) and the WS pump, whose
        // socket can stay open and silent forever and so gets the signal as its
        // own select arm. The driver holds the guard until it reaches its terminal
        // state, so a terminal close releases those tasks instead of leaving one
        // as the last owner of the session's `Inner`, event FIFO and parked
        // records.
        let accounting = CarrierAccounting::new(handle.clone()).with_ingress(ingress.clone());
        let carrier_cancel_guard = accounting.cancel_guard();
        let carriers = tokio::time::timeout(
            Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            transport.bind(bound.clone(), accounting),
        )
        .await
        .map_err(|_| NodeError::Hub {
            hub_id: endpoint.hub_id.clone(),
            detail: "binding the carriers timed out".to_string(),
        })??;
        if carriers.is_empty() {
            return Err(NodeError::Carrier(
                "the transport bound no carrier; section 5.3 requires at least one".to_string(),
            ));
        }
        handle.set_state(SessionState::HelloPending);

        let directory = Arc::new(Mutex::new(ServiceDirectory::unknown()));
        let directory_changed = Arc::new(Notify::new());
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let health = Arc::new(Mutex::new(HealthTracker::new()));
        let gone = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let (commands, command_rx) = mpsc::unbounded_channel();

        // R10 E2-d: the session's carrier plumbing ends when the session's driver
        // does. The fan-in tasks hold every carrier's inbound half, so this is what
        // lets a carrier producer observe the session ending and release the
        // session's `Inner`, event FIFO and parked records with it.
        let (inbound, uplink, carriers_gone, source, carrier_health) =
            Driver::merge_carriers(carriers, resume_grace, carrier_cancel_guard.signal());
        // The cumulative native attachment count starts at whatever the initial
        // carrier set already attached, so the published figure is a generation
        // counter rather than an addition to it (R08 F1).
        let native_attachments = Arc::new(AtomicU64::new(carrier_health.attached_total()));
        let early_records_before_ready = Arc::new(AtomicU64::new(0));
        let early_bytes_before_ready = Arc::new(AtomicU64::new(0));
        let ready_gate_bypasses = Arc::new(AtomicU64::new(0));
        let receive_gap_reset = Arc::new(Mutex::new(None));
        let driver = Driver {
            handle: handle.clone(),
            ingress: ingress.clone(),
            native_attachments: Arc::clone(&native_attachments),
            early_records_before_ready: Arc::clone(&early_records_before_ready),
            early_bytes_before_ready: Arc::clone(&early_bytes_before_ready),
            ready_gate_bypasses: Arc::clone(&ready_gate_bypasses),
            receive_gap_reset: Arc::clone(&receive_gap_reset),
            events: session.events,
            outbound: session.outbound,
            inbound,
            carriers_gone,
            commands: command_rx,
            commands_out: commands.clone(),
            source,
            health: carrier_health,
            transport: Arc::clone(&transport),
            fallback,
            rebind_attempt: 0,
            last_rebind: None,
            bound: bound.clone(),
            auth_deadline,
            rebinding: false,
            ping_since: None,
            keepalive_retry: None,
            pong_retry: None,
            recovery_pending: false,
            uplink,
            streams: HashMap::new(),
            services: services.clone(),
            policy: inbound_policy,
            udp_queue_ttl,
            directory: Arc::clone(&directory),
            directory_changed: Arc::clone(&directory_changed),
            operations: Arc::clone(&operations),
            gone: Arc::clone(&gone),
            closed: Arc::clone(&closed),
            carrier_cancel_guard,
        };
        tokio::spawn(driver.run());

        handle.send_hello(&HelloFields {
            request_id: fresh_session_id(),
            services,
            capabilities,
        })?;

        info!(hub = %endpoint.hub_id, "wsnet hub session authenticated");
        Ok(Arc::new(HubSession {
            endpoint,
            handle,
            commands,
            directory,
            directory_changed,
            operations,
            health,
            gone,
            closed,
            transport,
            bound,
            attempt_id,
            candidate_group_id,
            ingress,
            native_attachments,
            early_records_before_ready,
            early_bytes_before_ready,
            ready_gate_bypasses,
            receive_gap_reset,
        }))
    }

    /// Cancels a sibling attempt in this session's arbitration group.
    pub(crate) fn cancel_candidate(&self, attempt_id: [u8; 16]) -> Result<(), NodeError> {
        self.handle
            .send_cancel_candidate(self.candidate_group_id, attempt_id)
            .map_err(|error| NodeError::Carrier(error.to_string()))
    }

    pub(crate) fn attempt_id(&self) -> [u8; 16] {
        self.attempt_id
    }

    /// The Hub this session belongs to.
    pub fn hub_id(&self) -> &str {
        &self.endpoint.hub_id
    }

    /// The engine's session id, which R15's per-session bounds are keyed by.
    ///
    /// A routing label, never a credential (DESIGN.md section 4.4): it is the same
    /// value already carried on every carrier request.
    pub fn engine_session_id(&self) -> [u8; 16] {
        self.bound.session_id
    }

    /// The current session lifecycle state (DESIGN.md section 5.3).
    pub fn state(&self) -> SessionState {
        self.handle.state()
    }

    /// Whether the session may carry business traffic.
    pub fn is_ready(&self) -> bool {
        self.handle.is_ready()
    }

    /// Number of stream slots currently installed in this Hub session.
    ///
    /// This is the live count used by node status reporting. The session engine
    /// owns slot insertion and removal, so Fin, Reset, peer loss, and task drop
    /// all share the same source of truth.
    pub fn stream_count(&self) -> usize {
        self.handle.stream_count()
    }

    /// Most recent stream reset by the Node's §7.3 receive-gap deadline.
    ///
    /// Read-only causal evidence for integration diagnostics; `None` means this
    /// session has not taken that reset path. It does not alter the deadline/reset.
    pub fn receive_gap_reset(&self) -> Option<(u64, Instant)> {
        *self
            .receive_gap_reset
            .lock()
            .expect("gap-reset observation mutex")
    }

    /// The bounded inbound residence of this session (R08 E1/E2).
    ///
    /// Read-only observation of the ledger every producer's deliveries are charged
    /// against: the two figures are what the session is *holding* from the socket
    /// down to the stream consumer right now, and the two capacities are the bound
    /// they can never pass.
    pub fn inbound_residency(&self) -> InboundResidency {
        self.ingress.residency()
    }

    /// How many native carrier attachments this session has made (read-only).
    ///
    /// §5.3 recovery binds a replacement carrier onto the same session, and this is
    /// the driver's own generation counter as a single number: an increase between
    /// two reads is the fact that a new generation was really installed. It is not
    /// evidence that anything authenticated, which is why
    /// [`Self::inbound_residency`] and the engine's own counters are read next to it
    /// rather than instead of it.
    pub fn native_carrier_attachments(&self) -> u64 {
        self.native_attachments.load(Ordering::Acquire)
    }

    /// Read-only liability counters of this session's engine.
    ///
    /// They are observations only: completed_rounds says the peer really
    /// answered a challenge with a complete proof in this direction,
    /// applied_total says this endpoint really applied a peer snapshot, and the
    /// expiry/malformed counters are the honest-failure side. Nothing here grants
    /// a responsibility or resumes a stream.
    pub fn liability_counters(&self) -> wsnet_session::LiabilityCounters {
        self.handle.liability_counters()
    }

    /// Read-only snapshot of one stream's actual applied receiver debt clock.
    pub fn liability_debt_snapshot(&self, stream_id: u64) -> Option<LiabilityDebtSnapshot> {
        self.handle.liability_debt_snapshot(stream_id)
    }

    /// Read-only latest complete receiver cut, even if the stream has no active debt.
    pub fn liability_applied_cut(&self) -> u64 {
        self.handle.liability_applied_cut()
    }

    /// Read-only current time from the session's liability clock.
    pub fn liability_now_ms(&self) -> u64 {
        self.handle.liability_now_ms()
    }

    /// Read-only receiver liability rows currently held by the session engine.
    pub fn liability_pool_rows(&self) -> Vec<wsnet_session::LiabRow> {
        self.handle.liability_pool_rows()
    }

    /// Read-only numeric counters of this session's responsibility pool.
    ///
    /// The pool is the single admission table for pending, active and
    /// unacknowledged-terminal responsibilities. These are its own counters and
    /// real occupancy, so an "all 256 admitted, none refused/evicted" claim can be
    /// stated by number. Reading grants nothing and retires nothing.
    pub fn liability_pool_counters(&self) -> wsnet_session::LiabilityPoolCounters {
        self.handle.liability_pool_counters()
    }

    /// Read-only numeric sizes of this session's applied-receiver tables.
    ///
    /// Lengths/watermarks of already-owned bounded tables only: reading creates,
    /// drops and mutates nothing. It is the evidence shape for terminal/known-id
    /// natural reclamation.
    pub fn liability_receiver_table_sizes(&self) -> wsnet_session::ReceiverTableSizes {
        self.handle.liability_receiver_table_sizes()
    }

    /// Read-only sample of the real staged snapshot/ordinary instances and the
    /// charged control bytes this session's liability owners currently hold.
    ///
    /// The figures come from the same staging table and byte ledger the carrier
    /// releases; reading them stages nothing and releases nothing. They are the
    /// evidence shape for "two actual instances are held, a third was refused, and
    /// the last carrier reference returned the permit".
    pub fn liability_ownership_snapshot(&self) -> wsnet_session::LiabilityOwnershipSnapshot {
        self.handle.liability_ownership_snapshot()
    }

    /// Read-only numeric sample of this session's attestor cut table.
    pub fn liability_sender_probe(&self) -> wsnet_session::SenderProbe {
        self.handle.liability_sender_probe()
    }

    /// The first cut a held terminal of this session must be covered by.
    pub fn liability_terminal_pending_cut(&self, stream_id: u64) -> Option<u64> {
        self.handle.liability_terminal_pending_cut(stream_id)
    }

    /// The proof round currently in flight in this session's proof clock.
    pub fn liability_current_round(&self) -> Option<u64> {
        self.handle.liability_current_round()
    }

    /// Whether this session's proof clock currently refuses a new `Open`
    /// (read-only; R18O).
    ///
    /// DESIGN §5.3/§308 make a **complete independent proof round** the admission
    /// fact, and §5.5's `select_hub` offers only a `Ready` session: a session whose
    /// current round is past its 2 s due point, or whose proof scope expired, takes
    /// no new stream. This is the same predicate the driver's own
    /// `begin_open_or_refuse` consults, exposed here for read-only evidence so a
    /// wait can name the contract's own condition instead of inferring "recovered"
    /// from any control record. It grants nothing and moves no clock.
    pub fn liability_blocks_new_open(&self) -> bool {
        self.handle.liability_blocks_new_open()
    }

    /// The session's read-only stream lifecycle counters (R08 F1 release exit).
    ///
    /// Whether a stream's slot, flow window and retained blocks were actually
    /// released is one edge ([`wsnet_session::SessionHandle::close_stream`]) and two
    /// terminal events (`Fin`/`Reset`). Reporting those counts keeps a release claim
    /// from being inferred out of a byte snapshot that could read the same way for
    /// an unrelated reason.
    pub fn stream_lifecycle_counts(&self) -> wsnet_session::StreamLifecycleCounts {
        self.handle.stream_lifecycle_counts()
    }

    /// The ids of the live streams in this session's engine (R08 F1, read-only).
    ///
    /// The engine owns the live stream set, so this is the honest enumeration an
    /// observer needs to read per-stream figures: a second registry could disagree
    /// with it. It allocates one `Vec` bounded by the configured concurrent-stream
    /// cap and grants nothing.
    pub fn stream_ids(&self) -> Vec<u64> {
        self.handle.stream_ids()
    }

    /// One live stream's numeric send/receive figures (R08 F1, read-only).
    ///
    /// `None` once the stream is gone. The figures are the engine's own counters, so
    /// a test can state *which* stream is stalled and by how many bytes, instead of
    /// inferring it from a session-wide total.
    pub fn stream_numbers(&self, stream_id: u64) -> Option<wsnet_session::StreamNumbers> {
        self.handle.stream_numbers(stream_id)
    }

    /// The session's bounded read-only phase trace (R10 D5-c).
    ///
    /// The same fixed 32-slot numeric ring the engine keeps: the most recent
    /// `(stream_id, phase, seq)` edges in this session's own monotone sequence,
    /// plus the count of records the ring dropped. It is the per-stream association
    /// a session-wide `Ready` total cannot give, it grants nothing, and no
    /// `SessionHandle`, permit, ticket or callback is reachable through it.
    pub fn stream_phase_trace(&self) -> wsnet_session::StreamPhaseTrace {
        self.handle.stream_phase_trace()
    }

    /// The most recent retained phase event for one stream (R10 D5-c).
    ///
    /// `None` means the id is not in the retained window, never "not ready".
    pub fn stream_phase(&self, stream_id: u64) -> Option<wsnet_session::StreamPhaseEvent> {
        self.handle.stream_phase(stream_id)
    }

    /// `Data`/`Fin` records that reached this session for a stream whose Ready gate
    /// had not yet lifted (R10 D4, read-only).
    ///
    /// Zero is the observable statement that the application could not have seen a
    /// byte before its Ready point: the driver is the only path that hands payload
    /// to a stream consumer, and this counts the records it would have handed over
    /// early.
    pub fn early_records_before_ready(&self) -> u64 {
        self.early_records_before_ready.load(Ordering::Acquire)
    }

    /// The payload bytes those early records would have carried (R10 D4, read-only).
    pub fn early_bytes_before_ready(&self) -> u64 {
        self.early_bytes_before_ready.load(Ordering::Acquire)
    }

    /// Application handovers that happened before the leg's `Ready` dispatch
    /// (R10 D4, read-only).
    ///
    /// Zero is the gate's invariant: every handover is measured against the
    /// session's own phase record, so this is not a restatement of the branch that
    /// waits. A non-zero value means some application received a stream whose leg
    /// had not become ready.
    pub fn ready_gate_bypasses(&self) -> u64 {
        self.ready_gate_bypasses.load(Ordering::Acquire)
    }

    /// The two POST lanes' read-only decision counts (R08 F1 lane observation).
    ///
    /// The ledger already reaches both POST lanes (every producer charges it), so
    /// the counters live beside it: a bulk lane whose `data_requests` stops rising
    /// while `data_budget_waits` rises is blocked on the submission allowance, and
    /// a rising `data_fatal_stops` is a lane that stopped for good. Neither can be
    /// told from a byte snapshot alone.
    pub fn post_lane_counts(&self) -> crate::carrier::PostLaneCounts {
        self.ingress.post_lane_counts()
    }

    /// The session's per-direction submission authority, for read-only capacity
    /// observations (R08 E1).
    ///
    /// This is the same surface a carrier already takes to start an accounted
    /// batch; the additive cap accessors on [`wsnet_session::SubmissionCore`]
    /// report the staging and whole-batch bounds of the frozen core and grant,
    /// reserve and refund nothing. No key, permit, ticket, callback or `Inner`
    /// reference is reachable through it.
    pub fn submission(&self) -> &wsnet_session::SubmissionCore {
        self.handle.submission()
    }

    /// Waits for the `HelloOk` barrier, or gives up.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::HelloTimeout`] when the barrier never lifts and
    /// [`NodeError::CarrierClosed`] when the session ended first, so a caller can
    /// tell "slow Hub" from "dead Hub".
    pub async fn wait_ready(&self, limit: Duration) -> Result<(), NodeError> {
        let deadline = Instant::now() + limit;
        loop {
            if self.handle.is_ready() {
                return Ok(());
            }
            if self.closed.load(Ordering::SeqCst) {
                return Err(NodeError::CarrierClosed);
            }
            if Instant::now() >= deadline {
                return Err(NodeError::HelloTimeout);
            }
            // The driver wakes every waiter when it ends; the short timeout is
            // only there so a session that dies without notifying still fails.
            let _ = tokio::time::timeout(Duration::from_millis(20), self.gone.notified()).await;
        }
    }

    /// The services the Hub last advertised to this node.
    pub fn directory(&self) -> ServiceDirectory {
        lock(&self.directory).clone()
    }

    /// Woken whenever the Hub's directory snapshot changes.
    ///
    /// A withdrawn service can only come back through a new snapshot, so the
    /// node's Local Forward reconciler waits on this rather than polling.
    pub fn directory_changed(&self) -> Arc<Notify> {
        Arc::clone(&self.directory_changed)
    }

    /// Observes driver termination without adding a network probe or polling timer.
    pub(crate) async fn wait_closed(&self) {
        loop {
            let notified = self.gone.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }

    /// The current section 5.5 health verdict for this Hub.
    pub fn health(&self) -> HealthTracker {
        lock(&self.health).clone()
    }

    /// R2: the liability phase the supervisor's Idle probe decision is based on.
    ///
    /// Kept as a narrow read-only forwarder so `node.rs` does not need to reach
    /// into the driver's state. Both ends compute the phase from their own
    /// observable business activity; control traffic never counts.
    pub fn liability_phase(&self) -> LiabilityPhase {
        self.handle.liability_phase()
    }

    /// Records one health outcome, as the node's health loop does.
    pub fn record_health(&self, healthy: bool) {
        let mut tracker = lock(&self.health);
        match healthy {
            true => tracker.record_success(Instant::now()),
            false => tracker.record_failure(Instant::now()),
        }
    }

    /// Runs one bounded liveness round trip and records its outcome.
    pub async fn health_check(&self) -> Result<(), NodeError> {
        let outcome =
            tokio::time::timeout(HEALTH_TIMEOUT, self.transport.health(self.bound.clone()))
                .await
                .map_err(|_| NodeError::Hub {
                    hub_id: self.endpoint.hub_id.clone(),
                    detail: "the health check timed out".to_string(),
                })
                .and_then(|result| result);
        match outcome {
            Ok(envelopes) => {
                // The probe is an authenticated request, so it may have received
                // records the Hub had queued for this session's downlink. They
                // are handed to the driver instead of being dropped with the
                // response — and they are charged first, so this out-of-band
                // producer cannot become the unaccounted hole the carrier
                // producers no longer are. The charge waits for room rather than
                // discarding a record the Hub has already taken off its queue.
                for envelope in envelopes {
                    let len = envelope.len();
                    let charge = match self.ingress.charge(len).await {
                        Ok(charge) => charge,
                        Err(_) => {
                            debug!(
                                hub = %self.endpoint.hub_id,
                                bytes = len,
                                "the probe carried a record past the inbound ledger"
                            );
                            continue;
                        }
                    };
                    if self
                        .commands
                        .send(Command::Deliver(vec![CarrierRecord::new(envelope, charge)]))
                        .is_err()
                    {
                        debug!(
                            hub = %self.endpoint.hub_id,
                            "the driver is gone; discarding probe records"
                        );
                        break;
                    }
                }
                self.record_health(true);
                Ok(())
            }
            Err(error) => {
                self.record_health(false);
                Err(error)
            }
        }
    }

    /// Closes the session locally (DESIGN.md section 5.5).
    ///
    /// Existing streams fail explicitly; they are never migrated to another Hub.
    ///
    /// The close contract is **intent → notification → terminal → release**, and the
    /// order is not cosmetic. The terminal `Bye` has to be *prepared* while the
    /// sender gate is still open, because the engine refuses a preparation that
    /// loses to `Closed` and task14's gate makes that refusal permanent. Revoking
    /// the gate first — as this method used to — made every deliberate close refuse
    /// its own `Bye`: the Hub then kept the node's lease and its service
    /// registrations, so other nodes kept selecting a session that was already gone,
    /// and the node's own streams were not released until the Hub's lease deadline.
    ///
    /// So the sequence is:
    ///
    /// 1. *intent*: this is the one irreversible close for the session;
    /// 2. *notification*: [`SessionHandle::send_bye`] seals and queues the terminal
    ///    `Bye` while the gate is open, then revokes the gate exactly once;
    /// 3. *terminal*: the lifecycle moves to `Closed` in the same step, so a caller
    ///    that closed the session cannot queue new business on it;
    /// 4. *release*: the driver is told to flush the queued records onto the uplink
    ///    and stop, dropping the carriers and failing every local stream.
    ///
    /// Notification is best effort. If the `Bye` cannot even be prepared — the gate
    /// is already revoked, or control's reserve is exhausted — the session still
    /// reaches its terminal state here and the driver still tears it down; the Hub's
    /// own lease deadline is the backstop, rather than a failed announcement keeping
    /// the session alive.
    pub fn close(&self, reason: &str) {
        if let Err(error) = self.handle.send_bye(reason) {
            // `send_bye` moves the session to `Closed` when it succeeds; on failure
            // nothing has changed yet, so the irreversible terminal state is taken
            // here. No re-open, no second preparation, no post-close physical start.
            debug!(
                hub = %self.endpoint.hub_id,
                reason,
                %error,
                "cannot prepare the close announcement"
            );
            self.handle.set_state(SessionState::Closed);
        }
        let _ = self.commands.send(Command::Close);
        debug!(hub = %self.endpoint.hub_id, reason, "hub session closed locally");
    }

    /// Opens one stream with a fresh `request_id`.
    pub async fn open(
        &self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
    ) -> Result<SessionStream, NodeError> {
        self.open_with_request_id(destination, proto, via, fresh_session_id())
            .await
    }

    /// Opens one stream under a caller-chosen `request_id` (DESIGN.md section 5.2).
    ///
    /// The same `request_id` presented twice is answered from the operation table
    /// the second time and never dials the target again.
    ///
    /// # Errors
    ///
    /// [`NodeError::NotReady`] before `HelloOk`, [`NodeError::OpenTimeout`] when
    /// no result arrives in the `Open` deadline, and [`NodeError::DuplicateOpen`]
    /// when the same `request_id` already opened a stream.
    pub async fn open_with_request_id(
        &self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        request_id: [u8; 16],
    ) -> Result<SessionStream, NodeError> {
        // Section 5.3: `HelloOk` is the business barrier, so a stream is refused
        // here rather than sent and reset by the peer.
        if !self.handle.is_ready() {
            return Err(NodeError::NotReady);
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(NodeError::CarrierClosed);
        }
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Open {
                destination,
                proto,
                via,
                request_id,
                reply,
            })
            .map_err(|_| NodeError::CarrierClosed)?;
        // §5.2's sequence: the `Open` deadline, then the driver's follow-up
        // `QueryResult`, then its grace. Waiting exactly the `Open` deadline here
        // would abandon the answer the driver is still waiting for, so the
        // caller waits for the whole sequence and only then reports the timeout.
        let patient = OPEN_QUERY_AFTER + OPEN_QUERY_GRACE + Duration::from_secs(1);
        match tokio::time::timeout(patient, answer).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(NodeError::CarrierClosed),
            Err(_) => Err(NodeError::OpenTimeout),
        }
    }

    /// Pulls the current run of pending operations forward, retiring expired ids.
    ///
    /// Section 5.2 requires a window, so the node ticks the table periodically
    /// rather than letting records accumulate without bound.
    pub fn tick_operations(&self) {
        let _ = lock(&self.operations).tick(now_ms());
    }

    /// A read-only numeric snapshot of this session's bounded byte/record pools.
    ///
    /// R08's residence account needs the session's *current* pool values and an
    /// integration test cannot reach the engine's `Inner`, so this is the narrow
    /// observation the driver already exposes for `stream_count`. It delegates to
    /// the engine's own snapshot: plain numbers, no permit, ticket, callback or
    /// mutable reference, and no behaviour change.
    pub fn residency_snapshot(&self) -> wsnet_session::QueueResidency {
        self.handle.queue_residency()
    }

    /// A non-owning, read-only probe of this session's real owner-release end
    /// points (R10 E2-d).
    ///
    /// The same shape as [`Self::residency_snapshot`]: it delegates to the
    /// session's own read-only probe and holds nothing of its own — no permit, no
    /// lease, no callback and no reference to this `HubSession`. Dropping the
    /// `Arc<HubSession>` it was taken from therefore cannot be delayed by it, and
    /// the probe stays usable after the session, its driver and its engine have
    /// been dropped.
    pub fn owner_probe(&self) -> wsnet_session::SessionOwnerProbe {
        self.handle.owner_probe()
    }

    /// Requests one §7.5 keepalive on the independent control lane.
    ///
    /// This is the driver's own keepalive (`send_ping` + the black-hole clock +
    /// uplink flush) requested on demand rather than at the interval boundary. It is
    /// what lets the ≤100 ms control deadline be measured at a chosen moment: the
    /// record travels the real control lane and the peer's `Pong` is the proof it
    /// was decoded. Returns [`NodeError::CarrierClosed`] when the driver is gone.
    pub fn ping(&self) -> Result<(), NodeError> {
        self.commands
            .send(Command::Ping)
            .map_err(|_| NodeError::CarrierClosed)
    }

    /// How many `Ping`→`Pong` round trips this session completed with a real sample.
    ///
    /// A `Pong` exists only if the *peer* decoded our control record under the
    /// session keys and its control lane answered, so an increase is peer-observed
    /// evidence and not a local enqueue, a flush or an HTTP 200.
    pub fn rtt_samples(&self) -> u64 {
        self.handle.rtt_samples()
    }

    /// When the most recent `Ping` was queued on the session's control lane.
    ///
    /// Read-only: the lower end of §7.5's control-latency measurement, taken by the
    /// engine when the control lane accepted the record.
    pub fn control_enqueued_at(&self) -> Option<Instant> {
        self.handle.ping_enqueued_at()
    }

    /// When the peer's most recent solicited `Pong` was decoded.
    ///
    /// Read-only: the peer-observed end of the same measurement.
    pub fn control_observed_at(&self) -> Option<Instant> {
        self.handle.pong_observed_at()
    }
}

/// The per-session event loop: carriers in, carriers out, streams dispatched.
struct Driver {
    handle: SessionHandle,
    /// The session's one inbound ledger, shared by every carrier generation.
    ///
    /// A replacement carrier must charge the ledger the session reports, exactly as
    /// the first carrier set does. Giving a rebound carrier a fresh
    /// `InboundBudget::session_default()` would multiply the residence bound by the
    /// number of generations a peer can force (and hide all but the first from
    /// [`HubSession::inbound_residency`]), which is the opposite of an E1 bound.
    ingress: InboundBudget,
    /// The session's cumulative native attachment count, shared with the reporting
    /// handle (R08 F1 generation observation). Written only where `health.attach`
    /// runs, so the published number is the driver's own generation counter.
    native_attachments: Arc<AtomicU64>,
    /// See [`HubSession::early_records_before_ready`] (R10 D4, read-only).
    early_records_before_ready: Arc<AtomicU64>,
    /// See [`HubSession::early_bytes_before_ready`] (R10 D4, read-only).
    early_bytes_before_ready: Arc<AtomicU64>,
    /// See [`HubSession::ready_gate_bypasses`] (R10 D4, read-only).
    ready_gate_bypasses: Arc<AtomicU64>,
    receive_gap_reset: Arc<Mutex<Option<(u64, Instant)>>>,
    events: wsnet_session::SessionEvents,
    outbound: wsnet_session::OutboundQueue,
    inbound: mpsc::UnboundedReceiver<CarrierRecord>,
    /// Carriers that ended, so one death is not mistaken for a quiet peer.
    carriers_gone: mpsc::UnboundedReceiver<CarrierGone>,
    commands: mpsc::UnboundedReceiver<Command>,
    /// A second handle onto the same command channel, so a re-bind task started by
    /// the driver can hand its result back to the driver.
    commands_out: mpsc::UnboundedSender<Command>,
    /// The session's carrier plumbing, kept across carrier deaths so a replacement
    /// joins the same session (§5.3).
    source: CarrierSource,
    /// §5.3's carrier generation and grace bookkeeping.
    health: CarrierHealth,
    /// How a replacement carrier is obtained, and the identity it binds as.
    transport: Arc<dyn HubTransport>,
    /// Section 6.3's fallback carrier set, tried before the primary one on the first
    /// recovery attempt of each degraded period.
    fallback: Option<Arc<dyn HubTransport>>,
    /// How many recovery attempts this degraded period has made.
    ///
    /// Counted rather than flagged because one attempt is not enough: a carrier set
    /// that fails to bind may succeed a second later, and the grace exists precisely
    /// to allow more than one try. The count also alternates the two sets, so a
    /// session cannot get stuck asking only the transport that just failed.
    rebind_attempt: u64,
    /// When the last recovery attempt started, so attempts are spaced out.
    last_rebind: Option<Instant>,
    bound: BoundSession,
    /// Converted once from the authenticated wall-clock expiry; rebinding and
    /// phase changes never renew this monotonic session lifetime.
    auth_deadline: Instant,
    /// Whether a re-bind is already in flight, so a burst of deaths starts one.
    rebinding: bool,
    /// When the last unanswered keepalive was sent, for §5.3's black-hole rule.
    ///
    /// Set when a `Ping` goes out and cleared by *any* record coming back, because a
    /// `Pong` is not the only proof of progress: a carrier that is delivering business
    /// records is obviously not black-holing, and insisting on the `Pong` would declare
    /// a busy session dead.
    ping_since: Option<Instant>,
    /// One accepted keepalive intent refused by temporary queue/staging pressure.
    /// The deadline survives other driver wakes; retries never expand the reserve.
    keepalive_retry: Option<tokio::time::Instant>,
    pong_retry: Option<tokio::time::Instant>,
    /// Whether a replacement carrier is attached but has not yet produced the
    /// authenticated record §5.3's recovery needs.
    ///
    /// The uplink is installed so an honest Hub can be probed *immediately* — the
    /// next keepalive may be a whole interval away, which is longer than the grace,
    /// so waiting for it would turn every recoverable outage into a close — but the
    /// session is not `Ready` and the grace keeps running until a record
    /// authenticates in [`Driver::feed_envelope`]. A forged bodyless success status
    /// installs a carrier and then proves nothing, so the deadline it cannot clear
    /// still expires.
    recovery_pending: bool,
    uplink: Option<wsnet_session::OutboundSender>,
    streams: HashMap<u64, StreamSlot>,
    /// Services this node publishes, as registered in its `Hello`.
    ///
    /// The same list is what an inbound `ServiceTarget` resolves against, so what
    /// a caller can reach and what this node will dial cannot drift apart.
    services: Vec<ServiceRegistration>,
    /// What an inbound `Open` may reach beyond those services.
    policy: InboundPolicy,
    /// §7.4's queue TTL, granted to datagrams this node's exit sends back.
    udp_queue_ttl: Duration,
    directory: Arc<Mutex<ServiceDirectory>>,
    /// Woken whenever a `PeerList` is applied.
    ///
    /// A directory change is the only event that can restore a withdrawn
    /// service, so it is also what tells the node to re-evaluate the forwards
    /// that depend on it.
    directory_changed: Arc<Notify>,
    operations: Arc<Mutex<OperationTable>>,
    gone: Arc<Notify>,
    closed: Arc<AtomicBool>,
    /// The session's carrier termination guard (R10 E2-d).
    ///
    /// Declared last on purpose: Rust drops a struct's fields in declaration
    /// order, so `uplink` (and every other carrier-owned field) is already
    /// released when this guard's `Drop` fires the session's signal. The WS pump
    /// therefore sees both facts — the outbound channel closed and the session
    /// terminal — and can still hand off whatever the close path queued before it
    /// ends. Dropping the driver is the only thing this guard observes: it is not
    /// read, and it changes no budget, credit, FIFO lane or deadline.
    carrier_cancel_guard: CarrierCancelGuard,
}

/// What woke the driver loop.
enum Wake {
    Command(Option<Command>),
    Inbound(Option<CarrierRecord>),
    /// A sealed envelope coming off the session's budgeted outbound queue, with the
    /// §7.5 rotation entry the engine queued it under.
    ///
    /// R08 repair-13: the entry has to survive this hop. The driver hands the
    /// envelope to the bound carrier's own uplink queue, and a carrier lane that
    /// receives it untagged cannot tell which parked batch covers which stream: one
    /// refused batch then covers every record (the shared unnamed entry) and no
    /// independent fresh work is ever served. The value is read-only metadata the
    /// engine already attached; the driver only stops discarding it.
    Outbound(Option<(Option<u64>, Outbound)>),
    Event(Option<SessionEvent>),
    /// The periodic check for receive gaps that outlived their deadline.
    StallCheck,
    /// The periodic keepalive, which is also the RTT probe.
    Keepalive,
    /// The bounded keepalive intent's short admission backoff elapsed.
    KeepaliveRetry,
    PongRetry,
    /// The liability proof/debt clocks: advance, close on the 12 s bound, issue
    /// the next challenge and reset streams whose first full debt window expired.
    Liability,
    /// One carrier ended while the session goes on.
    CarrierGone(Option<CarrierGone>),
}

/// A carrier whose inbound half has ended.
///
/// The session outlives any single carrier (§5.3, §6.2), so this is what keeps
/// "one carrier died" from being indistinguishable from "the peer went quiet": both
/// look like silence on the merged inbound channel.
///
/// The generation is what keeps a *replaced* carrier's death from touching the
/// session that replaced it: §5.3's recovery binds a new carrier onto the same
/// session, and the old one's task finishes afterwards, so without this an old death
/// would clear the new uplink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CarrierGone {
    kind: CarrierKind,
    /// Which attachment this is, so a stale death can be ignored.
    generation: u64,
}

/// One session's inbound ledger lives in [`crate::carrier`] (R08 E2 repair).
///
/// Before the repair the ledger sat on the *adapter* that fanned carriers into the
/// merged queue, so a producer could push an unbounded number of envelopes into an
/// uncharged channel and the "backpressure" it appeared to apply never reached the
/// socket. The ledger is now owned by the producers themselves — the WS pump, the
/// POST reader and the SSE reader — and each queued envelope carries its own
/// [`InboundCharge`] all the way to the stream consumer, so one bound covers the
/// chain instead of one hop of it.
///
/// A sealed envelope carries no cleartext kind, so a producer cannot tell an
/// authenticated control record from bulk `Data` before the session keys open it.
/// That is why the ledger's last [`crate::carrier::CONTROL_HEADROOM_BYTES`] are
/// never granted to a producer: business parks below the reserve, so an inbound
/// control record always finds room even when every consumer is paused, and the
/// measured control deadline does not depend on how much business the peer has in
/// flight.
///
/// The session's carrier plumbing, which outlives any one carrier (§5.3, §6.2).
///
/// A session is a set of carriers, and §5.3 lets a damaged one be replaced **inside
/// the same session and epoch** — so the machinery that fans carriers into one inbound
/// queue has to survive the carriers themselves. This is that machinery, split out of
/// [`Driver::merge_carriers`] so a carrier can also be attached *after* the session
/// started, which is exactly what a recovery is.
#[derive(Clone)]
struct CarrierSource {
    inbound: mpsc::UnboundedSender<CarrierRecord>,
    gone: mpsc::UnboundedSender<CarrierGone>,
    /// The session's carrier termination signal (R10 E2-d).
    ///
    /// The fan-in task of a carrier is the owner of that carrier's inbound half,
    /// so it is what keeps a carrier's own producer task from observing that the
    /// session is over: a POST/SSE carrier sees its lane close (`IngressSender`
    /// reports `Closed`) and ends, but a carrier whose fan-in task stays parked on
    /// an idle inbound channel never sees it. Ending the fan-in task when the
    /// driver reaches its terminal state closes the carrier's inbound half, which
    /// is how a detached carrier producer is released with the session it belongs
    /// to. It is a default never-fired signal for a source built outside a
    /// session, and it grants nothing: no budget, credit, lane or deadline reads
    /// it.
    cancel: Arc<CarrierCancel>,
}

impl CarrierSource {
    /// Attaches one bound carrier to this session.
    ///
    /// Returns the carrier's outbound half when it may carry uplink data, so the
    /// caller can install it as the session's uplink if it does not have one.
    ///
    /// The records arriving here are **already charged**: the producer that read
    /// them off its transport took the charge, and it stops reading while the
    /// ledger is spent. This task therefore only fans them into the merged queue;
    /// it cannot admit, drop or uncharge anything, and the merged queue cannot
    /// grow past the ledger no matter how the driver is scheduled.
    fn attach(&self, io: CarrierIo, generation: u64) -> Option<wsnet_session::OutboundSender> {
        let CarrierIo {
            kind,
            mut inbound,
            outbound,
        } = io;
        let forward = self.inbound.clone();
        let gone = self.gone.clone();
        let cancel = Arc::clone(&self.cancel);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    record = inbound.recv() => match record {
                        Some(record) => {
                            if forward.send(record).is_err() {
                                break;
                            }
                        }
                        // Reached when the carrier's own task dropped its sender, which
                        // is how a closed socket, a failed POST loop or an ended SSE
                        // stream all present themselves.
                        None => break,
                    },
                    // R10 E2-d: the session reached its terminal state, so no record
                    // can be consumed any more. Ending this task drops the carrier's
                    // inbound half, which is the fact a carrier's own producer reads
                    // to conclude that the session is over; that is what releases a
                    // producer task whose socket never reports an end.
                    () = cancel.cancelled() => break,
                }
            }
            let _ = gone.send(CarrierGone { kind, generation });
        });
        debug!(carrier = kind.name(), generation, "carrier bound");
        // §6.1: an SSE carrier is downlink-only, so its outbound half is dropped here
        // rather than being turned into an uplink request.
        kind.is_uplink_capable().then_some(outbound)
    }
}

/// §5.3's carrier health for one session: generations, the uplink, and the grace.
///
/// The lifecycle is `Degraded → Ready/Closed`: a carrier dying moves the session to
/// `Degraded`, and it leaves that state either by binding a replacement inside the
/// same session/epoch (recovery) or by the grace expiring (close). Both halves are
/// state, not policy, so they live in a type that can be driven and asserted directly
/// rather than only through a live socket.
struct CarrierHealth {
    /// The next attachment's generation.
    next_generation: u64,
    /// The generations attached right now, and whether each may carry uplink data.
    ///
    /// A *set of live generations* rather than a count, and the difference is not
    /// pedantry: §5.3's recovery replaces a carrier, so the dead one's task finishes
    /// some time after its replacement is installed and reports the death again. A
    /// count would be decremented twice and the session would look as if it had lost
    /// a carrier it still has.
    live: std::collections::BTreeMap<u64, bool>,
    /// The generation currently used as the uplink, if any.
    uplink: Option<u64>,
    /// When the session first had no uplink, if it currently has none.
    degraded_since: Option<Instant>,
    /// The absolute origin of the *current* carrier-loss episode, if one is open.
    ///
    /// `degraded_since` is cleared by every recovery receipt, so on its own it
    /// re-anchors the deadline each time the session is degraded again — and that
    /// is exactly what R06's remaining risk does: a carrier withholds a record the
    /// node has never seen, hands it over once the node is degraded, and repeats.
    /// Every hand-over is a first-time admission, so the engine says `Fresh`, the
    /// grace is cleared, the carrier goes quiet again, and the caller's deadline is
    /// pushed back forever.
    ///
    /// This field is what makes §5.3's grace *absolute*: it is set when an episode
    /// opens and is deliberately **not** cleared by a recovery receipt, so the
    /// deadline of a re-degradation inside the same episode stays the first one.
    /// Only a genuinely stable recovery — [`Self::clear_anchor_if_stable`] — closes
    /// the episode and lets the next loss start its own full grace.
    grace_anchor: Option<Instant>,
    /// When the current uninterrupted `Ready` stretch began, if the session is whole.
    ///
    /// The other half of the absolute grace: a recovery that lasts a full grace is
    /// a real one, and the episode ends. A carrier that recovers only by replaying
    /// withheld records never reaches this, because it degrades again inside the
    /// grace and clears the mark.
    ready_since: Option<Instant>,
    /// §5.3's recovery grace.
    grace: Duration,
    /// The independent proof round (`LiabilityTick::degraded`) is past its 2 s
    /// due point without a complete proof.
    ///
    /// This is deliberately **not** a second lifecycle and it is not carrier
    /// damage: nothing here starts the carrier grace or asks for a replacement
    /// carrier, because the proof clock carries its own absolute 2 s + 10 s
    /// deadline and only a complete proof — or that deadline — can end it. What
    /// it shares with a lost uplink is the one thing the observable state is
    /// about: the session is not proven whole. So it joins
    /// [`Self::is_degraded`], the driver has a single
    /// `Degraded → Ready/Closed` transition to derive from health, and the
    /// recovery receipt keeps its existing meaning.
    proof_degraded: bool,
}

impl CarrierHealth {
    /// A healthy session with no carrier yet.
    fn new(grace: Duration) -> Self {
        CarrierHealth {
            next_generation: 0,
            live: std::collections::BTreeMap::new(),
            uplink: None,
            degraded_since: None,
            grace_anchor: None,
            ready_since: None,
            grace,
            proof_degraded: false,
        }
    }

    /// Registers a newly bound carrier and returns its generation.
    ///
    /// The first uplink-capable attachment becomes the uplink again, which is what
    /// makes the session able to carry traffic. That is *not* by itself §5.3's
    /// recovery: attaching a carrier is a transport fact, and an empty
    /// unauthenticated `2xx` from a POST attachment is form-identical to an honest
    /// Hub answering an authenticated request. A bodyless success therefore
    /// installs the uplink but must not end the grace — the deadline is cleared
    /// only by [`Self::received_authenticated_record`], i.e. by a record that
    /// actually authenticates under the session's keys.
    fn attach(&mut self, uplink_capable: bool) -> u64 {
        self.next_generation += 1;
        self.live.insert(self.next_generation, uplink_capable);
        if uplink_capable && self.uplink.is_none() {
            self.uplink = Some(self.next_generation);
        }
        self.next_generation
    }

    /// How many native attachments this session has made in total (read-only).
    ///
    /// `next_generation` only ever grows, so it is exactly the cumulative
    /// attachment count: a number that increases between two reads is the fact that
    /// a new carrier generation was installed (R08 F1).
    fn attached_total(&self) -> u64 {
        self.next_generation
    }

    /// Records that generation `generation` ended.
    ///
    /// Returns `true` when this death is *the* news — it took the session's uplink
    /// away — and `false` when the session is still whole, which is what makes a
    /// replaced carrier's late report harmless. A generation that is not live is not
    /// counted at all, for that same reason.
    fn carrier_gone(&mut self, generation: u64) -> bool {
        if self.live.remove(&generation).is_none() {
            return false;
        }
        if self.uplink == Some(generation) {
            self.uplink = None;
        }
        if self.uplink.is_some() {
            // The session still has an uplink, so this death is not the news that
            // starts §5.3's grace. Any grace that is already running is *not* ended
            // here either: the recovery that reinstalled the uplink may still be
            // unproven, and a rebind's downlink half dying immediately afterwards
            // must not be able to erase the deadline that is still owed to the
            // caller. Only an authenticated record ends it.
            return false;
        }
        self.note_degraded(Instant::now());
        true
    }

    /// Opens (or continues) a degraded episode at `now`.
    ///
    /// `degraded_since` is the *current* degradation, which a recovery receipt
    /// clears; `grace_anchor` is the episode's absolute origin, which it does not.
    /// Keeping them apart is what stops a re-degradation from re-anchoring the
    /// deadline: inside one episode the caller is owed one grace, not one per
    /// recovery. `ready_since` is cleared because the session is no longer whole.
    fn note_degraded(&mut self, now: Instant) {
        if self.degraded_since.is_none() {
            self.degraded_since = Some(now);
        }
        if self.grace_anchor.is_none() {
            self.grace_anchor = Some(now);
        }
        self.ready_since = None;
    }

    /// Whether the session currently has no carrier that can carry uplink data.
    ///
    /// This is the *carrier* half of health, and it is the one the carrier grace
    /// and the re-bind recovery are about. It is not the same question as
    /// [`Self::is_degraded`], which also counts a proof that is past its due
    /// point: a replacement carrier cannot complete a proof round, so a session
    /// that still has its uplink must not start a re-bind just because the proof
    /// clock is late.
    fn carrier_degraded(&self) -> bool {
        self.uplink.is_none()
    }

    /// Whether the session is not proven whole right now.
    ///
    /// `Degraded` has two causes and one meaning: the uplink was lost, or the
    /// independent proof round is past its 2 s due point (§308). `Ready` is
    /// restored only when this is false again — a replacement carrier plus an
    /// authenticated receipt for the carrier half, or a complete proof for the
    /// proof half — so the lifecycle has one source of truth instead of one
    /// state machine per cause.
    fn is_degraded(&self) -> bool {
        self.carrier_degraded() || self.proof_degraded
    }

    /// Hands in the liability driver's own verdict for the proof dimension.
    ///
    /// The proof clock is advanced by the driver tick, not here: this record is
    /// only the boolean that tick reported, so health can never disagree with
    /// the engine's 2 s due point.
    fn set_proof_degraded(&mut self, degraded: bool) {
        self.proof_degraded = degraded;
    }

    /// The moment §5.3's grace runs out, if the session is degraded.
    ///
    /// The origin is the episode's **anchor**, not the most recent degradation: a
    /// session that is degraded, recovers on a withheld record, and degrades again
    /// inside the same episode must meet the first deadline. Using
    /// `degraded_since` here is precisely the R06 loop — each hand-over would buy
    /// the carrier another full grace.
    fn deadline(&self) -> Option<Instant> {
        let degraded_since = self.degraded_since?;
        // `note_degraded` always sets the anchor together with `degraded_since`,
        // so a degraded session has one; the fallback only keeps the invariant
        // local rather than panicking on a state that cannot occur.
        let origin = self.grace_anchor.unwrap_or(degraded_since);
        Some(origin + self.grace)
    }

    /// Whether the grace has expired, which §5.3 answers by closing the session.
    fn grace_expired(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| now >= deadline)
    }

    /// Whether §5.3's grace is running, i.e. the session is inside a degraded
    /// episode whose deadline has not been met yet.
    fn grace_running(&self) -> bool {
        self.degraded_since.is_some()
    }

    /// §5.3's recovery receipt: a record authenticated under this session's keys.
    ///
    /// This is the only thing that ends a running grace, because it is the only
    /// thing the node can verify: the record opened with the session keys, so the
    /// peer that produced it is the Hub this session authenticated with. A carrier
    /// that merely *attached* has proved nothing of the sort — a bodyless `2xx`
    /// success status is exactly what an honest Hub would answer with too — so the
    /// attachment must not be able to clear the deadline the caller is owed.
    ///
    /// It ends the *current degradation* but not the *episode*: `grace_anchor`
    /// survives so that a re-degradation inside the same episode meets the first
    /// deadline. [`Self::clear_anchor_if_stable`] closes the episode once the
    /// recovery has actually lasted.
    fn received_authenticated_record(&mut self) {
        self.degraded_since = None;
        if self.ready_since.is_none() {
            self.ready_since = Some(Instant::now());
        }
    }

    /// Closes the carrier-loss episode once the recovery has lasted a full grace.
    ///
    /// This is the other half of the absolute deadline: without it a session that
    /// recovered honestly would carry a spent anchor forever, and its next loss —
    /// minutes later — would be closed instantly instead of getting its own grace.
    /// The test is an uninterrupted `Ready` stretch of at least one grace, which a
    /// carrier recovering only on withheld records can never satisfy: it goes quiet
    /// again inside the grace, which clears `ready_since`.
    ///
    /// Returns whether the episode was closed, so the caller can log it once.
    fn clear_anchor_if_stable(&mut self, now: Instant) -> bool {
        if self.is_degraded() || self.degraded_since.is_some() {
            return false;
        }
        let (Some(_anchor), Some(ready)) = (self.grace_anchor, self.ready_since) else {
            return false;
        };
        if now.saturating_duration_since(ready) < self.grace {
            return false;
        }
        self.grace_anchor = None;
        true
    }

    /// §5.3's second failure shape: the carriers are attached and making no progress.
    ///
    /// A black hole is not a dead carrier: a socket that stays open and never answers
    /// is what a blocking middlebox produces, and it is *worse* than a broken one,
    /// because the session stays nominally `Ready` and every operation fails by its own
    /// deadline instead. The carriers are left attached — they may still be the ones
    /// that work — but the session loses its uplink, which is the same state a dead
    /// uplink produces and therefore the same recovery.
    ///
    /// Returns whether this is news, on the same terms as [`Self::carrier_gone`].
    fn black_hole(&mut self) -> bool {
        if self.uplink.is_none() {
            return false;
        }
        self.uplink = None;
        self.note_degraded(Instant::now());
        true
    }
}

impl Driver {
    /// Fans every carrier's inbound channel into one queue and picks the uplink.
    ///
    /// One merged queue is what lets the driver use a single `select`, and it is
    /// also what makes "all carriers are gone" a single, observable `None`. The
    /// uplink is the first carrier that is allowed to carry client-to-server
    /// data; every other outbound half is dropped here, so a downlink-only
    /// carrier can never be drained into an uplink request (section 6.1).
    ///
    /// The returned [`CarrierSource`] and [`CarrierHealth`] are what let a carrier
    /// bound *later* join the same session: §5.3 allows a degraded session to recover
    /// inside its grace when the same Hub, session, and epoch are still intact, which
    /// means binding a fresh carrier onto a session that has already started.
    fn merge_carriers(
        carriers: Vec<CarrierIo>,
        grace: Duration,
        cancel: Arc<CarrierCancel>,
    ) -> (
        mpsc::UnboundedReceiver<CarrierRecord>,
        Option<wsnet_session::OutboundSender>,
        mpsc::UnboundedReceiver<CarrierGone>,
        CarrierSource,
        CarrierHealth,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        // Section 5.3 and 6.2: several carriers carry one session, so one of them
        // ending is not the session ending — but it has to be *visible*, or the only
        // thing the node can observe is the union of all carriers and a lost uplink
        // looks exactly like a quiet peer. The channel reports each one that goes.
        let (gone_tx, gone_rx) = mpsc::unbounded_channel();
        let source = CarrierSource {
            inbound: tx,
            gone: gone_tx,
            cancel,
        };
        let mut health = CarrierHealth::new(grace);
        let mut uplink = None;
        for io in carriers {
            let capable = io.kind.is_uplink_capable();
            let generation = health.attach(capable);
            let candidate = source.attach(io, generation);
            if uplink.is_none() {
                uplink = candidate;
            }
        }
        (rx, uplink, gone_rx, source, health)
    }

    async fn run(mut self) {
        // §7.3 gives gap recovery a deadline, and the receiver is the only side
        // that can tell a gap is not closing. The check is a timer because the
        // failing case produces no further events: a record lost by a carrier
        // means nothing ever arrives to trigger an event-driven check.
        let mut stall_check = tokio::time::interval(STALL_CHECK_INTERVAL);
        stall_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut liability = tokio::time::interval(LIABILITY_TICK_INTERVAL);
        liability.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick of a fresh `interval` fires immediately; skip it, or every
        // session would open with a Ping before `Hello` had even been answered.
        keepalive.tick().await;
        liability.tick().await;
        // R2: in Idle the fixed 20 s keepalive is replaced by a jittered 45–75 s
        // lightweight Ping. It is driven off the existing 500 ms stall tick so
        // no new timer, protocol message or record kind is introduced.
        let mut idle_ping_at: Option<Instant> = None;
        loop {
            let keepalive_retry = self.keepalive_retry;
            let pong_retry = self.pong_retry;
            let wake = tokio::select! {
                command = self.commands.recv() => Wake::Command(command),
                envelope = self.inbound.recv() => Wake::Inbound(envelope),
                envelope = self.outbound.recv_tagged() => Wake::Outbound(envelope),
                event = self.events.recv() => Wake::Event(event),
                gone = self.carriers_gone.recv() => Wake::CarrierGone(gone),
                _ = stall_check.tick() => Wake::StallCheck,
                _ = keepalive.tick() => Wake::Keepalive,
                _ = liability.tick() => Wake::Liability,
                _ = async move {
                    match keepalive_retry {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => Wake::KeepaliveRetry,
                _ = async move {
                    match pong_retry {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => Wake::PongRetry,
            };
            if Instant::now() >= self.auth_deadline {
                info!(
                    hub = %self.handle.config().hub_id,
                    "the authenticated session lifetime expired; reauthentication is required"
                );
                let _ = self.handle.send_bye("authenticated session expired");
                self.flush_uplink();
                self.fail_pending_operations();
                break;
            }
            match wake {
                Wake::KeepaliveRetry => self.send_keepalive(),
                Wake::PongRetry => self.send_pong(),
                Wake::CarrierGone(Some(gone)) => {
                    // §5.3 and §6.2: the session outlives any one carrier, so this is
                    // *reported* rather than treated as the session ending. It is also
                    // the only moment at which the node can tell a dead uplink from a
                    // peer that simply has nothing to say: both look like silence on
                    // the merged inbound channel.
                    let news = self.health.carrier_gone(gone.generation);
                    // The uplink half is dropped here as well as in the health record,
                    // or `flush_uplink` would keep writing into a sender nobody reads
                    // and the session would look alive while every record died.
                    if self.health.carrier_degraded() {
                        self.uplink = None;
                    }
                    warn!(
                        hub = %self.handle.config().hub_id,
                        carrier = gone.kind.name(),
                        generation = gone.generation,
                        uplink_capable = gone.kind.is_uplink_capable(),
                        degraded = self.health.is_degraded(),
                        "a carrier ended; the session continues on the others"
                    );
                    if self.health.is_degraded() {
                        // One refresh derives `Degraded` from both health facts; a
                        // proof that happens to be overdue is already the same state.
                        self.refresh_lifecycle_state();
                        // §5.3's recovery: the same session and epoch may bind a fresh
                        // carrier inside the grace. Asking the transport is what turns
                        // "reported" into "recovered" instead of leaving the session
                        // degraded until something else gives up.
                        if news {
                            self.spawn_rebind();
                        }
                    }
                }
                Wake::CarrierGone(None) => {
                    // Unreachable since the session kept its own carrier plumbing: the
                    // fan-in sender lives in `self.source`, so the liveness channel
                    // never closes while the driver runs. §5.3 is why that is correct
                    // rather than sloppy — a session outlives its carriers for the
                    // length of the grace, so "every carrier is gone" is no longer a
                    // channel closure and is reported per carrier instead.
                    debug!(
                        hub = %self.handle.config().hub_id,
                        "every carrier is gone"
                    );
                }
                Wake::Keepalive => {
                    // §7.5's keepalive, and the RTT probe the recovery timeout is
                    // derived from. It is control traffic, so a saturated data lane
                    // cannot delay it and the measurement stays meaningful.
                    //
                    // R2: the fixed 20 s interval belongs to the Active phase only.
                    // In Idle it would slice a 45–75 s silence into 20 s pieces;
                    // the jittered scheduler on StallCheck owns the Idle keepalive.
                    if self.handle.liability_phase() == LiabilityPhase::Active {
                        self.send_keepalive();
                    }
                }
                Wake::Liability => {
                    if self.liability_tick() {
                        break;
                    }
                }
                Wake::StallCheck => {
                    // §7.5's coalesced `Progress`: a reader that consumed a little and
                    // then stopped would otherwise leave that credit unsent, and a
                    // stream waiting on a re-send has a reader that is not consuming
                    // at all.
                    self.handle.flush_progress();
                    // §5.3's grace, checked here because the failing case produces no
                    // events at all: a session with no carrier left receives nothing,
                    // so nothing would ever wake this loop to notice.
                    let now = Instant::now();
                    // R2 Idle keepalive: one independent 45–75 s jitter sample per
                    // Ping, armed on entry to Idle so an Active→Idle transition
                    // never inherits a stale deadline. Both the value and the
                    // `send_ping()` path are the lightweight legacy ones.
                    let idle = self.handle.liability_phase() == LiabilityPhase::Idle;
                    if !idle {
                        if idle_ping_at.take().is_some() {
                            // Leaving Idle: do not let an Idle Ping's marker arm
                            // the Active black-hole clock retroactively.
                            self.ping_since = None;
                        }
                    } else {
                        match idle_ping_at {
                            None => idle_ping_at = Some(now + jittered_idle_ping()),
                            Some(at) if now >= at => {
                                self.send_keepalive();
                                // An Idle Ping is not a control-progress probe.
                                self.ping_since = None;
                                idle_ping_at = Some(now + jittered_idle_ping());
                            }
                            Some(_) => {}
                        }
                    }
                    if self.health.grace_expired(now) {
                        self.give_up_degraded();
                        break;
                    }
                    // §5.3's black hole: a carrier that is attached and never answers
                    // looks exactly like a healthy idle one, so the only way to tell
                    // them apart is to stop taking silence for an answer. Without this
                    // the session stays `Ready` while every operation spends its own
                    // deadline discovering the same fact.
                    //
                    // The `Ping` is the clock and `KEEPALIVE_INTERVAL_SECS` (20 s) is
                    // what makes the detection late by up to one interval — stated
                    // rather than hidden, because a shorter clock would mean keepalive
                    // traffic proportional to how quickly an operator wants to notice.
                    //
                    // R2: this window measures the **Active** keepalive RTT only.
                    // An Idle Ping is deliberately not such a probe: 45–75 s of
                    // silence is the expected state, so arming `BLACK_HOLE_AFTER`
                    // on it would declare a healthy idle carrier dead. `ping_since`
                    // is cleared at each Idle Ping and on every Idle→Active change.
                    if !idle
                        && self
                            .ping_since
                            .is_some_and(|sent| sent.elapsed() >= BLACK_HOLE_AFTER)
                    {
                        // Declared once per occurrence: the clock is re-armed only by
                        // real progress, so leaving it set would start a fresh recovery
                        // on every 500 ms tick.
                        self.ping_since = None;
                        if self.health.black_hole() {
                            warn!(
                                hub = %self.handle.config().hub_id,
                                carriers = self.health.live.len(),
                                "no control progress; treating the carriers as a black hole"
                            );
                            self.uplink = None;
                            self.refresh_lifecycle_state();
                            if !self.rebinding {
                                self.spawn_rebind();
                            }
                        }
                    }
                    // §5.3's recovery is not a single shot: a carrier set that failed
                    // to bind a moment ago may bind now, and the grace exists to allow
                    // that. Attempts are spaced out so a Hub that is down is asked once
                    // per interval rather than in a spin. Only the carrier half asks for
                    // a replacement: a proof that is merely late is answered by the
                    // peer, not by a new attachment.
                    if self.health.carrier_degraded() && !self.rebinding {
                        let due = self
                            .last_rebind
                            .is_none_or(|at| at.elapsed() >= REBIND_RETRY_INTERVAL);
                        if due {
                            self.spawn_rebind();
                        }
                    }
                    // §5.3's absolute grace, second half: a session that has stayed
                    // whole for a full grace really did recover, so the episode is
                    // closed and the next loss gets its own deadline. A carrier that
                    // only recovers by handing over withheld records never gets here:
                    // it degrades again inside the grace, which clears the mark.
                    if self.health.clear_anchor_if_stable(now) {
                        debug!(
                            hub = %self.handle.config().hub_id,
                            "the session stayed whole for a full grace; the next loss starts its own"
                        );
                    }
                    // Recovery first, then the deadline: a stream that a re-send
                    // rescued must not be reset in the same tick.
                    self.resume_stalled_streams();
                    self.reset_stalled_streams();
                    self.query_unanswered_opens();
                }
                Wake::Command(None) => break,
                Wake::Command(Some(Command::Close)) => {
                    // §5.5: a deliberate local close is *announced*, or the Hub keeps
                    // this node's lease and its service registrations until the
                    // session's TTL expired — so a service this node took out of
                    // service would still be advertised and still selected by other
                    // nodes' `Open`s, which would then never be answered.
                    //
                    // The announcement was already prepared by `HubSession::close`
                    // while the sender gate was still open, and the gate is revoked by
                    // now. Sealing it here would be a second, post-`Closed`
                    // preparation — exactly what the task14 gate refuses — so this arm
                    // only owes the hand-off: push the queued records (the `Bye` among
                    // them) onto the uplink and stop, even if that hand-off fails.
                    self.flush_uplink();
                    break;
                }
                Wake::Command(Some(Command::Open {
                    destination,
                    proto,
                    via,
                    request_id,
                    reply,
                })) => self.begin_open_or_refuse(destination, proto, via, request_id, reply),
                Wake::Command(Some(Command::Deliver(records))) => {
                    for record in records {
                        let (envelope, charge) = record.into_parts();
                        self.feed_charged(&envelope, charge);
                    }
                }
                Wake::Command(Some(Command::Ping)) => self.send_keepalive(),
                Wake::Command(Some(Command::Rebound(result))) => {
                    self.rebinding = false;
                    match result {
                        Ok(carriers) if !carriers.is_empty() => {
                            // §5.3's recovery: the same session and epoch, a new
                            // carrier. Each attachment gets a fresh generation, so the
                            // dead one's late report cannot clear what is installed
                            // here.
                            //
                            // The attachment restores the *uplink*, which is not the
                            // same thing as recovery. Binding is an HTTP/WS exchange
                            // whose acceptance (§5.5) can be a bodyless success
                            // status that carries no keyed receipt, and that status is
                            // form-identical to an honest Hub answering; treating it
                            // as recovery is what let a permanent forgery erase the
                            // grace and hang the caller. The grace therefore keeps
                            // running, and an honest Hub proves itself through the
                            // existing `Ping` → `Pong` round trip: the probe below
                            // goes out on the new carrier at once, because the next
                            // keepalive can be a full interval away and the grace is
                            // shorter than that.
                            let recovering = self.health.grace_running();
                            for io in carriers {
                                let capable = io.kind.is_uplink_capable();
                                let generation = self.health.attach(capable);
                                if let Some(outbound) = self.source.attach(io, generation) {
                                    if self.uplink.is_none() {
                                        self.uplink = Some(outbound);
                                    }
                                }
                            }
                            // Publish the driver's own generation counter, so a
                            // reader can see that a replacement generation really
                            // was attached (§5.3) without inferring it from bytes.
                            self.native_attachments
                                .store(self.health.attached_total(), Ordering::Release);
                            if recovering && !self.health.carrier_degraded() {
                                self.recovery_pending = true;
                                if let Err(error) = self.handle.send_ping() {
                                    debug!(
                                        hub = %self.handle.config().hub_id,
                                        %error,
                                        "cannot probe the replacement carrier"
                                    );
                                }
                                self.flush_uplink();
                                info!(
                                    hub = %self.handle.config().hub_id,
                                    "a replacement carrier is bound; the grace waits for \
                                     an authenticated receipt"
                                );
                            } else if !recovering && !self.health.carrier_degraded() {
                                // Not a recovery: the session already had an uplink, so
                                // there is no grace to end and nothing to prove. The
                                // proof half still has to be whole before this can be
                                // `Ready`, so the transition is the same refresh the
                                // liability tick uses rather than a bare `set_state`.
                                self.refresh_lifecycle_state();
                                // A recovered session is whole again, so the next
                                // degradation starts its own search for a carrier,
                                // beginning with the fallback set.
                                self.rebind_attempt = 0;
                                info!(
                                    hub = %self.handle.config().hub_id,
                                    "a replacement carrier is bound; the session recovered"
                                );
                            }
                        }
                        Ok(_) => {
                            debug!(
                                hub = %self.handle.config().hub_id,
                                "a re-bind returned no carrier"
                            );
                        }
                        Err(error) => {
                            debug!(
                                hub = %self.handle.config().hub_id,
                                %error,
                                "a re-bind attempt failed"
                            );
                        }
                    }
                }
                Wake::Inbound(None) => {
                    // Unreachable for the same reason as `CarrierGone(None)`: the
                    // session holds the fan-in sender itself. Kept because the arm
                    // costs nothing and a future change that dropped the plumbing
                    // would otherwise turn a session end into a spin.
                    debug!(hub = %self.handle.config().hub_id, "every carrier ended");
                    break;
                }
                Wake::Inbound(Some(record)) => {
                    let (envelope, charge) = record.into_parts();
                    self.feed_charged(&envelope, charge);
                }
                Wake::Outbound(None) => break,
                Wake::Outbound(Some((stream, envelope))) => self.send_uplink(stream, envelope),
                Wake::Event(None) => break,
                Wake::Event(Some(event)) => self.on_event(event, None),
            }
        }
        if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
            eprintln!("A1_TERMINAL event=driver_end node={} sid={:?} streams={} live={} state={:?} at={:?}", self.handle.config().node_id, self.bound.session_id, self.streams.len(), self.health.live.len(), self.handle.state(), Instant::now());
        }
        self.handle.set_state(SessionState::Closed);
        self.closed.store(true, Ordering::SeqCst);
        self.gone.notify_waiters();
    }

    /// §5.3: a session with no uplink takes no new streams.
    ///
    /// Answering here rather than queueing is the difference between a caller that
    /// learns "the session is down" at once and one that waits for the open deadline,
    /// the query, and the query's grace before being told the same thing — and the
    /// difference is visible to the operator too, because a queued `Open` is a stream
    /// the session's own deadlines then have to clean up.
    ///
    /// A replacement carrier that is attached but has not yet produced an
    /// authenticated record counts as down for the same reason: admitting business
    /// into a session whose uplink is only *claimed* is exactly the false recovery
    /// this gate exists to refuse.
    fn begin_open_or_refuse(
        &mut self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        request_id: [u8; 16],
        reply: oneshot::Sender<Result<SessionStream, NodeError>>,
    ) {
        if self.health.is_degraded() || self.recovery_pending {
            debug!(
                hub = %self.handle.config().hub_id,
                "refusing an Open: the session has no proven uplink"
            );
            let _ = reply.send(Err(NodeError::CarrierClosed));
            return;
        }
        // A proof that is past its 2 s due point withholds *new* Opens only: the
        // accepted responsibilities and their data are never wiped by this, and
        // the pool keeps refusing at its own cap instead of closing the session.
        if self.handle.liability_blocks_new_open() {
            debug!(
                hub = %self.handle.config().hub_id,
                "refusing an Open: the liability proof is past due"
            );
            let _ = reply.send(Err(NodeError::CarrierClosed));
            return;
        }
        self.begin_open(destination, proto, via, request_id, reply);
    }

    /// §5.3's grace expired: the session stops taking new streams and every pending
    /// operation fails explicitly rather than each one timing out on its own.
    ///
    /// "Explicitly" is the whole point. The alternative — doing nothing — leaves every
    /// caller to discover the same fact separately, through its own deadline, and
    /// §5.2 makes the honest verdict for an operation that may have executed
    /// *result unknown* rather than a plain failure. A record is settled with that
    /// verdict so a retry inside the idempotency window cannot be answered as if the
    /// operation never ran.
    #[track_caller]
    fn give_up_degraded(&mut self) {
        if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
            eprintln!("A1_TERMINAL event=give_up node={} sid={:?} streams={} live={} carrier_degraded={} state={:?} source={} at={:?}", self.handle.config().node_id, self.bound.session_id, self.streams.len(), self.health.live.len(), self.health.carrier_degraded(), self.handle.state(), std::panic::Location::caller(), Instant::now());
        }
        self.fail_pending_operations();
        // A `Bye` cannot be sent from here, and saying so is more useful than
        // pretending: the session is degraded precisely because it has no uplink to
        // send it on. The Hub releases the lease on its own deadline.
        warn!(
            hub = %self.handle.config().hub_id,
            grace_ms = self.health.grace.as_millis() as u64,
            "the carrier grace expired; the session is closed and pending operations are unknown"
        );
    }

    fn fail_pending_operations(&mut self) {
        let stream_ids: Vec<u64> = self.streams.keys().copied().collect();
        for stream_id in stream_ids {
            let Some(mut slot) = self.streams.remove(&stream_id) else {
                continue;
            };
            let _ = slot.tx.send(Delivered::new(
                StreamMsg::Reset(wsnet_session::ResetReason::Timeout),
                None,
            ));
            if let Some(reply) = slot.reply.take() {
                let _ = reply.send(Err(NodeError::OpenUnknown));
            }
            self.settle(slot.request_id, Outcome::Failed(b"result unknown".to_vec()));
        }
    }

    /// Derives the observable lifecycle from health: one `Degraded ↔ Ready` gate for
    /// both of health's causes.
    ///
    /// `Degraded` is entered as soon as health says the session is not whole (lost
    /// uplink or an overdue proof) and left only when health says it is whole again
    /// *and* no recovery receipt is still owed. Nothing here changes a deadline or a
    /// grace: this only mirrors `CarrierHealth`, which the liability tick and the
    /// carrier events feed, so there is exactly one place where `Ready` comes back
    /// instead of one per cause.
    fn refresh_lifecycle_state(&mut self) {
        let state = self.handle.state();
        if state == SessionState::Closed {
            return;
        }
        if self.health.is_degraded() || self.recovery_pending {
            // `Degraded` is entered from any live state: a carrier can die while the
            // session is still binding, and that must be visible rather than silently
            // held. It is never entered twice, so a 250 ms tick does not re-announce it.
            if state != SessionState::Degraded {
                self.handle.set_state(SessionState::Degraded);
            }
            return;
        }
        if state == SessionState::Degraded {
            // A whole session is ready again; the next degradation starts its own
            // search for a carrier, beginning with the fallback set.
            self.rebind_attempt = 0;
            self.handle.set_state(SessionState::Ready);
            info!(
                hub = %self.handle.config().hub_id,
                "the session is proven whole again; back to Ready"
            );
        }
    }

    /// Asks the transport for a replacement carrier on the same session (§5.3).
    ///
    /// The result comes back as a command because binding is network I/O: awaiting it
    /// in the loop would stall whatever the surviving carriers are still delivering,
    /// which is the opposite of what a degraded session needs. Only one attempt runs
    /// at a time, so a burst of deaths starts one re-bind rather than several — several
    /// would bind several carriers for one session, which is legal but wasteful, and
    /// it would leave the extras unaccounted for.
    fn spawn_rebind(&mut self) {
        if self.rebinding {
            return;
        }
        self.rebinding = true;
        self.last_rebind = Some(Instant::now());
        // Section 6.3: "WS 故障可同会话恢复" — the recovery path is a *different*
        // carrier set (the POST uplink plus its response downlink), which is what
        // `data_fallback` decides. The sets alternate rather than the fallback being
        // tried once and dropped: asking the primary again after the fallback failed
        // is the same decision a fresh session would make, and the grace exists to
        // allow more than one attempt.
        let use_fallback = self.fallback.is_some() && self.rebind_attempt.is_multiple_of(2);
        self.rebind_attempt += 1;
        let transport = if use_fallback {
            Arc::clone(
                self.fallback
                    .as_ref()
                    .expect("just checked that a fallback exists"),
            )
        } else {
            Arc::clone(&self.transport)
        };
        let bound = self.bound.clone();
        let commands = self.commands_out.clone();
        let hub_id = self.handle.config().hub_id.clone();
        // §5.3 recovery binds a replacement carrier on the SAME session, so it
        // carries the same physical-start authority AND the same inbound ledger: a
        // fresh ledger here would let a peer that forces re-binds multiply the
        // residence bound, and every generation but the first would be invisible to
        // `HubSession::inbound_residency`. It also joins the SAME termination
        // signal (R10 E2-d), so a later terminal close ends this generation's
        // producer task too.
        let accounting = CarrierAccounting::new(self.handle.clone())
            .with_ingress(self.ingress.clone())
            .with_cancel(self.carrier_cancel_guard.signal());
        tokio::spawn(async move {
            let result = transport.rebind(bound, accounting).await;
            if let Err(error) = &result {
                debug!(hub = %hub_id, %error, "a re-bind attempt failed");
            }
            let _ = commands.send(Command::Rebound(result));
        });
    }

    /// Folds one sealed envelope into the session engine and reports what the
    /// engine did with it.
    ///
    /// This is the single point where carrier deliveries and out-of-band
    /// deliveries (a health probe that came back carrying queued downlink)
    /// enter the session, so both are replay-checked and authenticated the same
    /// way. The returned [`FeedOutcome`] is the engine's own verdict, which is
    /// what makes "was this authentic?" and "was this news?" separable for the
    /// caller and observable in tests.
    fn feed_envelope(&mut self, envelope: &[u8]) -> FeedOutcome {
        let outcome = self.handle.feed_outcome(envelope);
        match outcome {
            FeedOutcome::Fresh => {
                // §5.3's black-hole rule needs a definition of progress, and an
                // authenticated record is one: a carrier delivering business records is
                // obviously not a carrier that answers nothing, so insisting on the `Pong`
                // would declare a busy session dead.
                self.ping_since = None;
                // The same definition is §5.3's recovery receipt, but *freshness* is
                // what makes it one. A replacement carrier is only *attached* until a
                // record arrives that opens under the session keys; that is the one fact
                // a forged bodyless `2xx` cannot produce, so it is what ends the grace
                // and returns the session to `Ready`. The uplink must really be present:
                // an authenticated record from some surviving downlink-only half cannot
                // make a session without an uplink whole again.
                //
                // A captured record from this same session, replayed as the body of a
                // faked carrier success, also opens under the session keys — and then
                // the engine answers `Duplicate`, because it already admitted that
                // `packet_no`. Authentication alone therefore cannot be the receipt:
                // treating a replay as recovery erases the deadline the caller is owed
                // and restores the unbounded local hang. Only a first-time admission
                // proves the peer is answering *now*.
                //
                // The receipt ends the *carrier* episode; whether the session
                // becomes `Ready` is health's decision, because a proof that is
                // still past its due point keeps the session degraded. That is why
                // the refresh below is the only transition: one `Degraded → Ready`
                // gate for both causes instead of a second lifecycle.
                if self.recovery_pending && !self.health.carrier_degraded() {
                    self.recovery_pending = false;
                    self.health.received_authenticated_record();
                    // A recovered session is whole again, so the next degradation starts
                    // its own search for a carrier, beginning with the fallback set.
                    self.rebind_attempt = 0;
                    self.refresh_lifecycle_state();
                    info!(
                        hub = %self.handle.config().hub_id,
                        "an authenticated record ended the grace; the session recovered"
                    );
                }
            }
            // Authentic, but **not** progress against §5.3's black hole. The
            // record did open under the session keys, and yet it proves nothing
            // about the peer answering *now*: the engine answers `Duplicate` when
            // it had already admitted this packet number, i.e. when the carrier
            // re-delivered bytes this session consumed earlier, and
            // `Backpressure` when our own full event FIFO — not the peer —
            // refused the record.
            //
            // Clearing the black-hole clock here is what let a carrier that stays
            // attached and answers every request with a captured record hide
            // forever: the `Ping` went out, the replay came back, the clock was
            // disarmed, `black_hole()` never returned `true`, and an established
            // stream had no absolute lifetime. So the clock stays armed; only
            // `Fresh` — a first-time admission — counts as liveness, exactly as it
            // is the only thing that ends a running grace.
            FeedOutcome::Duplicate | FeedOutcome::Backpressure => {}
            FeedOutcome::Malformed => {
                // Authentic but unusable: the peer negotiated the liability
                // contract and then emitted a shape outside the frozen schema. It
                // is counted and reported, and no proof/debt state moved for it.
                warn!(
                    hub = %self.handle.config().hub_id,
                    "refused an authenticated record whose liability metadata is malformed"
                );
            }
            FeedOutcome::Unauthentic => {
                // A forged or malformed envelope is counted, not ignored: the
                // session stays up, because a lossy carrier is allowed to deliver a
                // duplicate but never a forgery.
                warn!(
                    hub = %self.handle.config().hub_id,
                    "discarded an envelope that did not authenticate"
                );
            }
        }
        outcome
    }

    /// Feeds one charged envelope and lets its charge follow the payload it delivers.
    ///
    /// `feed_outcome` authenticates the record and emits its events *synchronously*
    /// into the engine's event FIFO, so draining that FIFO here is what pairs the
    /// envelope's own charge with the payload it produced. A record that delivered
    /// no payload (a control, a `Progress`, a replay the engine already admitted)
    /// leaves the charge to be dropped at the end of the drain, which is its
    /// release; a payload-bearing one hands it to the stream message, where it
    /// lives until the consumer has taken the bytes.
    fn feed_charged(&mut self, envelope: &[u8], charge: InboundCharge) {
        let mut charge = Some(charge);
        // The verdict is consumed by `feed_envelope` itself; the driver only needs
        // the side effects here.
        let _ = self.feed_envelope(envelope);
        let delivered = |event: &SessionEvent| {
            matches!(
                event,
                SessionEvent::Data { .. } | SessionEvent::Datagram { .. }
            )
        };
        while let Ok(event) = self.events.try_recv() {
            let event_charge = match delivered(&event) {
                true => charge.take(),
                false => None,
            };
            self.on_event(event, event_charge);
        }
        // Anything still held belongs to an envelope that delivered no payload, or
        // to a record the engine refused (`Backpressure`), and is released here.
    }

    /// Moves everything the engine has queued to the uplink carrier.
    ///
    /// The driver stops draining `outbound` as soon as it breaks, so the terminal
    /// `Bye` has to be pushed out explicitly; otherwise it dies in the channel and
    /// the Hub never learns the session ended.
    fn flush_uplink(&mut self) {
        while let Ok((stream, envelope)) = self.outbound.try_recv_tagged() {
            self.send_uplink(stream, envelope);
        }
    }

    /// Advances the liability clocks and acts on them.
    ///
    /// The engine owns the absolute 2 s due / 12 s expiry and the per-stream
    /// 10 s debt window; this driver only looks often enough to act at that
    /// point. Nothing here extends a deadline, and a slow local reader is not a
    /// reason to think bytes were missing: only a claimed responsibility whose
    /// contiguous local delivery did not move can arm a debt.
    fn liability_tick(&mut self) -> bool {
        let now = self.handle.liability_now_ms();
        let tick = self.handle.liability_tick(now);
        if tick.proof_expired {
            if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                eprintln!("WSNET_A1_CLOSE_DIAG event=proof_expired side=caller_node callsite=Driver::liability_tick reason=proof_scope_expired round={:?} now_ms={now} degraded={} monotonic={:?}", tick.current_round, tick.degraded, std::time::Instant::now());
            }
            warn!(
                hub = %self.handle.config().hub_id,
                round = ?tick.current_round,
                "the independent proof scope expired (2 s due + the original 10 s grace)"
            );
            // The session's transport is over: announce it when possible, fail the
            // pending operations honestly, and end the driver. This is the design's
            // 2 s + 10 s bound, not a new total deadline.
            let _ = self.handle.send_bye("liability proof scope expired");
            self.flush_uplink();
            self.give_up_degraded();
            return true;
        }
        for stream_id in tick.expired_debts {
            if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                eprintln!("WSNET_A1_CLOSE_DIAG event=delivery_debt_expired side=caller_node callsite=Driver::liability_tick reason=timeout stream_id={stream_id} snapshot={:?} now_ms={now} monotonic={:?}", self.handle.liability_debt_snapshot(stream_id), std::time::Instant::now());
            }
            warn!(
                hub = %self.handle.config().hub_id,
                stream_id,
                "the first full delivery-debt window expired without contiguous progress"
            );
            let _ = self.handle.send_reset(stream_id, ResetReason::Timeout);
            self.deliver(stream_id, StreamMsg::Reset(ResetReason::Timeout), None);
            self.handle.liability_clear_debt(stream_id);
            self.handle.liability_consume_terminal(stream_id);
        }
        self.deliver_ready_liability_terminals();
        // §308: the independent proof round is one of the two facts health is made
        // of. A round past its 2 s due point without a complete proof is recorded
        // in health and then expressed through the one lifecycle refresh, exactly
        // like a dead uplink is: `Degraded` now, and back to `Ready` only when the
        // proof is whole again (a complete proof makes the next tick report
        // `degraded == false`). It starts no carrier grace and asks for no
        // replacement carrier — the proof clock's own 2 s + 10 s deadline above is
        // the bound, and the peer is the only thing that can complete the round.
        self.health.set_proof_degraded(tick.degraded);
        self.refresh_lifecycle_state();
        if tick.blocks_new_open {
            debug!(
                hub = %self.handle.config().hub_id,
                "the liability proof is past due; refusing new Opens and preserving accepted work"
            );
        }
        // One round in flight at a time; the engine's 1 s prompt gate keeps this
        // from becoming a spin. A healthy session keeps asking, because each
        // complete snapshot is what proves the peer really delivered what it
        // claimed. While a round is outstanding its *same* authenticated challenge
        // is re-sent on the bounded retry spacing: a frozen cut bigger than the
        // shared staged-instance cap needs several attestor pumps, and the peer's
        // challenge is the only pump, so a silent round would otherwise wait out
        // the 2 s/12 s expiry instead of completing.
        // R2: an Idle session issues no proof round at all. `ProofClock::advance`
        // is already a no-op while `current == None`, so no 2 s / 12 s boundary
        // is armed. The Hub applies the same gate on its own supervisor timer:
        // both ends must stop together, or the still-Active end keeps issuing
        // challenges that make this end's attestor answer at 1 Hz.
        if self.handle.liability_active()
            && !tick.proof_expired
            && self.handle.liability_phase() == LiabilityPhase::Active
        {
            let sent = match tick.current_round {
                None => self
                    .handle
                    .liability_issue_round(now, IssueKind::Prompt)
                    .is_ok(),
                Some(_) => self.handle.liability_retry_round(now).is_ok(),
            };
            if sent {
                self.flush_uplink();
            }
        }
        false
    }

    /// Retains one Pong intent until ordinary control admission becomes available.
    fn send_pong(&mut self) {
        self.pong_retry = match self.handle.send_pong() {
            Ok(()) => None,
            Err(
                wsnet_session::SessionError::QueueFull { .. }
                | wsnet_session::SessionError::ControlStagingFull(_),
            ) => Some(tokio::time::Instant::now() + Duration::from_millis(5)),
            Err(error) => {
                debug!(%error, "cannot answer Ping");
                None
            }
        };
        self.flush_uplink();
    }

    /// Sends the periodic or requested RTT probe; only admission starts its clock.
    fn send_keepalive(&mut self) {
        match self.handle.send_ping() {
            Ok(()) => {
                self.keepalive_retry = None;
                if self.ping_since.is_none()
                    && self.handle.liability_phase() != LiabilityPhase::Idle
                {
                    self.ping_since = Some(Instant::now());
                }
            }
            Err(
                error @ (wsnet_session::SessionError::QueueFull { .. }
                | wsnet_session::SessionError::ControlStagingFull(_)),
            ) => {
                // Keep only the intent: no sealed envelope was admitted, and the
                // real queue/staging owners retain their existing bounds. Use an
                // absolute deadline so busy business wakes cannot postpone retry.
                self.keepalive_retry = Some(tokio::time::Instant::now() + Duration::from_millis(5));
                debug!(hub = %self.handle.config().hub_id, %error, "deferring the keepalive until control admission is available");
            }
            Err(error) => {
                self.keepalive_retry = None;
                debug!(hub = %self.handle.config().hub_id, %error, "cannot send the keepalive");
            }
        }
        self.flush_uplink();
    }

    /// Hands one sealed envelope to the uplink carrier, budget and all.
    ///
    /// The value travels with the queue permit it holds, so section 7.5's budget
    /// keeps covering the bytes while the carrier has them: through the socket write
    /// for WebSocket, and through the request *and its retries* for POST. Releasing
    /// the permit at this hand-off — which is what unwrapping to `Vec<u8>` did —
    /// would let the engine queue another window of data while the previous one was
    /// still in flight, so the bound would cover only the first hop and the total
    /// resident bytes would be unbounded in the number of hops.
    /// `stream` is the §7.5 rotation entry the engine queued the envelope under, and
    /// it is handed to the carrier unchanged (R08 repair-13). A `Some` entry makes the
    /// carrier queue the bulk record under its own stream, which is what keeps one
    /// parked batch from covering every other entry; `None` stays the shared unnamed
    /// entry exactly as before, and a non-bulk record still takes the control lane
    /// because that is what its kind decides.
    fn send_uplink(&self, stream: Option<u64>, envelope: Outbound) {
        match &self.uplink {
            Some(uplink) => {
                let queued = match stream {
                    Some(stream) => uplink.send_on_stream(stream, envelope),
                    None => uplink.send(envelope),
                };
                if queued.is_err() {
                    debug!(hub = %self.handle.config().hub_id, "the uplink carrier is gone");
                }
            }
            // Section 6.1 forbids sending uplink data over SSE, and there is no
            // other carrier, so the envelope is dropped rather than misrouted.
            None => debug!(
                hub = %self.handle.config().hub_id,
                "no uplink-capable carrier; dropping an outbound envelope"
            ),
        }
    }

    /// Arbitrates one `Open` against the operation table, then dials (section 5.2).
    fn begin_open(
        &mut self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        request_id: [u8; 16],
        reply: oneshot::Sender<Result<SessionStream, NodeError>>,
    ) {
        // Advance the idempotency window before admitting new work, so settled
        // records are retired instead of accumulating (DESIGN.md section 5.2).
        let _ = lock(&self.operations).tick(now_ms());
        let hash = OperationHash::of(&operation_bytes(&destination, proto, &via));
        let admitted = lock(&self.operations).begin(request_id, hash, now_ms());
        match admitted {
            Ok(Admit::Execute) => {}
            Ok(Admit::AlreadyPending) => {
                let _ = reply.send(Err(NodeError::OpenPending));
                return;
            }
            Ok(Admit::Cached(outcome)) => {
                let _ = reply.send(Err(cached_outcome_error(request_id, outcome)));
                return;
            }
            Err(error) => {
                let _ = reply.send(Err(NodeError::Operation(error)));
                return;
            }
        }

        match self.handle.open(destination, via, proto, request_id) {
            Ok((stream_id, _)) => {
                let (tx, rx) = mpsc::unbounded_channel();
                let stream = SessionStream::new(self.handle.clone(), stream_id, rx);
                self.streams.insert(
                    stream_id,
                    StreamSlot {
                        tx,
                        stream: Some(stream),
                        reply: Some(reply),
                        request_id,
                        opened_at: std::time::Instant::now(),
                        queried_at: None,
                    },
                );
            }
            Err(error) => {
                self.settle(request_id, Outcome::Failed(error.to_string().into_bytes()));
                let _ = reply.send(Err(NodeError::Session(error)));
            }
        }
    }

    /// Asks about, then gives up on, an `Open` that stayed unanswered.
    ///
    /// §5.2: a client whose `Open` answer did not arrive "可 QueryResult；收到有效
    /// 结果才返回 SOCKS5 success". The answer to that query is an ordinary
    /// `OpenResult`, which `on_open_result` already routes to this slot, so the
    /// caller is waiting throughout and does not have to be told anything new
    /// when it arrives.
    ///
    /// If the query is answered with nothing, the verdict is §5.2's "结果未知":
    /// the operation may have executed, so the client reports that it cannot
    /// tell rather than re-running an application write on its own.
    fn query_unanswered_opens(&mut self) {
        let now = std::time::Instant::now();
        let mut give_up = Vec::new();
        for (stream_id, slot) in &mut self.streams {
            if slot.reply.is_none() {
                // The caller already has its answer (or its stream); nothing to
                // ask about.
                continue;
            }
            match slot.queried_at {
                None if now.saturating_duration_since(slot.opened_at) >= OPEN_QUERY_AFTER => {
                    let query = wsnet_session::OpenResultFields {
                        request_id: slot.request_id,
                        stream_id: *stream_id,
                        status: OpenStatus::Timeout,
                        detail: String::new(),
                    };
                    if self.handle.send_query_result(&query).is_err() {
                        give_up.push(*stream_id);
                        continue;
                    }
                    debug!(
                        hub = %self.handle.config().hub_id,
                        stream_id,
                        "the open deadline passed; asking the hub for the result"
                    );
                    slot.queried_at = Some(now);
                }
                Some(queried) if now.saturating_duration_since(queried) >= OPEN_QUERY_GRACE => {
                    give_up.push(*stream_id);
                }
                _ => {}
            }
        }
        for stream_id in give_up {
            let Some(mut slot) = self.streams.remove(&stream_id) else {
                continue;
            };
            warn!(
                hub = %self.handle.config().hub_id,
                stream_id,
                "no open result and no answer to the query; reporting an unknown outcome"
            );
            self.settle(slot.request_id, Outcome::Failed(b"result unknown".to_vec()));
            if let Some(reply) = slot.reply.take() {
                let _ = reply.send(Err(NodeError::OpenUnknown));
            }
        }
    }

    /// Settles one operation-table record.
    fn settle(&self, request_id: [u8; 16], outcome: Outcome) {
        let _ = lock(&self.operations).settle(request_id, outcome, now_ms());
    }

    /// Handles an inbound `Open` relayed by the Hub (DESIGN.md sections 7.1, 7.6).
    ///
    /// The stream is registered before the task starts, so a `Data` record can
    /// never arrive for a stream whose socket is not yet being pumped. Two outcomes
    /// are possible: this node is the exit and dials, or it is a hop of a chain and
    /// has to open the next leg on this same session.
    fn on_inbound_open(&mut self, fields: OpenFields) {
        if self.streams.contains_key(&fields.stream_id) {
            // Section 4.2 forbids reusing a stream id, so a second `Open` for a
            // live stream is a protocol error rather than a second dial.
            let _ = self
                .handle
                .send_reset(fields.stream_id, ResetReason::ProtocolError);
            return;
        }

        let node_id = self.handle.config().node_id.clone();
        let plan = match inbound::plan_inbound(&node_id, &self.services, &self.policy, &fields) {
            Ok(plan) => plan,
            Err(refusal) => {
                debug!(
                    stream = fields.stream_id,
                    status = ?refusal.status,
                    reason = %refusal.detail,
                    "refusing an inbound open"
                );
                let result = OpenResultFields {
                    request_id: fields.request_id,
                    stream_id: fields.stream_id,
                    status: refusal.status,
                    detail: refusal.detail,
                };
                // The typed producer: the refusal is one of the five ordered
                // business records, so it carries an engine-minted identity and a
                // cached envelope into the accounted carrier instead of a raw byte
                // shortcut.
                let _ = self.handle.send_open_result_business(&result);
                return;
            }
        };

        let (tx, rx) = mpsc::unbounded_channel();
        self.streams.insert(
            fields.stream_id,
            StreamSlot {
                tx,
                stream: None,
                reply: None,
                request_id: fields.request_id,
                // This slot is an inbound stream the Hub opened, so no client is
                // waiting for a result and the §5.2 deadline does not apply.
                opened_at: std::time::Instant::now(),
                queried_at: None,
            },
        );

        match plan {
            inbound::InboundPlan::Dial(target) => {
                let handle = self.handle.clone();
                tokio::spawn(inbound::serve_inbound(
                    handle,
                    fields.request_id,
                    fields.stream_id,
                    fields.proto,
                    target,
                    self.udp_queue_ttl,
                    rx,
                ));
            }
            inbound::InboundPlan::Forward => {
                self.relay_chain_leg(fields, rx);
            }
        }
    }

    /// Opens the next leg of a chain on this session and bridges the two halves.
    ///
    /// Section 7.1 keeps a chain on one Hub, so the next leg is opened on *this*
    /// session rather than through Hub selection: choosing a Hub here could move
    /// the chain somewhere the caller's ACL never permitted. The leg carries the
    /// destination and the hops still to run, so the Hub authorises the next edge
    /// exactly as it authorised this one.
    fn relay_chain_leg(
        &mut self,
        fields: OpenFields,
        inbound_rx: mpsc::UnboundedReceiver<Delivered>,
    ) {
        let leg = inbound::ChainLeg {
            destination: fields.destination.clone(),
            via: fields.via.clone(),
            proto: fields.proto,
        };
        let request_id = fields.request_id;
        let stream_id = fields.stream_id;

        // The next leg goes through the ordinary `Open` path, so it gets the same
        // operation-table idempotency and open deadline as any other flow.
        let (reply, answer) = oneshot::channel();
        let next_request = fresh_session_id();
        self.begin_open(
            leg.destination.clone(),
            leg.proto,
            leg.via.clone(),
            next_request,
            reply,
        );

        let handle = self.handle.clone();
        let inbound = SessionStream::new(handle.clone(), stream_id, inbound_rx);
        let proto = leg.proto;
        tokio::spawn(async move {
            match answer.await {
                Ok(Ok(next)) => {
                    // §7.4 keeps datagrams out of the byte path, so the protocol picks
                    // the pump rather than a flag inside one: `copy_bidirectional` would
                    // move zero bytes on a datagram route and hang instead of failing,
                    // which is the worst of both. This is the only place the choice is
                    // made, so a UDP leg can never be handed the byte pump.
                    match proto {
                        wsnet_routing::Proto::Udp => {
                            inbound::relay_datagram_leg(
                                handle, request_id, stream_id, inbound, next,
                            )
                            .await;
                        }
                        wsnet_routing::Proto::Tcp => {
                            inbound::relay_leg(handle, request_id, stream_id, inbound, next).await;
                        }
                    }
                }
                Ok(Err(error)) => {
                    // The next leg could not be opened, so the caller's `Open` is
                    // answered with that failure instead of a stream that does not
                    // exist. Section 9.1 keeps the reason local; the status is what
                    // the caller needs.
                    debug!(%stream_id, %error, "the next chain leg could not be opened");
                    let result = OpenResultFields {
                        request_id,
                        stream_id,
                        status: match error {
                            NodeError::OpenFailed { status, .. } => status,
                            _ => OpenStatus::Unreachable,
                        },
                        detail: "the next hop of the chain refused the stream".to_string(),
                    };
                    let _ = handle.send_open_result_business(&result);
                }
                Err(_) => {
                    debug!(%stream_id, "the driver ended before the next leg was opened");
                }
            }
        });
    }

    /// Re-checks proof-applied terminals after contiguous data progress or a liability tick.
    ///
    /// The engine retains each unapplied terminal in its bounded responsibility slot.
    /// A missing Fin prefix is not a failure by itself; the existing debt clock owns
    /// the eventual timeout. Reset remains an immediate peer failure.
    fn deliver_ready_liability_terminals(&mut self) {
        for (stream_id, kind, frontier) in self.handle.liability_takeover_terminals() {
            match kind {
                wsnet_session::RowKind::TermFin
                    if self.handle.liability_delivered(stream_id) < frontier => {}
                wsnet_session::RowKind::TermFin => {
                    self.deliver(stream_id, StreamMsg::Fin(frontier), None);
                    self.handle.liability_consume_terminal(stream_id);
                }
                _ => {
                    self.deliver(stream_id, StreamMsg::Reset(ResetReason::Timeout), None);
                    self.handle.liability_consume_terminal(stream_id);
                }
            }
        }
    }

    /// Folds one engine event into the driver's state.
    ///
    /// `charge` is the ingress charge of the envelope whose payload this event
    /// carries, when there is one. It moves into the stream message, so the
    /// ledger covers the payload until the stream consumer has absorbed it; an
    /// event that carries no payload drops it here, which is the release.
    fn on_event(&mut self, event: SessionEvent, charge: Option<InboundCharge>) {
        // R2: this is the single inbound dispatch entry, so every business edge
        // (Open/Data/Fin/Reset/...) is observable here. The shared classifier
        // excludes control records — a peer's keepalive or proof traffic must
        // not reset the idle window and re-arm the 1 Hz cadence.
        if event.is_business_activity() {
            self.handle.liability_note_business_activity();
        }
        let mut charge = charge;
        match event {
            SessionEvent::Open(fields) => self.on_inbound_open(fields),
            SessionEvent::OpenResult(fields) => self.on_open_result(fields),
            SessionEvent::Ready(fields) => {
                debug!(stream = fields.stream_id, "stream is ready");
                // R10 D4: this dispatch is the end-to-end Ready point of this
                // session's leg. A caller still waiting on `open_flow` is released
                // here and nowhere else, so no application can read or write the
                // stream before the leg really became ready.
                self.hand_over_to_caller(fields.stream_id);
            }
            SessionEvent::Data {
                stream_id,
                offset,
                payload,
                ..
            } => {
                // The engine emits delivered blocks in contiguous order, so this is
                // the honest progress authority for a typed obligation: a partial
                // arrival, another stream or a retransmit never reaches here as a
                // larger contiguous end.
                self.handle.liability_note_delivered(
                    stream_id,
                    offset.saturating_add(payload.len() as u64),
                );
                self.note_early_delivery(stream_id, payload.len() as u64);
                self.deliver(stream_id, StreamMsg::Data(payload), charge.take());
                self.deliver_ready_liability_terminals();
            }
            SessionEvent::Fin(fields) => {
                // FIN is a terminal declaration, not evidence that the missing
                // contiguous Data prefix reached this driver.
                self.note_early_delivery(fields.stream_id, 0);
                self.deliver(fields.stream_id, StreamMsg::Fin(fields.final_offset), None);
            }
            SessionEvent::Reset(fields) => {
                // A `Reset` that arrives before this leg's `Ready` means the open
                // can never become ready, so a caller still waiting on the gate is
                // told now instead of hanging on a barrier that will not lift
                // (R10 D4).
                self.fail_pending_ready(fields.stream_id);
                self.deliver(fields.stream_id, StreamMsg::Reset(fields.reason), None);
            }
            SessionEvent::Progress(fields) => {
                self.deliver(fields.stream_id, StreamMsg::Credit, None);
            }
            SessionEvent::Resume(fields) => self.on_resume(fields),
            SessionEvent::Datagram { metadata, payload } => {
                // Section 4.1 puts the route in the datagram's own metadata, so a
                // record with an unreadable one belongs to no route and is dropped
                // rather than guessed at (section 7.4 drops an unmapped datagram).
                match wsnet_session::DatagramFields::from_canonical(&metadata) {
                    Ok(fields) => {
                        let stream_id = fields.stream_id;
                        let message =
                            StreamMsg::Datagram(Box::new(fields), payload, Instant::now());
                        self.deliver(stream_id, message, charge.take());
                    }
                    Err(error) => {
                        debug!(%error, "dropping a datagram with unreadable metadata");
                    }
                }
            }
            SessionEvent::PeerList(value) => {
                let mut directory = lock(&self.directory);
                // Section 8: a snapshot that is not newer is dropped, so a
                // retransmitted old one cannot resurrect a withdrawn service.
                if !directory.apply_peer_list(&value) {
                    debug!(
                        hub = %self.handle.config().hub_id,
                        "ignored a peer list that is not newer than the applied one"
                    );
                    return;
                }
                debug!(
                    hub = %self.handle.config().hub_id,
                    services = directory.len(),
                    "hub peer list received"
                );
                drop(directory);
                // The directory changed, which is the only event that can bring
                // a withdrawn service back. Waking the node's reconciler here is
                // what makes a re-registered service reachable again instead of
                // leaving every Local Forward fast-failing until a restart.
                self.directory_changed.notify_waiters();
            }
            SessionEvent::Ping => {
                self.send_pong();
            }
            SessionEvent::LiabilityPing(fields) => {
                // Attestor side of this direction: answer the peer's challenge with
                // the frozen-cut snapshot of what this endpoint really committed.
                // A full shared window or a busy control lane returns without
                // dropping a page; the peer's next round retries or degrades
                // honestly.
                let now = self.handle.liability_now_ms();
                if let Err(reason) = self.handle.liability_service_attestor(now, &fields) {
                    debug!(
                        hub = %self.handle.config().hub_id,
                        reason,
                        "the liability attestor could not complete this round yet"
                    );
                }
                self.flush_uplink();
            }
            SessionEvent::LiabilityProofApplied { round, cut } => {
                debug!(
                    hub = %self.handle.config().hub_id,
                    round,
                    cut,
                    "a complete peer proof was applied atomically"
                );
                // Proof application is independent from stream-terminal consumption.
                // Keep a short Fin prefix pending in the existing bounded liability
                // slot; Data progress and the debt timer re-evaluate it.
                self.deliver_ready_liability_terminals();
            }
            SessionEvent::LiabilityProofIncomplete { missing } => {
                debug!(
                    hub = %self.handle.config().hub_id,
                    missing,
                    "the peer's COMMIT matched but pages are missing; nothing was applied"
                );
            }
            SessionEvent::LiabilityProofUnavailable => {
                debug!(
                    hub = %self.handle.config().hub_id,
                    "the peer reported that it cannot prove its round"
                );
            }
            SessionEvent::Bye(fields) => {
                debug!(hub = %self.handle.config().hub_id, reason = %fields.reason, "hub closed the session");
            }
            SessionEvent::Hello(fields) => {
                debug!(
                    services = fields.services.len(),
                    "unexpected Hello on a client session"
                );
            }
            SessionEvent::Dropped { packet_no } => {
                debug!(packet_no, "dropped a replayed envelope");
            }
            SessionEvent::StateChanged(state) => {
                debug!(hub = %self.handle.config().hub_id, ?state, "session state changed");
            }
            _ => {}
        }
    }

    /// Answers a `Resume` from section 7.3's in-session recovery.
    ///
    /// The Hub's receive side asks for the bytes after the last offset it holds
    /// contiguously, and the engine re-sends them from the blocks it retained — with
    /// a new `packet_no` and the same stream, offset and payload. Nothing here can
    /// dial anything: a `Resume` never reaches the `Open` path, so section 7.3's
    /// "never a second target socket" holds by construction.
    ///
    /// **This was missing, and recovery only worked in one direction because of
    /// it.** The node asked for re-sends and the Hub answered, but a record lost on
    /// the *uplink* was never re-sent: the Hub asked, the node ignored the request
    /// (it fell into `on_event`'s catch-all), and the stream sat on its gap until
    /// §7.3's deadline killed it. The driver does not have to flush here the way the
    /// Hub's `on_resume` does: this loop drains `outbound` continuously, so the
    /// re-sent envelopes are picked up by the next round.
    ///
    /// A `Resume` for a stream this session no longer has is ignored rather than
    /// answered with a `Reset`. A stale request for a stream that already finished
    /// is not a protocol violation, and answering it would turn a harmless race into
    /// a killed stream.
    fn on_resume(&mut self, fields: wsnet_session::ResumeFields) {
        if self.handle.offsets(fields.stream_id).is_none() {
            debug!(
                hub = %self.handle.config().hub_id,
                stream_id = fields.stream_id,
                "ignoring a resume for a stream this session no longer has"
            );
            return;
        }
        match self
            .handle
            .retransmit_from(fields.stream_id, fields.received_offset)
        {
            Ok(resent) => debug!(
                hub = %self.handle.config().hub_id,
                stream_id = fields.stream_id,
                received_offset = fields.received_offset,
                resent,
                "answered a resume"
            ),
            Err(error) => debug!(
                hub = %self.handle.config().hub_id,
                stream_id = fields.stream_id,
                received_offset = fields.received_offset,
                %error,
                "cannot answer a resume"
            ),
        }
    }

    /// Forwards one stream message, forgetting a stream whose owner is gone.
    ///
    /// `charge`, when present, is the ingress charge of the payload being handed
    /// over. It moves into the queued [`Delivered`] value and is returned when the
    /// consumer absorbs it — or here, immediately, when there is no stream to
    /// deliver to, which is the only correct release for a payload nobody keeps.
    #[track_caller]
    fn deliver(&mut self, stream_id: u64, message: StreamMsg, charge: Option<InboundCharge>) {
        if let StreamMsg::Reset(reason) = &message {
            if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                eprintln!("A1_TERMINAL event=deliver_reset node={} sid={:?} stream={stream_id} reason={reason:?} progress={:?} source={} at={:?}", self.handle.config().node_id, self.bound.session_id, self.handle.progress_fields(stream_id), std::panic::Location::caller(), Instant::now());
            }
        }
        let Some(slot) = self.streams.get(&stream_id) else {
            return;
        };
        if slot.tx.send(Delivered::new(message, charge)).is_err() {
            self.streams.remove(&stream_id);
        }
    }

    /// Whether this session has already dispatched the leg's `Ready` (R10 D4).
    ///
    /// Read from the engine's own phase record, so it is the session's statement
    /// about what its consumer has seen rather than a driver-local guess.
    fn leg_ready(&self, stream_id: u64) -> bool {
        self.handle
            .stream_phase(stream_id)
            .is_some_and(|event| event.phase == wsnet_session::StreamPhase::Ready)
    }

    /// Hands one stream to the application caller that is waiting for it (R10 D4).
    ///
    /// The handover re-reads the session's phase record and counts itself in
    /// [`HubSession::ready_gate_bypasses`] if the leg's `Ready` dispatch has not
    /// happened. That is deliberately not the same test as the branch that decided
    /// to wait: a handover from anywhere — including a future code path that
    /// forgets the gate — is measured against the engine's own phase, so a run can
    /// state that no application received a stream before its leg was ready.
    fn hand_over_to_caller(&mut self, stream_id: u64) {
        let ready_dispatched = self.leg_ready(stream_id);
        if !ready_dispatched {
            self.ready_gate_bypasses.fetch_add(1, Ordering::AcqRel);
        }
        let Some(slot) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if slot.reply.is_none() {
            return;
        }
        if let (Some(reply), Some(stream)) = (slot.reply.take(), slot.stream.take()) {
            let _ = reply.send(Ok(stream));
        }
    }

    /// Counts one `Data`/`Fin` that arrived while a stream's Ready gate was still
    /// closed (R10 D4).
    ///
    /// The gate in [`Self::on_open_result`] keeps a caller's reply pending until the
    /// `MessageKind::Ready` dispatch. A payload record for such a stream means the
    /// payload lane overtook the readiness record, which section 7.1 forbids. The
    /// record is still delivered (the engine's FIFO is the authority and this
    /// driver does not reorder anything); it is *counted* so a run can state whether
    /// the property held instead of assuming it.
    fn note_early_delivery(&self, stream_id: u64, bytes: u64) {
        let gated = self
            .streams
            .get(&stream_id)
            .is_some_and(|slot| slot.reply.is_some());
        if gated {
            self.early_records_before_ready
                .fetch_add(1, Ordering::AcqRel);
            self.early_bytes_before_ready
                .fetch_add(bytes, Ordering::AcqRel);
        }
    }

    /// Fails the business reply of a stream that ended before its `Ready`
    /// (R10 D4).
    ///
    /// The Ready gate in [`Self::on_open_result`] holds a caller's stream until the
    /// leg's `MessageKind::Ready` dispatch. A `Reset` first is terminal for the
    /// stream, so the wait is answered with a failure and the local slot is
    /// released exactly as the `OpenResult` failure path releases it. Streams that
    /// are already past their Ready point (no pending reply) are left untouched,
    /// which is what keeps this from disturbing ordinary teardown.
    fn fail_pending_ready(&mut self, stream_id: u64) {
        let Some(slot) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if slot.reply.is_none() {
            return;
        }
        let Some(mut slot) = self.streams.remove(&stream_id) else {
            return;
        };
        let reply = slot.reply.take();
        slot.stream.take();
        self.settle(
            slot.request_id,
            Outcome::Failed(b"the stream was reset before it became ready".to_vec()),
        );
        self.handle.close_stream(stream_id);
        if let Some(reply) = reply {
            let _ = reply.send(Err(NodeError::CarrierClosed));
        }
    }

    /// Asks the peer to re-send what a receive gap is missing (section 7.3).
    ///
    /// This runs on the same timer as [`Self::reset_stalled_streams`] but on a much
    /// shorter deadline, because recovery and giving up are different questions:
    /// a gap that has stood for half a second is worth a `Resume`, and one that has
    /// stood for the whole recovery window is not. The `received_offset` named in
    /// the request is the contiguous end of what this side actually holds, which is
    /// exactly what section 7.3 asks for.
    ///
    /// Nothing is counted here. Section 7.3's "at most three recovery sends, inside
    /// a ten-second window" is a bound on the *sender's* re-sends, and the sender is
    /// the side that owns the retained blocks, so the engine enforces it. Counting
    /// again here would give the same budget two owners and two meanings.
    fn resume_stalled_streams(&mut self) {
        let mut stalled = self.handle.stalled_streams(
            std::time::Instant::now(),
            Duration::from_millis(RETRANSMIT_TIMEOUT_MIN_MS),
        );
        // A complete authenticated responsibility table also reveals a missing
        // tail with no later Data/Fin. Use its existing no-progress debt clock;
        // neither observing it nor requesting Resume renews the debt deadline.
        let now_ms = self.handle.liability_now_ms();
        let retry_after_ms = self
            .handle
            .retransmit_timeout()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        for stream_id in self.handle.stream_ids() {
            if let Some((
                _,
                _,
                required,
                delivered,
                Some((_, last_progress, _, expired, cleared)),
            )) = self.handle.liability_debt_snapshot(stream_id)
            {
                if required > delivered
                    && !expired
                    && !cleared
                    && now_ms.saturating_sub(last_progress) >= retry_after_ms
                {
                    stalled.push(stream_id);
                }
            }
        }
        stalled.sort_unstable();
        stalled.dedup();
        for stream_id in stalled {
            let Ok(progress) = self.handle.progress_fields(stream_id) else {
                continue;
            };
            match self.handle.send_resume(stream_id, progress.received_offset) {
                Ok(()) => debug!(
                    hub = %self.handle.config().hub_id,
                    stream_id,
                    received_offset = progress.received_offset,
                    "asking the peer to re-send a gap"
                ),
                Err(error) => debug!(
                    hub = %self.handle.config().hub_id,
                    stream_id,
                    %error,
                    "cannot ask for a re-send"
                ),
            }
        }
        self.flush_uplink();
    }

    /// Fails every stream whose receive gap outlived §7.3's recovery deadline.
    ///
    /// A gap that has not closed inside the window is not going to close: waiting
    /// would hang the application rather than tell it the transfer was truncated.
    /// Both ends are told — the peer gets a `Reset` so it releases its leg, and the
    /// local reader gets the same verdict through its channel.
    fn reset_stalled_streams(&mut self) {
        let stalled = self
            .handle
            .stalled_streams(std::time::Instant::now(), REORDER_GAP_TIMEOUT);
        for stream_id in stalled {
            *self
                .receive_gap_reset
                .lock()
                .expect("gap-reset observation mutex") = Some((stream_id, Instant::now()));
            debug!(
                hub = %self.handle.config().hub_id,
                stream_id,
                "resetting a stream whose receive gap outlived its recovery window"
            );
            let _ = self
                .handle
                .send_reset(stream_id, ResetReason::ProtocolError);
            self.deliver(
                stream_id,
                StreamMsg::Reset(ResetReason::ProtocolError),
                None,
            );
            self.streams.remove(&stream_id);
        }
    }

    /// Releases an `Open` once its result arrives (DESIGN.md section 7.1).
    fn on_open_result(&mut self, fields: wsnet_session::OpenResultFields) {
        let Some(mut slot) = self.streams.remove(&fields.stream_id) else {
            return;
        };
        if fields.status == OpenStatus::Ok {
            self.settle(slot.request_id, Outcome::Complete(Vec::new()));
            let gated = slot.reply.is_some() && slot.stream.is_some();
            self.streams.insert(fields.stream_id, slot);
            if gated && !self.leg_ready(fields.stream_id) {
                // R10 D4: an `OpenResult{Ok}` is *not* the end-to-end Ready
                // barrier. Section 7.1 sends `OpenResult` and `Ready` as one
                // operation on the ordered business lane, and only the `Ready`
                // dispatch proves both receive halves of this leg are installed.
                // The caller's business stream is therefore held here and released
                // by the `MessageKind::Ready` dispatch in `on_event`; the payload
                // lane's FIFO keeps every `Data` record behind that `Ready`, so the
                // application still sees zero bytes before its Ready point.
                return;
            }
            // Either no caller is waiting (a Hub-initiated stream) or the leg was
            // already ready, in which case releasing now is the same handover the
            // Ready path would have made.
            self.hand_over_to_caller(fields.stream_id);
            return;
        }
        self.settle(
            slot.request_id,
            Outcome::Failed(fields.detail.clone().into_bytes()),
        );
        self.handle.close_stream(fields.stream_id);
        if let Some(reply) = slot.reply.take() {
            let _ = reply.send(Err(NodeError::OpenFailed {
                status: fields.status,
                detail: fields.detail,
            }));
        }
        // Dropping the slot closes the stream channel, so a reader parked on the
        // stream sees the end rather than waiting for a stream that never opened.
    }
}

/// The bytes hashed into the operation identity (DESIGN.md section 5.2).
///
/// The definition lives in `wsnet-session` because the Hub arbitrates the same
/// operation identity on its side of the wire.
fn operation_bytes(destination: &Destination, proto: Proto, via: &[String]) -> Vec<u8> {
    wsnet_session::open_operation_bytes(destination, proto, via)
}

/// Turns a cached operation outcome into the refusal a retry must observe.
pub(crate) fn cached_outcome_error(request_id: [u8; 16], outcome: Outcome) -> NodeError {
    match outcome {
        // A stream cannot be shared with a retry, so a successful cached open is
        // reported as a duplicate rather than silently dialling again.
        Outcome::Complete(_) => NodeError::DuplicateOpen {
            request_id: hex::encode(request_id),
        },
        Outcome::Failed(bytes) => NodeError::CachedFailure {
            detail: String::from_utf8_lossy(&bytes).into_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::CarrierKind;
    use crate::carrier::{InboundBudget, CONTROL_HEADROOM_BYTES, SESSION_INBOUND_RECORDS};
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::mpsc;
    use wsnet_limits::CARRIER_GRACE_SECS;

    /// E-D 已闭环（2026-10-22）：[`LIABILITY_TICK_INTERVAL`] 是跨端点 505 ms 容差推导
    /// 里的 Node 采样 tick —— Node tick 250 ms + Hub tick 250 ms + 5 ms 观测容差 =
    /// 505 ms。`carrier_fault` 现在直接引用本常量（不再是测试侧镜像字面量），改值会让
    /// 那条跨 crate 的容差当场变红。本 crate 内这条断言保留为本地值钉住：常量一旦变形，
    /// 这里也先红，而不是只在集成测试里才被发现。
    #[test]
    fn liability_tick_interval_pins_the_node_half_of_the_cross_endpoint_tolerance() {
        assert_eq!(
            LIABILITY_TICK_INTERVAL,
            std::time::Duration::from_millis(250)
        );
    }

    /// A transport that can never produce a carrier, so a re-bind fails visibly.
    struct BarrenTransport;

    impl HubTransport for BarrenTransport {
        fn authenticate(
            &self,
            _auth: Vec<u8>,
        ) -> crate::BoxFuture<'static, Result<Vec<u8>, NodeError>> {
            Box::pin(async { Err(NodeError::Transport("barren".to_string())) })
        }

        fn bind(
            &self,
            _session: BoundSession,
            _accounting: CarrierAccounting,
        ) -> crate::BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
            Box::pin(async { Err(NodeError::Transport("barren".to_string())) })
        }

        fn health(
            &self,
            _session: BoundSession,
        ) -> crate::BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
            Box::pin(async { Err(NodeError::Transport("barren".to_string())) })
        }
    }

    /// A test carrier's inbound producer.
    ///
    /// It charges the session ledger exactly as a shipped producer does — read a
    /// record off the transport, then hold a charge for it — so the harness cannot
    /// create an uncharged record even by accident. `send` is the non-waiting form
    /// used when the record is known to fit; `deliver` awaits room, which is what
    /// makes a flood park instead of being dropped.
    struct TestInbound {
        tx: mpsc::UnboundedSender<CarrierRecord>,
        budget: InboundBudget,
    }

    impl TestInbound {
        fn send(&self, envelope: Vec<u8>) -> Result<(), ()> {
            let charge = self.budget.try_charge(envelope.len()).ok_or(())?;
            self.tx
                .send(CarrierRecord::new(envelope, charge))
                .map_err(|_| ())
        }

        async fn deliver(&self, envelope: Vec<u8>) -> Result<(), ()> {
            let charge = self.budget.charge(envelope.len()).await.map_err(|_| ())?;
            self.tx
                .send(CarrierRecord::new(envelope, charge))
                .map_err(|_| ())
        }
    }

    /// One carrier's inbound pair plus a private ledger its producer charges.
    fn test_carrier() -> (TestInbound, mpsc::UnboundedReceiver<CarrierRecord>) {
        test_carrier_with(InboundBudget::session_default())
    }

    /// The same, against a ledger the caller already shares with a driver.
    fn test_carrier_with(
        budget: InboundBudget,
    ) -> (TestInbound, mpsc::UnboundedReceiver<CarrierRecord>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (TestInbound { tx, budget }, rx)
    }

    /// A driver with one live carrier, built directly so a state can be driven into
    /// place rather than waited for.
    fn test_driver(operations: Arc<Mutex<OperationTable>>) -> (Driver, CarrierSource, TestInbound) {
        test_driver_with(
            operations,
            Arc::new(BarrenTransport),
            None,
            Duration::from_millis(50),
        )
    }

    /// The same, with the transports a recovery would consult made explicit.
    ///
    /// The carrier's sender is *returned* rather than dropped, so a caller decides
    /// whether its carrier is alive: keeping it is how a test builds a session whose
    /// carrier is attached and silent — a black hole — while dropping it is how every
    /// test that wants a dead carrier gets one.
    fn test_driver_with(
        operations: Arc<Mutex<OperationTable>>,
        transport: Arc<dyn HubTransport>,
        fallback: Option<Arc<dyn HubTransport>>,
        grace: Duration,
    ) -> (Driver, CarrierSource, TestInbound) {
        let (driver, source, in_tx, _queue) =
            test_driver_parts(operations, transport, fallback, grace);
        (driver, source, in_tx)
    }

    /// The same driver, with the carrier's outbound queue *kept* so a test can
    /// observe what the session actually handed to the physical carrier.
    ///
    /// `test_driver_with` drops that half, which is the right default for a test
    /// about recovery but hides the hand-off a deliberate close has to make.
    fn test_driver_parts(
        operations: Arc<Mutex<OperationTable>>,
        transport: Arc<dyn HubTransport>,
        fallback: Option<Arc<dyn HubTransport>>,
        grace: Duration,
    ) -> (
        Driver,
        CarrierSource,
        TestInbound,
        wsnet_session::OutboundQueue,
    ) {
        let keys = test_keys();
        let session = test_session(keys);
        let (in_tx, in_rx) = test_carrier();
        let (uplink, queue) = wsnet_session::outbound_lanes();
        let (inbound, uplink, gone, source, health) = Driver::merge_carriers(
            vec![CarrierIo::new(CarrierKind::Post, in_rx, uplink)],
            grace,
            Arc::new(CarrierCancel::default()),
        );
        let (commands, command_rx) = mpsc::unbounded_channel();
        // The send side is kept alive by `commands_out`, so the channel does not
        // close under the driver.
        let commands_out = commands.clone();
        let driver = Driver {
            handle: session.handle.clone(),
            ingress: InboundBudget::session_default(),
            native_attachments: Arc::new(AtomicU64::new(health.attached_total())),
            early_records_before_ready: Arc::new(AtomicU64::new(0)),
            early_bytes_before_ready: Arc::new(AtomicU64::new(0)),
            ready_gate_bypasses: Arc::new(AtomicU64::new(0)),
            receive_gap_reset: Arc::new(Mutex::new(None)),
            events: session.events,
            outbound: session.outbound,
            inbound,
            carriers_gone: gone,
            commands: command_rx,
            commands_out,
            source: source.clone(),
            health,
            transport,
            fallback,
            rebind_attempt: 0,
            last_rebind: None,
            bound: test_bound_session(),
            auth_deadline: Instant::now() + Duration::from_secs(600),
            rebinding: false,
            ping_since: None,
            keepalive_retry: None,
            pong_retry: None,
            recovery_pending: false,
            uplink,
            streams: HashMap::new(),
            services: Vec::new(),
            policy: InboundPolicy::deny_all(),
            udp_queue_ttl: Duration::from_millis(1_000),
            directory: Arc::new(Mutex::new(ServiceDirectory::unknown())),
            directory_changed: Arc::new(Notify::new()),
            operations,
            gone: Arc::new(Notify::new()),
            closed: Arc::new(AtomicBool::new(false)),
            carrier_cancel_guard: CarrierAccounting::new(session.handle.clone()).cancel_guard(),
        };
        (driver, source, in_tx, queue)
    }

    #[tokio::test]
    async fn a_keepalive_refused_by_staging_retries_after_the_real_owners_release() {
        refused_control_retries_after_owners_release(false).await;
    }

    #[tokio::test]
    async fn a_pong_refused_by_staging_retries_after_the_real_owners_release() {
        refused_control_retries_after_owners_release(true).await;
    }

    async fn refused_control_retries_after_owners_release(pong: bool) {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _inbound, mut carrier) = test_driver_parts(
            operations,
            Arc::new(BarrenTransport),
            None,
            Duration::from_secs(10),
        );
        let handle = driver.handle.clone();
        let commands = driver.commands_out.clone();
        let mut owners = Vec::new();
        for _ in 0..wsnet_session::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            handle
                .send_control(MessageKind::Ping, wsnet_session::empty_metadata())
                .unwrap();
            owners.push(driver.outbound.try_recv().unwrap().into_payload());
        }
        assert!(matches!(
            handle.send_control(MessageKind::Ping, wsnet_session::empty_metadata()),
            Err(wsnet_session::SessionError::ControlStagingFull(_))
        ));
        if pong {
            driver.on_event(SessionEvent::Ping, None);
        }
        let task = tokio::spawn(driver.run());
        if !pong {
            commands.send(Command::Ping).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            handle.ping_enqueued_at().is_none(),
            "no slot was released yet"
        );
        drop(owners);
        let retried = tokio::time::timeout(Duration::from_millis(200), carrier.recv())
            .await
            .expect("the accepted keepalive intent must survive a transient refusal")
            .expect("the driver must hand the retried Ping to its real carrier queue");
        assert_eq!(handle.ping_enqueued_at().is_some(), !pong);
        let context = wsnet_crypto::EnvelopeContext::new(
            handle.config().hub_id.clone(),
            handle.config().session_id,
            handle.config().session_epoch,
        );
        let keys = test_keys();
        let direction = wsnet_crypto::Direction::ClientToServer;
        let opened = wsnet_crypto::open(
            keys.message_key(direction),
            &context,
            direction,
            retried.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            Record::decode(&opened.plaintext).unwrap().kind,
            if pong {
                MessageKind::Pong
            } else {
                MessageKind::Ping
            }
        );
        drop(retried);
        commands.send(Command::Close).unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    /// R10 E2-d: the driver's own terminal close fires the session's carrier
    /// termination. That signal is what ends a producer task whose socket stays
    /// open and silent, so without it a detached WS pump outlives the session and
    /// remains the last owner of its `Inner`, its bounded event FIFO and the
    /// sealed records parked on its outbound lane.
    #[tokio::test]
    async fn a_terminal_driver_close_fires_the_session_carrier_termination() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (driver, _source, _in_tx, _queue) = test_driver_parts(
            operations,
            Arc::new(BarrenTransport),
            None,
            Duration::from_secs(CARRIER_GRACE_SECS),
        );
        let termination = driver.carrier_cancel_guard.signal();
        assert!(
            !termination.is_cancelled(),
            "a live session must not have ended its carrier bindings"
        );
        driver
            .commands_out
            .send(Command::Close)
            .expect("the driver's own command channel");
        tokio::time::timeout(Duration::from_secs(5), driver.run())
            .await
            .expect("Command::Close must end the driver");
        assert!(
            termination.is_cancelled(),
            "the driver's terminal close must end its carrier producer tasks"
        );
    }

    /// R10 E2-d: the session's terminal close also ends its carrier plumbing. The
    /// fan-in task owns a carrier's inbound half, and a carrier producer learns
    /// that the session is over exactly by that half closing — which is what
    /// releases a producer whose socket never reports an end.
    #[tokio::test]
    async fn a_session_terminal_close_ends_the_carrier_fan_in() {
        let session = test_session(test_keys());
        let accounting = CarrierAccounting::new(session.handle.clone());
        let termination = Arc::clone(accounting.cancel_signal());
        let guard = accounting.cancel_guard();
        let (records_tx, records_rx) = mpsc::unbounded_channel();
        let (gone_tx, _gone_rx) = mpsc::unbounded_channel();
        let source = CarrierSource {
            inbound: mpsc::unbounded_channel().0,
            gone: gone_tx,
            cancel: Arc::clone(&termination),
        };
        let io = CarrierIo::new(
            CarrierKind::Post,
            records_rx,
            wsnet_session::outbound_lanes().0,
        );
        source.attach(io, 1);
        assert!(
            !records_tx.is_closed(),
            "a live session's carrier plumbing must hold its carrier's inbound half"
        );
        // The session's own terminal close releases the binding.
        drop(guard);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !records_tx.is_closed() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the session's terminal close must end its carrier plumbing"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The fixed session keys the in-module harness seals and opens with.
    fn test_keys() -> wsnet_crypto::SessionKeys {
        wsnet_crypto::SessionKeys::derive(
            &wsnet_crypto::Psk::from_bytes([0x5a; 32]),
            br#"{"a":1}"#,
            br#"{"b":2}"#,
        )
    }

    /// The envelope context those keys are bound to.
    fn test_envelope_context() -> wsnet_crypto::EnvelopeContext {
        wsnet_crypto::EnvelopeContext::new("hub-a", [0x11; 16], [0x22; 16])
    }

    /// Records sealed in the Hub→Node direction with the harness keys, i.e. exactly
    /// what §5.3's recovery gate waits for: a record that opens under the session
    /// keys. A forged bodyless success status cannot produce one, which is the whole
    /// point of the gate.
    ///
    /// The engine's replay window admits each `packet_no` once, so a harness that may
    /// need to survive several attempts asks for several records rather than
    /// repeating one.
    fn test_hub_receipts(count: usize) -> Vec<Vec<u8>> {
        let mirror = Session::new(
            SessionConfig::new("hub-a", "client-a", [0x11; 16], [0x22; 16], Side::Hub),
            test_keys(),
        );
        let handle = mirror.handle.clone();
        let mut outbound = mirror.outbound;
        (0..count)
            .map(|_| {
                handle.send_ping().expect("the mirror queues a Ping");
                outbound
                    .try_recv()
                    .expect("the receipt is sealed synchronously")
                    .as_bytes()
                    .to_vec()
            })
            .collect()
    }

    /// A session configured exactly as the harness's driver expects.
    fn test_session(keys: wsnet_crypto::SessionKeys) -> Session {
        Session::new(
            SessionConfig::new("hub-a", "client-a", [0x11; 16], [0x22; 16], Side::Node),
            keys,
        )
    }

    /// The binding identity the harness's driver carries.
    fn test_bound_session() -> BoundSession {
        BoundSession {
            hub_id: "hub-a".to_string(),
            node_id: "client-a".to_string(),
            session_id: [0x11; 16],
            session_epoch: [0x22; 16],
            expires_at: unix_seconds() + 600,
            bind_key: [0x33; 32],
        }
    }

    /// A `HubSession` over a session the test already owns.
    ///
    /// The production constructor does the whole handshake, which a close-contract
    /// test does not need; this assembles the same public surface with a transport
    /// that can never bind anything.
    fn test_hub_session(
        handle: SessionHandle,
        commands: mpsc::UnboundedSender<Command>,
        closed: Arc<AtomicBool>,
    ) -> Arc<HubSession> {
        Arc::new(HubSession {
            endpoint: HubEndpoint {
                hub_id: "hub-a".to_string(),
                url: "http://127.0.0.1:1".to_string(),
                key_id: "key-1".to_string(),
                priority: 1,
            },
            handle,
            commands,
            directory: Arc::new(Mutex::new(ServiceDirectory::unknown())),
            directory_changed: Arc::new(Notify::new()),
            operations: Arc::new(Mutex::new(OperationTable::new(OperationConfig::default()))),
            health: Arc::new(Mutex::new(HealthTracker::new())),
            gone: Arc::new(Notify::new()),
            closed,
            transport: Arc::new(BarrenTransport),
            bound: test_bound_session(),
            attempt_id: [0x44; 16],
            candidate_group_id: [0x55; 16],
            ingress: InboundBudget::session_default(),
            native_attachments: Arc::new(AtomicU64::new(0)),
            early_records_before_ready: Arc::new(AtomicU64::new(0)),
            early_bytes_before_ready: Arc::new(AtomicU64::new(0)),
            ready_gate_bypasses: Arc::new(AtomicU64::new(0)),
            receive_gap_reset: Arc::new(Mutex::new(None)),
        })
    }

    /// A transport that hands out carrier sets it was armed with, and counts calls.
    ///
    /// Armed carriers are handed out one `bind` at a time, so a test can say "this set
    /// can supply a carrier once" without the transport inventing anything. The call
    /// counter is what makes "which set was consulted" observable — the property under
    /// test — rather than inferred from the outcome.
    struct ScriptedTransport {
        calls: Arc<AtomicUsize>,
        armed: Mutex<Vec<CarrierIo>>,
    }

    impl ScriptedTransport {
        fn new() -> Arc<Self> {
            Arc::new(ScriptedTransport {
                calls: Arc::new(AtomicUsize::new(0)),
                armed: Mutex::new(Vec::new()),
            })
        }

        fn arm(&self, io: CarrierIo) {
            self.armed.lock().unwrap().push(io);
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl HubTransport for ScriptedTransport {
        fn authenticate(
            &self,
            _auth: Vec<u8>,
        ) -> crate::BoxFuture<'static, Result<Vec<u8>, NodeError>> {
            Box::pin(async { Err(NodeError::Transport("scripted".to_string())) })
        }

        fn bind(
            &self,
            _session: BoundSession,
            _accounting: CarrierAccounting,
        ) -> crate::BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let io = self.armed.lock().unwrap().pop();
            Box::pin(async move {
                io.map(|io| vec![io])
                    .ok_or_else(|| NodeError::Transport("scripted: nothing armed".to_string()))
            })
        }

        fn health(
            &self,
            _session: BoundSession,
        ) -> crate::BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
            Box::pin(async { Err(NodeError::Transport("scripted".to_string())) })
        }
    }

    /// §5.3/§6.2: one carrier ending is *reported*, and the session continues on
    /// the others.
    ///
    /// Before this, a dead carrier was only observable as silence on the merged
    /// inbound channel — which is exactly what a peer with nothing to send looks
    /// like. A lost uplink therefore left the node retrying into a sender nobody was
    /// reading, with no state change and no log.
    #[tokio::test]
    async fn a_carrier_ending_is_reported_without_ending_the_session() {
        let ledger = InboundBudget::session_default();
        let (post_in_tx, post_in_rx) = test_carrier_with(ledger.clone());
        let (sse_in_tx, sse_in_rx) = test_carrier_with(ledger.clone());
        // The queue halves are kept alive on purpose: dropping them would close the
        // senders, which is a state of its own and would muddy the assertion below.
        let (post_uplink, _post_queue) = wsnet_session::outbound_lanes();
        let (sse_uplink, _sse_queue) = wsnet_session::outbound_lanes();
        let carriers = vec![
            CarrierIo::new(CarrierKind::Post, post_in_rx, post_uplink),
            CarrierIo::new(CarrierKind::Sse, sse_in_rx, sse_uplink),
        ];
        let (mut inbound, uplink, mut gone, _source, mut health) = Driver::merge_carriers(
            carriers,
            Duration::from_secs(CARRIER_GRACE_SECS),
            Arc::new(CarrierCancel::default()),
        );
        assert!(
            uplink.is_some(),
            "the POST carrier is the uplink-capable one"
        );
        assert!(
            !uplink.as_ref().expect("just checked").is_closed(),
            "the uplink starts open"
        );
        assert!(
            !health.is_degraded(),
            "a session with an uplink is not degraded"
        );

        // Both alive: a record from either reaches the session, and nothing is
        // reported as dead.
        post_in_tx.send(vec![1]).unwrap();
        assert_eq!(
            inbound.recv().await.map(|a| a.envelope().to_vec()),
            Some(vec![1])
        );
        assert!(
            gone.try_recv().is_err(),
            "no carrier has ended, so nothing may be reported"
        );

        // The SSE carrier ends. Its death must reach the session rather than being
        // absorbed into the merged channel.
        drop(sse_in_tx);
        let event = tokio::time::timeout(Duration::from_secs(5), gone.recv())
            .await
            .expect("a carrier's death must be reported")
            .expect("the liveness channel stays open while carriers remain");
        assert_eq!(event.kind, CarrierKind::Sse);
        assert!(!event.kind.is_uplink_capable());

        // A downlink-only carrier dying is *not* a degraded session: the uplink is
        // still there, so §5.3's grace has not started and the state machine must not
        // claim it has. Without this the grace would expire on a session that was
        // never actually unable to carry traffic.
        assert!(!health.carrier_gone(event.generation));
        assert!(
            !health.is_degraded(),
            "losing a downlink-only carrier leaves the uplink intact"
        );
        assert!(
            health.deadline().is_none(),
            "the grace may only start when the session has no uplink"
        );

        // The session continues: the POST carrier still delivers.
        post_in_tx.send(vec![2]).unwrap();
        assert_eq!(
            inbound.recv().await.map(|a| a.envelope().to_vec()),
            Some(vec![2])
        );

        // And when the last carrier goes, the *death* is what reports it — not the
        // merged channel closing. That distinction is the whole subject of §5.3's
        // grace: the session outlives every carrier for as long as the grace allows,
        // so the fan-in channel is deliberately kept open by the session's own
        // plumbing and can no longer be used as a "the session is over" signal. An
        // earlier version did use it, which meant a carrier death ended the session
        // instantly and the grace could never be honoured at all.
        drop(post_in_tx);
        let last = tokio::time::timeout(Duration::from_secs(5), gone.recv())
            .await
            .expect("the last death must be reported")
            .expect("the report is delivered");
        assert_eq!(last.kind, CarrierKind::Post);
        assert!(
            health.carrier_gone(last.generation),
            "losing the uplink is the news that starts the grace"
        );
        assert!(health.is_degraded());
        let deadline = health.deadline().expect("the grace started");
        assert!(
            !health.grace_expired(deadline - Duration::from_millis(1)),
            "the grace must not expire early"
        );
        assert!(
            health.grace_expired(deadline),
            "the grace must expire at its deadline"
        );

        // A *repeat* report of the same death is not news, and this assertion is what
        // makes the live-generation set load-bearing: the driver gates a re-bind on
        // this return value, so without a generation check a duplicate report would
        // start a fresh recovery attempt on a session that had already lost
        // everything — again for every report that arrived.
        assert!(
            !health.carrier_gone(last.generation),
            "a death reported twice is only news once"
        );
        assert!(
            health.grace_expired(deadline),
            "and a repeat report must not push the grace's deadline back"
        );
    }

    /// R08 E2: a peer-driven flood is bounded at the **producer**, and the producer
    /// that is over the budget waits rather than losing a record.
    ///
    /// The charge is taken by the producer (here `TestInbound::deliver`, which is
    /// exactly what `pump_socket`, the POST reader and the SSE reader do) before the
    /// record may be queued anywhere. Two halves are pinned, and each fails on its
    /// own if the ledger is removed or moved back downstream:
    ///
    /// * the residence stops at the byte budget even though the flood is four times
    ///   it, and
    /// * draining returns **every** record, at full length and in order — backpressure,
    ///   not a discard. A version that dropped the over-budget records would keep the
    ///   first assertion and fail the second.
    #[tokio::test]
    async fn the_merged_inbound_path_holds_no_more_than_its_byte_budget() {
        // A deliberately small ledger: the shipped one is the §7.5 session window,
        // which a compliant peer's credit can never exhaust, so the byte bound is
        // only observable at this size. The behaviour under test is the producer's.
        let ledger = InboundBudget::with_reserve(
            4 * wsnet_limits::MAX_CARRIER_RECORD,
            SESSION_INBOUND_RECORDS,
            CONTROL_HEADROOM_BYTES,
        );
        let (carrier_tx, carrier_rx) = test_carrier_with(ledger.clone());
        let (uplink, _queue) = wsnet_session::outbound_lanes();
        let (mut inbound, _uplink, _gone, _source, _health) = Driver::merge_carriers(
            vec![CarrierIo::new(CarrierKind::Post, carrier_rx, uplink)],
            Duration::from_secs(CARRIER_GRACE_SECS),
            Arc::new(CarrierCancel::default()),
        );
        assert_eq!(
            ledger.residency(),
            InboundResidency {
                in_flight_bytes: 0,
                in_flight_records: 0,
                capacity_bytes: 4 * wsnet_limits::MAX_CARRIER_RECORD,
                capacity_records: SESSION_INBOUND_RECORDS,
                reserved_bytes: CONTROL_HEADROOM_BYTES,
                spendable_bytes: 4 * wsnet_limits::MAX_CARRIER_RECORD - CONTROL_HEADROOM_BYTES,
                staged_bytes: 0,
                staged_records: 0,
                staging_capacity_bytes: crate::carrier::STAGED_BYTES_CAPACITY,
                staging_capacity_records: crate::carrier::STAGED_RECORDS_CAPACITY,
            },
            "an idle ledger holds nothing on the inbound path"
        );

        // Four times the byte budget, offered by the producer and deliberately not
        // drained while the flood is pushed. The producer parks on the ledger, so
        // the number of records that exist is the number the ledger affords.
        const FLOOD_RECORDS: usize = 16;
        let record = vec![0xA5u8; wsnet_limits::MAX_CARRIER_RECORD];
        let control_headroom = CONTROL_HEADROOM_BYTES;
        let producer = {
            let carrier_tx = carrier_tx;
            let record = record.clone();
            tokio::spawn(async move {
                for _ in 0..FLOOD_RECORDS {
                    if carrier_tx.deliver(record.clone()).await.is_err() {
                        return;
                    }
                }
            })
        };

        let deadline = Instant::now() + Duration::from_secs(10);
        while ledger.residency().in_flight_bytes < ledger.spendable_bytes() {
            let residency = ledger.residency();
            assert!(
                residency.in_flight_bytes <= residency.spendable_bytes,
                "a carrier producer exceeded the spendable ledger: {residency:?}"
            );
            assert!(
                residency.in_flight_bytes + residency.reserved_bytes <= residency.capacity_bytes,
                "the §7.5 control reserve was spent by a flood: {residency:?}"
            );
            assert!(
                residency.in_flight_records <= residency.capacity_records,
                "the ledger exceeded its own record budget: {residency:?}"
            );
            assert!(
                Instant::now() < deadline,
                "the producer never filled the ledger; residency is {residency:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The bound is the spendable budget, and exactly as many records as it
        // affords got in: `FLOOD_RECORDS` is more than four times that, so the
        // producer is provably parked with the last 64 KiB of the ledger untouched
        // for §7.5's control traffic.
        let saturated = ledger.residency();
        assert_eq!(
            saturated.in_flight_bytes, saturated.spendable_bytes,
            "the spendable byte budget is the bound: {saturated:?}"
        );
        assert_eq!(
            saturated.reserved_bytes, control_headroom,
            "the reserve is exactly §7.5's control budget: {saturated:?}"
        );
        assert_eq!(
            saturated.in_flight_records,
            (4 * wsnet_limits::MAX_CARRIER_RECORD - control_headroom)
                / wsnet_limits::MAX_CARRIER_RECORD,
            "the byte budget, not the flood, decides how many records are held"
        );
        assert!(
            saturated.in_flight_records < FLOOD_RECORDS,
            "the flood must not all fit: {saturated:?}"
        );

        // Backpressure, not loss: every record arrives whole and in order, and the
        // ledger falls back to zero as the consumer takes them.
        for index in 0..FLOOD_RECORDS {
            let record = tokio::time::timeout(Duration::from_secs(10), inbound.recv())
                .await
                .expect("a parked producer must resume once room exists")
                .expect("the session's own plumbing keeps the channel open");
            assert_eq!(
                record.envelope().len(),
                wsnet_limits::MAX_CARRIER_RECORD,
                "record {index} arrived truncated"
            );
            assert!(
                record.envelope().iter().all(|byte| *byte == 0xA5),
                "record {index} arrived corrupted"
            );
            drop(record);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while ledger.residency().in_flight_bytes != 0 {
            assert!(
                Instant::now() < deadline,
                "the ledger never returned to zero: {:?}",
                ledger.residency()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            ledger.residency().in_flight_records,
            0,
            "dropping the envelope is what returns the charge"
        );
        producer.await.expect("the producer task finishes");
    }

    /// R08 E2: the record budget binds independently of the byte budget.
    ///
    /// A thousand one-byte envelopes cost almost nothing in bytes and still cost a
    /// `Vec` and a channel node each, so a byte-only bound would leave the node
    /// unbounded in exactly the direction a peer controls most cheaply.
    #[tokio::test]
    async fn the_merged_inbound_path_bounds_records_and_not_only_bytes() {
        // A small *record* budget out of a large byte budget, so only the record
        // bound can be what stopped the flood.
        let ledger = InboundBudget::new(
            8 * SESSION_INBOUND_RECORDS * wsnet_limits::MAX_CARRIER_RECORD,
            2 * SESSION_INBOUND_RECORDS,
        );
        let (carrier_tx, carrier_rx) = test_carrier_with(ledger.clone());
        let (uplink, _queue) = wsnet_session::outbound_lanes();
        let (mut inbound, _uplink, _gone, _source, _health) = Driver::merge_carriers(
            vec![CarrierIo::new(CarrierKind::Post, carrier_rx, uplink)],
            Duration::from_secs(CARRIER_GRACE_SECS),
            Arc::new(CarrierCancel::default()),
        );

        let record_budget = ledger.capacity_records();
        const FLOOD_RECORDS: usize = 4 * SESSION_INBOUND_RECORDS;
        let producer = {
            let carrier_tx = carrier_tx;
            tokio::spawn(async move {
                for _ in 0..FLOOD_RECORDS {
                    if carrier_tx.deliver(vec![0x5Au8]).await.is_err() {
                        return;
                    }
                }
            })
        };

        let deadline = Instant::now() + Duration::from_secs(10);
        while ledger.residency().in_flight_records < record_budget {
            assert!(
                Instant::now() < deadline,
                "the record budget was never reached: {:?}",
                ledger.residency()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let saturated = ledger.residency();
        assert_eq!(
            saturated.in_flight_records, record_budget,
            "the record budget is the bound: {saturated:?}"
        );
        assert!(
            saturated.in_flight_bytes < saturated.capacity_bytes,
            "the byte budget is nowhere near spent, so only the record budget can be \
             what stopped the flood: {saturated:?}"
        );

        // Nothing was dropped, and the charge comes back one record at a time.
        for index in 0..FLOOD_RECORDS {
            let record = tokio::time::timeout(Duration::from_secs(10), inbound.recv())
                .await
                .expect("a parked producer must resume once room exists")
                .expect("the session's own plumbing keeps the channel open");
            assert_eq!(
                record.envelope(),
                vec![0x5A],
                "record {index} was altered or lost"
            );
            drop(record);
        }
        assert_eq!(ledger.residency().in_flight_records, 0);
        assert_eq!(ledger.residency().in_flight_bytes, 0);
        producer.await.expect("the producer task finishes");
    }

    /// §5.3's recovery: a replacement carrier restores the uplink, and an
    /// authenticated record — not the attachment — clears the grace.
    #[tokio::test]
    async fn a_replacement_carrier_recovers_the_session_inside_the_grace() {
        let ledger = InboundBudget::session_default();
        let (post_in_tx, post_in_rx) = test_carrier_with(ledger.clone());
        let (post_uplink, _post_queue) = wsnet_session::outbound_lanes();
        let (mut inbound, uplink, mut gone, source, mut health) = Driver::merge_carriers(
            vec![CarrierIo::new(CarrierKind::Post, post_in_rx, post_uplink)],
            Duration::from_secs(CARRIER_GRACE_SECS),
            Arc::new(CarrierCancel::default()),
        );
        assert!(uplink.is_some());
        assert!(!health.is_degraded());

        // The uplink dies: degraded, grace running. The merged channel stays open —
        // see the previous test — so the death is what reports it.
        drop(post_in_tx);
        let dead = gone.recv().await.expect("the death is reported");
        assert!(health.carrier_gone(dead.generation));
        assert!(health.is_degraded());
        assert!(health.deadline().is_some());

        // A replacement binds onto the same session, against the SAME ingress ledger:
        // a replacement carrier must not get a fresh budget, or a peer could grow the
        // session's residence one carrier generation at a time (R08 E2).
        let (replacement_in_tx, replacement_in_rx) = test_carrier_with(ledger.clone());
        let (replacement_uplink, _replacement_queue) = wsnet_session::outbound_lanes();
        let generation = health.attach(true);
        assert!(
            source
                .attach(
                    CarrierIo::new(CarrierKind::Post, replacement_in_rx, replacement_uplink),
                    generation
                )
                .is_some(),
            "the replacement is uplink-capable"
        );
        assert!(
            !health.is_degraded(),
            "binding a replacement inside the grace restores the uplink"
        );
        assert!(
            health.grace_running(),
            "an attached replacement is not a proof: the grace keeps running until a \
             record authenticates"
        );

        // §5.3's receipt: a record that opens under the session keys is the only
        // evidence that ends the grace, because a bodyless `2xx` acceptance is
        // form-identical to an honest Hub answering.
        health.received_authenticated_record();
        assert!(
            health.deadline().is_none(),
            "a recovered session has no grace running"
        );

        // And the replacement really carries: this is what makes "recovered" mean
        // something rather than only the state flag having moved.
        replacement_in_tx.send(vec![9]).unwrap();
        let delivered = inbound
            .recv()
            .await
            .expect("the merged channel stays open while the session lives");
        assert_eq!(delivered.envelope(), &[9]);
        assert_eq!(
            ledger.residency().in_flight_records,
            1,
            "the replacement's record holds its own charge until it is consumed"
        );
        // Dropping the record is what returns the charge: one ledger covers both
        // generations, and a consumed record leaves nothing behind.
        drop(delivered);
        let deadline = Instant::now() + Duration::from_secs(5);
        while ledger.residency().in_flight_bytes != 0 {
            assert!(
                Instant::now() < deadline,
                "a consumed record must return its charge: {:?}",
                ledger.residency()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The dead carrier's *late* report must be harmless now: §5.3's recovery
        // replaces a carrier, so the old one's task finishing afterwards cannot be
        // allowed to clear the new uplink or restart the grace.
        assert!(
            !health.carrier_gone(dead.generation),
            "a replaced carrier's death is not news"
        );
        assert!(
            !health.is_degraded(),
            "the old death must not un-recover the session"
        );
        assert!(
            health.deadline().is_none(),
            "and it must not start a grace for a session that has an uplink"
        );
    }

    /// §5.3's gate: an attached replacement carrier with no authenticated record is
    /// **not** a recovery.
    ///
    /// This is the state-machine half of the forged-`200` defect. A carrier set that
    /// binds successfully — which is all a bodyless success status proves — restores
    /// the uplink, but the session must stay out of `Ready` until a record
    /// authenticates, so the absolute grace still expires instead of being erased and
    /// the caller is not hung. Nothing here closes the session, relaxes a deadline or
    /// feeds the gate.
    #[tokio::test]
    async fn an_attached_replacement_without_an_authenticated_record_is_not_ready() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let primary = ScriptedTransport::new();
        let fallback = ScriptedTransport::new();
        // The replacement binds, then answers nothing — the shape of a forged empty
        // `200`. The sender is kept alive so the carrier is not reported dead.
        let (_recovered_in_tx, recovered_in_rx) = test_carrier();
        let (recovered_uplink, _recovered_queue) = wsnet_session::outbound_lanes();
        fallback.arm(CarrierIo::new(
            CarrierKind::Post,
            recovered_in_rx,
            recovered_uplink,
        ));

        let (driver, _source, alive) = test_driver_with(
            Arc::clone(&operations),
            Arc::clone(&primary) as Arc<dyn HubTransport>,
            Some(Arc::clone(&fallback) as Arc<dyn HubTransport>),
            Duration::from_secs(CARRIER_GRACE_SECS),
        );
        let handle = driver.handle.clone();
        let finished = tokio::spawn(driver.run());

        // The driver's own carrier dies, so a recovery starts.
        drop(alive);
        let deadline = Instant::now() + Duration::from_secs(5);
        while fallback.calls() == 0 {
            assert!(
                Instant::now() < deadline,
                "the fallback was never asked for a carrier"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Let the driver install the replacement and run its immediate authenticated
        // probe. The result of the *attachment* cannot arrive by any other route, so
        // no amount of waiting here may produce `Ready`.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_ne!(
            handle.state(),
            SessionState::Ready,
            "an attached carrier with no authenticated record must not be `Ready`: \
             fallback calls {}, state {:?}",
            fallback.calls(),
            handle.state()
        );
        assert_ne!(
            handle.state(),
            SessionState::Closed,
            "the grace is absolute, so a session inside it must not be closed early"
        );
        finished.abort();
    }

    /// §5.3's freshness gate on the real driver: only a **fresh** authenticated
    /// record ends the grace.
    ///
    /// `test_hub_receipts` seals genuine Hub→Node records, and the session admits
    /// the first one *before* the fault, so re-delivering it during the grace is a
    /// real transport replay — the engine's own `Duplicate`. That replay is
    /// authentic, but authenticity is not news: it must neither clear the deadline
    /// the caller is owed nor disarm the outstanding-`Ping` black-hole clock, or a
    /// carrier that only ever replays a captured record could hide forever. The
    /// second, never-seen receipt is the positive control, so this test fails in
    /// **both** directions — if `Fresh` were handled like `Duplicate` the session
    /// could never recover, and if `Duplicate` were handled like `Fresh` the replay
    /// would erase the grace and stop the black-hole clock.
    #[tokio::test]
    async fn only_a_fresh_authenticated_record_ends_the_grace() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _alive) = test_driver(operations);
        let receipts = test_hub_receipts(2);

        // Admitted for real, before the fault: the replay below is the engine's
        // duplicate, not a first look at an unseen record. The entry point returns
        // the engine's own verdict, so both directions are observed here rather
        // than inferred from the outcome.
        assert_eq!(
            driver.feed_envelope(&receipts[0]),
            FeedOutcome::Fresh,
            "the first receipt is the engine's `Fresh` admission"
        );
        assert!(
            !driver.health.grace_running(),
            "a session with an uplink has no grace to end"
        );

        // The uplink dies, a replacement attaches without any proof, and the driver
        // arms its probe exactly as the loop does.
        assert!(
            driver.health.black_hole(),
            "the lost uplink starts the grace"
        );
        driver.handle.set_state(SessionState::Degraded);
        driver.health.attach(true);
        assert!(
            !driver.health.is_degraded(),
            "the replacement restored the uplink"
        );
        driver.recovery_pending = true;
        driver.rebind_attempt = 3;
        driver.ping_since = Some(Instant::now());
        let deadline = driver
            .health
            .deadline()
            .expect("the grace is running at its first value");

        // The replay: authentic, already seen, not news.
        assert_eq!(
            driver.feed_envelope(&receipts[0]),
            FeedOutcome::Duplicate,
            "an already-admitted record is the engine's `Duplicate`: authentic, not news"
        );
        assert!(
            driver.health.grace_running(),
            "a replayed already-seen record must not clear the Degraded grace"
        );
        assert_eq!(
            driver.health.deadline(),
            Some(deadline),
            "the replayed record must not re-anchor the deadline either"
        );
        assert!(
            driver.recovery_pending,
            "the replayed record proved no recovery, so the session is still waiting"
        );
        assert_ne!(
            driver.handle.state(),
            SessionState::Ready,
            "a replayed record must not claim `Ready`"
        );
        assert!(
            driver.ping_since.is_some(),
            "an authenticated duplicate is not progress for §5.3's black hole: it must not \
             disarm the outstanding `Ping` clock"
        );
        assert_eq!(
            driver.rebind_attempt, 3,
            "a session that has not recovered must not restart its search"
        );

        // The positive control: a record this session has never seen *is* the
        // receipt, and only then does the session become whole again.
        assert_eq!(
            driver.feed_envelope(&receipts[1]),
            FeedOutcome::Fresh,
            "an unseen record is the engine's `Fresh` admission"
        );
        assert!(
            !driver.health.grace_running(),
            "a fresh authenticated record ends the grace"
        );
        assert_eq!(driver.health.deadline(), None);
        assert!(!driver.recovery_pending);
        assert_eq!(driver.handle.state(), SessionState::Ready);
        assert_eq!(driver.rebind_attempt, 0);
    }

    /// R06's remaining risk on the real driver: repeated first-time admissions of
    /// withheld records must not keep a degraded session alive.
    ///
    /// Every record below is one the session has never seen, so the engine answers
    /// `Fresh` each time and the *current* degradation really does end. What the
    /// absolute anchor forbids is the deadline moving: the episode opened at the
    /// first silence, and every later silence inside it meets that same deadline,
    /// so the loop terminates at the first grace instead of running forever.
    #[tokio::test]
    async fn a_withheld_record_cannot_keep_a_degraded_session_alive() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _alive) = test_driver(operations);
        let receipts = test_hub_receipts(4);

        // One genuine admission before the fault, so the later ones are unambiguously
        // first-time admissions rather than replays.
        assert_eq!(
            driver.feed_envelope(&receipts[0]),
            FeedOutcome::Fresh,
            "the baseline admission"
        );

        // The uplink dies and a replacement attaches without a proof.
        assert!(
            driver.health.black_hole(),
            "the lost uplink starts the grace"
        );
        driver.handle.set_state(SessionState::Degraded);
        driver.health.attach(true);
        driver.recovery_pending = true;
        let first_deadline = driver
            .health
            .deadline()
            .expect("the grace is running at its first value");

        // Round 1: a withheld record arrives. `Fresh` is correct — it is news — and
        // it ends the current degradation, exactly as §5.3 says.
        assert_eq!(driver.feed_envelope(&receipts[1]), FeedOutcome::Fresh);
        assert!(!driver.health.grace_running(), "the degradation ended");
        assert_eq!(driver.handle.state(), SessionState::Ready);

        // Round 2: the carrier goes quiet again inside the same episode.
        assert!(driver.health.black_hole());
        driver.handle.set_state(SessionState::Degraded);
        driver.health.attach(true);
        driver.recovery_pending = true;
        assert_eq!(
            driver.health.deadline(),
            Some(first_deadline),
            "the second silence must meet the first deadline, not start a new grace"
        );

        // Round 3: another withheld record, another silence. Still the same deadline.
        assert_eq!(driver.feed_envelope(&receipts[2]), FeedOutcome::Fresh);
        assert!(driver.health.black_hole());
        assert_eq!(
            driver.health.deadline(),
            Some(first_deadline),
            "no number of withheld records may push the deadline back"
        );

        // And the episode still expires at its first deadline, which is what closes
        // the session and releases the caller instead of hanging it forever.
        assert!(
            driver.health.grace_expired(first_deadline),
            "the absolute deadline is what ends the episode"
        );
    }

    /// §5.3 / B-L1: a carrier that stays **attached** and answers only with an
    /// already-admitted record must not be able to hide the black hole.
    ///
    /// This is the loop-level half of the attached-carrier defect, and it is the
    /// variant the state-machine test above cannot see: the carrier never dies, so
    /// `black_hole()` is the *only* thing that can declare the session degraded.
    /// The real loop is driven twice from the same harness.
    ///
    /// Direction 1 — the carrier delivers the one record the session already
    /// admitted, over and over, while the outstanding-`Ping` clock is armed exactly
    /// as [`Wake::Keepalive`] arms it. Every replay must leave that clock alone, so
    /// the loop reaches `Degraded` on its own and the absolute grace closes it.
    /// Before the B-L1 correction each replay cleared the clock, `black_hole()`
    /// never returned `true`, and this pair hung: no `Degraded`, no deadline, no
    /// retirement of the caller's stream.
    ///
    /// Direction 2 — the identical setup, but the carrier delivers records this
    /// session has **never** admitted and the clock is armed at zero rather than
    /// already expired. A first-time admission is the peer answering now, so each
    /// one disarms the clock again and the session must still be running well past
    /// `BLACK_HOLE_AFTER`. It is the positive control: if `Fresh` ever stopped
    /// counting as liveness, the armed clock would fire at 2 s and the absolute
    /// grace would close the session before that bound.
    #[tokio::test]
    async fn a_parked_carrier_that_only_replays_an_admitted_record_still_black_holes() {
        // ---- direction 1: duplicates only => black hole => absolute grace ------
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, duplicate_tx) = test_driver(operations);
        let receipts = test_hub_receipts(4);
        assert_eq!(
            driver.feed_envelope(&receipts[0]),
            FeedOutcome::Fresh,
            "the replayed record below must be the engine's duplicate, not a first look"
        );
        // The keepalive went out and the only answer is the replay. The clock is
        // armed here exactly as `Wake::Keepalive` arms it, so the assertion is about
        // the rule rather than about waiting 20 s for the interval.
        driver.ping_since = Some(Instant::now() - BLACK_HOLE_AFTER - Duration::from_millis(50));
        let duplicate_handle = driver.handle.clone();
        let replay = receipts[0].clone();
        let duplicate_driver = tokio::spawn(driver.run());
        let replayer = tokio::spawn(async move {
            loop {
                if duplicate_tx.send(replay.clone()).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let mut saw_degraded = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while duplicate_handle.state() != SessionState::Closed {
            if duplicate_handle.state() == SessionState::Degraded {
                saw_degraded = true;
            }
            assert!(
                Instant::now() < deadline,
                "a parked carrier that only replays an already-admitted record never reached \
                 the black-hole close: the replay disarmed the `Ping` clock, so no `Degraded` \
                 and no absolute grace; state {:?}",
                duplicate_handle.state()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        replayer.abort();
        tokio::time::timeout(Duration::from_secs(5), duplicate_driver)
            .await
            .expect("the black-holed driver must end on its own grace")
            .expect("the driver task must not panic");
        assert!(
            saw_degraded,
            "the loop must declare the black hole before it closes"
        );

        // ---- direction 2: fresh records only => the armed clock is disarmed ----
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, fresh_tx) = test_driver(operations);
        let receipts = test_hub_receipts(200);
        // A `Ping` has just gone out: the clock is armed at zero, not already
        // expired, so the immediate first stall tick cannot declare the black hole
        // and the outcome turns on whether the records below count as liveness.
        driver.ping_since = Some(Instant::now());
        let fresh_handle = driver.handle.clone();
        let mut fresh_driver = tokio::spawn(driver.run());
        let feeder = tokio::spawn(async move {
            for receipt in receipts {
                if fresh_tx.send(receipt).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(12)).await;
            }
        });

        // Well past `BLACK_HOLE_AFTER` (2 s): if a first-time admission did not
        // count as liveness the armed clock would have fired at 2 s and the
        // absolute grace would have closed the session before this bound.
        let still_open =
            tokio::time::timeout(Duration::from_millis(2_800), &mut fresh_driver).await;
        assert!(
            still_open.is_err(),
            "a genuinely fresh authenticated stream must keep the session open, but the \
             driver ended: state {:?}",
            fresh_handle.state()
        );
        assert_ne!(
            fresh_handle.state(),
            SessionState::Closed,
            "the fresh direction must not close the session the duplicate direction closes"
        );
        feeder.abort();
        fresh_driver.abort();
    }

    /// §5.3/§5.5, Q4: a replacement carrier that is attached but has not yet
    /// produced an authenticated record refuses a new `Open` with the same
    /// `CarrierClosed` verdict a degraded session gives.
    ///
    /// This is the `recovery_pending` half of [`Driver::begin_open_or_refuse`],
    /// which the degraded-path test above does not reach: the uplink is installed
    /// (`!is_degraded()`) but the session has accepted no record since the recovery
    /// began, so it must not take streams it cannot prove it can carry.
    #[tokio::test]
    async fn a_recovery_pending_session_takes_no_new_stream() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _alive) = test_driver(operations);
        assert!(
            !driver.health.is_degraded(),
            "the test carrier is an uplink"
        );
        driver.recovery_pending = true;

        let (reply_tx, reply_rx) = oneshot::channel();
        driver.begin_open_or_refuse(
            Destination::address("127.0.0.1", 443),
            Proto::Tcp,
            Vec::new(),
            [0x66; 16],
            reply_tx,
        );
        let answer = tokio::time::timeout(Duration::from_secs(2), reply_rx)
            .await
            .expect("a recovery-pending session must answer at once instead of queueing the Open")
            .expect("the reply channel must not be dropped");
        assert!(
            matches!(answer, Err(NodeError::CarrierClosed)),
            "a recovery-pending refusal must be a carrier-closed error, got {:?}",
            answer.as_ref().err()
        );
        assert!(
            driver.streams.is_empty(),
            "a refused Open must not register a stream"
        );
        assert!(
            driver.outbound.try_recv().is_err(),
            "a refused Open must not put an Open record on the session"
        );
    }

    /// §5.3's black-hole rule in the state machine, on its own.
    ///
    /// Two facts that the loop test cannot separate from the rest: losing the uplink
    /// this way starts the grace rather than bypassing it, and it is news *once* —
    /// otherwise a session that is already degraded would start a recovery on every
    /// tick of a 500 ms loop.
    #[test]
    fn a_black_hole_degrades_the_session_once() {
        let mut health = CarrierHealth::new(Duration::from_secs(CARRIER_GRACE_SECS));
        health.attach(true);
        assert!(!health.is_degraded());
        assert!(health.deadline().is_none());

        assert!(health.black_hole(), "an unanswered uplink is news");
        assert!(health.is_degraded());
        assert!(
            health.deadline().is_some(),
            "a black hole enters the same grace a dead carrier does, not a different one"
        );

        // The carriers are still attached — that is what makes a black hole a black
        // hole rather than a death — so the session is degraded with carriers present.
        assert_eq!(health.live.len(), 1);
        assert!(
            !health.black_hole(),
            "the same black hole must not be reported twice"
        );
    }

    /// §308 / DESIGN 188: the independent proof round is part of health, and it is a
    /// **two-way** edge of the one lifecycle.
    ///
    /// Direction 1: a proof past its 2 s due point with the uplink fully present is
    /// `Degraded`. It is not carrier damage, so it must not start the carrier grace
    /// or ask for a replacement carrier — the proof clock's own expiry is the bound.
    /// Direction 2: when the proof is whole again the session returns to `Ready`, so
    /// the proof dimension cannot leave the session stranded in `Degraded` the way a
    /// one-way flag would.
    #[test]
    fn a_proof_past_its_due_point_is_degraded_and_a_complete_proof_restores_ready() {
        let mut health = CarrierHealth::new(Duration::from_secs(CARRIER_GRACE_SECS));
        health.attach(true);
        assert!(
            !health.is_degraded(),
            "a fresh session with an uplink is whole"
        );
        assert!(
            !health.carrier_degraded(),
            "the uplink is present, so nothing may ask for a replacement carrier"
        );

        health.set_proof_degraded(true);
        assert!(
            health.is_degraded(),
            "a proof past its 2 s due point is the same observable degradation"
        );
        assert!(
            !health.carrier_degraded(),
            "an overdue proof is not carrier damage: no re-bind may be started for it"
        );
        assert!(
            health.deadline().is_none(),
            "the proof clock supplies its own 2 s/12 s bound; the carrier grace must not run"
        );

        health.set_proof_degraded(false);
        assert!(
            !health.is_degraded(),
            "a complete proof makes the session whole again — the edge is two-way"
        );
        assert!(health.deadline().is_none());
    }

    /// R06's remaining risk: a carrier that withholds a record the node has never
    /// seen and hands it over only once the session is degraded must not be able to
    /// buy itself another grace, over and over.
    ///
    /// Each hand-over really is a first-time admission, so the engine answers
    /// `Fresh` and the *current* degradation ends. What must not move is the
    /// episode's deadline: the anchor is set when the episode opens and a recovery
    /// receipt deliberately leaves it alone. The loop below is the exact attack —
    /// recover, go quiet, recover, go quiet — and the deadline stays the first one
    /// until it expires and closes the session.
    #[test]
    fn a_withheld_record_cannot_re_anchor_the_absolute_grace() {
        let grace = Duration::from_secs(10);
        let mut health = CarrierHealth::new(grace);
        let first_generation = health.attach(true);
        assert!(health.carrier_gone(first_generation));
        let first_deadline = health.deadline().expect("the grace started");

        // Round 1: a replacement binds and a withheld record arrives. That is a
        // genuine receipt for the *current* degradation, so the session is whole.
        let mut generation = health.attach(true);
        health.received_authenticated_record();
        assert!(!health.is_degraded(), "the replacement restored the uplink");
        assert!(health.deadline().is_none(), "the current degradation ended");

        // Round 2: the carrier goes quiet again inside the same episode. This is
        // where the R06 loop used to win: `degraded_since` would be re-set to
        // *now*, buying another full grace.
        assert!(health.carrier_gone(generation));
        assert_eq!(
            health.deadline(),
            Some(first_deadline),
            "a re-degradation inside the same episode must meet the first deadline"
        );

        // Round 3: another withheld record, another silence. The deadline still
        // does not move.
        generation = health.attach(true);
        health.received_authenticated_record();
        assert!(health.carrier_gone(generation));
        assert_eq!(
            health.deadline(),
            Some(first_deadline),
            "no number of withheld records may push the deadline back"
        );

        // And when the episode's deadline arrives the session is closed, however
        // many times it appeared to recover in between.
        assert!(!health.grace_expired(first_deadline - Duration::from_millis(1)));
        assert!(
            health.grace_expired(first_deadline),
            "the absolute deadline is what ends the episode"
        );
    }

    /// The other half of the absolute deadline: a recovery that really lasted a
    /// full grace closes the episode, so a loss minutes later gets its own grace.
    ///
    /// Without this the anchor would outlive its episode and every later loss would
    /// be closed instantly — the fix would trade a false recovery for a false
    /// expiry.
    #[test]
    fn a_stable_recovery_closes_the_episode_so_the_next_loss_gets_its_own_grace() {
        let grace = Duration::from_secs(10);
        let mut health = CarrierHealth::new(grace);
        let first_generation = health.attach(true);
        assert!(health.carrier_gone(first_generation));
        let first_deadline = health.deadline().expect("the grace started");

        // A replacement binds and a real record arrives.
        let replacement = health.attach(true);
        health.received_authenticated_record();
        assert!(!health.is_degraded());

        // Not yet: the recovery has not lasted a full grace.
        assert!(
            !health.clear_anchor_if_stable(Instant::now()),
            "a recovery that has not lasted a full grace is not stable"
        );

        // Now it has. The episode is closed once, and only once.
        let stable_at = first_deadline + grace + Duration::from_millis(1);
        assert!(
            health.clear_anchor_if_stable(stable_at),
            "a recovery that lasted a full grace ends the episode"
        );
        assert!(
            !health.clear_anchor_if_stable(stable_at),
            "a closed episode is not closed twice"
        );

        // The next loss therefore starts its own deadline instead of inheriting a
        // spent anchor.
        assert!(health.carrier_gone(replacement));
        let next_deadline = health
            .deadline()
            .expect("the next loss starts its own grace");
        assert!(
            next_deadline > first_deadline,
            "the next loss must get a fresh deadline, not the old one"
        );
        assert!(
            !health.grace_expired(first_deadline),
            "a fresh episode is not expired just because the previous one was"
        );
    }

    /// The R06 loop in full: every recovery ends inside the grace, so the episode
    /// is never closed and the absolute deadline is never renewed.
    #[test]
    fn a_carrier_recovering_only_on_withheld_records_never_closes_its_episode() {
        let grace = Duration::from_secs(10);
        let mut health = CarrierHealth::new(grace);
        let first_generation = health.attach(true);
        assert!(health.carrier_gone(first_generation));
        let first_deadline = health.deadline().expect("the grace started");

        for round in 0..5 {
            let generation = health.attach(true);
            health.received_authenticated_record();
            assert!(
                !health.clear_anchor_if_stable(Instant::now()),
                "round {round}: a recovery that ends inside the grace is not stable"
            );
            assert!(health.carrier_gone(generation));
            assert_eq!(
                health.deadline(),
                Some(first_deadline),
                "round {round}: the deadline never moves"
            );
        }

        assert!(
            health.grace_expired(first_deadline),
            "the episode still expires at its first deadline"
        );
    }

    /// The lifecycle mirror itself: health is the only input, and both directions of
    /// the proof edge move the observable state.
    #[tokio::test]
    async fn the_lifecycle_mirror_follows_the_proof_edge_both_ways() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _alive) = test_driver(operations);
        driver.handle.set_state(SessionState::Ready);

        driver.health.set_proof_degraded(true);
        driver.refresh_lifecycle_state();
        assert_eq!(
            driver.handle.state(),
            SessionState::Degraded,
            "an overdue proof must be observable as Degraded"
        );

        // An authenticated receipt that ends a carrier episode must not promote the
        // session while the proof is still overdue: that was the one-way bug.
        driver.health.set_proof_degraded(false);
        driver.refresh_lifecycle_state();
        assert_eq!(
            driver.handle.state(),
            SessionState::Ready,
            "a complete proof must restore Ready, not leave the session degraded"
        );

        // And it is idempotent: ticking again neither re-enters Degraded nor
        // announces a second Ready.
        driver.refresh_lifecycle_state();
        assert_eq!(driver.handle.state(), SessionState::Ready);
    }

    /// §5.3: no uplink means no new streams, answered at once.
    ///
    /// The alternative — accepting the `Open` and letting the session's own deadlines
    /// clean it up — is not merely slower to report: it makes a session that cannot
    /// carry anything look busy, and it spends a stream id on an operation that was
    /// never going to run.
    #[tokio::test]
    async fn a_degraded_session_takes_no_new_stream() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _alive) = test_driver(operations);
        // The carrier is dropped here, so its death is what this test is about.
        drop(_alive);

        // The carrier's sender is dropped inside `test_driver`, so its death is
        // already on the way. Nothing else can make this session degraded, which is
        // the point: the state is *derived* from the carrier going away.
        let gone = driver
            .carriers_gone
            .recv()
            .await
            .expect("the carrier's death is reported");
        assert!(driver.health.carrier_gone(gone.generation));
        assert!(driver.health.is_degraded());

        let (reply_tx, reply_rx) = oneshot::channel();
        driver.begin_open_or_refuse(
            Destination::address("127.0.0.1", 443),
            Proto::Tcp,
            Vec::new(),
            [0x55; 16],
            reply_tx,
        );
        let answer = tokio::time::timeout(Duration::from_secs(2), reply_rx)
            .await
            .expect("a degraded session must answer at once instead of queueing the Open")
            .expect("the reply channel must not be dropped");
        assert!(
            matches!(answer, Err(NodeError::CarrierClosed)),
            "the refusal must be a carrier-closed error, got {:?}",
            answer.as_ref().err()
        );
        assert!(
            driver.streams.is_empty(),
            "a refused Open must not register a stream"
        );
        assert!(
            driver.outbound.try_recv().is_err(),
            "a refused Open must not put an Open record on the session"
        );
    }

    /// §5.3's grace expiring: pending operations are declared *unknown*, not failed.
    ///
    /// The distinction is the whole reason this path needs its own test. An operation
    /// that may already have executed on the far side cannot be reported as a plain
    /// failure, because §5.2 lets a caller retry inside the idempotency window and a
    /// retry must not re-execute it. The verdict therefore has to reach the *table*,
    /// or a retry would find no record and run a second time.
    #[tokio::test]
    async fn the_grace_expiry_declares_pending_operations_unknown() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let request_id = [0x44u8; 16];
        let hash = OperationHash::of(b"open 127.0.0.1:443");
        assert!(matches!(
            lock(&operations)
                .begin(request_id, hash, 0)
                .expect("the table admits the first attempt"),
            Admit::Execute
        ));

        let (mut driver, _source, _alive) = test_driver(Arc::clone(&operations));
        // The carrier is dropped here, so its death is what this test is about.
        drop(_alive);
        let gone = driver
            .carriers_gone
            .recv()
            .await
            .expect("the carrier's death is reported");
        assert!(driver.health.carrier_gone(gone.generation));
        driver.uplink = None;

        let (tx, mut stream_rx) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        driver.streams.insert(
            7,
            StreamSlot {
                tx,
                stream: None,
                reply: Some(reply_tx),
                request_id,
                opened_at: Instant::now(),
                queried_at: None,
            },
        );

        driver.give_up_degraded();

        assert!(
            driver.streams.is_empty(),
            "the grace expiry abandons every stream the session was tracking"
        );
        assert!(
            {
                let delivered = stream_rx
                    .recv()
                    .await
                    .expect("the reader is told the stream is over");
                matches!(
                    delivered.into_parts().0,
                    StreamMsg::Reset(ResetReason::Timeout)
                )
            },
            "the local reader is told the stream is over rather than left waiting"
        );
        assert!(
            matches!(reply_rx.await, Ok(Err(NodeError::OpenUnknown))),
            "a pending Open is answered *unknown*: it may have executed"
        );

        let verdict = lock(&operations)
            .begin(request_id, hash, now_ms())
            .expect("the settled record is still in the table");
        match verdict {
            Admit::Cached(Outcome::Failed(bytes)) => assert_eq!(
                bytes,
                b"result unknown".to_vec(),
                "the cached verdict must say unknown, so a retry is not answered as never-run"
            ),
            other => panic!("the retry must be answered from the cache, got {other:?}"),
        }
    }

    /// §6.3: a degraded session recovers on the *fallback* carrier set.
    ///
    /// This is the property that makes `data_fallback` a live setting rather than a
    /// parsed-and-ignored key: "WS 故障可同会话恢复" names a carrier set other than the
    /// one that failed, so the recovery has to consult that set. The counters are what
    /// make it observable — asserting only that the session recovered would also be
    /// satisfied by asking the primary again, which is the behaviour being ruled out.
    #[tokio::test]
    async fn a_degraded_session_recovers_on_the_fallback_carrier_set() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let primary = ScriptedTransport::new();
        let fallback = ScriptedTransport::new();
        let (recovered_in_tx, recovered_in_rx) = test_carrier();
        let (recovered_uplink, _recovered_queue) = wsnet_session::outbound_lanes();
        fallback.arm(CarrierIo::new(
            CarrierKind::Post,
            recovered_in_rx,
            recovered_uplink,
        ));

        let (driver, _source, alive) = test_driver_with(
            Arc::clone(&operations),
            Arc::clone(&primary) as Arc<dyn HubTransport>,
            Some(Arc::clone(&fallback) as Arc<dyn HubTransport>),
            Duration::from_secs(CARRIER_GRACE_SECS),
        );
        let handle = driver.handle.clone();
        let finished = tokio::spawn(driver.run());

        // The driver's own carrier is gone — dropped here rather than by the helper —
        // so the first tick after the death starts a recovery. §5.3's recovery is not
        // the attachment though: the fallback carrier is installed at once, and the
        // session may only report `Ready` once a record has authenticated under its
        // own keys. This harness plays the Hub side of the session, so the receipts
        // fed below are genuine sealed records and a forged success status could not
        // stand in for them.
        drop(alive);
        let mut receipts = test_hub_receipts(12);
        let mut delivered = 0usize;
        let deadline = Instant::now() + Duration::from_secs(10);
        while handle.state() != SessionState::Ready {
            assert!(
                Instant::now() < deadline,
                "the session never recovered; state is {:?}, fallback calls {}, primary calls {}",
                handle.state(),
                fallback.calls(),
                primary.calls()
            );
            // Handing these over before the replacement is attached is harmless: the
            // carrier's inbound half is not wired up until the driver installs it, and
            // each record carries its own `packet_no`, so the ones that arrive first
            // are all admitted.
            if let Some(receipt) = receipts.pop() {
                recovered_in_tx
                    .send(receipt)
                    .expect("the recovered carrier's channel is alive");
                delivered += 1;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            delivered > 0,
            "the recovery must be proved by an authenticated record, not by the attachment"
        );

        assert_eq!(
            fallback.calls(),
            1,
            "the recovery must consult the fallback set"
        );
        assert_eq!(
            primary.calls(),
            0,
            "the set that just failed must not be asked first inside the grace"
        );

        // The recovered carrier is really carrying: a record handed to it reaches the
        // session. Without this, "recovered" would only mean a state flag moved.
        recovered_in_tx
            .send(vec![0xaa, 0xbb])
            .expect("the recovered carrier's channel is alive");

        // The carrier dying again degrades the session again, and the search restarts
        // from the fallback: a recovered session is whole, so the attempt counter is
        // reset rather than left where the last search stopped.
        drop(recovered_in_tx);
        let deadline = Instant::now() + Duration::from_secs(10);
        while handle.state() != SessionState::Degraded {
            assert!(
                Instant::now() < deadline,
                "the second death must be reported; state is {:?}",
                handle.state()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while fallback.calls() < 2 {
            assert!(
                Instant::now() < deadline,
                "a new degraded period must start its own search"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // And the numbers are the ones a *spaced* retry produces rather than a spin:
        // with a one-second interval and a ten-second grace the primary is asked at
        // most a handful of times, never hundreds.
        assert!(
            primary.calls() <= 5,
            "the primary must be retried on an interval, not in a loop ({} calls)",
            primary.calls()
        );
        finished.abort();
    }

    /// §5.3: a black hole is not a broken carrier, and it must not pass for an idle one.
    ///
    /// A socket that stays open and never answers is the shape a blocking middlebox
    /// makes, and it is worse than a broken carrier precisely because nothing is
    /// *observable*: the death channel never fires, the session stays `Ready`, and every
    /// operation spends its whole deadline finding out. So this drives the real loop
    /// with a carrier that is still attached and a keepalive that was sent and never
    /// answered, and asserts that the session declares itself degraded and goes looking
    /// for the fallback set.
    #[tokio::test]
    async fn a_black_holed_carrier_set_is_declared_degraded() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let primary = ScriptedTransport::new();
        let fallback = ScriptedTransport::new();
        let (recovered_in_tx, recovered_in_rx) = test_carrier();
        let (recovered_uplink, _recovered_queue) = wsnet_session::outbound_lanes();
        fallback.arm(CarrierIo::new(
            CarrierKind::Post,
            recovered_in_rx,
            recovered_uplink,
        ));

        let (mut driver, _source, alive) = test_driver_with(
            Arc::clone(&operations),
            Arc::clone(&primary) as Arc<dyn HubTransport>,
            Some(Arc::clone(&fallback) as Arc<dyn HubTransport>),
            Duration::from_secs(CARRIER_GRACE_SECS),
        );
        assert!(
            !driver.health.is_degraded(),
            "the session starts with an uplink, which is the state a black hole hides in"
        );
        // The keepalive went out and nothing came back. Setting the clock directly is
        // the point: the alternative is to wait 20 s for the real interval, which would
        // test the interval rather than the rule. What is *not* faked is the
        // consequence — the loop, the state and the recovery are all the production ones.
        driver.ping_since = Some(Instant::now() - BLACK_HOLE_AFTER - Duration::from_millis(50));

        let finished = tokio::spawn(driver.run());

        // The observable is the recovery itself, not a state flag: a session that never
        // noticed the black hole never asks anyone for a carrier, and this loop is what
        // tells the two apart.
        let deadline = Instant::now() + Duration::from_secs(10);
        while fallback.calls() == 0 {
            assert!(
                Instant::now() < deadline,
                "the black hole was never noticed; fallback calls {}, primary calls {}",
                fallback.calls(),
                primary.calls()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            fallback.calls(),
            1,
            "a black hole recovers on the fallback carrier set"
        );
        assert_eq!(
            primary.calls(),
            0,
            "the black-holed set must not be asked to recover itself first"
        );

        // And the recovered carrier carries: the state flag moving is not the claim.
        recovered_in_tx.send(vec![1, 2, 3]).expect("alive");
        // The black-holed carrier stayed attached and stayed silent for the whole test,
        // which is the case itself: `alive` is held to the end so its death can never be
        // mistaken for the failure under test.
        drop(alive);
        finished.abort();
    }

    /// §5.3's grace expiring *in the loop*, which is where the deadline is checked.
    ///
    /// The state machine above can be right while the loop never consults it, and that
    /// failure mode is invisible to any test that drives the state directly. So this
    /// runs the real driver: the only carrier is already gone, no transport can supply
    /// another, and the session must therefore end by itself, on its grace, with the
    /// pending operation answered.
    #[tokio::test]
    async fn the_driver_ends_the_session_when_the_grace_expires() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let request_id = [0x66u8; 16];
        let hash = OperationHash::of(b"open example.com:443");
        lock(&operations)
            .begin(request_id, hash, 0)
            .expect("the table admits the first attempt");

        let (mut driver, _source, _alive) = test_driver(Arc::clone(&operations));
        // The carrier is dropped here, so its death is what this test is about.
        drop(_alive);
        assert_eq!(
            driver.health.grace,
            Duration::from_millis(50),
            "this test's deadline is the short one it constructed"
        );
        let (tx, mut stream_rx) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        driver.streams.insert(
            11,
            StreamSlot {
                tx,
                stream: None,
                reply: Some(reply_tx),
                request_id,
                opened_at: Instant::now(),
                queried_at: None,
            },
        );

        let finished = tokio::spawn(driver.run());

        // The operation is answered, and answered as unknown.
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_secs(5), reply_rx)
                    .await
                    .expect("the grace must expire without anything else happening"),
                Ok(Err(NodeError::OpenUnknown))
            ),
            "a pending Open is answered *unknown* when the grace runs out"
        );
        // The local reader learns the stream is over.
        assert!(
            {
                let delivered = stream_rx
                    .recv()
                    .await
                    .expect("the reader is told the stream is over");
                matches!(
                    delivered.into_parts().0,
                    StreamMsg::Reset(ResetReason::Timeout)
                )
            },
            "the stream the session was tracking is reset"
        );
        // And the loop really ended rather than merely answering once: a session that
        // kept running would keep accepting commands and reporting `Ready`.
        tokio::time::timeout(Duration::from_secs(5), finished)
            .await
            .expect("the driver must stop when the grace expires")
            .expect("the driver task must not panic");

        let verdict = lock(&operations)
            .begin(request_id, hash, now_ms())
            .expect("the settled record is still in the table");
        assert!(
            matches!(verdict, Admit::Cached(Outcome::Failed(_))),
            "the loop's grace expiry must leave the same unknown verdict behind"
        );
    }

    /// A deliberate close must prepare its terminal `Bye` *before* it revokes the
    /// sender gate (task14's gate refuses every post-`Closed` preparation).
    ///
    /// This is the focused regression for four natural Node failures whose common
    /// symptom was `cannot announce the close to the hub ... session transport is
    /// closed`: the old `close()` revoked the gate first, so the driver's `send_bye`
    /// was always refused and the Hub never learned the session had ended. No sockets
    /// are needed here — the claim is the ordering of intent, notification, terminal
    /// state and release, and all four are directly observable.
    #[tokio::test]
    async fn a_deliberate_close_prepares_its_bye_before_revoking_the_sender_gate() {
        let session = test_session(test_keys());
        let handle = session.handle.clone();
        let mut outbound = session.outbound;
        let mut events = session.events;
        handle.set_state(SessionState::Ready);

        let (commands, mut command_rx) = mpsc::unbounded_channel();
        let hub = test_hub_session(handle.clone(), commands, Arc::new(AtomicBool::new(false)));

        hub.close("deliberate-close");

        // Terminal: the lifecycle is `Closed` synchronously, so nothing may queue new
        // business on a session whose close has already been requested.
        assert_eq!(handle.state(), SessionState::Closed);
        assert!(
            !handle.is_ready(),
            "a closed session is not ready for business"
        );

        // Release: the driver is told to flush the prepared records and stop.
        assert!(
            matches!(command_rx.try_recv(), Ok(Command::Close)),
            "the driver must be told to release the session"
        );

        // Notification: exactly one envelope was prepared, and it authenticates under
        // this session's own keys as the terminal `Bye` with the caller's reason.
        let envelope = outbound
            .try_recv()
            .expect("the close announcement must be prepared before the gate is revoked");
        assert!(
            outbound.try_recv().is_err(),
            "a deliberate close prepares exactly one terminal record"
        );
        let opener = test_keys();
        let opened = wsnet_crypto::open(
            opener.message_key(wsnet_crypto::Direction::ClientToServer),
            &test_envelope_context(),
            wsnet_crypto::Direction::ClientToServer,
            envelope.as_bytes(),
        )
        .expect("the prepared announcement must authenticate");
        let record = Record::decode(&opened.plaintext).expect("the announcement is a record");
        assert_eq!(record.kind, MessageKind::Bye);
        let fields =
            wsnet_session::ByeFields::from_canonical(&record.metadata).expect("Bye metadata");
        assert_eq!(fields.reason, "deliberate-close");

        // Intent, irreversible: the gate is revoked for good, so the same close cannot
        // prepare a second, post-`Closed` announcement.
        assert!(matches!(
            handle.send_bye("again"),
            Err(wsnet_session::SessionError::Closed)
        ));
        assert!(
            outbound.try_recv().is_err(),
            "no announcement may be prepared after the terminal state"
        );

        // The lifecycle mirror published exactly the ready and terminal transitions.
        let mut states = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let SessionEvent::StateChanged(state) = event {
                states.push(state);
            }
        }
        assert_eq!(states, vec![SessionState::Ready, SessionState::Closed]);
    }

    /// The prepared `Bye` has to reach the physical carrier hand-off, and the
    /// deliberate close has to stop the driver.
    ///
    /// The old failure was that the driver's own `send_bye` was refused after
    /// `close()` had already revoked the gate. This runs the real driver over a real
    /// in-process uplink lane and observes the handed-over record rather than a log
    /// line or a state flag.
    #[tokio::test]
    async fn a_deliberate_close_flushes_its_bye_to_the_carrier_and_stops() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (driver, _source, _alive, mut carrier) = test_driver_parts(
            operations,
            Arc::new(BarrenTransport),
            None,
            Duration::from_millis(50),
        );
        let handle = driver.handle.clone();
        handle.set_state(SessionState::Ready);
        let closed = Arc::clone(&driver.closed);
        let hub = test_hub_session(
            handle.clone(),
            driver.commands_out.clone(),
            Arc::clone(&closed),
        );

        hub.close("node shutdown");

        tokio::time::timeout(Duration::from_secs(5), driver.run())
            .await
            .expect("a deliberate close must stop the driver");
        assert_eq!(handle.state(), SessionState::Closed);
        assert!(
            closed.load(Ordering::SeqCst),
            "waiters must observe the terminal state"
        );

        let handed_over = carrier
            .try_recv()
            .expect("the terminal Bye must reach the carrier hand-off");
        assert!(
            carrier.try_recv().is_err(),
            "a deliberate close hands the carrier exactly one terminal record"
        );
        let opener = test_keys();
        let opened = wsnet_crypto::open(
            opener.message_key(wsnet_crypto::Direction::ClientToServer),
            &test_envelope_context(),
            wsnet_crypto::Direction::ClientToServer,
            handed_over.as_bytes(),
        )
        .expect("the handed-over record must authenticate");
        assert_eq!(
            Record::decode(&opened.plaintext)
                .expect("a sealed record")
                .kind,
            MessageKind::Bye
        );
    }

    /// A close whose announcement cannot be handed to any carrier still terminates.
    ///
    /// The uplink queue is dropped before the driver runs, so the hand-off fails —
    /// the degraded case `give_up_degraded` documents. Notification is best effort;
    /// keeping the session (and the Hub's lease) alive because the `Bye` could not
    /// leave would be exactly the resource retention a close must avoid.
    #[tokio::test]
    async fn a_deliberate_close_terminates_even_when_no_carrier_takes_the_bye() {
        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (driver, _source, _alive, carrier) = test_driver_parts(
            operations,
            Arc::new(BarrenTransport),
            None,
            Duration::from_millis(50),
        );
        // No reader remains on the uplink, so the hand-off is guaranteed to fail.
        drop(carrier);
        let handle = driver.handle.clone();
        handle.set_state(SessionState::Ready);
        let closed = Arc::clone(&driver.closed);
        let hub = test_hub_session(
            handle.clone(),
            driver.commands_out.clone(),
            Arc::clone(&closed),
        );

        hub.close("no carrier");

        tokio::time::timeout(Duration::from_secs(5), driver.run())
            .await
            .expect("a close whose announcement cannot be sent must still stop the driver");
        assert_eq!(handle.state(), SessionState::Closed);
        assert!(
            closed.load(Ordering::SeqCst),
            "a failed announcement must not retain the session"
        );
    }

    #[tokio::test]
    async fn fin_receipt_does_not_advance_real_liability_frontier() {
        use wsnet_routing::{Destination, Proto};
        use wsnet_session::{
            IssueKind, OpenResultFields, OpenStatus, Session, SessionConfig, SessionEvent,
            SessionState, Side,
        };

        let operations = Arc::new(Mutex::new(OperationTable::new(OperationConfig::default())));
        let (mut driver, _source, _inbound, _carrier) = test_driver_parts(
            operations,
            Arc::new(BarrenTransport),
            None,
            Duration::from_millis(50),
        );
        let node = driver.handle.clone();
        node.set_state(SessionState::Ready);
        let mut hub_session = Session::new(
            SessionConfig::new("hub-a", "client-a", [0x11; 16], [0x22; 16], Side::Hub),
            test_keys(),
        );
        let hub = hub_session.handle.clone();
        hub.set_state(SessionState::Ready);
        while hub_session.events.try_recv().is_ok() {}
        let caps = wsnet_session::LIABILITY_REQUIRED_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_string())
            .collect::<Vec<_>>();
        assert!(node.liability_activate(caps.clone(), caps.clone()));
        assert!(hub.liability_activate(caps.clone(), caps));

        let (stream_id, request_id) = node
            .open(
                Destination::service("client-a", "web"),
                Vec::new(),
                Proto::Tcp,
                [0x71; 16],
            )
            .expect("real Node Session opens the stream");
        let open = driver.outbound.try_recv().expect("Open envelope");
        hub.feed(open.as_bytes())
            .expect("Hub accepts authenticated Open");
        let open_fields = loop {
            match hub_session.events.try_recv().expect("Open event") {
                SessionEvent::Open(fields) => break fields,
                _ => continue,
            }
        };
        hub.send_open_result(&OpenResultFields {
            request_id,
            stream_id,
            status: OpenStatus::Ok,
            detail: String::new(),
        })
        .expect("Hub accepts the real stream");
        while let Ok(envelope) = hub_session.outbound.try_recv() {
            node.feed(envelope.as_bytes())
                .expect("Node accepts OpenResult/Ready");
        }
        while let Ok(event) = driver.events.try_recv() {
            driver.on_event(event, None);
        }
        assert_eq!(open_fields.stream_id, stream_id);

        let body = b"receipt-boundary";
        hub.send_data(stream_id, body)
            .expect("Hub sends committed Data");
        hub.send_fin(stream_id).expect("Hub sends legal FIN");
        let data = hub_session.outbound.try_recv().expect("Data record");
        let fin = hub_session.outbound.try_recv().expect("Fin record");
        assert!(
            hub_session.outbound.try_recv().is_err(),
            "exactly Data then Fin"
        );

        let now = 1_000;
        node.liability_issue_round(now, IssueKind::Prompt)
            .expect("Node asks for a real same-session proof");
        let ping = driver.outbound.try_recv().expect("proof Ping");
        hub.feed(ping.as_bytes())
            .expect("Hub authenticates proof Ping");
        let ping_fields = match hub_session.events.try_recv().expect("typed Ping event") {
            SessionEvent::LiabilityPing(fields) => fields,
            event => panic!("expected liability Ping, got {event:?}"),
        };
        hub.liability_service_attestor(now, &ping_fields)
            .expect("Hub emits its actual PAGE/COMMIT snapshot");
        let proof = std::iter::from_fn(|| hub_session.outbound.try_recv().ok()).collect::<Vec<_>>();
        assert!(
            proof.len() >= 2,
            "actual encrypted PAGE and COMMIT are queued"
        );
        for envelope in proof {
            node.feed(envelope.as_bytes())
                .expect("Node verifies Hub proof");
        }
        while let Ok(event) = driver.events.try_recv() {
            driver.on_event(event, None);
        }
        let debt = node
            .liability_debt_snapshot(stream_id)
            .expect("peer proof creates an actual unmet obligation");
        assert_eq!(debt.2, body.len() as u64);
        assert_eq!(debt.3, 0);
        assert!(debt.4.is_some(), "the real same-flow debt clock is active");

        node.feed(fin.as_bytes())
            .expect("Core accepts legal Fin across a gap");
        let fin_event = driver
            .events
            .try_recv()
            .expect("Core emits Fin at receipt boundary");
        assert!(
            matches!(fin_event, SessionEvent::Fin(fields) if fields.stream_id == stream_id && fields.final_offset == body.len() as u64)
        );
        driver.on_event(fin_event, None);
        assert_eq!(
            node.liability_delivered(stream_id),
            0,
            "Fin is not Data receipt"
        );
        let still_owed = node
            .liability_debt_snapshot(stream_id)
            .expect("debt remains visible");
        assert_eq!(still_owed.2, body.len() as u64);
        assert_eq!(still_owed.3, 0, "the missing prefix remains unmet");
        assert!(
            still_owed.4.is_some_and(|clock| !clock.4),
            "Fin cannot clear real debt"
        );

        node.feed(data.as_bytes())
            .expect("contiguous Data fills the real gap");
        let data_event = driver
            .events
            .try_recv()
            .expect("Core emits reassembled Data");
        assert!(
            matches!(&data_event, SessionEvent::Data { stream_id: id, offset: 0, payload, .. } if *id == stream_id && payload == body)
        );
        driver.on_event(data_event, None);
        assert_eq!(node.liability_delivered(stream_id), body.len() as u64);
        let satisfied = node
            .liability_debt_snapshot(stream_id)
            .expect("applied row remains observable");
        assert_eq!(satisfied.3, body.len() as u64);
        assert!(
            satisfied.4.is_some_and(|clock| clock.4),
            "only actual Data clears the debt"
        );
    }
}
