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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, Notify};
use tracing::{debug, info, warn};

use wsnet_crypto::Psk;
use wsnet_limits::{HANDSHAKE_TIMEOUT_MS, KEEPALIVE_INTERVAL_SECS, NO_CONTROL_PROGRESS_DEGRADED_MS,
    OPERATION_OPEN_TIMEOUT_SECS,
    RETRANSMIT_TIMEOUT_MIN_MS,
};
use wsnet_operation::{Admit, OperationConfig, OperationHash, OperationTable, Outcome};
use wsnet_protocol::PROTOCOL_VERSION;
use wsnet_routing::{Destination, Proto};
use wsnet_session::{
    auth_mac, fresh_attempt_id, fresh_nonce, fresh_session_id, session_keys, verify_authok,
    AuthFields, HelloFields, OpenFields, OpenResultFields, OpenStatus, Outbound, ResetReason,
    ServiceRegistration, Session, SessionConfig, SessionEvent, SessionHandle, SessionState, Side,
};
use wsnet_protocol::{MessageKind, Record};

use crate::carrier::{CarrierIo, CarrierKind};
use crate::endpoint::{BoundSession, HubEndpoint, HubTransport};
use crate::health::HealthTracker;
use crate::inbound::{self, InboundPolicy};
use crate::node::NodeError;
use crate::select::ServiceDirectory;
use crate::stream::{SessionStream, StreamMsg};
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
    /// like any other carrier delivery.
    Deliver(Vec<Vec<u8>>),
    /// The outcome of a re-bind attempt (§5.3's recovery inside one session).
    ///
    /// It comes back through the command channel rather than being awaited in the
    /// loop because binding a carrier is network I/O: awaiting it there would stall
    /// every other carrier's traffic for the duration, which is the opposite of what
    /// a degraded session needs.
    Rebound(Result<Vec<CarrierIo>, NodeError>),
    /// Stop the driver and release every carrier.
    Close,
}

/// One stream the driver is tracking.
struct StreamSlot {
    tx: mpsc::UnboundedSender<StreamMsg>,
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
    /// Session-wide cap on sealed bytes queued for a carrier.
    pub session_window_bytes: u64,
    /// Control's reserved share of that window.
    pub control_queue_bytes: usize,
}

impl Default for SessionBudgets {
    fn default() -> Self {
        SessionBudgets {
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
}

/// One live client session with a Hub.
pub struct HubSession {    endpoint: HubEndpoint,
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
        let SessionParams {
            node_id,
            services,
            inbound_policy,
            capabilities,
            budgets,
            udp_queue_ttl,
            resume_grace,
        } = params;
        let auth = AuthFields {
            version: PROTOCOL_VERSION,
            hub_id: endpoint.hub_id.clone(),
            key_id: endpoint.key_id.clone(),
            node_id: node_id.clone(),
            attempt_id: fresh_attempt_id(),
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
        let keys = session_keys(&psk, &auth, &authok);
        let bound = BoundSession {
            hub_id: endpoint.hub_id.clone(),
            node_id: node_id.clone(),
            session_id: authok.session_id,
            session_epoch: authok.session_epoch,
            bind_key: *keys.bind_key(),
        };
        let config = SessionConfig {
            session_window_bytes: budgets.session_window_bytes,
            control_queue_bytes: budgets.control_queue_bytes,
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
        // Section 5.3 orders the lifecycle `Authenticating -> Binding ->
        // HelloPending`, and the driver only starts once the barrier state is
        // set, so a Hub that answers instantly cannot be observed as ready before
        // `Hello` was ever sent.
        handle.set_state(SessionState::Binding);

        let carriers = tokio::time::timeout(
            Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            transport.bind(bound.clone()),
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

        let (inbound, uplink, carriers_gone, source, carrier_health) =
            Driver::merge_carriers(carriers, resume_grace);
        let driver = Driver {
            handle: handle.clone(),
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
            rebinding: false,
            ping_since: None,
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
        }))
    }

    /// The Hub this session belongs to.
    pub fn hub_id(&self) -> &str {
        &self.endpoint.hub_id
    }

    /// The current session lifecycle state (DESIGN.md section 5.3).
    pub fn state(&self) -> SessionState {
        self.handle.state()
    }

    /// Whether the session may carry business traffic.
    pub fn is_ready(&self) -> bool {
        self.handle.is_ready()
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

    /// The current section 5.5 health verdict for this Hub.
    pub fn health(&self) -> HealthTracker {
        lock(&self.health).clone()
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
                // response.
                if !envelopes.is_empty()
                    && self.commands.send(Command::Deliver(envelopes)).is_err()
                {
                    debug!(hub = %self.endpoint.hub_id, "the driver is gone; discarding probe records");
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
    pub fn close(&self, reason: &str) {
        let _ = self.commands.send(Command::Close);
        self.handle.set_state(SessionState::Closed);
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
}

/// The per-session event loop: carriers in, carriers out, streams dispatched.
struct Driver {
    handle: SessionHandle,
    events: mpsc::UnboundedReceiver<SessionEvent>,
    outbound: wsnet_session::OutboundQueue,
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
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
    /// Whether a re-bind is already in flight, so a burst of deaths starts one.
    rebinding: bool,
    /// When the last unanswered keepalive was sent, for §5.3's black-hole rule.
    ///
    /// Set when a `Ping` goes out and cleared by *any* record coming back, because a
    /// `Pong` is not the only proof of progress: a carrier that is delivering business
    /// records is obviously not black-holing, and insisting on the `Pong` would declare
    /// a busy session dead.
    ping_since: Option<Instant>,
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
}

/// What woke the driver loop.
enum Wake {
    Command(Option<Command>),
    Inbound(Option<Vec<u8>>),
    /// A sealed envelope coming off the session's budgeted outbound queue.
    Outbound(Option<Outbound>),
    Event(Option<SessionEvent>),
    /// The periodic check for receive gaps that outlived their deadline.
    StallCheck,
    /// The periodic keepalive, which is also the RTT probe.
    Keepalive,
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

/// The session's carrier plumbing, which outlives any one carrier (§5.3, §6.2).
///
/// A session is a set of carriers, and §5.3 lets a damaged one be replaced **inside
/// the same session and epoch** — so the machinery that fans carriers into one inbound
/// queue has to survive the carriers themselves. This is that machinery, split out of
/// [`Driver::merge_carriers`] so a carrier can also be attached *after* the session
/// started, which is exactly what a recovery is.
#[derive(Clone)]
struct CarrierSource {
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    gone: mpsc::UnboundedSender<CarrierGone>,
}

impl CarrierSource {
    /// Attaches one bound carrier to this session.
    ///
    /// Returns the carrier's outbound half when it may carry uplink data, so the
    /// caller can install it as the session's uplink if it does not have one.
    fn attach(&self, io: CarrierIo, generation: u64) -> Option<wsnet_session::OutboundSender> {
        let CarrierIo {
            kind,
            mut inbound,
            outbound,
        } = io;
        let forward = self.inbound.clone();
        let gone = self.gone.clone();
        tokio::spawn(async move {
            while let Some(envelope) = inbound.recv().await {
                if forward.send(envelope).is_err() {
                    break;
                }
            }
            // Reached when the carrier's own task dropped its sender, which is how a
            // closed socket, a failed POST loop or an ended SSE stream all present
            // themselves.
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
    /// §5.3's recovery grace.
    grace: Duration,
}

impl CarrierHealth {
    /// A healthy session with no carrier yet.
    fn new(grace: Duration) -> Self {
        CarrierHealth {
            next_generation: 0,
            live: std::collections::BTreeMap::new(),
            uplink: None,
            degraded_since: None,
            grace,
        }
    }

    /// Registers a newly bound carrier and returns its generation.
    ///
    /// The first uplink-capable attachment becomes the uplink, and any attachment
    /// ends the degraded period: §5.3's recovery is precisely "the session is whole
    /// again inside the grace".
    fn attach(&mut self, uplink_capable: bool) -> u64 {
        self.next_generation += 1;
        self.live.insert(self.next_generation, uplink_capable);
        if uplink_capable && self.uplink.is_none() {
            self.uplink = Some(self.next_generation);
            self.degraded_since = None;
        }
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
            // The session still has an uplink, so there is nothing to recover from
            // and no grace to run.
            self.degraded_since = None;
            return false;
        }
        if self.degraded_since.is_none() {
            self.degraded_since = Some(Instant::now());
        }
        true
    }

    /// Whether the session currently has no carrier that can carry uplink data.
    fn is_degraded(&self) -> bool {
        self.uplink.is_none()
    }

    /// The moment §5.3's grace runs out, if the session is degraded.
    fn deadline(&self) -> Option<Instant> {
        self.degraded_since.map(|since| since + self.grace)
    }

    /// Whether the grace has expired, which §5.3 answers by closing the session.
    fn grace_expired(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| now >= deadline)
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
        if self.degraded_since.is_none() {
            self.degraded_since = Some(Instant::now());
        }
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
    ) -> (
        mpsc::UnboundedReceiver<Vec<u8>>,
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
        // The first tick of a fresh `interval` fires immediately; skip it, or every
        // session would open with a Ping before `Hello` had even been answered.
        keepalive.tick().await;
        loop {
            let wake = tokio::select! {
                command = self.commands.recv() => Wake::Command(command),
                envelope = self.inbound.recv() => Wake::Inbound(envelope),
                envelope = self.outbound.recv() => Wake::Outbound(envelope),
                event = self.events.recv() => Wake::Event(event),
                gone = self.carriers_gone.recv() => Wake::CarrierGone(gone),
                _ = stall_check.tick() => Wake::StallCheck,
                _ = keepalive.tick() => Wake::Keepalive,
            };
            match wake {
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
                    if self.health.is_degraded() {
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
                        self.handle.set_state(SessionState::Degraded);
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
                    if let Err(error) = self.handle.send_ping() {
                        debug!(
                            hub = %self.handle.config().hub_id,
                            %error,
                            "cannot send the keepalive"
                        );
                    }
                    // §5.3's black-hole clock starts when a keepalive is *sent*. An
                    // idle session has no traffic, so this is the only event that can
                    // distinguish "quiet" from "silent"; a second Ping does not restart
                    // the clock, because restarting it is exactly what would let a
                    // black hole hide forever.
                    if self.ping_since.is_none() {
                        self.ping_since = Some(Instant::now());
                    }
                    self.flush_uplink();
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
                    if self.health.grace_expired(Instant::now()) {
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
                    if self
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
                            self.handle.set_state(SessionState::Degraded);
                            if !self.rebinding {
                                self.spawn_rebind();
                            }
                        }
                    }
                    // §5.3's recovery is not a single shot: a carrier set that failed
                    // to bind a moment ago may bind now, and the grace exists to allow
                    // that. Attempts are spaced out so a Hub that is down is asked once
                    // per interval rather than in a spin.
                    if self.health.is_degraded() && !self.rebinding {
                        let due = self
                            .last_rebind
                            .map_or(true, |at| at.elapsed() >= REBIND_RETRY_INTERVAL);
                        if due {
                            self.spawn_rebind();
                        }
                    }
                    // Recovery first, then the deadline: a stream that a re-send
                    // rescued must not be reset in the same tick.
                    self.resume_stalled_streams();
                    self.reset_stalled_streams();
                    self.query_unanswered_opens();
                }
                Wake::Command(None) => break,
                Wake::Command(Some(Command::Close)) => {
                    // Section 5.5: a deliberate local close is *announced*. If the
                    // loop merely stopped, the Hub would keep this node's lease and
                    // its service registrations until the session's TTL expired, so
                    // a service this node took out of service would still be
                    // advertised by the directory and still be selected by other
                    // nodes' `Open`s — which would then never be answered.
                    if let Err(error) = self.handle.send_bye("closed locally") {
                        debug!(
                            hub = %self.handle.config().hub_id,
                            %error,
                            "cannot announce the close to the hub"
                        );
                    }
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
                Wake::Command(Some(Command::Deliver(envelopes))) => {
                    for envelope in envelopes {
                        self.feed_envelope(&envelope);
                    }
                }
                Wake::Command(Some(Command::Rebound(result))) => {
                    self.rebinding = false;
                    match result {
                        Ok(carriers) if !carriers.is_empty() => {
                            // §5.3's recovery: the same session and epoch, a new
                            // carrier. Each attachment gets a fresh generation, so the
                            // dead one's late report cannot clear what is installed
                            // here.
                            for io in carriers {
                                let capable = io.kind.is_uplink_capable();
                                let generation = self.health.attach(capable);
                                if let Some(outbound) = self.source.attach(io, generation) {
                                    if self.uplink.is_none() {
                                        self.uplink = Some(outbound);
                                    }
                                }
                            }
                            if !self.health.is_degraded() {
                                self.handle.set_state(SessionState::Ready);
                                // A recovered session is whole again, so the next
                                // degradation starts its own search for a carrier,
                                // beginning with the fallback set.
                                self.rebind_attempt = 0;
                            }
                            info!(
                                hub = %self.handle.config().hub_id,
                                "a replacement carrier is bound; the session recovered"
                            );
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
                Wake::Inbound(Some(envelope)) => self.feed_envelope(&envelope),
                Wake::Outbound(None) => break,
                Wake::Outbound(Some(envelope)) => self.send_uplink(envelope),
                Wake::Event(None) => break,
                Wake::Event(Some(event)) => self.on_event(event),
            }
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
    fn begin_open_or_refuse(
        &mut self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        request_id: [u8; 16],
        reply: oneshot::Sender<Result<SessionStream, NodeError>>,
    ) {
        if self.health.is_degraded() {
            debug!(
                hub = %self.handle.config().hub_id,
                "refusing an Open: the session has no uplink"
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
    fn give_up_degraded(&mut self) {
        let stream_ids: Vec<u64> = self.streams.keys().copied().collect();
        for stream_id in stream_ids {
            let Some(mut slot) = self.streams.remove(&stream_id) else {
                continue;
            };
            let _ = slot.tx.send(StreamMsg::Reset(wsnet_session::ResetReason::Timeout));
            if let Some(reply) = slot.reply.take() {
                let _ = reply.send(Err(NodeError::OpenUnknown));
            }
            self.settle(slot.request_id, Outcome::Failed(b"result unknown".to_vec()));
        }
        // A `Bye` cannot be sent from here, and saying so is more useful than
        // pretending: the session is degraded precisely because it has no uplink to
        // send it on. The Hub releases the lease on its own deadline.
        warn!(
            hub = %self.handle.config().hub_id,
            grace_ms = self.health.grace.as_millis() as u64,
            "the carrier grace expired; the session is closed and pending operations are unknown"
        );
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
        let use_fallback = self.fallback.is_some() && self.rebind_attempt % 2 == 0;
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
        tokio::spawn(async move {
            let result = transport.bind(bound).await;
            if let Err(error) = &result {
                debug!(hub = %hub_id, %error, "a re-bind attempt failed");
            }
            let _ = commands.send(Command::Rebound(result));
        });
    }

    /// Folds one sealed envelope into the session engine.
    ///
    /// This is the single point where carrier deliveries and out-of-band
    /// deliveries (a health probe that came back carrying queued downlink)
    /// enter the session, so both are replay-checked and authenticated the same
    /// way.
    fn feed_envelope(&mut self, envelope: &[u8]) {
        if self.handle.feed_lossy(envelope) {
            // §5.3's black-hole rule needs a definition of progress, and any
            // authenticated record is one: a carrier delivering business records is
            // obviously not a carrier that answers nothing, so insisting on the `Pong`
            // would declare a busy session dead.
            self.ping_since = None;
        } else {
            // A forged or malformed envelope is counted, not ignored: the
            // session stays up, because a lossy carrier is allowed to deliver a
            // duplicate but never a forgery.
            warn!(
                hub = %self.handle.config().hub_id,
                "discarded an envelope that did not authenticate"
            );
        }
    }

    /// Moves everything the engine has queued to the uplink carrier.
    ///
    /// The driver stops draining `outbound` as soon as it breaks, so the terminal
    /// `Bye` has to be pushed out explicitly; otherwise it dies in the channel and
    /// the Hub never learns the session ended.
    fn flush_uplink(&mut self) {
        while let Ok(envelope) = self.outbound.try_recv() {
            self.send_uplink(envelope);
        }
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
    fn send_uplink(&self, envelope: Outbound) {
        match &self.uplink {
            Some(uplink) => {
                if uplink.send(envelope).is_err() {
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
            self.settle(
                slot.request_id,
                Outcome::Failed(b"result unknown".to_vec()),
            );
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
                let _ = self.handle.send_open_result(&result);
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
    fn relay_chain_leg(&mut self, fields: OpenFields, inbound_rx: mpsc::UnboundedReceiver<StreamMsg>) {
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
                            inbound::relay_datagram_leg(handle, request_id, stream_id, inbound, next)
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
                    let _ = handle.send_open_result(&result);
                }
                Err(_) => {
                    debug!(%stream_id, "the driver ended before the next leg was opened");
                }
            }
        });
    }

    fn on_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::Open(fields) => self.on_inbound_open(fields),
            SessionEvent::OpenResult(fields) => self.on_open_result(fields),
            SessionEvent::Ready(fields) => {
                debug!(stream = fields.stream_id, "stream is ready");
            }
            SessionEvent::Data {
                stream_id, payload, ..
            } => self.deliver(stream_id, StreamMsg::Data(payload)),
            SessionEvent::Fin(fields) => {
                self.deliver(fields.stream_id, StreamMsg::Fin(fields.final_offset));
            }
            SessionEvent::Reset(fields) => {
                self.deliver(fields.stream_id, StreamMsg::Reset(fields.reason));
            }
            SessionEvent::Progress(fields) => {
                self.deliver(fields.stream_id, StreamMsg::Credit);
            }
            SessionEvent::Resume(fields) => self.on_resume(fields),
            SessionEvent::Datagram { metadata, payload } => {
                // Section 4.1 puts the route in the datagram's own metadata, so a
                // record with an unreadable one belongs to no route and is dropped
                // rather than guessed at (section 7.4 drops an unmapped datagram).
                match wsnet_session::DatagramFields::from_canonical(&metadata) {
                    Ok(fields) => {
                        self.deliver(fields.stream_id, StreamMsg::Datagram(Box::new(fields), payload, Instant::now()));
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
                let _ = self.handle.send_pong();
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
    fn deliver(&mut self, stream_id: u64, message: StreamMsg) {
        let Some(slot) = self.streams.get(&stream_id) else {
            return;
        };
        if slot.tx.send(message).is_err() {
            self.streams.remove(&stream_id);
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
        let stalled = self.handle.stalled_streams(
            std::time::Instant::now(),
            Duration::from_millis(RETRANSMIT_TIMEOUT_MIN_MS),
        );
        for stream_id in stalled {
            let Ok(progress) = self.handle.progress_fields(stream_id) else {
                continue;
            };
            match self
                .handle
                .send_resume(stream_id, progress.received_offset)
            {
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
            debug!(
                hub = %self.handle.config().hub_id,
                stream_id,
                "resetting a stream whose receive gap outlived its recovery window"
            );
            let _ = self
                .handle
                .send_reset(stream_id, ResetReason::ProtocolError);
            self.deliver(stream_id, StreamMsg::Reset(ResetReason::ProtocolError));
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
            if let Some(reply) = slot.reply.take() {
                let answer = match slot.stream.take() {
                    Some(stream) => Ok(stream),
                    None => Err(NodeError::CarrierClosed),
                };
                let _ = reply.send(answer);
            }
            self.streams.insert(fields.stream_id, slot);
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
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::mpsc;
    use wsnet_limits::CARRIER_GRACE_SECS;

    /// A transport that can never produce a carrier, so a re-bind fails visibly.
    struct BarrenTransport;

    impl HubTransport for BarrenTransport {
        fn authenticate(&self, _auth: Vec<u8>) -> crate::BoxFuture<'static, Result<Vec<u8>, NodeError>> {
            Box::pin(async { Err(NodeError::Transport("barren".to_string())) })
        }

        fn bind(
            &self,
            _session: BoundSession,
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

    /// A driver with one live carrier, built directly so a state can be driven into
    /// place rather than waited for.
    fn test_driver(
        operations: Arc<Mutex<OperationTable>>,
    ) -> (Driver, CarrierSource, mpsc::UnboundedSender<Vec<u8>>) {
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
    ) -> (Driver, CarrierSource, mpsc::UnboundedSender<Vec<u8>>) {
        let keys = wsnet_crypto::SessionKeys::derive(
            &wsnet_crypto::Psk::from_bytes([0x5a; 32]),
            br#"{"a":1}"#,
            br#"{"b":2}"#,
        );
        let session = Session::new(
            SessionConfig::new("hub-a", "client-a", [0x11; 16], [0x22; 16], Side::Node),
            keys,
        );
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (uplink, _queue) = wsnet_session::outbound_lanes();
        let (inbound, uplink, gone, source, health) =
            Driver::merge_carriers(vec![CarrierIo::new(CarrierKind::Post, in_rx, uplink)], grace);
        let (commands, command_rx) = mpsc::unbounded_channel();
        // The send side is kept alive by `commands_out`, so the channel does not
        // close under the driver.
        let commands_out = commands.clone();
        let driver = Driver {
            handle: session.handle.clone(),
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
            bound: BoundSession {
                hub_id: "hub-a".to_string(),
                node_id: "client-a".to_string(),
                session_id: [0x11; 16],
                session_epoch: [0x22; 16],
                bind_key: [0x33; 32],
            },
            rebinding: false,
            ping_since: None,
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
        };
        (driver, source, in_tx)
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
        let (post_in_tx, post_in_rx) = mpsc::unbounded_channel();
        let (sse_in_tx, sse_in_rx) = mpsc::unbounded_channel();
        // The queue halves are kept alive on purpose: dropping them would close the
        // senders, which is a state of its own and would muddy the assertion below.
        let (post_uplink, _post_queue) = wsnet_session::outbound_lanes();
        let (sse_uplink, _sse_queue) = wsnet_session::outbound_lanes();
        let carriers = vec![
            CarrierIo::new(CarrierKind::Post, post_in_rx, post_uplink),
            CarrierIo::new(CarrierKind::Sse, sse_in_rx, sse_uplink),
        ];
        let (mut inbound, uplink, mut gone, _source, mut health) =
            Driver::merge_carriers(carriers, Duration::from_secs(CARRIER_GRACE_SECS));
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
        assert_eq!(inbound.recv().await, Some(vec![1]));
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
        assert_eq!(inbound.recv().await, Some(vec![2]));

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

    /// §5.3's recovery: a replacement carrier on the same session clears the grace.
    #[tokio::test]
    async fn a_replacement_carrier_recovers_the_session_inside_the_grace() {
        let (post_in_tx, post_in_rx) = mpsc::unbounded_channel();
        let (post_uplink, _post_queue) = wsnet_session::outbound_lanes();
        let (mut inbound, uplink, mut gone, source, mut health) = Driver::merge_carriers(
            vec![CarrierIo::new(CarrierKind::Post, post_in_rx, post_uplink)],
            Duration::from_secs(CARRIER_GRACE_SECS),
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

        // A replacement binds onto the same session. It gets a *new* generation, and
        // the session is whole again.
        let (replacement_in_tx, replacement_in_rx) = mpsc::unbounded_channel();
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
            "binding a replacement inside the grace recovers the session"
        );
        assert!(
            health.deadline().is_none(),
            "a recovered session has no grace running"
        );

        // And the replacement really carries: this is what makes "recovered" mean
        // something rather than only the state flag having moved.
        replacement_in_tx.send(vec![9]).unwrap();
        assert_eq!(inbound.recv().await, Some(vec![9]));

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
            matches!(
                stream_rx.recv().await,
                Some(StreamMsg::Reset(ResetReason::Timeout))
            ),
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
        let (recovered_in_tx, recovered_in_rx) = mpsc::unbounded_channel();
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
        // so the first tick after the death starts a recovery. Waiting for `Ready` is
        // the observable end of §5.3's "Degraded -> recovered inside the grace".
        drop(alive);
        let deadline = Instant::now() + Duration::from_secs(10);
        while handle.state() != SessionState::Ready {
            assert!(
                Instant::now() < deadline,
                "the session never recovered; state is {:?}, fallback calls {}, primary calls {}",
                handle.state(),
                fallback.calls(),
                primary.calls()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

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
        let (recovered_in_tx, recovered_in_rx) = mpsc::unbounded_channel();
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
            matches!(
                stream_rx.recv().await,
                Some(StreamMsg::Reset(ResetReason::Timeout))
            ),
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
}