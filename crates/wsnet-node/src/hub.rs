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
use wsnet_limits::{
    HANDSHAKE_TIMEOUT_MS, KEEPALIVE_INTERVAL_SECS, OPERATION_OPEN_TIMEOUT_SECS,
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
    ) -> Result<Arc<Self>, NodeError> {
        let SessionParams {
            node_id,
            services,
            inbound_policy,
            capabilities,
            budgets,
            udp_queue_ttl,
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

        let (inbound, uplink, carriers_gone) = Driver::merge_carriers(carriers);
        let driver = Driver {
            handle: handle.clone(),
            events: session.events,
            outbound: session.outbound,
            inbound,
            carriers_gone,
            commands: command_rx,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CarrierGone {
    kind: CarrierKind,
}

impl Driver {
    /// Fans every carrier's inbound channel into one queue and picks the uplink.
    ///
    /// One merged queue is what lets the driver use a single `select`, and it is
    /// also what makes "all carriers are gone" a single, observable `None`. The
    /// uplink is the first carrier that is allowed to carry client-to-server
    /// data; every other outbound half is dropped here, so a downlink-only
    /// carrier can never be drained into an uplink request (section 6.1).
    fn merge_carriers(
        carriers: Vec<CarrierIo>,
    ) -> (
        mpsc::UnboundedReceiver<Vec<u8>>,
        Option<wsnet_session::OutboundSender>,
        mpsc::UnboundedReceiver<CarrierGone>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        // Section 5.3 and 6.2: several carriers carry one session, so one of them
        // ending is not the session ending — but it has to be *visible*, or the only
        // thing the node can observe is the union of all carriers and a lost uplink
        // looks exactly like a quiet peer. The channel reports each one that goes.
        let (gone_tx, gone_rx) = mpsc::unbounded_channel();
        let mut uplink = None;
        for io in carriers {
            let CarrierIo {
                kind,
                mut inbound,
                outbound,
            } = io;
            let forward = tx.clone();
            let gone = gone_tx.clone();
            tokio::spawn(async move {
                while let Some(envelope) = inbound.recv().await {
                    if forward.send(envelope).is_err() {
                        break;
                    }
                }
                // Reached when the carrier's own task dropped its sender, which is
                // how a closed socket, a failed POST loop or an ended SSE stream all
                // present themselves.
                let _ = gone.send(CarrierGone { kind });
            });
            debug!(carrier = kind.name(), "carrier bound");
            if kind.is_uplink_capable() && uplink.is_none() {
                uplink = Some(outbound);
            }
        }
        drop(tx);
        drop(gone_tx);
        (rx, uplink, gone_rx)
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
                    warn!(
                        hub = %self.handle.config().hub_id,
                        carrier = gone.kind.name(),
                        uplink_capable = gone.kind.is_uplink_capable(),
                        "a carrier ended; the session continues on the others"
                    );
                    self.handle.set_state(SessionState::Degraded);
                }
                Wake::CarrierGone(None) => {
                    // Every forwarding task is gone, so the session has no carrier
                    // left. `Wake::Inbound(None)` reports the same thing for the data
                    // path; this arm exists so the state is not left at `Degraded`
                    // for a session that is over.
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
                    self.flush_uplink();
                }
                Wake::StallCheck => {
                    // §7.5's coalesced `Progress`: a reader that consumed a little and
                    // then stopped would otherwise leave that credit unsent, and a
                    // stream waiting on a re-send has a reader that is not consuming
                    // at all.
                    self.handle.flush_progress();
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
                })) => self.begin_open(destination, proto, via, request_id, reply),
                Wake::Command(Some(Command::Deliver(envelopes))) => {
                    for envelope in envelopes {
                        self.feed_envelope(&envelope);
                    }
                }
                Wake::Inbound(None) => {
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

    /// Folds one sealed envelope into the session engine.
    ///
    /// This is the single point where carrier deliveries and out-of-band
    /// deliveries (a health probe that came back carrying queued downlink)
    /// enter the session, so both are replay-checked and authenticated the same
    /// way.
    fn feed_envelope(&self, envelope: &[u8]) {
        if !self.handle.feed_lossy(envelope) {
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
    use tokio::sync::mpsc;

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
        let (mut inbound, uplink, mut gone) = Driver::merge_carriers(carriers);
        assert!(
            uplink.is_some(),
            "the POST carrier is the uplink-capable one"
        );
        assert!(
            !uplink.as_ref().expect("just checked").is_closed(),
            "the uplink starts open"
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

        // The session continues: the POST carrier still delivers.
        post_in_tx.send(vec![2]).unwrap();
        assert_eq!(inbound.recv().await, Some(vec![2]));

        // And when the last carrier goes, the data path closes — which is the
        // existing signal that the session is over.
        drop(post_in_tx);
        assert_eq!(inbound.recv().await, None);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), gone.recv())
                .await
                .expect("the last death must be reported")
                .map(|event| event.kind),
            Some(CarrierKind::Post)
        );
    }
}