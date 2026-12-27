//! The node: configuration, hub registry, local entry points, and shutdown.
//!
//! DESIGN.md section 5.5 makes a node a client of *several* Hubs at once, so the
//! runtime keeps one [`HubSession`] per `[[servers]]` entry in failover order and
//! answers every flow request with a Hub chosen by [`crate::select`]. Two rules
//! from the same section are structural here:
//!
//! * failover recovers **new connections only**: an existing [`crate::SessionStream`]
//!   belongs to the session that created it and is never migrated, so a lost Hub
//!   fails those streams explicitly;
//! * an unconfirmed `Open` is never redone on another Hub, which is why
//!   [`NodeRuntime::open_flow`] selects a Hub once and lets the failure surface.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use wsnet_config::{ClientConfig, ConfigError, ForwardConfig};
use wsnet_crypto::Psk;
use wsnet_forward::{ForwardError, ForwardManager, ForwardSpec, ForwardState};
use wsnet_limits::{
    KEEPALIVE_INTERVAL_SECS, PSK_LEN, RECONNECT_BACKOFF_MAX_SECS, RECONNECT_BACKOFF_MIN_SECS,
};
use wsnet_operation::OperationError;
use wsnet_protocol::CanonError;
use wsnet_routing::{Destination, Proto};
use wsnet_session::{
    fresh_attempt_id, fresh_session_id, HandshakeError, LiabilityPhase, MessageError, OpenStatus,
    ServiceRegistration, SessionError, SessionState, IDLE_PING_MAX_SECS, IDLE_PING_MIN_SECS,
    SUPPORTED_CAPABILITIES,
};
use wsnet_socks::{
    IpPrefix, Socks5Server, SocksConfig, SocksError, SocksStats, StatsHandle, UserPass,
};

use crate::endpoint::{HubEndpoint, HubTransport, TransportFactory};
use crate::forward::{spec_of, ForwardBridge, ForwardUdpOpener};
use crate::hub::HubSession;
use crate::select::{select_hub, Advertisement, Candidate, HubChoice};
use crate::socks::SocksBridge;
use crate::stream::SessionStream;
use crate::udp::{UdpRouteStats, UdpRouteStatsSnapshot};
use crate::{lock, BoxFuture};

/// R2: one independent 45–75 s supervisor wake-up sample for the Idle phase.
///
/// This is the **fourth** metronome the first R2 pass missed: the supervisor's
/// `health_check()` at a fixed `KEEPALIVE_INTERVAL_SECS` produced an exact
/// 20 s authenticated POST train through the entire quiet window, which the
/// `r3` verdict sees as `med_idle = 20 s` (V1-5 PASS but V1-5b FAIL at 0.337×).
/// The bounds are the real Chromium baseline (`max_idle 59–60 s`), **not** a
/// verdict threshold. Samples are drawn independently of the driver's Idle
/// Ping and of the reconnect backoff, so the three sequences cannot share a
/// phase. In Idle the wake-up does not send a probe at all — the driver's
/// jittered legacy Ping owns keepalive — so it cannot reintroduce a period.
fn jittered_supervisor_probe() -> Duration {
    use rand::Rng as _;
    let secs = rand::thread_rng().gen_range(IDLE_PING_MIN_SECS..=IDLE_PING_MAX_SECS);
    Duration::from_secs(secs)
}

/// Resolve the validated configuration for both CLI checks and startup.
pub fn padding_policy(
    transport: &wsnet_config::TransportSection,
) -> Result<wsnet_session::PaddingPolicy, ConfigError> {
    use wsnet_config::PaddingShapeName;
    use wsnet_session::{PaddingPolicy, PaddingShape};
    let cap = transport.padding_max_bytes.min(u16::MAX as u64) as u16;
    match transport.padding_shape {
        PaddingShapeName::Uniform => Ok(PaddingPolicy::bounded(cap)),
        PaddingShapeName::Web => Ok(PaddingPolicy::bounded_with(cap, PaddingShape::WebRecords)),
        PaddingShapeName::Grouped => {
            PaddingPolicy::grouped(cap).map_err(|message| ConfigError::InvalidValue {
                field: "transport.padding_shape".into(),
                message: message.into(),
            })
        }
    }
}

/// Everything that can stop the node from running.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// The configuration document is unusable.
    #[error("configuration: {0}")]
    Config(#[from] ConfigError),
    /// The `Auth`/`AuthOk` exchange failed.
    #[error("hub handshake: {0}")]
    Handshake(#[from] HandshakeError),
    /// A message carried unreadable metadata.
    #[error("message metadata: {0}")]
    Message(#[from] MessageError),
    /// Metadata was not canonical.
    #[error("canonical metadata: {0}")]
    Canonical(#[from] CanonError),
    /// The session engine refused an operation.
    #[error("session: {0}")]
    Session(#[from] SessionError),
    /// The operation table refused an operation.
    #[error("operation table: {0}")]
    Operation(#[from] OperationError),
    /// A socket operation failed.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// The inbound SOCKS5 listener refused to start.
    #[error("socks5 listener: {0}")]
    Socks(#[from] SocksError),
    /// A Local Forward listener refused to start.
    #[error("local forward: {0}")]
    Forward(#[from] ForwardError),
    /// One Hub reported or suffered a transport-level failure.
    #[error("hub `{hub_id}`: {detail}")]
    Hub {
        /// Hub identity.
        hub_id: String,
        /// A local, log-safe explanation.
        detail: String,
    },
    /// A transport-level failure that is not attributable to one Hub.
    #[error("transport: {0}")]
    Transport(String),
    /// The transport bound no usable carrier.
    #[error("carrier: {0}")]
    Carrier(String),
    /// A Hub's pre-shared key could not be loaded.
    #[error("hub `{hub_id}` secret: {detail}")]
    Secret {
        /// Hub identity.
        hub_id: String,
        /// Why the secret could not be used.
        detail: String,
    },
    /// No `[[servers]]` entry names this Hub.
    #[error("hub `{hub_id}` is not configured")]
    UnknownHub {
        /// The requested Hub.
        hub_id: String,
    },
    /// No Hub can serve the flow right now (DESIGN.md section 5.5).
    #[error("no healthy hub is ready for this destination")]
    NoHub,
    /// The publisher or service is not online on any candidate Hub.
    #[error("the target is offline: {0}")]
    Offline(String),
    /// The ACL refused the flow.
    #[error("the target is denied: {0}")]
    Denied(String),
    /// Business traffic was attempted before `HelloOk` (DESIGN.md section 5.3).
    #[error("the hub session is not ready for business traffic")]
    NotReady,
    /// The session ended before the operation finished.
    #[error("the hub session is closed")]
    CarrierClosed,
    /// No `HelloOk` arrived inside the deadline.
    #[error("no HelloOk arrived inside the deadline")]
    HelloTimeout,
    /// No `OpenResult` arrived inside the deadline.
    #[error("no OpenResult arrived inside the deadline")]
    OpenTimeout,
    /// Neither a result nor an answer to the follow-up query arrived.
    ///
    /// DESIGN.md §5.2: when the client cannot tell whether an operation ran —
    /// a disconnected or restarted session, or a lost answer to `QueryResult` —
    /// it reports "结果未知" instead of guessing, and never re-executes an
    /// application write on its own.
    #[error("the open result is unknown: neither an OpenResult nor a query answer arrived")]
    OpenUnknown,
    /// The Hub refused the `Open`.
    #[error("the open was refused ({})", .status.as_str())]
    OpenFailed {
        /// The Hub's verdict.
        status: OpenStatus,
        /// A local-only detail, never forwarded to an application.
        detail: String,
    },
    /// A retried `request_id` was answered from the operation cache.
    #[error("the open was answered from the operation cache: {detail}")]
    CachedFailure {
        /// The cached failure detail.
        detail: String,
    },
    /// The same `request_id` already opened a stream.
    #[error("request_id {request_id} already opened a stream and cannot be shared")]
    DuplicateOpen {
        /// The repeated operation id, in hex.
        request_id: String,
    },
    /// An `Open` with this id is still in flight.
    #[error("an Open with this request_id is still in flight")]
    OpenPending,
    /// A non-loopback SOCKS5 listener was configured without the protections
    /// DESIGN.md section 9.3 requires.
    #[error(
        "refusing the non-loopback socks5 listener {0}: section 9.3 requires credentials and a \
         source allowlist"
    )]
    UnsafeSocksListen(SocketAddr),
}

/// Opens remote flows for the local entry points.
///
/// The SOCKS5 and Local Forward layers only ever need this, which keeps every
/// local-entry test independent of the Hub-side plumbing.
pub trait FlowOpener: Send + Sync + 'static {
    /// Opens one remote flow, choosing a Hub per `choice` (DESIGN.md section 5.5).
    fn open_flow(
        &self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        choice: HubChoice,
    ) -> BoxFuture<'static, Result<SessionStream, NodeError>>;

    /// Resolves `choice` to the concrete Hub section 5.5 selects for
    /// `destination`, without opening anything.
    ///
    /// Section 5.5 fixes the Hub *before* the first `Open` is attempted, and a
    /// stateful association has to keep every later route on the Hub its first
    /// legal datagram selected: an association that re-ran selection per route
    /// would migrate a live UDP scope to a backup Hub the moment the primary
    /// stopped answering. Resolving the choice separately from opening is what
    /// lets a caller pin that Hub (SOCKS5 UDP ASSOCIATE) while the default
    /// implementation returns `choice` unchanged, so a stub opener and a caller
    /// with nothing to pin behave exactly as before.
    fn resolve_hub(
        &self,
        destination: &Destination,
        choice: HubChoice,
    ) -> Result<HubChoice, NodeError> {
        let _ = destination;
        Ok(choice)
    }
}

/// Where one Hub's pre-shared key comes from.
#[derive(Clone)]
enum SecretSource {
    /// Injected directly, which is what tests and secret managers use.
    Injected(Psk),
    /// Read from the configured `secret_file`.
    File(PathBuf),
}

/// One `[[servers]]` entry together with its credential source.
#[derive(Clone)]
struct HubPlan {
    endpoint: HubEndpoint,
    secret: SecretSource,
}

/// Construction options that a validated [`ClientConfig`] does not carry.
pub struct NodeOptions {
    /// RFC 1929 credentials for the inbound SOCKS5 listener.
    ///
    /// DESIGN.md section 9.3 makes these mandatory together with a source
    /// allowlist before a non-loopback listener may start. The configuration
    /// schema has no field for them, so they are supplied here.
    pub socks_userpass: Option<UserPass>,
    /// Per-Hub key material, keyed by `hub_id`, overriding `secret_file`.
    pub psk_overrides: HashMap<String, Psk>,
    /// How the node reaches each Hub. Defaults to the HTTP carrier set.
    pub transport: Arc<dyn TransportFactory>,
    /// Whether the carrier set must still be derived from the document (R15).
    ///
    /// `true` on a default-built options value means "derive the carrier set from
    /// the document", which is what makes `[transport] extra_ca_files`,
    /// `profiles`, `user_agent` and `padding_max_bytes` live configuration rather
    /// than inert fields. Only [`Self::with_transport`] — the explicit test/embedding
    /// seam — sets this to `false`, and then its factory is used exactly as before.
    /// [`Self::with_carrier`] records a *family* and deliberately leaves this `true`,
    /// because the CLI passes the document's own carrier and must not thereby opt out
    /// of every other `[transport]` key.
    pub transport_from_config: bool,
    /// The carrier family a caller explicitly selected (R15).
    ///
    /// `None` means "use `[client] carrier` from the document". Both values reach
    /// the same construction path, so the CLI and a library caller cannot drift in
    /// which keys they honour.
    pub carrier_override: Option<wsnet_config::ClientCarrier>,
    /// Section 6.3's fallback carrier set: what a degraded session binds when the
    /// primary carrier dies inside the grace.
    ///
    /// `None` means the session recovers on the primary set — which is what a
    /// `data_fallback = false` deployment asks for, and what a caller that builds a
    /// node without a document gets.
    pub fallback: Option<Arc<dyn TransportFactory>>,
    /// How long to wait for the `HelloOk` business barrier.
    pub hello_timeout: Duration,
    /// Session-wide cap on sealed bytes queued for a carrier (DESIGN.md
    /// section 7.5). `0` means "take the deployment's `[transport]` value".
    pub session_window_bytes: u64,
    /// Control's reserved share of `session_window_bytes`, in bytes.
    /// `0` means "take the deployment's `[transport]` value".
    pub control_queue_bytes: usize,
    /// R15's bounded measurement handles; default: none, so nothing is counted.
    pub r15_metering: crate::transport_policy::R15Metering,
}

impl Default for NodeOptions {
    fn default() -> Self {
        NodeOptions {
            socks_userpass: None,
            psk_overrides: HashMap::new(),
            // The shipped carrier pair, chosen through the same mapping the
            // configuration uses so `Auto` cannot drift between the two call
            // sites (DESIGN.md section 6.1). R15: this is only the placeholder a
            // document-less caller gets; `Node::build` replaces it with the
            // configuration's own carrier set while `transport_from_config` is
            // true.
            transport: crate::ws::factory_for(wsnet_config::ClientCarrier::Auto),
            transport_from_config: true,
            carrier_override: None,
            // No fallback unless the deployment asks for one, so a node built
            // without a document behaves exactly as it did before section 6.3's
            // fallback became a real carrier set.
            fallback: None,
            hello_timeout: Duration::from_secs(10),
            // Not `SESSION_WINDOW_BYTES`: the deployment's own `[transport]`
            // values are the default, and only the builder may override them.
            session_window_bytes: 0,
            control_queue_bytes: 0,
            r15_metering: crate::transport_policy::R15Metering::default(),
        }
    }
}

impl NodeOptions {
    /// Replaces the transport factory.
    pub fn with_transport(mut self, transport: Arc<dyn TransportFactory>) -> Self {
        self.transport = transport;
        // An explicit factory is the caller's decision: the document no longer
        // decides the carrier set (R15).
        self.transport_from_config = false;
        self
    }

    /// Sets the section 6.3 fallback carrier set.
    ///
    /// Kept next to [`Self::with_carrier`] because the two are one decision: the
    /// primary family is the deployment's choice, and the fallback is what makes a
    /// session on that family recoverable without a fresh authentication.
    pub fn with_fallback(mut self, fallback: Arc<dyn TransportFactory>) -> Self {
        self.fallback = Some(fallback);
        self
    }

    /// Overrides section 7.5's outbound byte budgets.
    ///
    /// Without this, the budgets come from the deployment's `[transport]` table, so
    /// those two keys are live configuration rather than inert fields. An explicit
    /// override is only for callers that build a node without a document.
    pub fn with_session_budgets(
        mut self,
        session_window_bytes: u64,
        control_queue_bytes: usize,
    ) -> Self {
        self.session_window_bytes = session_window_bytes;
        self.control_queue_bytes = control_queue_bytes;
        self
    }

    /// The budgets to use, given the deployment's `[transport]` table.
    fn session_budgets(
        &self,
        transport: &wsnet_config::TransportSection,
    ) -> crate::hub::SessionBudgets {
        let configured = crate::hub::SessionBudgets::from_transport(transport);
        crate::hub::SessionBudgets {
            flow_window: configured.flow_window,
            session_window_bytes: if self.session_window_bytes == 0 {
                configured.session_window_bytes
            } else {
                self.session_window_bytes
            },
            control_queue_bytes: if self.control_queue_bytes == 0 {
                configured.control_queue_bytes
            } else {
                self.control_queue_bytes
            },
        }
    }

    /// Selects the carrier family the configuration asked for.
    ///
    /// DESIGN.md section 6.1 lets a deployment move both directions onto the
    /// `GET /w` WebSocket, so the choice belongs to configuration rather than to
    /// a caller that would have to know a transport type.
    ///
    /// R15: this records the *family* only. The factory is still built from the
    /// document — with the configured extra CAs, profile list, `User-Agent` and
    /// padding — because otherwise the CLI's own `with_carrier(config.client.carrier)`
    /// call would opt the whole deployment out of those keys. Only
    /// [`Self::with_transport`] replaces the factory outright.
    pub fn with_carrier(mut self, carrier: wsnet_config::ClientCarrier) -> Self {
        self.carrier_override = Some(carrier);
        self.transport = crate::ws::factory_for(carrier);
        self
    }

    /// Sets the RFC 1929 credentials for the SOCKS5 listener.
    pub fn with_socks_credentials(mut self, userpass: UserPass) -> Self {
        self.socks_userpass = Some(userpass);
        self
    }

    /// Injects key material for one Hub.
    pub fn with_psk(mut self, hub_id: impl Into<String>, psk: Psk) -> Self {
        self.psk_overrides.insert(hub_id.into(), psk);
        self
    }

    /// Sets the `HelloOk` deadline.
    pub fn with_hello_timeout(mut self, timeout: Duration) -> Self {
        self.hello_timeout = timeout;
        self
    }

    /// Installs R15's bounded measurement handles (R15).
    ///
    /// Leave it at its default — no handles — and nothing is counted: the pad
    /// producer and the background producer exist either way, they just do not
    /// publish numbers. This grants nothing and changes no decision.
    pub fn with_r15_metering(mut self, metering: crate::transport_policy::R15Metering) -> Self {
        self.r15_metering = metering;
        self
    }
}

use crate::inbound::InboundPolicy;

/// Builds the carrier set the document asks for (R15).
///
/// Both branches get the *same* additional roots, so one `transport.extra_ca_files`
/// list reaches the HTTPS carrier and the WebSocket carrier alike — which is the
/// asymmetry R14 left open. `[transport] profiles` reaches the HTTP carrier, where
/// the selected profile decides the request path and the body codec together.
fn configured_transport(
    carrier: wsnet_config::ClientCarrier,
    transport: &wsnet_config::TransportSection,
    trust: &crate::tls::TrustConfig,
    user_agent: Option<reqwest::header::HeaderValue>,
    gates: &crate::gate::GateKeys,
) -> Result<Arc<dyn TransportFactory>, NodeError> {
    let mut roots = Vec::with_capacity(trust.extra_ca_pem().len());
    for pem in trust.extra_ca_pem() {
        roots.push(pem.clone());
    }
    match carrier {
        wsnet_config::ClientCarrier::Ws => {
            let mut factory = crate::ws::WsTransportFactory::new();
            factory.hub_trust = trust.scoped.clone();
            for pem in &roots {
                factory = factory.with_root_certificate(pem)?;
            }
            if let Some(agent) = user_agent {
                factory = factory.with_user_agent(agent);
            }
            factory = factory.with_gates(gates.clone());
            Ok(Arc::new(factory))
        }
        wsnet_config::ClientCarrier::Auto | wsnet_config::ClientCarrier::Post => {
            let profiles = crate::transport_policy::ProfilePlan::from_names(&transport.profiles)?;
            let mut factory = crate::http::HttpTransportFactory::new()
                .with_profiles(profiles)
                .with_page_load_prefix(transport.page_load_prefix)
                .with_hub_trust(trust.scoped.clone());
            for pem in &roots {
                factory = factory.with_root_certificate(pem)?;
            }
            if let Some(agent) = user_agent {
                factory = factory.with_user_agent(agent);
            }
            factory = factory.with_gates(gates.clone());
            Ok(Arc::new(factory))
        }
    }
}

/// Section 6.3's fallback carrier set for one Hub session.
///
/// A free function rather than three lines inside [`Node::build`] because the decision
/// has a rule in it that is easy to get wrong and impossible to see from the call
/// site: the fallback is a *different* carrier set from the primary, so it exists
/// exactly when the primary is the WebSocket. A `data_fallback = true` deployment on
/// the POST pair has nothing distinct to fall back to, and inventing one (say, the
/// WebSocket) would move a deployment onto a carrier family its configuration did not
/// choose.
///
/// R15: the fallback belongs to the *same deployment*, so it is built by the same
/// [`configured_transport`] call as the primary — same configured extra CAs, same
/// `[transport] profiles`, same stable `User-Agent`. Building it from a bare
/// `factory_for(Post)` (a default factory) is what let a private-CA `carrier = "ws"`
/// deployment authenticate on WSS and then fall back onto a POST carrier that trusted
/// only the compiled public roots.
fn fallback_factory(
    explicit: &Option<Arc<dyn TransportFactory>>,
    transport: &wsnet_config::TransportSection,
    carrier: wsnet_config::ClientCarrier,
    trust: &crate::tls::TrustConfig,
    user_agent: Option<reqwest::header::HeaderValue>,
    gates: &crate::gate::GateKeys,
) -> Result<Option<Arc<dyn TransportFactory>>, NodeError> {
    match explicit {
        // A caller that named a set gets that set: it is the only thing that can know
        // what "the fallback" means outside a document.
        Some(factory) => Ok(Some(Arc::clone(factory))),
        None if transport.data_fallback && carrier == wsnet_config::ClientCarrier::Ws => {
            Ok(Some(configured_transport(
                wsnet_config::ClientCarrier::Post,
                transport,
                trust,
                user_agent,
                gates,
            )?))
        }
        None => Ok(None),
    }
}

/// The shared state behind a [`Node`].
pub struct NodeRuntime {
    node_id: String,
    services: Vec<ServiceRegistration>,
    /// What an inbound `Open` may reach beyond those services (section 9.3).
    inbound: InboundPolicy,
    capabilities: Vec<String>,
    plans: Vec<HubPlan>,
    transport: Arc<dyn TransportFactory>,
    /// Section 6.3's fallback carrier set for a degraded session, if any.
    fallback: Option<Arc<dyn TransportFactory>>,
    hello_timeout: Duration,
    /// Section 7.5's outbound byte budgets for every Hub session this node opens.
    session_budgets: crate::hub::SessionBudgets,
    /// §7.4's queue TTL for datagrams this node's exit sends (`[client] udp_queue_ttl_ms`).
    udp_queue_ttl_ms: u64,
    /// §5.3's carrier grace (`[transport] resume_grace_secs`): how long a session may
    /// have no uplink before it is closed and its pending operations are declared
    /// unknown.
    resume_grace: Duration,
    /// R15: the process-wide extra-byte budget shared by padding and background
    /// requests (DESIGN.md section 6.8). One instance serves every Hub session of
    /// this node, which is what makes the bound global rather than per session.
    extra_budget: Arc<wsnet_session::ExtraBudget>,
    /// R15: the padding policy every node-side session is built with.
    ///
    /// Default `disabled`, and the Hub side never receives it: the first cut
    /// enables padding on the client's C2S seal path only, and the report must not
    /// claim both directions.
    padding: wsnet_session::PaddingPolicy,
    /// R15's bounded measurement handles (empty by default).
    r15_metering: crate::transport_policy::R15Metering,
    /// R15's background producer settings; `None` when `[decoy] enabled = false`.
    background: Option<Arc<crate::background::BackgroundSettings>>,
    hubs: Mutex<BTreeMap<String, Arc<HubSession>>>,
    /// Hubs that already have a supervisor, so one is never started twice.
    supervised: Mutex<BTreeSet<String>>,
    forwards: Mutex<Option<Arc<ForwardManager>>>,
    socks_addr: Mutex<Option<SocketAddr>>,
    /// A cloneable handle on the inbound SOCKS5 server's counters, so the UDP
    /// drop/association/FRAG/TTL numbers the server already keeps stay readable
    /// after the server task has taken ownership of itself (R09 D5). Read-only:
    /// it exposes no queue, permit, or callback.
    socks_stats: Mutex<Option<StatsHandle>>,
    shutdown: watch::Sender<bool>,
}

impl NodeRuntime {
    /// The node identity this client authenticates as.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Every configured Hub, in failover order.
    pub fn hub_ids(&self) -> Vec<String> {
        self.plans
            .iter()
            .map(|plan| plan.endpoint.hub_id.clone())
            .collect()
    }

    /// The live session for `hub_id`, if it is connected.
    pub fn hub(&self, hub_id: &str) -> Option<Arc<HubSession>> {
        lock(&self.hubs).get(hub_id).cloned()
    }

    /// The local SOCKS5 address actually bound, once the node started.
    pub fn socks_addr(&self) -> Option<SocketAddr> {
        *lock(&self.socks_addr)
    }

    /// The Local Forward manager, once the node started.
    pub fn forwards(&self) -> Option<Arc<ForwardManager>> {
        lock(&self.forwards).clone()
    }

    /// A read-only snapshot of the inbound SOCKS5 counters, once the listener is
    /// running.
    ///
    /// `None` before [`crate::Node::start`] bound the listener: an unknown count
    /// is not zero, and answering zero would make "not started yet" look like
    /// "nothing happened".
    pub fn socks_stats(&self) -> Option<SocksStats> {
        lock(&self.socks_stats).as_ref().map(StatsHandle::snapshot)
    }

    /// A receiver that resolves to `true` when the node is asked to stop.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Asks every task to stop.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Authenticates to one Hub and waits for its `HelloOk` barrier.
    ///
    /// # Errors
    ///
    /// The handshake error of that Hub, including a bad `AuthOk` MAC, and
    /// [`NodeError::HelloTimeout`] when the barrier never lifts.
    pub async fn connect_hub(self: &Arc<Self>, hub_id: &str) -> Result<Arc<HubSession>, NodeError> {
        let session = self.establish(hub_id).await?;
        self.supervise(hub_id, Some(Arc::clone(&session)));
        Ok(session)
    }

    /// Establishes one Hub session without starting a supervisor.
    ///
    /// Split out so the supervisor can reconnect without spawning a second
    /// supervisor for the same Hub.
    async fn establish(&self, hub_id: &str) -> Result<Arc<HubSession>, NodeError> {
        let plan = self
            .plans
            .iter()
            .find(|plan| plan.endpoint.hub_id == hub_id)
            .ok_or_else(|| NodeError::UnknownHub {
                hub_id: hub_id.to_string(),
            })?
            .clone();
        let psk = self.load_psk(&plan)?;
        // TRAFFIC.md §5: the shell comes first, once per establishment, before
        // any candidate exists — a preamble owned by a candidate would run twice
        // under the Auth hedge (two parallel page loads, F4 in the 2026-11-03
        // capture). Best-effort; failures never block authentication.
        self.transport.prime_session(&plan.endpoint).await;
        let transport: Arc<dyn HubTransport> = self.transport.open(&plan.endpoint).await?;
        // §6.3: each candidate owns independent transports. The normal fallback
        // belongs only to candidate one; a hedge starts with a clean primary.
        let fallback: Option<Arc<dyn HubTransport>> = match &self.fallback {
            Some(factory) => match factory.open(&plan.endpoint).await {
                Ok(fallback) => Some(fallback),
                Err(error) => {
                    tracing::debug!(hub = %plan.endpoint.hub_id, %error,
                        "cannot open fallback transport; candidate one uses its primary only");
                    None
                }
            },
            None => None,
        };
        let params = crate::hub::SessionParams {
            node_id: self.node_id.clone(),
            services: self.services.clone(),
            inbound_policy: self.inbound.clone(),
            capabilities: self.capabilities.clone(),
            budgets: self.session_budgets,
            udp_queue_ttl: Duration::from_millis(self.udp_queue_ttl_ms),
            resume_grace: self.resume_grace,
            padding: self.padding,
            extra_budget: Arc::clone(&self.extra_budget),
            padding_observation: self.r15_metering.padding.clone(),
        };
        let group_id = fresh_session_id();
        let first_attempt = fresh_attempt_id();
        let second_attempt = fresh_attempt_id();
        let started = Instant::now();
        let mut first = Box::pin(HubSession::connect_candidate(
            plan.endpoint.clone(),
            psk.clone(),
            params.clone(),
            transport,
            fallback,
            group_id,
            first_attempt,
        ));

        let first_early = tokio::select! {
            result = &mut first => Some(result),
            _ = tokio::time::sleep(Duration::from_millis(250)) => None,
        };
        let session = match first_early {
            Some(Ok(session)) => {
                tracing::info!(hub = %plan.endpoint.hub_id, candidate_count = 1,
                    hedge_after_ms = 250, elapsed_ms = started.elapsed().as_millis() as u64,
                    "Auth candidate bound before hedge");
                session
            }
            early => {
                if matches!(&early, Some(Err(_))) {
                    tracing::debug!(hub = %plan.endpoint.hub_id, "first Auth candidate failed; launching independent retry");
                }
                let second_endpoint = plan.endpoint.clone();
                let second_psk = psk.clone();
                let second_params = params.clone();
                let second_factory = Arc::clone(&self.transport);
                let second = async move {
                    let transport = second_factory.open(&second_endpoint).await?;
                    HubSession::connect_candidate(
                        second_endpoint,
                        second_psk,
                        second_params,
                        transport,
                        None,
                        group_id,
                        second_attempt,
                    )
                    .await
                };
                let mut second = Box::pin(second);
                let first_error = match early {
                    Some(Err(error)) => Some(error),
                    _ => None,
                };
                let winner = tokio::select! {
                    result = &mut first, if first_error.is_none() => match result {
                        Ok(session) => (session, second_attempt),
                        Err(error) => {
                            let second_result = second.await;
                            match second_result {
                                Ok(session) => (session, first_attempt),
                                Err(_) => return Err(error),
                            }
                        }
                    },
                    result = &mut second => match result {
                        Ok(session) => (session, first_attempt),
                        Err(second_error) => {
                            if let Some(first_error) = first_error {
                                tracing::debug!(hub = %plan.endpoint.hub_id,
                                    first = %first_error, second = %second_error,
                                    "both Auth candidates failed");
                                return Err(second_error);
                            }
                            match first.await {
                                Ok(session) => (session, second_attempt),
                                Err(first_error) => {
                                    tracing::debug!(hub = %plan.endpoint.hub_id,
                                        first = %first_error, second = %second_error,
                                        "both Auth candidates failed");
                                    return Err(second_error);
                                }
                            }
                        }
                    }
                };
                let (winner, loser_attempt) = winner;
                let _ = winner.cancel_candidate(loser_attempt);
                tracing::info!(hub = %plan.endpoint.hub_id, candidate_count = 2,
                    hedge_after_ms = 250, elapsed_ms = started.elapsed().as_millis() as u64,
                    winner_attempt = %hex::encode(winner.attempt_id()),
                    loser_cancelled = true, "Auth candidate arbitration settled");
                winner
            }
        };
        session.wait_ready(self.hello_timeout).await?;
        lock(&self.hubs).insert(hub_id.to_string(), Arc::clone(&session));
        // R15: start this session's background producer, if the deployment enabled
        // it and the engine's session id is known. The task holds a `Weak` handle
        // and the node's shutdown receiver, so it ends with either the session or
        // the node and never keeps a finished session alive.
        if let Some(settings) = self.background.as_ref() {
            crate::background::spawn(
                Arc::clone(settings),
                Arc::downgrade(&session),
                session.engine_session_id(),
                self.subscribe(),
            );
        }
        Ok(session)
    }

    /// Keeps one Hub connected, reconnecting it after a failure (section 5.5).
    ///
    /// At most one supervisor exists per Hub id: a Hub that is already supervised
    /// is left alone, so an explicit `connect_hub` cannot start a second loop that
    /// fights the first.
    fn supervise(self: &Arc<Self>, hub_id: &str, session: Option<Arc<HubSession>>) {
        if !lock(&self.supervised).insert(hub_id.to_string()) {
            return;
        }
        let runtime = Arc::clone(self);
        let hub_id = hub_id.to_string();
        let mut shutdown = self.subscribe();
        tokio::spawn(async move {
            let mut current = session;
            let mut backoff = RECONNECT_BACKOFF_MIN_SECS;
            loop {
                // Supervise the live session until it ends or we are stopped.
                if let Some(session) = current.take() {
                    let directory_changed = session.directory_changed();
                    loop {
                        // A Local Forward that reported OFFLINE fast-fails every
                        // new connection from then on, and nothing used to clear
                        // that verdict: a service that came back stayed
                        // unreachable until the node was restarted.
                        //
                        // The wait is on the directory rather than only on a
                        // timer, because a `PeerList` is the event that decides
                        // the question: reacting to it makes a re-registered
                        // service reachable immediately, which is what USAGE.md
                        // §7's "服务重新注册后仅恢复新连接" is about.
                        runtime.reconcile_forwards(&hub_id);
                        // R2: the fixed 20 s probe is an **Active-phase** clock.
                        // Leaving it on during Idle sliced a 45–75 s silence into
                        // exact 20 s POST pieces (first r3 idle capture: med_idle
                        // 20.004 s → V1-5b FAIL at 0.337x). Idle wake-ups are
                        // independently jittered and send no probe at all: the
                        // driver's jittered legacy Ping owns Idle keepalive. The
                        // price is written in DESIGN §5.3 — a dead carrier may
                        // only be discovered when business activity returns the
                        // session to Active; Active keeps its 2 s / 12 s bounds.
                        let idle = session.liability_phase() == LiabilityPhase::Idle;
                        let probe_wait = if idle {
                            jittered_supervisor_probe()
                        } else {
                            Duration::from_secs(KEEPALIVE_INTERVAL_SECS)
                        };
                        tokio::select! {
                            _ = session.wait_closed() => break,
                            _ = directory_changed.notified() => {
                                runtime.reconcile_forwards(&hub_id);
                                continue;
                            }
                            _ = tokio::time::sleep(probe_wait) => {}
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return;
                                }
                                continue;
                            }
                        }
                        if session.state() == SessionState::Closed {
                            break;
                        }
                        // The phase can change during the wait. In particular,
                        // the initial Active timer can wake after natural Idle.
                        if session.liability_phase() == LiabilityPhase::Idle {
                            continue;
                        }
                        if let Err(error) = session.health_check().await {
                            debug!(hub = %hub_id, %error, "hub health check failed");
                        }
                        // Section 5.5 switches after three consecutive failed
                        // checks, which is what the tracker counts. Waiting for
                        // `Closed` alone would leave a Hub that accepts nothing
                        // sitting in selection indefinitely.
                        if !session.health().is_healthy() {
                            warn!(hub = %hub_id, "hub is unhealthy; closing the retired session before reconnecting");
                            // The supervisor's health verdict is separate from the
                            // carrier driver's recovery state. Close explicitly so
                            // outstanding streams fail even if a carrier task remains
                            // alive or an external Arc keeps this session reachable.
                            session.close("supervisor retired unhealthy Hub session");
                            break;
                        }
                    }
                }

                if *shutdown.borrow() {
                    return;
                }
                // Section 5.5: a Hub with no live session is withdrawn from
                // selection, so new flows are not pointed at a dead Hub.
                lock(&runtime.hubs).remove(&hub_id);

                let pause = backoff.saturating_add(Self::reconnect_jitter(backoff));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(pause)) => {}
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                        return;
                    }
                }

                match runtime.establish(&hub_id).await {
                    Ok(session) => {
                        info!(hub = %hub_id, "hub session re-established");
                        current = Some(session);
                        backoff = RECONNECT_BACKOFF_MIN_SECS;
                    }
                    Err(error) if Self::reconnect_is_terminal(&error) => {
                        // Section 5.3: a configuration or credential error stops
                        // the busy retry and leaves a local diagnostic instead.
                        warn!(
                            hub = %hub_id,
                            %error,
                            "not retrying: the configuration or credentials are wrong"
                        );
                        return;
                    }
                    Err(error) => {
                        warn!(hub = %hub_id, %error, "hub reconnect failed");
                        backoff = backoff.saturating_mul(2).min(RECONNECT_BACKOFF_MAX_SECS);
                    }
                }
            }
        });
    }

    /// Reads or resolves one Hub's pre-shared key.
    fn load_psk(&self, plan: &HubPlan) -> Result<Psk, NodeError> {
        match &plan.secret {
            SecretSource::Injected(psk) => Ok(psk.clone()),
            SecretSource::File(path) => read_psk(path).map_err(|detail| NodeError::Secret {
                hub_id: plan.endpoint.hub_id.clone(),
                detail,
            }),
        }
    }

    /// Whether reconnecting could ever help.
    ///
    /// Section 5.3 separates a broken link from a broken configuration: a
    /// rejected handshake or an unusable secret file will fail exactly the same
    /// way on every attempt, so those stop the supervisor instead of backing off
    /// forever.
    fn reconnect_is_terminal(error: &NodeError) -> bool {
        matches!(
            error,
            NodeError::Handshake(_)
                | NodeError::Secret { .. }
                | NodeError::UnknownHub { .. }
                | NodeError::UnsafeSocksListen { .. }
        )
    }

    /// Jitter for one reconnect wait, up to a quarter of the backoff.
    ///
    /// Every node that lost the same Hub would otherwise retry in lockstep.
    fn reconnect_jitter(backoff: u64) -> u64 {
        use rand::Rng as _;
        if backoff == 0 {
            return 0;
        }
        rand::thread_rng().gen_range(0..=(backoff / 4).max(1))
    }

    /// The Hub section 5.5 selects for `destination` under automatic choice.
    ///
    /// This is the selection half of [`NodeRuntime::session_for`], split out so
    /// that a caller can learn the concrete Hub that *would* serve a flow without
    /// opening one — which is what pins a stateful association to the Hub its
    /// first legal datagram selected.
    fn selected_hub(&self, destination: &Destination) -> Result<String, NodeError> {
        let candidates: Vec<Candidate> = self
            .plans
            .iter()
            .map(|plan| {
                let session = self.hub(&plan.endpoint.hub_id);
                Candidate {
                    hub_id: plan.endpoint.hub_id.clone(),
                    ready: session.as_ref().is_some_and(|hub| hub.is_ready()),
                    healthy: session
                        .as_ref()
                        .is_some_and(|hub| hub.health().is_healthy()),
                    // A directory that is merely empty because no
                    // `PeerList` arrived yet must stay `None`, so that
                    // absence of evidence is not read as evidence of
                    // absence.
                    directory: session
                        .as_ref()
                        .map(|hub| hub.directory())
                        .filter(|directory| directory.is_known()),
                }
            })
            .collect();
        let chosen =
            select_hub(&candidates, destination).ok_or_else(|| offline_error(destination))?;
        Ok(chosen.hub_id.clone())
    }

    /// The session a flow must use, applying section 5.5 selection.
    fn session_for(
        &self,
        destination: &Destination,
        choice: &HubChoice,
    ) -> Result<Arc<HubSession>, NodeError> {
        match choice {
            HubChoice::Hub(hub_id) => self.hub(hub_id).ok_or_else(|| NodeError::UnknownHub {
                hub_id: hub_id.clone(),
            }),
            HubChoice::Auto => {
                let hub_id = self.selected_hub(destination)?;
                self.hub(&hub_id).ok_or(NodeError::NoHub)
            }
        }
    }

    /// The services a Hub has advertised to this node.
    pub fn directory(&self, hub_id: &str) -> Option<crate::ServiceDirectory> {
        self.hub(hub_id).map(|hub| hub.directory())
    }

    /// Re-evaluates every Local Forward against one Hub's directory.
    ///
    /// Only a service destination has anything to re-evaluate: an address
    /// destination does not depend on what the Hub advertises. Two verdicts are
    /// deliberately left alone — `DENIED` is an ACL decision and `ERROR` is a
    /// local fault, and USAGE.md §7 forbids turning either into a connection the
    /// node cannot back. `OFFLINE` becomes `BOUND` again as soon as the service
    /// is advertised, and goes back to `OFFLINE` when it disappears, so a
    /// re-registered service is reachable through the same listener instead of
    /// fast-failing until the node restarts.
    fn reconcile_forwards(&self, hub_id: &str) {
        let Some(manager) = self.forwards() else {
            return;
        };
        let Some(directory) = self.directory(hub_id) else {
            return;
        };
        if !directory.is_known() {
            // "No snapshot yet" is not "the service is gone": acting on it would
            // take every forward down at startup.
            return;
        }
        for (spec, _listen, state) in manager.list() {
            let Destination::Service {
                ref node, ref name, ..
            } = spec.destination
            else {
                continue;
            };
            let (node, service) = (node.clone(), name.clone());
            let name = spec.name.clone();
            let advertised = directory.advertisement(&node, &service);
            // A name in the snapshot is not by itself enough to serve this listener: the
            // entry carries the protocol its publisher registered, and a `client-a/web`
            // published as UDP cannot serve a TCP listener. Treating the entry as enough
            // left the listener reporting READY while every connection it accepted failed
            // at the far end — a state an operator cannot tell from "the target is up but
            // broken".
            let usable = usable_advertisement(&spec, advertised);
            if usable.is_none() && advertised.is_some() {
                debug!(
                    forward = %name,
                    node = %node,
                    service = %service,
                    wanted = spec.proto.as_str(),
                    advertised = advertised.and_then(|entry| entry.proto).map_or("none", Proto::as_str),
                    "the service is advertised under another protocol; the forward cannot serve it"
                );
            }
            let wanted = match (usable.is_some(), state) {
                (true, ForwardState::Offline) => Some(ForwardState::Bound),
                (false, ForwardState::Bound | ForwardState::Ready) => Some(ForwardState::Offline),
                _ => None,
            };
            if let Some(wanted) = wanted {
                if manager.set_state(&name, wanted).is_ok() {
                    info!(
                        forward = %name,
                        node = %node,
                        service = %service,
                        state = wanted.as_str(),
                        "the advertised service changed; the forward followed it"
                    );
                }
            }
        }
    }
}

/// Whether a Hub's advertisement can actually serve one Local Forward (DESIGN.md §8,
/// USAGE.md §7).
///
/// Three answers, and the middle one is the defect this exists for:
///
/// * the snapshot does not mention the target — `None`, which is a lost lease or an ACL
///   that no longer covers this caller, and the forward must go `OFFLINE`;
/// * the snapshot mentions it under a **different protocol** — also `None`, because a
///   `[[forwards]] proto = "tcp"` listener drives a TCP `Open`, and the publisher
///   registered the name as UDP. The listener would accept and then fail every
///   connection at the far end;
/// * otherwise `Some`, including when the Hub carried no protocol at all. An older Hub
///   that simply did not send the field leaves this node without evidence, and reading
///   that absence as a mismatch would take every forward offline for a Hub that is
///   correctly advertising the name.
///
/// The revision is deliberately *not* compared: `OpenFields` carries no revision, so a new
/// connection always resolves to whatever the publisher publishes now. Pinning the
/// revision this node happened to read would make a snapshot in flight able to freeze a
/// forward onto a revision the publisher has already replaced.
pub(crate) fn usable_advertisement(
    spec: &ForwardSpec,
    advertised: Option<Advertisement>,
) -> Option<Advertisement> {
    let advertised = advertised?;
    match advertised.proto {
        None => Some(advertised),
        Some(proto) if proto == spec.proto => Some(advertised),
        Some(_) => None,
    }
}

impl FlowOpener for NodeRuntime {
    fn open_flow(
        &self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
        choice: HubChoice,
    ) -> BoxFuture<'static, Result<SessionStream, NodeError>> {
        let session = match self.session_for(&destination, &choice) {
            Ok(session) => session,
            Err(error) => return Box::pin(async move { Err(error) }),
        };
        // Section 5.5: the Hub is chosen once. A failure is reported, never
        // retried on another Hub, because the first attempt may have reached the
        // target.
        Box::pin(async move { session.open(destination, proto, via).await })
    }

    /// Resolves an automatic choice to the concrete Hub section 5.5 selects.
    ///
    /// Section 5.5 makes the Hub a decision of the local caller, so an explicit
    /// pin passes through unchanged; only `Auto` is resolved, and it is resolved
    /// by the same `select_hub` snapshot `open_flow` uses. This is the hook a
    /// stateful UDP association calls *before* its first `Open` attempt, so the
    /// Hub it pins is the Hub that attempt would have used.
    fn resolve_hub(
        &self,
        destination: &Destination,
        choice: HubChoice,
    ) -> Result<HubChoice, NodeError> {
        match choice {
            HubChoice::Hub(hub_id) => Ok(HubChoice::Hub(hub_id)),
            HubChoice::Auto => Ok(HubChoice::Hub(self.selected_hub(destination)?)),
        }
    }
}

/// The running client, built from a [`ClientConfig`].
pub struct Node {
    config: ClientConfig,
    runtime: Arc<NodeRuntime>,
    socks_listen: SocketAddr,
    socks_config: SocksConfig,
    /// Additive, read-only counters for the node's SOCKS5 UDP routes (R09 D5).
    ///
    /// Held here rather than in the bridge so the counters survive a rebuilt
    /// entry point and are readable from the node handle; the bridge only clones
    /// the `Arc`. They are pure numbers, with no queue, permit, or callback
    /// exposed.
    udp_route_stats: Arc<UdpRouteStats>,
    /// The addresses the optional `[http_inbound]` entry proxy bound, once started.
    http_inbound_addrs: Mutex<Vec<SocketAddr>>,
}

impl Node {
    /// Validates the configuration and prepares the node without any I/O.
    ///
    /// Construction is where DESIGN.md section 9.3 is enforced: a non-loopback
    /// `socks_listen` without credentials and a source allowlist is refused here,
    /// not at the first connection.
    ///
    /// # Errors
    ///
    /// [`NodeError::UnsafeSocksListen`] for the section 9.3 case and
    /// [`NodeError::Config`] for a document the schema rejects.
    pub fn build(config: ClientConfig, options: NodeOptions) -> Result<Arc<Self>, NodeError> {
        let socks_listen = parse_listen(&config.client.socks_listen)?;
        let socks_config = build_socks_config(&config, &options, socks_listen)?;

        // The document is validated only after the node's own listener check, so
        // the section 9.3 refusal is the one an operator sees first.
        config.validate()?;
        let padding = padding_policy(&config.transport)?;

        let mut servers: Vec<_> = config.servers.iter().collect();
        servers.sort_by_key(|entry| entry.priority);
        let plans = servers
            .into_iter()
            .map(|entry| HubPlan {
                endpoint: HubEndpoint {
                    hub_id: entry.hub_id.clone(),
                    url: entry.url.clone(),
                    key_id: entry.key_id.clone(),
                    priority: entry.priority,
                },
                secret: match options.psk_overrides.get(&entry.hub_id) {
                    Some(psk) => SecretSource::Injected(psk.clone()),
                    None => SecretSource::File(entry.secret_file.clone()),
                },
            })
            .collect();

        let services = config
            .services
            .iter()
            .map(|service| ServiceRegistration {
                name: service.name.clone(),
                proto: service.proto,
                target: service.target.clone(),
            })
            .collect();

        // The configuration layer already refuses an unusable CIDR, so a failure
        // here means the config was bypassed. Falling back to deny-all keeps that
        // fail-closed instead of panicking in a library.
        let mut inbound = InboundPolicy::deny_all();
        for cidr in &config.client.allow_node_address {
            match inbound.clone().allow_node_address(cidr) {
                Ok(policy) => inbound = policy,
                Err(detail) => {
                    tracing::warn!(%detail, "ignoring an unusable node-address allowlist entry");
                }
            }
        }
        // Section 7.1: whether this node will carry another caller's chain onward is
        // its own decision, separate from the Hub's per-edge `relay` permit.
        let inbound = inbound.with_relay_forward(config.client.relay_forward);

        // R15: one trust configuration feeds both carriers, and the configured
        // carrier family then builds its factory on top of it. An explicitly
        // supplied transport (the test seams, `with_transport`) keeps its exact
        // behaviour.
        let effective_carrier = options.carrier_override.unwrap_or(config.client.carrier);
        if config.transport.hub_ca_files.is_some()
            && (!options.transport_from_config || options.fallback.is_some())
        {
            return Err(NodeError::Transport(
                "transport.hub_ca_files requires the configured primary and fallback transports"
                    .into(),
            ));
        }
        let trust = crate::tls::TrustConfig::from_transport(&config.transport)?;
        let user_agent = Some(crate::transport_policy::user_agent_value(
            config.transport.user_agent.as_deref(),
        )?);
        // §9.3: the gate keys, one per Hub, read here — including any `gate_file` —
        // so an unreadable key file is a start-up error rather than a session that
        // silently cannot connect because every request came back as a 404.
        let gates = crate::gate::GateKeys::from_servers(&config.servers)?;
        let transport: Arc<dyn TransportFactory> = if options.transport_from_config {
            configured_transport(
                effective_carrier,
                &config.transport,
                &trust,
                user_agent.clone(),
                &gates,
            )?
        } else {
            Arc::clone(&options.transport)
        };
        // R15: section 6.8's one extra-byte budget for this process. Padding and
        // background requests share it; it is independent of recovery, credit and
        // the session windows by construction.
        let extra_budget = Arc::new(wsnet_session::ExtraBudget::new(
            config.decoy.max_bytes_per_sec.max(1),
        ));
        let background = crate::background::BackgroundSettings::from_config(
            &config.decoy,
            &trust,
            config.transport.user_agent.as_deref(),
            Arc::clone(&extra_budget),
            options.r15_metering.background.clone(),
        )?
        .map(Arc::new);

        let (shutdown, _receiver) = watch::channel(false);
        let runtime = Arc::new(NodeRuntime {
            node_id: config.client.node_id.clone(),
            services,
            inbound,
            capabilities: SUPPORTED_CAPABILITIES
                .iter()
                .map(|capability| (*capability).to_string())
                .collect(),
            plans,
            transport,
            // §6.3's fallback carrier set for a degraded session. R15: built from the
            // same trust/profile/User-Agent configuration as the primary, because a
            // fallback that dropped them would be a second, weaker deployment.
            fallback: fallback_factory(
                &options.fallback,
                &config.transport,
                effective_carrier,
                &trust,
                user_agent.clone(),
                &gates,
            )?,
            hello_timeout: options.hello_timeout,
            // The `[transport]` budgets the configuration asked for, unless the
            // caller overrode them; taking them from the document is what stops
            // those two keys being inert configuration.
            session_budgets: options.session_budgets(&config.transport),
            // §7.4's queue TTL is the operator's setting for the datagram paths,
            // and the exit is one of them.
            udp_queue_ttl_ms: config.client.udp_queue_ttl_ms,
            // §5.3's carrier grace. Like the budgets above, this is a setting the
            // deployment already had: it was parsed and validated and then never
            // read, so the node had no rule at all for a session that lost its
            // uplink — it stayed nominally ready and every operation failed by its
            // own deadline instead of the session failing once.
            resume_grace: Duration::from_secs(config.transport.resume_grace_secs),
            extra_budget,
            padding,
            r15_metering: options.r15_metering.clone(),
            background,
            hubs: Mutex::new(BTreeMap::new()),
            supervised: Mutex::new(BTreeSet::new()),
            forwards: Mutex::new(None),
            socks_addr: Mutex::new(None),
            socks_stats: Mutex::new(None),
            shutdown,
        });

        Ok(Arc::new(Node {
            config,
            runtime,
            socks_listen,
            socks_config,
            udp_route_stats: Arc::new(UdpRouteStats::new()),
            http_inbound_addrs: Mutex::new(Vec::new()),
        }))
    }

    /// The shared runtime, for callers that need a [`FlowOpener`].
    pub fn runtime(&self) -> &Arc<NodeRuntime> {
        &self.runtime
    }

    /// The configured Hub entries, in failover order.
    pub fn hub_ids(&self) -> Vec<String> {
        self.runtime.hub_ids()
    }

    /// Connects every configured Hub, then starts the local entry points.
    ///
    /// A Hub that cannot be reached is recorded and skipped, so a partial
    /// deployment still serves traffic; the call only fails when *no* Hub could
    /// be reached, and then with the first Hub's error.
    pub async fn start(self: &Arc<Self>) -> Result<(), NodeError> {
        let mut connected = 0usize;
        let mut first_error: Option<NodeError> = None;
        for hub_id in self.runtime.hub_ids() {
            match self.runtime.connect_hub(&hub_id).await {
                Ok(_) => {
                    connected += 1;
                    info!(hub = %hub_id, "hub session ready");
                }
                Err(error) => {
                    warn!(hub = %hub_id, %error, "hub session unavailable");
                    // Section 5.5: a Hub that is down at startup is still worth
                    // retrying, so it gets a supervisor rather than being dropped.
                    self.runtime.supervise(&hub_id, None);
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if connected == 0 {
            return Err(first_error.unwrap_or(NodeError::NoHub));
        }
        // The MITM anchor is loaded once and shared: `[http_inbound]`'s TLS
        // listener and the browser exit's SOCKS/`CONNECT` interception must
        // present the same CA, or the operator would have to import two.
        let mitm = crate::http_inbound::build_mitm(
            &self.config.http_inbound,
            self.config.router.uses_browser_exit(),
        )?;
        let browser = self.start_browser_exit(mitm.clone()).await?;
        self.start_socks(browser.clone()).await?;
        self.start_forwards()?;
        self.start_http_inbound(browser, mitm).await?;
        Ok(())
    }

    /// Connects one Hub by id, without starting the local entry points.
    pub async fn connect_hub(&self, hub_id: &str) -> Result<Arc<HubSession>, NodeError> {
        self.runtime.connect_hub(hub_id).await
    }

    /// The live session for a Hub.
    pub fn session(&self, hub_id: &str) -> Option<Arc<HubSession>> {
        self.runtime.hub(hub_id)
    }

    /// What a Hub has advertised to this node in its `PeerList` (section 8).
    ///
    /// `None` means this Hub has not been reached at all; a *known* but empty
    /// directory is the Hub's positive statement that nothing is visible to this
    /// caller, which is why the two are not collapsed here.
    pub fn directory(&self, hub_id: &str) -> Option<crate::ServiceDirectory> {
        self.runtime.directory(hub_id)
    }

    /// The local SOCKS5 address actually bound.
    pub fn socks_addr(&self) -> Option<SocketAddr> {
        self.runtime.socks_addr()
    }

    /// A read-only snapshot of the inbound SOCKS5 server counters, once started.
    pub fn socks_stats(&self) -> Option<SocksStats> {
        self.runtime.socks_stats()
    }

    /// A read-only snapshot of the node's SOCKS5 UDP route counters (R09 D5).
    ///
    /// The numbers are produced by the UDP association/route path itself: how
    /// many associations pinned a Hub, how many routes were opened, how many
    /// producer tasks have exited, the current and peak queue depth, and the
    /// drop/expiry counts. They exist so a lifecycle case can be judged from
    /// what the producer did rather than from a report that "the same tuple is on
    /// B now".
    pub fn udp_route_stats(&self) -> UdpRouteStatsSnapshot {
        self.udp_route_stats.snapshot()
    }

    /// The bound address of one Local Forward, including an OS-assigned port.
    pub fn forward_addr(&self, name: &str) -> Option<SocketAddr> {
        self.runtime
            .forwards()
            .and_then(|manager| manager.listen_addr(name))
    }

    /// Opens one flow with automatic Hub selection.
    pub async fn open_flow(
        &self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
    ) -> Result<SessionStream, NodeError> {
        self.runtime
            .open_flow(destination, proto, via, HubChoice::Auto)
            .await
    }

    /// Closes one Hub's session, deliberately taking it out of service.
    ///
    /// Existing streams on that Hub fail explicitly; nothing is migrated
    /// (DESIGN.md section 5.5).
    pub fn mark_hub_offline(&self, hub_id: &str) -> Result<(), NodeError> {
        let session = self
            .runtime
            .hub(hub_id)
            .ok_or_else(|| NodeError::UnknownHub {
                hub_id: hub_id.to_string(),
            })?;
        session.close("taken out of service locally");
        Ok(())
    }

    /// Binds and serves the inbound SOCKS5 listener.
    async fn start_socks(
        self: &Arc<Self>,
        browser_exit: Option<Arc<crate::browser_exit::BrowserExit>>,
    ) -> Result<(), NodeError> {
        let listener = TcpListener::bind(self.socks_listen).await?;
        let opener: Arc<dyn FlowOpener> = self.runtime.clone();
        // Section 9.3's rules are compiled once here rather than per connection,
        // and a bad pattern was already refused by `ClientConfig::validate`.
        let router = Arc::new(self.config.router_table().map_err(ConfigError::Router)?);
        let server = Socks5Server::new(
            listener,
            SocksBridge::new(opener)
                .with_router(router)
                .with_service_namespace(&self.config.socks_service_namespace)
                .with_udp_route_stats(Arc::clone(&self.udp_route_stats))
                .with_browser_exit(browser_exit),
            self.socks_config.clone(),
        )?;
        let local = server.local_addr()?;
        *lock(&self.runtime.socks_addr) = Some(local);
        // Retain the read-only counter handle before the server task takes the
        // server, so the UDP drop/FRAG/TTL numbers the server already keeps stay
        // observable from the node handle (R09 D5).
        *lock(&self.runtime.socks_stats) = Some(server.stats_handle());
        info!(listen = %local, "socks5 listener started");
        tokio::spawn(async move {
            if let Err(error) = server.run().await {
                warn!(%error, "socks5 listener stopped");
            }
        });
        Ok(())
    }

    /// Binds and serves every configured Local Forward listener.
    ///
    /// The manager is built even when nothing is configured. It used to be skipped
    /// for an empty `[[forwards]]` list, which made `wsnet forward add` — the
    /// documented way to add the *first* forward to a running node (USAGE.md
    /// section 5) — impossible to use with the configuration that section 5.1
    /// starts from: the daemon answered "the node has not started its forwards
    /// yet" and there was no way to make it start. A manager with no listeners is
    /// an empty table and a running loop, so there is no cost to having one.
    fn start_forwards(self: &Arc<Self>) -> Result<(), NodeError> {
        let opener: Arc<dyn FlowOpener> = self.runtime.clone();
        let bridge = ForwardBridge::new(opener);
        let mut specs = Vec::with_capacity(self.config.forwards.len());
        for forward in &self.config.forwards {
            let spec = spec_of(forward).ok_or_else(|| {
                NodeError::Config(ConfigError::MissingDestination {
                    field: format!("forwards.{}.destination", forward.name),
                })
            })?;
            specs.push(spec);
        }
        // One bridge serves both halves; both read the Hub choice from the
        // ForwardSpec supplied by the manager, including dynamic additions.
        let bridge = Arc::new(bridge);
        let tcp: Arc<dyn wsnet_forward::ForwardOpener> = bridge.clone();
        // §7.4's queue TTL is an operator setting, and it has to reach both halves of
        // the UDP path: the listener that queues locally, and the grant a datagram
        // carries into the tunnel. Binding with a hard-coded default ignored
        // `[client] udp_queue_ttl_ms` on this path while the SOCKS5 association
        // honoured it — invisible until someone configured a non-default value.
        let queue_ttl = Duration::from_millis(self.config.client.udp_queue_ttl_ms);
        let manager = ForwardManager::new(tcp)
            .with_udp_opener(Arc::new(
                ForwardUdpOpener::new(Arc::clone(&bridge)).with_queue_ttl(queue_ttl),
            ))
            .with_udp_limits(udp_limits_for(queue_ttl));
        for spec in specs {
            let handle = manager.add(spec)?;
            info!(forward = %handle.name(), listen = %handle.listen_addr(), "local forward bound");
        }
        let manager = Arc::new(manager);
        *lock(&self.runtime.forwards) = Some(Arc::clone(&manager));
        tokio::spawn(manager.run(self.runtime.subscribe()));
        Ok(())
    }

    /// Builds the optional browser-exit route (E batch).
    ///
    /// Nothing is built when the section is off, and an off section changes no
    /// existing behaviour: the SOCKS and HTTP entry points then keep the plain
    /// tunnel they had before this feature existed.
    async fn start_browser_exit(
        self: &Arc<Self>,
        mitm: Option<Arc<crate::http_inbound::Mitm>>,
    ) -> Result<Option<Arc<crate::browser_exit::BrowserExit>>, NodeError> {
        let section = &self.config.browser_exit;
        let opener: Arc<dyn FlowOpener> = self.runtime.clone();
        let router = Arc::new(self.config.router_table().map_err(ConfigError::Router)?);
        let exit = crate::browser_exit::BrowserExit::new(section, opener, router, mitm)?;
        if let Some(exit) = &exit {
            // Which nodes and services actually carry traffic is a per-rule
            // question now; this line only says the machinery is live.
            info!(
                mitm = exit.has_mitm(),
                "browser exit route enabled (per [[router.rules]] exit)"
            );
        }
        Ok(exit)
    }

    /// Binds and serves the optional `[http_inbound]` entry proxy.
    ///
    /// Nothing is bound when the section is disabled, which is the default: this
    /// feature is opt-in by configuration, never by absence of alternatives.
    async fn start_http_inbound(
        self: &Arc<Self>,
        browser_exit: Option<Arc<crate::browser_exit::BrowserExit>>,
        mitm: Option<Arc<crate::http_inbound::Mitm>>,
    ) -> Result<(), NodeError> {
        let section = &self.config.http_inbound;
        if !section.enabled() {
            return Ok(());
        }
        // The same compiled router the SOCKS listener uses: one `[router]`
        // section governs every entry point (D batch contract).
        let router = Arc::new(self.config.router_table().map_err(ConfigError::Router)?);
        let opener: Arc<dyn FlowOpener> = self.runtime.clone();
        let inbound = Arc::new(
            crate::http_inbound::HttpInbound::build(section, opener, router, mitm)?
                .with_browser_exit(browser_exit),
        );
        let listen = match &section.listen {
            Some(text) => Some(parse_listen(text)?),
            None => None,
        };
        let listen_tls = match &section.listen_tls {
            Some(text) => Some(parse_listen(text)?),
            None => None,
        };
        let bound = inbound
            .serve(listen, listen_tls, self.runtime.subscribe())
            .await?;
        *lock(&self.http_inbound_addrs) = bound;
        Ok(())
    }

    /// The addresses the optional HTTP/HTTPS entry proxy bound, once started.
    pub fn http_inbound_addrs(&self) -> Vec<SocketAddr> {
        lock(&self.http_inbound_addrs).clone()
    }

    /// Stops every background task this node started.
    pub fn shutdown(&self) {
        self.runtime.shutdown();
        for hub_id in self.runtime.hub_ids() {
            if let Some(session) = self.runtime.hub(&hub_id) {
                session.close("node shutdown");
            }
        }
    }

    /// The `[[forwards]]` entries this node was built from.
    pub fn forward_configs(&self) -> &[ForwardConfig] {
        &self.config.forwards
    }
}

/// Builds the inbound SOCKS5 policy from the client configuration.
///
/// `loopback_only` is cleared deliberately: DESIGN.md section 9.3 permits a
/// non-loopback listener once credentials *and* a source allowlist are present,
/// and `SocksConfig` then enforces exactly that pair.
fn build_socks_config(
    config: &ClientConfig,
    options: &NodeOptions,
    listen: SocketAddr,
) -> Result<SocksConfig, NodeError> {
    let allowlist: Result<Vec<IpPrefix>, SocksError> = config
        .client
        .allow_from
        .iter()
        .map(|entry| IpPrefix::from_str(entry))
        .collect();
    let mut socks = SocksConfig::new();
    socks.loopback_only = false;
    // Section 7.4 makes datagram inbound a deployment decision, and section 10's
    // sample sets it explicitly; the schema already refuses a UDP service unless it
    // is on, so this is the same switch rather than a second one.
    socks.udp_enabled = config.client.udp_enabled;
    socks.max_udp_payload = config.client.udp_max_payload_bytes;
    socks.udp_queue_ttl = Duration::from_millis(config.client.udp_queue_ttl_ms);
    // DESIGN.md section 7.4: a multi-homed or NAT deployment may name the address
    // its UDP relay is reachable at, because a wildcard bind is not a reachable
    // target for every client. The configured address only replaces the address
    // half — the port stays the real bound one — and `validate_for` refuses a
    // family that does not match the listener, so this cannot advertise an
    // address on another protocol family.
    socks.udp_advertise = config.client.socks_udp_advertise_addr()?;
    socks.userpass = options.socks_userpass.clone();
    socks.source_allowlist = allowlist?;
    match socks.validate_for(listen) {
        Ok(()) => Ok(socks),
        Err(SocksError::NonLoopbackListen(address))
        | Err(SocksError::UnsafeListenAddress(address)) => {
            Err(NodeError::UnsafeSocksListen(address))
        }
        Err(other) => Err(NodeError::Socks(other)),
    }
}

/// The §7.4 limits a UDP Local Forward listener is bound with.
///
/// Split out so the operator-setting-to-limit mapping is one testable place: the
/// queue TTL comes from `[client] udp_queue_ttl_ms`, everything else from the
/// documented defaults. §7.4's own bounds (100–5000 ms) are enforced by the config
/// schema, so a value that reaches here has already been checked.
pub(crate) fn udp_limits_for(queue_ttl: Duration) -> wsnet_forward::UdpLimits {
    wsnet_forward::UdpLimits {
        queue_ttl,
        ..wsnet_forward::UdpLimits::default()
    }
}

/// Parses `host:port`, accepting the bracketed IPv6 form.
///
/// Only an IP literal is accepted, because the loopback decision of DESIGN.md
/// section 9.3 must be made without a resolver: a name could resolve to a
/// non-loopback address after the check.
fn parse_listen(text: &str) -> Result<SocketAddr, NodeError> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Ok(address);
    }
    let (host, port) = text.rsplit_once(':').ok_or_else(|| {
        NodeError::Config(ConfigError::InvalidListen {
            field: "client.socks_listen".to_string(),
            value: text.to_string(),
        })
    })?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().map_err(|_| {
        NodeError::Config(ConfigError::InvalidListen {
            field: "client.socks_listen".to_string(),
            value: text.to_string(),
        })
    })?;
    let ip = host.parse::<std::net::IpAddr>().map_err(|_| {
        NodeError::Config(ConfigError::InvalidListen {
            field: "client.socks_listen".to_string(),
            value: text.to_string(),
        })
    })?;
    Ok(SocketAddr::new(ip, port))
}

/// Reads a pre-shared key from a file.
///
/// Two representations are accepted, because both are natural for an operator to
/// produce: 64 hex characters with optional surrounding whitespace, or exactly
/// 32 raw bytes. Anything else is refused rather than hashed into a key, so a
/// truncated secret cannot silently become a different one.
fn read_psk(path: &std::path::Path) -> Result<Psk, String> {
    let raw = std::fs::read(path).map_err(|error| error.to_string())?;
    let compact: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if compact.len() == PSK_LEN * 2 && compact.iter().all(u8::is_ascii_hexdigit) {
        let decoded = hex::decode(&compact).map_err(|error| error.to_string())?;
        return Psk::try_from_slice(&decoded).map_err(|error| error.to_string());
    }
    if raw.len() == PSK_LEN {
        return Psk::try_from_slice(&raw).map_err(|error| error.to_string());
    }
    Err(format!(
        "expected {PSK_LEN} raw bytes or {} hex characters",
        PSK_LEN * 2
    ))
}

/// The section 5.5 error for a destination no Hub can serve.
fn offline_error(destination: &Destination) -> NodeError {
    match destination {
        Destination::Service { node, name, .. } => NodeError::Offline(format!(
            "no ready hub advertises service `{name}` of node `{node}`"
        )),
        Destination::NodeAddress { node, .. } => {
            NodeError::Offline(format!("node `{node}` is not reachable on any ready hub"))
        }
        Destination::Address { .. } => NodeError::NoHub,
    }
}

#[cfg(all(test, feature = "hub-trust"))]
#[path = "hub_trust_tests.rs"]
mod hub_trust_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::cached_outcome_error;
    use std::net::{IpAddr, Ipv4Addr};

    fn client_config(socks_listen: &str, allow_from: Vec<String>) -> ClientConfig {
        let mut config = ClientConfig::default();
        config.client.node_id = "client-a".to_string();
        config.client.socks_listen = socks_listen.to_string();
        config.client.allow_from = allow_from;
        config
    }

    /// A Hub's advertisement decides whether a listener can serve a name, and the
    /// protocol it carries is the part that is easy to drop.
    ///
    /// Every branch is asserted, because each one is a distinct way to get this wrong:
    /// treating a name published under another protocol as usable (the listener accepts
    /// and fails at the far end), treating an absent protocol as a mismatch (every
    /// forward goes offline for a Hub that omits the field), and treating an absent entry
    /// as usable (a lost lease keeps its listener accepting).
    #[test]
    fn an_advertisement_is_usable_only_under_the_forward_s_protocol() {
        let tcp = ForwardSpec::new(
            "a-web",
            "127.0.0.1:0",
            Proto::Tcp,
            Destination::service("publisher", "web"),
        );
        let udp = ForwardSpec::new(
            "a-dns",
            "127.0.0.1:0",
            Proto::Udp,
            Destination::service("publisher", "dns"),
        );

        // Absent: a lost lease or a revoked ACL, and the forward must go offline.
        assert_eq!(usable_advertisement(&tcp, None), None);

        // A protocol the Hub did not carry leaves no evidence, so the entry is used. An
        // older Hub must not take every forward offline by omission.
        let bare = Advertisement::default();
        assert_eq!(bare.proto, None, "the default really is \"no protocol\"");
        assert_eq!(usable_advertisement(&tcp, Some(bare)), Some(bare));

        // The matching protocol is usable, and so is the *other* forward's match: this is
        // not a blanket "tcp is allowed".
        let advertised_tcp = Advertisement {
            proto: Some(Proto::Tcp),
            revision: Some(4),
        };
        let advertised_udp = Advertisement {
            proto: Some(Proto::Udp),
            revision: Some(4),
        };
        assert_eq!(
            usable_advertisement(&tcp, Some(advertised_tcp)),
            Some(advertised_tcp)
        );
        assert_eq!(
            usable_advertisement(&udp, Some(advertised_udp)),
            Some(advertised_udp)
        );

        // The mismatch, both ways round. This is the case the state machine missed.
        assert_eq!(usable_advertisement(&tcp, Some(advertised_udp)), None);
        assert_eq!(usable_advertisement(&udp, Some(advertised_tcp)), None);

        // The revision is carried through untouched and never gates usability: `OpenFields`
        // pins no revision, so a new connection resolves to what the publisher publishes
        // now rather than to the snapshot this node happened to read.
        let old_revision = Advertisement {
            proto: Some(Proto::Tcp),
            revision: Some(1),
        };
        assert_eq!(
            usable_advertisement(&tcp, Some(old_revision)),
            Some(old_revision),
            "a stale revision must not make the entry unusable"
        );
    }

    /// §6.3: `data_fallback` decides whether a degraded session has a second carrier
    /// set to recover on, and the set is a *different family* from the primary.
    ///
    /// All three branches are asserted because each one is a way to get this wrong
    /// that a single example would miss: turning the fallback on where the
    /// configuration did not ask for it, leaving it off where the design requires it,
    /// and letting the primary family decide itself.
    #[test]
    fn the_fallback_carrier_set_follows_section_6_3() {
        let mut transport = ClientConfig::default().transport;
        assert!(
            transport.data_fallback,
            "DESIGN.md section 6.4 makes `data_fallback = true` the v1 default"
        );
        let trust = crate::tls::TrustConfig::default();

        // The WebSocket primary has a distinct fallback: the POST pair.
        assert!(
            fallback_factory(
                &None,
                &transport,
                wsnet_config::ClientCarrier::Ws,
                &trust,
                None,
                &crate::gate::GateKeys::new()
            )
            .expect("the fallback must build")
            .is_some(),
            "a WS session must have the POST pair to recover on"
        );

        // R15: the fallback is built by the *same* configured construction as the
        // primary, so `[transport] profiles` reaches it. A profile the codec plan does
        // not know is therefore an error here, where the old bare
        // `factory_for(ClientCarrier::Post)` silently built a default factory and
        // ignored the document entirely.
        let mut bogus = transport.clone();
        bogus.profiles = vec!["not-a-profile".to_string()];
        assert!(
            fallback_factory(
                &None,
                &bogus,
                wsnet_config::ClientCarrier::Ws,
                &trust,
                None,
                &crate::gate::GateKeys::new()
            )
            .is_err(),
            "the fallback must consume `[transport] profiles`, not ignore the document"
        );

        // The POST pair itself is the fallback, so as a primary there is nothing to
        // fall back *to* — and choosing the WebSocket here would move a deployment
        // onto a carrier family its configuration never selected.
        assert!(fallback_factory(
            &None,
            &transport,
            wsnet_config::ClientCarrier::Auto,
            &trust,
            None,
            &crate::gate::GateKeys::new()
        )
        .expect("no fallback is not an error")
        .is_none());
        assert!(fallback_factory(
            &None,
            &transport,
            wsnet_config::ClientCarrier::Post,
            &trust,
            None,
            &crate::gate::GateKeys::new()
        )
        .expect("no fallback is not an error")
        .is_none());

        // Turning the setting off turns the fallback off, even on the WebSocket: the
        // key has to be able to decide something.
        transport.data_fallback = false;
        assert!(
            fallback_factory(
                &None,
                &transport,
                wsnet_config::ClientCarrier::Ws,
                &trust,
                None,
                &crate::gate::GateKeys::new()
            )
            .expect("no fallback is not an error")
            .is_none(),
            "`data_fallback = false` must remove the fallback carrier set"
        );

        // An explicitly supplied set wins regardless of the document, which is how a
        // caller that has no configuration names one.
        let explicit: Arc<dyn TransportFactory> =
            crate::ws::factory_for(wsnet_config::ClientCarrier::Post);
        assert!(
            fallback_factory(
                &Some(explicit),
                &transport,
                wsnet_config::ClientCarrier::Auto,
                &trust,
                None,
                &crate::gate::GateKeys::new()
            )
            .expect("an explicit fallback is not an error")
            .is_some(),
            "an explicit fallback is honoured even where the default rule says none"
        );
    }

    /// T10: `[transport]`'s two queue budgets reach the session, so they are live
    /// configuration rather than two keys nothing reads.
    #[test]
    fn the_transport_budgets_reach_the_session() {
        let mut config = client_config("127.0.0.1:0", Vec::new());
        config.transport.session_window_bytes = 1_048_576;
        config.transport.control_reserve_bytes = 16_384;

        let budgets = NodeOptions::default().session_budgets(&config.transport);
        assert_eq!(budgets.session_window_bytes, 1_048_576);
        assert_eq!(budgets.control_queue_bytes, 16_384);

        // An explicit override wins, which is how a caller building a node without
        // a document sets them.
        let overridden = NodeOptions::default()
            .with_session_budgets(2_097_152, 32_768)
            .session_budgets(&config.transport);
        assert_eq!(overridden.session_window_bytes, 2_097_152);
        assert_eq!(overridden.control_queue_bytes, 32_768);
    }

    /// A reserve at least as large as the window would leave the data lane with a
    /// zero budget, so `from_transport` clamps it to the window rather than letting
    /// a caller that skipped validation silence the data path entirely.
    #[test]
    fn a_reserve_larger_than_the_window_is_clamped() {
        let mut transport = ClientConfig::default().transport;
        transport.session_window_bytes = 4096;
        transport.control_reserve_bytes = 65_536;

        let budgets = crate::hub::SessionBudgets::from_transport(&transport);
        assert_eq!(budgets.session_window_bytes, 4096);
        assert_eq!(
            budgets.control_queue_bytes, 4096,
            "the reserve must not exceed the window it is part of"
        );
        assert_eq!(
            budgets.session_window_bytes - budgets.control_queue_bytes as u64,
            0,
            "a window entirely given to control leaves the data lane at zero, \
             which is a refusal rather than an overrun"
        );
    }

    /// Section 5.3: a broken link is retried, a broken configuration is not.
    #[test]
    fn only_retryable_failures_are_retried() {
        let credential = NodeError::Secret {
            hub_id: "hub-a".to_string(),
            detail: "unreadable".to_string(),
        };
        assert!(
            NodeRuntime::reconnect_is_terminal(&credential),
            "a bad secret file fails the same way every time"
        );

        let handshake = NodeError::Handshake(wsnet_session::HandshakeError::BadMac);
        assert!(
            NodeRuntime::reconnect_is_terminal(&handshake),
            "a rejected handshake must not be retried forever"
        );

        let unknown = NodeError::UnknownHub {
            hub_id: "ghost".to_string(),
        };
        assert!(
            NodeRuntime::reconnect_is_terminal(&unknown),
            "an unconfigured Hub cannot appear by retrying"
        );

        let transport = NodeError::Transport("connection refused".to_string());
        assert!(
            !NodeRuntime::reconnect_is_terminal(&transport),
            "a Hub that is merely down must be retried"
        );
    }

    /// The backoff wait must stay bounded and must not be a fixed value, or every
    /// node that lost the same Hub would retry in lockstep.
    #[test]
    fn reconnect_jitter_is_bounded_and_varies() {
        assert_eq!(NodeRuntime::reconnect_jitter(0), 0);

        let mut seen = BTreeSet::new();
        for _ in 0..64 {
            let jitter = NodeRuntime::reconnect_jitter(RECONNECT_BACKOFF_MAX_SECS);
            assert!(
                jitter <= RECONNECT_BACKOFF_MAX_SECS / 4 + 1,
                "jitter {jitter} exceeded a quarter of the backoff"
            );
            seen.insert(jitter);
        }
        assert!(
            seen.len() > 1,
            "jitter produced a single value across 64 draws"
        );
    }

    /// Section 9.3: a non-loopback listener without credentials and an allowlist
    /// must be refused at construction.
    #[test]
    fn a_bare_non_loopback_socks_listener_is_refused() {
        let config = client_config("0.0.0.0:1080", Vec::new());
        let error = Node::build(config, NodeOptions::default()).err().unwrap();
        assert!(matches!(error, NodeError::UnsafeSocksListen(_)), "{error}");

        // Credentials alone are not enough.
        let config = client_config("0.0.0.0:1080", Vec::new());
        let options = NodeOptions::default()
            .with_socks_credentials(UserPass::new("alice", "s3cret").unwrap());
        let error = Node::build(config, options).err().unwrap();
        assert!(matches!(error, NodeError::UnsafeSocksListen(_)), "{error}");

        // An allowlist alone is not enough either.
        let config = client_config("0.0.0.0:1080", vec!["10.0.0.0/8".to_string()]);
        let error = Node::build(config, NodeOptions::default()).err().unwrap();
        assert!(matches!(error, NodeError::UnsafeSocksListen(_)), "{error}");
    }

    /// Both protections together are what section 9.3 asks for.
    #[test]
    fn a_protected_non_loopback_socks_listener_is_accepted() {
        let config = client_config("0.0.0.0:1080", vec!["10.0.0.0/8".to_string()]);
        let options = NodeOptions::default()
            .with_socks_credentials(UserPass::new("alice", "s3cret").unwrap());
        assert!(Node::build(config, options).is_ok());
    }

    /// A loopback listener needs neither, because the bind address is the
    /// allowlist.
    #[test]
    fn a_loopback_socks_listener_needs_nothing_extra() {
        let config = client_config("127.0.0.1:1080", Vec::new());
        assert!(Node::build(config, NodeOptions::default()).is_ok());
    }

    /// The section 9.3 check runs before schema validation, so that is the error
    /// an operator sees for this mistake.
    #[test]
    fn the_listener_check_precedes_document_validation() {
        let config = client_config("0.0.0.0:1080", Vec::new());
        let error = Node::build(config, NodeOptions::default()).err().unwrap();
        assert!(matches!(error, NodeError::UnsafeSocksListen(_)));
    }

    #[test]
    fn listen_addresses_are_parsed_without_a_resolver() {
        assert_eq!(
            parse_listen("127.0.0.1:1080").unwrap(),
            "127.0.0.1:1080".parse().unwrap()
        );
        assert_eq!(
            parse_listen("[::1]:1080").unwrap(),
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 1080)
        );
        assert!(parse_listen("localhost:1080").is_err());
        assert!(parse_listen("127.0.0.1").is_err());
        assert_eq!(
            parse_listen("0.0.0.0:0").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
    }

    /// Hub entries are tried in ascending priority (DESIGN.md section 8).
    #[test]
    fn hubs_are_ordered_by_priority() {
        let mut config = client_config("127.0.0.1:1080", Vec::new());
        config.servers = vec![
            wsnet_config::ServerEntry {
                hub_id: "hub-b".to_string(),
                url: "https://b.example.com".to_string(),
                key_id: "a-2".to_string(),
                secret_file: PathBuf::from("b.key"),
                priority: 2,
                gate: None,
                gate_file: None,
            },
            wsnet_config::ServerEntry {
                hub_id: "hub-a".to_string(),
                url: "https://a.example.com".to_string(),
                key_id: "a-1".to_string(),
                secret_file: PathBuf::from("a.key"),
                priority: 1,
                gate: None,
                gate_file: None,
            },
        ];
        let node = Node::build(config, NodeOptions::default()).unwrap();
        assert_eq!(node.hub_ids(), vec!["hub-a", "hub-b"]);
    }

    /// A `request_id` that was already settled is answered from the cache.
    #[test]
    fn cached_outcomes_never_dial_again() {
        use wsnet_operation::Outcome;
        let request_id = [0xab; 16];
        let duplicate = cached_outcome_error(request_id, Outcome::Complete(vec![1, 2, 3]));
        assert!(matches!(duplicate, NodeError::DuplicateOpen { .. }));
        assert!(duplicate.to_string().contains(&hex::encode(request_id)));

        let cached = cached_outcome_error(request_id, Outcome::Failed(b"refused".to_vec()));
        assert!(matches!(cached, NodeError::CachedFailure { .. }));
    }
}
