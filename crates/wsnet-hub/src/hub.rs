//! Hub state and decisions (DESIGN.md sections 5, 7.1, 8, 9.3).
//!
//! This module owns everything that is true regardless of which carrier a record
//! arrived on:
//!
//! * **Credentials.** A node's PSK is looked up by the `(hub_id, key_id, node_id)`
//!   triple the `Auth` names, so a key id that belongs to another node, or a key
//!   id that belongs to another Hub, simply does not resolve.
//! * **Replay.** Section 5.1's atomic nonce registration happens *after* the MAC
//!   verifies and before any session exists.
//! * **Leases.** The [`Registry`] is the single authority on who is present and
//!   what they publish; every mutation carries the `(session_id, epoch)` that is
//!   allowed to perform it, so a late teardown cannot delete a newer lease.
//! * **Authorisation.** [`Hub::authorize_open`] is the only place that decides
//!   whether an `Open` may proceed, and it is default-deny.
//!
//! # Why the egress plan is separate from the dial
//!
//! `authorize_open` stops at an [`ExitPlan`]: the exact leg an `Open` resolved to.
//! Turning a plan into sockets is the Hub's data plane, which implements the
//! Hub-exit leg only. Keeping the two apart means the
//! *decision* is complete and testable (including section 7.6's service
//! resolution and section 7.1's chain checks), the dial can block without
//! blocking the decision, and the legs this build does not implement are
//! reported as a refusal that names itself instead of being hidden behind a
//! silent success.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use tokio::net::TcpListener;
use wsnet_auth_store::{
    AuthStoreError, DurableNonceStore, NetworkedNonceStore, NonceAuthority, NonceKey,
    NonceStoreConfig, Now, SharedNonceStore,
};
use wsnet_config::{ServerConfig, ServerSection};
use wsnet_crypto::Psk;
use wsnet_limits::BIND_PROOF_TTL_SECS;
use wsnet_operation::{Admit, OperationHash, OperationState};
use wsnet_protocol::{Canonical, MessageKind, Record};
use wsnet_registry::{PeerList, Registry};
use wsnet_routing::{validate_chain, AclQuery, AclTable, Destination, RelayAllow, RouteError};
use wsnet_session::{
    authok_mac, fresh_epoch, fresh_nonce, fresh_session_id, negotiate_capabilities,
    open_operation_bytes, session_keys,
    verify_auth, AuthFields, AuthOkFields, DatagramFields, HelloFields, HelloOkFields, OpenFields,
    CAPABILITY_DATAGRAM_ROUTE,
    OpenResultFields, OpenStatus, ResetReason, ResumeFields, Session, SessionConfig, SessionError, SessionState,
    Side,
};
use wsnet_site::{FailureStage, Response as SiteResponse, Site, StageResponse};
use wsnet_transport::Carrier;

use crate::bind::{verify_binding_mac, BindProof, BindProofError, BindProofRegistry, BindTarget};
use crate::egress::EgressPolicy;
use crate::error::HubStartError;
use crate::guard::{DosGuards, GuardError, UnauthenticatedConnection};
use crate::server;
use crate::session::{state_name, SessionEntry, Sessions, SharedSession};

/// How often the Hub's supervisor looks for a stalled stream.
const RECOVERY_SUPERVISOR_INTERVAL_MS: u64 = 250;

/// How long a receive gap may stand before the stream fails (§7.3's deadline).
///
/// Ten seconds, matching the node driver's own deadline: the two ends of the same
/// stream must not disagree about when waiting stops being reasonable.
const REORDER_GAP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default absolute session lifetime, in seconds.
///
/// Section 5.1 bounds the *clock skew* window but leaves the session lifetime to
/// the deployment; a Hub that never expires a session would keep leases alive
/// after the last carrier went away, so a bounded default is the safe choice.
pub const DEFAULT_SESSION_TTL_SECS: i64 = 900;

/// Paths the carrier endpoints own; the site must never serve them (section 6.5).
pub const CARRIER_PATHS: [&str; 3] = ["/m", "/e", "/w"];

/// How many times one carrier may drain the engine before it stops looking for
/// follow-on replies.
///
/// A pump round can produce another reply (a `Ping` produces a `Pong`), so the
/// loop must run until quiescent; the bound stops a pathological peer from
/// monopolising the carrier.
const MAX_PUMP_ROUNDS: usize = 8;

/// Detail strings carried by an `OpenResult`.
///
/// Section 4.1 puts a locally diagnosable detail in `OpenResult`, and section 9.1
/// keeps that detail out of any unauthenticated appearance: these strings are only
/// ever sent inside a protected record.
const DETAIL_INVALID_DESTINATION: &str = "destination is not a valid target";
const DETAIL_CHAIN_LOOP: &str = "via chain loops back to the caller";
const DETAIL_CHAIN_DUPLICATE: &str = "via chain repeats a node";
const DETAIL_CHAIN_TOO_LONG: &str = "via chain exceeds the hop budget";
const DETAIL_CHAIN_INVALID: &str = "via chain is not a chain of node slugs";
const DETAIL_CHAIN_PUBLISHER: &str = "via chain names the destination node";
const DETAIL_ACL_DENIED: &str = "no acl rule permits this access";
const DETAIL_RELAY_NOT_ALLOWED: &str = "relay_allow does not permit a hop in this chain";
const DETAIL_RELAY_ACL_DENIED: &str = "no acl rule permits relaying through this hop";
const DETAIL_SERVICE_OFFLINE: &str = "the publishing node has no live lease on this hub";
const DETAIL_SERVICE_PROTO: &str = "the published service protocol differs from the open";
const DETAIL_SERVICE_STALE: &str = "the pinned service revision is stale";

/// The exit leg an `Open` resolved to.
///
/// This is the output of authorisation, not of dialling: everything here has
/// already passed the ACL, the chain checks, and (for a service) the registry
/// lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitPlan {
    /// The Hub itself would dial this address.
    HubExit {
        /// Host as written by the caller.
        host: String,
        /// Destination port.
        port: u16,
    },
    /// The current publisher of a named service is the final leg.
    ServiceExit {
        /// Publishing node.
        node_id: String,
        /// Service name.
        service_name: String,
        /// Target the publisher configured.
        target: String,
        /// Revision the plan was resolved against.
        revision: u64,
    },
    /// A named node's view of an address is the final leg.
    NodeExit {
        /// Node whose view is meant.
        node_id: String,
        /// Host as seen from that node.
        host: String,
        /// Destination port.
        port: u16,
    },
    /// Relay through these intermediate nodes, in order.
    Relay {
        /// Intermediate hops, never the destination's own node (section 7.6).
        hops: Vec<String>,
    },
}

/// A refused `Open`, in the shape an `OpenResult` needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenRefusal {
    /// Status to report.
    pub status: OpenStatus,
    /// Locally diagnosable detail.
    pub detail: &'static str,
}

impl OpenRefusal {
    const fn denied(detail: &'static str) -> Self {
        OpenRefusal {
            status: OpenStatus::Denied,
            detail,
        }
    }

    const fn refused(detail: &'static str) -> Self {
        OpenRefusal {
            status: OpenStatus::Refused,
            detail,
        }
    }

    const fn offline(detail: &'static str) -> Self {
        OpenRefusal {
            status: OpenStatus::Offline,
            detail,
        }
    }
}

/// Why an authentication attempt did not produce a session.
///
/// Deliberately private and never rendered to a peer: section 9.1 requires every
/// one of these to look identical from outside, so the only place a variant is
/// observed is a local log.
#[derive(Debug)]
pub(crate) enum AuthFailure {
    /// The record was not a well-formed `Auth`.
    Malformed,
    /// The named node, key id, or Hub is unknown.
    UnknownNode,
    /// The MAC did not verify.
    BadMac,
    /// The `Auth` (or its timestamp) was replay or outside the acceptance window.
    Nonce(AuthStoreError),
    /// A required capability is not supported.
    UnsupportedCapability,
    /// The source exceeded the authentication rate.
    RateLimited,
}

impl AuthFailure {
    /// A log-safe explanation.
    ///
    /// This never contains key material or message contents, and it is never sent
    /// to the peer: section 9.1 keeps the distinction between these causes local.
    pub(crate) fn detail(&self) -> String {
        match self {
            AuthFailure::Malformed => "malformed Auth record".to_string(),
            AuthFailure::UnknownNode => "unknown hub, key id, or node".to_string(),
            AuthFailure::BadMac => "Auth mac did not verify".to_string(),
            AuthFailure::Nonce(error) => format!("nonce refused: {error}"),
            AuthFailure::UnsupportedCapability => "unsupported required capability".to_string(),
            AuthFailure::RateLimited => "authentication rate budget exhausted".to_string(),
        }
    }
}

/// A successful authentication.
pub(crate) struct AuthSuccess {
    /// The freshly created session.
    pub(crate) entry: SharedSession,
    /// The `AuthOk` record to return on the same carrier.
    pub(crate) authok: Record,
}

/// The carrier paths this deployment configures (section 6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePaths {
    /// HTML template profile.
    pub page: String,
    /// JavaScript template profile.
    pub script: String,
    /// CSS template profile.
    pub style: String,
    /// JSON API profile.
    pub json: String,
}

impl Default for ProfilePaths {
    fn default() -> Self {
        ProfilePaths {
            page: "/transport/page".to_string(),
            script: "/transport/script".to_string(),
            style: "/transport/style".to_string(),
            json: "/transport/api".to_string(),
        }
    }
}

impl ProfilePaths {
    /// Every configured path paired with its carrier.
    pub fn entries(&self) -> [(&str, Carrier); 4] {
        [
            (self.page.as_str(), Carrier::HtmlProfile),
            (self.script.as_str(), Carrier::JsProfile),
            (self.style.as_str(), Carrier::CssProfile),
            (self.json.as_str(), Carrier::JsonProfile),
        ]
    }

    /// The carrier one path is served with, if this deployment configures it.
    pub fn carrier_for(&self, path: &str) -> Option<Carrier> {
        self.entries()
            .into_iter()
            .find(|(candidate, _)| *candidate == path)
            .map(|(_, carrier)| carrier)
    }
}

/// The node credentials a Hub accepts.
///
/// Keyed by `(key_id, node_id)`; the Hub id is checked separately, so a key id
/// that belongs to another Hub in a multi-Hub deployment does not authenticate
/// here (section 5.5).
#[derive(Default)]
pub struct NodeSecrets {
    entries: BTreeMap<(String, String), Psk>,
}

impl NodeSecrets {
    /// An empty credential set, which accepts nobody.
    pub fn new() -> Self {
        NodeSecrets::default()
    }

    /// Adds one node's pre-shared key, returning the set for chaining.
    pub fn with(mut self, node_id: impl Into<String>, key_id: impl Into<String>, psk: Psk) -> Self {
        self.insert(node_id, key_id, psk);
        self
    }

    /// Adds one node's pre-shared key.
    pub fn insert(&mut self, node_id: impl Into<String>, key_id: impl Into<String>, psk: Psk) {
        self.entries.insert((key_id.into(), node_id.into()), psk);
    }

    /// Number of configured credentials.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no credential is configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The key for one `(key_id, node_id)` pair.
    pub fn get(&self, key_id: &str, node_id: &str) -> Option<&Psk> {
        self.entries.get(&(key_id.to_string(), node_id.to_string()))
    }

    /// Loads every `[[nodes]]` credential file (section 10).
    ///
    /// A credential file holds either 32 raw bytes or 64 lowercase hex
    /// characters; anything else is refused rather than truncated into a key.
    pub fn from_server_config(config: &ServerConfig) -> Result<Self, HubStartError> {
        let mut secrets = NodeSecrets::new();
        for node in &config.nodes {
            let path = node.secret_file.display().to_string();
            let bytes =
                std::fs::read(&node.secret_file).map_err(|error| HubStartError::SecretFile {
                    path: path.clone(),
                    message: error.to_string(),
                })?;
            let psk = parse_secret(&bytes).ok_or(HubStartError::BadSecret { path })?;
            secrets.insert(node.id.clone(), node.key_id.clone(), psk);
        }
        Ok(secrets)
    }
}

impl core::fmt::Debug for NodeSecrets {
    /// Lists identities only; key material is never printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let identities: Vec<String> = self
            .entries
            .keys()
            .map(|(key_id, node_id)| format!("{node_id}/{key_id}"))
            .collect();
        f.debug_struct("NodeSecrets")
            .field("identities", &identities)
            .field("keys", &"<redacted>")
            .finish()
    }
}

fn parse_secret(bytes: &[u8]) -> Option<Psk> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            if let Ok(raw) = hex::decode(trimmed) {
                return Psk::try_from_slice(&raw).ok();
            }
        }
    }
    Psk::try_from_slice(bytes).ok()
}

/// A monotonic-plus-wall clock, in the shape [`Now`] expects.
#[derive(Debug)]
pub(crate) struct Clock {
    origin: Instant,
}

impl Clock {
    pub(crate) fn new() -> Self {
        Clock {
            origin: Instant::now(),
        }
    }

    pub(crate) fn now(&self) -> Now {
        let wall_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0);
        let monotonic_ms = self.origin.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Now::new(wall_secs, monotonic_ms)
    }
}

/// The Hub: one process, one `hub_id`, one loopback listener.
pub struct Hub {
    config: ServerConfig,
    hub_id: String,
    listen: SocketAddr,
    secrets: NodeSecrets,
    site: Site,
    profiles: ProfilePaths,
    acl: AclTable,
    relay: RelayAllow,
    /// Section 9.3's egress guard, derived from the same ACL rules.
    egress: EgressPolicy,
    nonces: Mutex<NonceAuthority>,
    binds: Mutex<BindProofRegistry>,
    registry: Mutex<Registry>,
    /// The newest authenticated session per node (§5.5).
    ///
    /// A reconnect is a new session, and §5.5 makes it replace the earlier one
    /// rather than coexist with it. Recording the session of record when it
    /// authenticates — before it has said `Hello` — is what makes the *older*
    /// session's later `Hello` refusable.
    active_sessions: Mutex<BTreeMap<String, [u8; 16]>>,
    sessions: Sessions,
    guards: Arc<DosGuards>,
    clock: Clock,
    session_ttl_secs: i64,
}

impl core::fmt::Debug for Hub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hub")
            .field("hub_id", &self.hub_id)
            .field("listen", &self.listen)
            .field("nodes", &self.secrets.len())
            .field("acl_rules", &self.acl.len())
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

impl Hub {
    /// Builds a Hub from configuration and credentials (section 10).
    ///
    /// The loopback check runs *before* the configuration's own validation so that
    /// an operator who tries to expose the backend directly gets that specific
    /// diagnosis rather than a downstream complaint about allowlists.
    pub fn new(config: ServerConfig, secrets: NodeSecrets) -> Result<Self, HubStartError> {
        Hub::with_profiles(config, secrets, ProfilePaths::default())
    }

    /// Builds a Hub with an explicit set of profile paths (section 6.4).
    pub fn with_profiles(
        config: ServerConfig,
        secrets: NodeSecrets,
        profiles: ProfilePaths,
    ) -> Result<Self, HubStartError> {
        let listen = parse_listen(&config.server.listen)?;
        config.validate().map_err(HubStartError::Config)?;

        let mut site = Site::builtin();
        for path in CARRIER_PATHS {
            site.reserve_path(path);
        }
        for (path, _) in profiles.entries() {
            site.reserve_path(path);
        }

        let acl = config.acl_table()?;
        let relay = config.relay_allow();
        // Section 9.3's egress allowlist is configuration too, so it is read from
        // the same rules that authorise the access: a rule that writes an address
        // range down is an explicit allowlist entry, an ordinary "any address"
        // rule is not.
        let egress = EgressPolicy::from_rules(&config.acl);
        let nonce_config = NonceStoreConfig {
            window_secs: config.server.auth_window_secs,
            per_node_max: config.server.auth_nonce_max_per_node,
            ..NonceStoreConfig::default()
        };
        // §5.1: when the operator names a store, an authentication is only
        // answered once its nonce is durably on disk. Without a path the Hub
        // keeps the same behaviour it always had, and a restart reopens the
        // replay window the design accepts for a single-process deployment.
        let clock = Clock::new();
        // §5.1: the authority is chosen once, here. A log protects this one instance; a
        // shared registry is what lets several instances on one host authenticate
        // against one authority; a DSN is the same thing for instances that share no
        // filesystem at all. The three are alternatives, never layers — the schema
        // refuses any two together, so reaching the first arm means the Hub was built
        // from a config that skipped validation.
        let authorities = [
            config.server.auth_nonce_store.is_some(),
            config.server.auth_nonce_db.is_some(),
            config.server.auth_nonce_dsn.is_some(),
        ]
        .into_iter()
        .filter(|set| *set)
        .count();
        if authorities > 1 {
            return Err(HubStartError::NonceStore(AuthStoreError::Storage {
                path: "server.auth_nonce_store / auth_nonce_db / auth_nonce_dsn".to_string(),
                message: "more than one nonce authority was configured".to_string(),
            }));
        }
        let nonces = if let Some(path) = &config.server.auth_nonce_store {
            NonceAuthority::Log(Box::new(DurableNonceStore::open(
                path,
                nonce_config,
                clock.now(),
            )?))
        } else if let Some(path) = &config.server.auth_nonce_db {
            NonceAuthority::Shared(Box::new(SharedNonceStore::open(
                path,
                nonce_config,
                clock.now(),
            )?))
        } else if let Some(dsn) = &config.server.auth_nonce_dsn {
            // A cross-host authority is the one case where the operator has to be told
            // something they cannot see from a log line: this connection is not
            // encrypted, so the credentials and the nonces cross the network in the
            // clear. Saying it once at startup is the honest half of shipping the
            // backend; refusing remote DSNs outright would leave the cross-host case —
            // the one this exists for — unusable.
            if wsnet_auth_store::networked::is_remote_dsn(dsn) {
                tracing::warn!(
                    hub = %config.server.hub_id,
                    endpoint = %wsnet_auth_store::networked::redact_dsn(dsn),
                    "the nonce authority is remote and this connection is unencrypted; \
                     an operator who needs confidentiality must terminate TLS in front of \
                     PostgreSQL or keep the authority on a trusted network"
                );
            }
            NonceAuthority::Networked(Box::new(NetworkedNonceStore::connect(
                dsn,
                nonce_config,
                clock.now(),
            )?))
        } else {
            NonceAuthority::Log(Box::new(DurableNonceStore::in_memory(nonce_config)?))
        };
        if let Some(reason) = nonces.loss_reason() {
            // Authentication is closed for 2W + margin and reopens by itself;
            // the operator still needs to know the log was damaged.
            tracing::warn!(
                path = %nonces.path().unwrap_or_else(|| std::path::Path::new("")).display(),
                "authentication nonce log is unusable: {reason}; refusing new \
                 authentications until the hold expires (§5.1)"
            );
        }

        Ok(Hub {
            hub_id: config.server.hub_id.clone(),
            listen,
            secrets,
            site,
            profiles,
            acl,
            relay,
            egress,
            nonces: Mutex::new(nonces),
            binds: Mutex::new(BindProofRegistry::new()),
            registry: Mutex::new(Registry::new(config.server.hub_id.clone())),
            active_sessions: Mutex::new(BTreeMap::new()),
            sessions: Sessions::new(),
            guards: Arc::new(DosGuards::new()),
            clock,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            config,
        })
    }

    /// The Hub identity this process authenticates as.
    pub fn hub_id(&self) -> &str {
        &self.hub_id
    }

    /// The configuration this Hub was built from.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The `[server]` section.
    pub fn server_section(&self) -> &ServerSection {
        &self.config.server
    }

    /// The configured listen address, always loopback.
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// The deployment's public site and failure appearance (section 6.5).
    pub fn site(&self) -> &Site {
        &self.site
    }

    /// The configured profile paths (section 6.4).
    pub fn profiles(&self) -> &ProfilePaths {
        &self.profiles
    }

    /// The carrier one path is served with.
    pub(crate) fn carrier_for_path(&self, path: &str) -> Carrier {
        if path == "/m" {
            return Carrier::Post;
        }
        self.profiles.carrier_for(path).unwrap_or(Carrier::Post)
    }

    /// Section 9.3's egress guard, as the data plane uses it.
    pub(crate) fn egress_policy(&self) -> &EgressPolicy {
        &self.egress
    }

    /// Number of live sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Node ids with a live lease, sorted.
    pub fn is_node_registered(&self, node_id: &str) -> bool {
        self.registry
            .lock()
            .expect("registry mutex")
            .is_registered(node_id)
    }

    /// Number of nodes with a live lease.
    pub fn registered_node_count(&self) -> usize {
        self.registry.lock().expect("registry mutex").node_count()
    }

    /// Service names one node currently publishes, sorted.
    pub fn registered_services(&self, node_id: &str) -> Vec<String> {
        self.registry
            .lock()
            .expect("registry mutex")
            .node(node_id)
            .map(|lease| lease.services.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The session that owns a node's live lease, if this Hub has one.
    ///
    /// The relay bridge needs the session rather than the lease: section 7.6
    /// makes the publishing node the final leg, and only a session can carry the
    /// records of a Hub-initiated stream. The lease names the session, and the
    /// session table is the second half of the lookup, so a lease whose session
    /// is gone (or was replaced) resolves to nothing instead of to a stale entry.
    pub(crate) fn session_for_node(&self, node_id: &str) -> Option<SharedSession> {
        let session_id = {
            let registry = self.registry.lock().expect("registry mutex");
            registry.node(node_id)?.session_id
        };
        let entry = self.sessions.get(&session_id)?;
        if entry.is_closed() || entry.node_id != node_id {
            return None;
        }
        Some(entry)
    }

    /// The stage-appropriate failure response for a request that was never
    /// upgraded and never started SSE (section 9.1).
    pub fn http_failure_response(&self) -> SiteResponse {
        match self.site.failure(FailureStage::HttpPreAuth) {
            StageResponse::Http(response) => response,
            // `Site::failure` only returns the other stages for the other stages.
            _ => SiteResponse::no_store(404, "text/html; charset=utf-8", Vec::new()),
        }
    }

    /// The WebSocket close code a pre-authentication failure must use (section
    /// 9.1: after an upgrade only frames or a Close are legal).
    pub(crate) fn ws_failure_close_code(&self) -> u16 {
        match self.site.failure(FailureStage::WsPreAuth) {
            StageResponse::WsClose(code) => code,
            _ => 1000,
        }
    }

    /// Charges one unauthenticated connection to `ip` (section 9.2).
    pub(crate) fn begin_unauthenticated(
        &self,
        ip: IpAddr,
    ) -> Result<UnauthenticatedConnection, GuardError> {
        self.guards.begin_unauthenticated(ip)
    }

    /// The router serving every endpoint (section 11).
    pub fn router(self: &Arc<Self>) -> Router {
        server::router(self)
    }

    /// Serves the router until the process ends.
    ///
    /// Connection information is required for section 9.2's per-source budgets, so
    /// the service is built with connect info rather than a bare make-service.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let router = self.router();
        // One supervisor for the whole Hub rather than a task per session: the work
        // is a scan of a handful of sessions, and a per-session task would need its
        // own lifetime management on top of it.
        //
        // It holds a `Weak`, not an `Arc`: a supervisor that kept the Hub alive would
        // also keep everything the Hub owns alive — including the durable nonce
        // store's file lock, which is released when the store is *dropped*. That is
        // what the restart tests measure, and a strong reference here made them fail.
        {
            let hub = Arc::downgrade(&self);
            tokio::spawn(async move { Self::supervise_recovery(hub).await });
        }
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    }

    /// §7.3's recovery and §7.4's deadline, for every session, on a timer.
    ///
    /// The Hub has no standing per-session loop — its sessions are driven by carrier
    /// requests — so without this a receive gap is only noticed when the peer
    /// happens to send again. That is enough for a mid-stream hole (the later record
    /// is what reveals it) but **not** for a lost tail block: nothing follows the
    /// last record, the peer's `Fin` names an offset this side cannot reach, and the
    /// requests simply stop. The same timer is what eventually fails such a stream
    /// instead of leaving its reader waiting forever, which is the property §7.3's
    /// deadline exists for.
    async fn supervise_recovery(hub: std::sync::Weak<Self>) {
        let period = Duration::from_millis(RECOVERY_SUPERVISOR_INTERVAL_MS);
        loop {
            tokio::time::sleep(period).await;
            let Some(hub) = hub.upgrade() else {
                // The Hub is gone; so is everything this task could act on.
                return;
            };
            for entry in hub.sessions.snapshot() {
                if entry.is_closed() {
                    continue;
                }
                // §7.5's coalesced `Progress`, on the Hub's own tick: the Hub's
                // readers are relay tasks, so a consumption-driven flush would be
                // late exactly when a stream is stalled.
                if entry.handle.flush_progress() > 0 {
                    entry.flush_outbound();
                }
                entry.resume_stalled_streams();
                hub.fail_unrecoverable_streams(&entry);
            }
        }
    }

    /// Fails every stream whose receive gap outlived §7.3's recovery deadline.
    ///
    /// A gap that has not closed inside the window is not going to close: waiting
    /// would hang the application rather than tell it the transfer was truncated.
    /// Both ends are told — the peer gets a `Reset` so it releases its leg, and the
    /// local reader gets the same verdict through its channel. The node side has the
    /// same rule in its own driver; this is the Hub's half, and it is what makes a
    /// stream whose *tail* was lost fail instead of hanging.
    fn fail_unrecoverable_streams(&self, entry: &SharedSession) {
        let stalled = entry
            .handle
            .stalled_streams(std::time::Instant::now(), REORDER_GAP_TIMEOUT);
        for stream_id in stalled {
            tracing::debug!(
                session = %hex::encode(entry.session_id),
                stream_id,
                "a receive gap outlived its recovery window; failing the stream"
            );
            if let Err(error) = entry
                .handle
                .send_reset(stream_id, wsnet_session::ResetReason::Timeout)
            {
                tracing::debug!(%error, "cannot reset an unrecoverable stream");
            }
            self.on_stream_event(
                entry,
                wsnet_session::SessionEvent::Reset(wsnet_session::ResetFields {
                    stream_id,
                    reason: wsnet_session::ResetReason::Timeout,
                }),
            );
        }
        entry.flush_outbound();
    }

    /// Drops sessions whose absolute expiry has passed.
    ///
    /// Section 5.3 makes an unreachable peer's resources the local side's problem,
    /// so expiry is enforced here rather than waiting for a carrier to notice.
    pub fn reap_expired_sessions(&self) -> usize {
        let now = self.clock.now();
        let expired = self.sessions.expired(now.wall_secs);
        let count = expired.len();
        for entry in expired {
            tracing::debug!(session = %hex::encode(entry.session_id), "session expired");
            self.close_session(&entry.session_id, &entry.epoch, "expired");
        }
        count
    }

    /// Tears a session down, but only for the epoch that still owns it.
    ///
    /// The registry's own `(session_id, epoch)` guard (section 5.5) does the
    /// interesting part: a late teardown from a superseded session is a no-op, so a
    /// fresh lease that replaced it survives.
    pub(crate) fn close_session(&self, session_id: &[u8; 16], epoch: &[u8; 16], reason: &str) {
        let Some(entry) = self.sessions.get(session_id) else {
            return;
        };
        if entry.epoch != *epoch {
            // A newer epoch already owns this id; nothing to tear down.
            return;
        }
        if !self.sessions.remove_if_epoch(session_id, epoch) {
            return;
        }
        entry.closed.store(true, Ordering::SeqCst);
        entry.handle.set_state(SessionState::Closed);
        // Section 5.3: the local side reclaims its resources, so every stream
        // task loses its sink and frees its target socket.
        entry.close_streams();
        let node_id = entry.node_id.clone();
        let released = matches!(
            self.registry
                .lock()
                .expect("registry mutex")
                .unregister(&node_id, session_id, epoch),
            Ok(true)
        );
        match released {
            true => tracing::debug!(%node_id, reason, "node lease released"),
            false => tracing::debug!(
                %node_id,
                "a newer lease owns this node; leaving it registered"
            ),
        }
        // A node that left is a change to every other node's view (section 8), so
        // the surviving sessions are told; a teardown that released nothing
        // changed nothing and sends nothing.
        if released {
            self.broadcast_peer_lists();
        }
    }

    /// Sends every ready session the `PeerList` snapshot it is entitled to see
    /// (section 8).
    ///
    /// Section 4.1 makes `PeerList` a *versioned* snapshot "scoped to what the
    /// caller may see", so the per-caller filtering happens here, in
    /// `Registry::peer_list`, and never in the receiver: a node must not be able
    /// to learn about a service its own ACL rules would refuse. A session that has
    /// not registered is skipped rather than sent an empty truth, because
    /// `PeerList` is only meaningful once a lease exists.
    pub fn broadcast_peer_lists(&self) {
        for entry in self.sessions.snapshot() {
            if entry.is_closed() {
                continue;
            }
            let list = self
                .registry
                .lock()
                .expect("registry mutex")
                .peer_list(&entry.node_id, &self.acl);
            let metadata = peer_list_canonical(&list);
            if let Err(error) = entry.handle.send_peer_list(metadata) {
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    %error,
                    "cannot send a peer list"
                );
                continue;
            }
            entry.flush_outbound();
        }
    }

    // -----------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------

    /// Verifies an `Auth` and creates the session it names (sections 4.4, 5.1).
    ///
    /// The order is the one section 5.1 fixes: bound the input, check the fields,
    /// verify the MAC, and only then atomically register the nonce and create a
    /// usable session. Every failure is returned as an [`AuthFailure`] and becomes
    /// the same site failure appearance at the carrier.
    pub(crate) fn authenticate(
        &self,
        record: &Record,
        peer: IpAddr,
    ) -> Result<AuthSuccess, AuthFailure> {
        if record.kind != MessageKind::Auth || !record.payload.is_empty() {
            return Err(AuthFailure::Malformed);
        }
        let (fields, _presented) =
            AuthFields::from_canonical(&record.metadata).map_err(|_| AuthFailure::Malformed)?;

        let now = self.clock.now();
        self.guards
            .spend_auth_token(peer, now.monotonic_ms)
            .map_err(|_| AuthFailure::RateLimited)?;

        // Section 5.5: a Hub id is a separate trust domain, so an `Auth` that
        // names another Hub never resolves here even when the PSK matches.
        if fields.hub_id != self.hub_id {
            return Err(AuthFailure::UnknownNode);
        }
        let psk = self
            .secrets
            .get(&fields.key_id, &fields.node_id)
            .ok_or(AuthFailure::UnknownNode)?;

        // Section 5.1: the MAC is checked in constant time before the nonce is
        // spent, so forged records cannot burn replay-window entries.
        verify_auth(psk, &record.metadata).map_err(|_| AuthFailure::BadMac)?;
        let capabilities = negotiate_capabilities(&fields.capabilities)
            .map_err(|_| AuthFailure::UnsupportedCapability)?;
        let auth_mac = wsnet_session::auth_mac(psk, &fields);

        {
            let nonce = NonceKey::new(
                self.hub_id.clone(),
                fields.key_id.clone(),
                fields.node_id.clone(),
                fields.nonce,
            );
            self.nonces
                .lock()
                .expect("nonce mutex")
                .register(nonce, fields.ts, now)
                .map_err(AuthFailure::Nonce)?;
        }

        let session_id = fresh_session_id();
        let session_epoch = fresh_epoch();
        // §5.5: this is now the node's session of record. Recording it here,
        // rather than when `Hello` arrives, is what lets a session that a newer
        // authentication has already replaced be refused its `Hello`.
        self.active_sessions
            .lock()
            .expect("active session mutex")
            .insert(fields.node_id.clone(), session_id);
        let authok = AuthOkFields {
            session_id,
            session_epoch,
            attempt_id: fields.attempt_id,
            server_nonce: fresh_nonce(),
            expires_at: now.wall_secs + self.session_ttl_secs,
            capabilities,
        };
        let mac = authok_mac(psk, &auth_mac, &authok);
        let authok_record = Record::new(MessageKind::AuthOk, authok.to_canonical(&mac));

        let keys = Arc::new(session_keys(psk, &fields, &authok));
        let config = SessionConfig::new(
            self.hub_id.clone(),
            fields.node_id.clone(),
            session_id,
            session_epoch,
            Side::Hub,
        );
        let session = Session::new(config, session_keys(psk, &fields, &authok));
        session.handle.set_state(SessionState::Binding);
        let entry = Arc::new(SessionEntry::new(
            session_id,
            session_epoch,
            fields.node_id.clone(),
            fields.key_id.clone(),
            authok.expires_at,
            keys,
            session,
        ));
        self.sessions.insert(Arc::clone(&entry));
        tracing::debug!(
            node = %fields.node_id,
            session = %hex::encode(session_id),
            "session authenticated"
        );

        Ok(AuthSuccess {
            entry,
            authok: authok_record,
        })
    }

    // -----------------------------------------------------------------------
    // Binding
    // -----------------------------------------------------------------------

    /// Verifies a `BindProof` header against the request it arrived on
    /// (section 4.4).
    ///
    /// The proof is refused unless every one of these holds: the session exists,
    /// the proof's expiry is in the future and inside both its own 30-second
    /// budget and the session's expiry, the MAC covers this method, path, body,
    /// and session epoch, and the `bind_nonce` has never been used before.
    pub(crate) fn verify_binding(
        &self,
        method: &str,
        path: &str,
        header: &str,
        body: [u8; 32],
    ) -> Result<SharedSession, BindFailure> {
        let proof = BindProof::parse(header).map_err(BindFailure::Malformed)?;
        let entry = self
            .sessions
            .get(&proof.session_id)
            .ok_or(BindFailure::UnknownSession)?;
        if entry.is_closed() {
            return Err(BindFailure::UnknownSession);
        }

        let now = self.clock.now();
        if proof.expires_at < now.wall_secs {
            return Err(BindFailure::Expired);
        }
        if proof.expires_at > entry.expires_at {
            // Section 4.4: a proof must not outlive the session it binds.
            return Err(BindFailure::Expired);
        }
        if proof.expires_at - now.wall_secs > BIND_PROOF_TTL_SECS as i64 {
            return Err(BindFailure::Expired);
        }

        let target = BindTarget {
            method,
            path,
            hub_id: &self.hub_id,
            session_id: entry.session_id,
            session_epoch: entry.epoch,
            channel_id: proof.channel_id,
            bind_nonce: proof.bind_nonce,
            body_hash: body,
            expires_at: proof.expires_at,
        };
        if !verify_binding_mac(entry.keys.bind_key(), &target, &proof.mac) {
            return Err(BindFailure::BadMac);
        }
        if !self
            .binds
            .lock()
            .expect("bind mutex")
            .claim(proof.bind_nonce, proof.expires_at, now)
        {
            return Err(BindFailure::Replayed);
        }
        Ok(entry)
    }

    // -----------------------------------------------------------------------
    // Leases and events
    // -----------------------------------------------------------------------

    /// Feeds sealed envelopes into a session and arbitrates whatever they produce.
    pub(crate) fn feed_records(&self, entry: &SharedSession, envelopes: &[Vec<u8>]) {
        for envelope in envelopes {
            match entry.handle.feed(envelope) {
                Ok(()) => {}
                // Section 4.2 and section 7.3: a duplicated envelope is normal on
                // a lossy carrier, so it is dropped rather than treated as an
                // attack, and the rest of the batch still counts.
                Err(SessionError::Replay(_)) => tracing::trace!(
                    session = %hex::encode(entry.session_id),
                    "dropping a replayed envelope"
                ),
                // Section 8: an unknown stream is refused explicitly. The engine
                // has already declined to create anything for it, so this is an
                // answer, never a new dial.
                Err(SessionError::UnknownStream(stream_id)) => {
                    tracing::debug!(
                        session = %hex::encode(entry.session_id),
                        stream_id,
                        "resetting a record for an unknown stream"
                    );
                    let _ = entry
                        .handle
                        .send_reset(stream_id, ResetReason::ProtocolError);
                }
                // Section 9.1: a forged or malformed record is counted and
                // dropped; it never reaches business state.
                Err(_) => tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    "dropping an unauthenticated envelope"
                ),
            }
        }
        self.pump_session(entry);
        // Section 7.3's recovery, Hub-to-node. This runs per carrier request rather
        // than per engine event, and that is not a preference: a record that arrives
        // out of order is *buffered* by the receive side without producing an event,
        // so a gap is exactly the case where the event stream goes quiet. An
        // event-driven check therefore never fires when it is needed — measured, not
        // assumed: with the first 16 KiB of a stream dropped, the Hub fed four
        // out-of-order records and emitted no events at all. What the peer keeps
        // sending is the carrier's requests, so that is where the look belongs.
        entry.resume_stalled_streams();
    }

    /// Moves engine output to the downlink fan-out and handles the events a Hub
    /// must respond to.
    pub(crate) fn pump_session(&self, entry: &SharedSession) {
        for _ in 0..MAX_PUMP_ROUNDS {
            let round = entry.drain();
            if round.events.is_empty() && !entry.needs_pump() {
                return;
            }
            for event in round.events {
                self.on_session_event(entry, event);
            }
            if !entry.needs_pump() {
                return;
            }
        }
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            "pump round limit reached"
        );
    }

    fn on_session_event(&self, entry: &SharedSession, event: wsnet_session::SessionEvent) {
        use wsnet_session::SessionEvent as Event;
        match event {
            Event::Hello(fields) => self.on_hello(entry, fields),
            Event::Open(fields) => self.on_open(entry, fields),
            Event::Ping => {
                if entry.handle.send_pong().is_err() {
                    tracing::debug!(session = %hex::encode(entry.session_id), "cannot answer Ping");
                }
            }
            Event::Bye(fields) => {
                tracing::debug!(session = %hex::encode(entry.session_id), reason = %fields.reason, "peer said Bye");
                self.close_session(&entry.session_id, &entry.epoch, "bye");
            }
            Event::Data { .. }
            | Event::Fin(_)
            | Event::Reset(_)
            | Event::Progress(_)
            | Event::Ready(_)
            // A Hub-initiated stream (the relay bridge) is answered by the peer
            // with an `OpenResult` that only the task serving that stream can
            // act on, so it is routed like the stream's other events.
            | Event::OpenResult(_) => {
                // Section 7.1: every leg of a stream keeps its own local mapping,
                // so a stream event belongs to the task that owns that stream's
                // socket rather than to the session's business logic.
                self.on_stream_event(entry, event);
            }
            Event::Datagram { metadata, payload } => {
                // Section 4.1 puts the route in the datagram's own metadata, so a
                // datagram whose metadata does not name a live route is dropped and
                // logged rather than answered (section 7.4 drops an unmapped
                // datagram instead of inventing an association for it).
                match DatagramFields::from_canonical(&metadata) {
                    Ok(fields) => {
                        self.route_datagram(entry, fields.stream_id, Event::Datagram { metadata, payload })
                    }
                    Err(error) => tracing::debug!(
                        session = %hex::encode(entry.session_id),
                        %error,
                        "dropping a datagram whose metadata does not parse"
                    ),
                }
            }
            Event::StateChanged(state) => {
                tracing::trace!(
                    session = %hex::encode(entry.session_id),
                    state = state_name(state),
                    "session state changed"
                );
            }
            Event::QueryResult(fields) => self.on_query_result(entry, fields),
            Event::Resume(fields) => self.on_resume(entry, fields),
            Event::Dropped { packet_no } => {
                tracing::trace!(packet_no, "dropped a replayed envelope");
            }
            other => {
                tracing::trace!(
                    session = %hex::encode(entry.session_id),
                    event = ?other,
                    "unhandled session event"
                );
            }
        }
    }

    /// Answers a `Resume` from section 7.3's in-session recovery.
    ///
    /// The node's receive side asks for the bytes after the last offset it holds
    /// contiguously; the engine re-sends them from the blocks it retained, with a
    /// new `packet_no` and the same stream, offset and payload. Nothing here can
    /// dial anything: a `Resume` never reaches the `Open` path, so section 7.3's
    /// "never a second target socket" holds by construction rather than by a check.
    ///
    /// A `Resume` for a stream the Hub does not own is ignored rather than answered
    /// with a `Reset`. A stale request for a stream that has already finished is not
    /// a protocol violation, and answering it would turn a harmless race into a
    /// killed stream — the same reasoning `on_stream_event` uses for a `Reset`.
    fn on_resume(&self, entry: &SharedSession, fields: ResumeFields) {
        let handle = &entry.handle;
        if handle.offsets(fields.stream_id).is_none() {
            tracing::debug!(
                session = %hex::encode(entry.session_id),
                stream_id = fields.stream_id,
                "ignoring a resume for a stream this session no longer has"
            );
            return;
        }
        match handle.retransmit_from(fields.stream_id, fields.received_offset) {
            Ok(resent) => {
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    stream_id = fields.stream_id,
                    received_offset = fields.received_offset,
                    resent,
                    "answered a resume"
                );
                entry.flush_outbound();
            }
            Err(error) => tracing::debug!(
                session = %hex::encode(entry.session_id),
                stream_id = fields.stream_id,
                %error,
                "cannot answer a resume"
            ),
        }
    }

    /// Answers a `QueryResult` from §5.2's operation table.
    ///
    /// §5.2 lets a client whose `Open` timed out ask again rather than guess
    /// whether the operation ran, and is explicit that only a valid result may
    /// be turned into a local success. A settled operation is therefore answered
    /// with the status it settled with; a pending one is answered with nothing,
    /// because inventing a status for work that is still running would either
    /// claim a success that does not exist or a failure that has not happened.
    fn on_query_result(&self, entry: &SharedSession, fields: OpenResultFields) {
        match entry.query_open(&fields.request_id) {
            Some(OperationState::Settled(outcome)) => {
                let (status, detail) = crate::session::query_answer(&outcome);
                // A success is only replayable while the stream it names is still
                // live; a stream that has since ended must not be resurrected.
                let (status, detail) = if status == OpenStatus::Ok
                    && entry.handle.offsets(fields.stream_id).is_none()
                {
                    (
                        OpenStatus::Conflict,
                        "the operation completed but its stream is gone".to_string(),
                    )
                } else {
                    (status, detail)
                };
                // The answer belongs to the stream the query named, not to the
                // original attempt's: the query carries the client's own id.
                let result = OpenResultFields {
                    request_id: fields.request_id,
                    stream_id: fields.stream_id,
                    status,
                    detail,
                };
                if let Err(error) = entry.handle.send_open_result(&result) {
                    tracing::debug!(
                        session = %hex::encode(entry.session_id),
                        %error,
                        "cannot answer QueryResult"
                    );
                }
                entry.flush_outbound();
            }
            Some(OperationState::Pending) => tracing::debug!(
                session = %hex::encode(entry.session_id),
                request_id = %hex::encode(fields.request_id),
                "QueryResult for an operation that is still in flight"
            ),
            None => tracing::debug!(
                session = %hex::encode(entry.session_id),
                request_id = %hex::encode(fields.request_id),
                "QueryResult for an unknown operation"
            ),
        }
    }

    /// Routes one datagram to the task that owns its route (section 7.4).
    ///
    /// A route is a task, so this is the same routing rule as any other stream
    /// event; the difference is only that the stream id has to be read out of the
    /// datagram's metadata first, because a `Datagram` record carries no `Data`
    /// style envelope of its own.
    fn route_datagram(&self, entry: &SharedSession, stream_id: u64, event: wsnet_session::SessionEvent) {
        if entry.route_stream_event(stream_id, event) {
            return;
        }
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            stream_id,
            "dropping a datagram for a route that is not live"
        );
    }

    /// Routes one stream event to its task, or refuses the stream (section 8).
    ///
    /// Section 8 keeps an unknown stream from creating anything new: it is
    /// answered with an authenticated `Reset` while every other stream stays
    /// usable. A `Reset` for a stream nobody owns is the peer's own teardown
    /// arriving late, so it is dropped rather than answered with a second one,
    /// which two implementations of this rule would otherwise ping-pong forever.
    fn on_stream_event(&self, entry: &SharedSession, event: wsnet_session::SessionEvent) {
        use wsnet_session::SessionEvent as Event;
        let stream_id = match &event {
            Event::Data { stream_id, .. }
            | Event::Fin(wsnet_session::FinFields { stream_id, .. })
            | Event::Reset(wsnet_session::ResetFields { stream_id, .. })
            | Event::Progress(wsnet_session::ProgressFields { stream_id, .. })
            | Event::Ready(wsnet_session::ReadyFields { stream_id })
            | Event::OpenResult(wsnet_session::OpenResultFields { stream_id, .. }) => *stream_id,
            // The caller only routes the variants listed here.
            _ => return,
        };
        let was_reset = matches!(event, Event::Reset(_));
        if entry.route_stream_event(stream_id, event) {
            return;
        }
        if was_reset {
            tracing::trace!(
                session = %hex::encode(entry.session_id),
                stream_id,
                "a reset arrived for a stream that is already gone"
            );
            return;
        }
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            stream_id,
            "resetting an event for an unknown stream"
        );
        let _ = entry
            .handle
            .send_reset(stream_id, ResetReason::ProtocolError);
        entry.flush_outbound();
    }

    /// Whether this session is still the newest one for its node (§5.5).
    ///
    /// A session that has been replaced answers `false`, which is what stops it
    /// from re-registering after a reconnect superseded it.
    fn is_active_session(&self, node_id: &str, session_id: &[u8; 16]) -> bool {
        self.active_sessions
            .lock()
            .expect("active session mutex")
            .get(node_id)
            .is_some_and(|current| current == session_id)
    }

    /// Section 5.3: `Hello` registers the node, and only `HelloOk` lifts the
    /// business barrier.
    fn on_hello(&self, entry: &SharedSession, fields: HelloFields) {
        // Section 5.5: a node has one active lease, and a reconnect replaces the
        // session that came before it. `register_ready` alone could not express
        // that: it unconditionally overwrote the lease, so a *superseded* session
        // that was still connected could resend `Hello` and take the lease back
        // — resurrecting the services it had registered and contradicting the
        // rule that a late callback must never overturn a newer registration.
        //
        // The newest authenticated session for this node is therefore the only
        // one allowed to register, and it is the one that just authenticated.
        if !self.is_active_session(&entry.node_id, &entry.session_id) {
            tracing::warn!(
                node = %entry.node_id,
                session = %hex::encode(entry.session_id),
                "refusing a Hello from a session that a newer one replaced"
            );
            let _ = entry.handle.send_bye("a newer session replaced this one");
            self.close_session(&entry.session_id, &entry.epoch, "superseded session");
            return;
        }

        let accepted = match negotiate_capabilities(&fields.capabilities) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                // Section 4.1: an unknown required capability is refused, never
                // silently downgraded.
                tracing::warn!(node = %entry.node_id, %error, "refusing Hello");
                let _ = entry.handle.send_bye("unsupported capability");
                self.close_session(&entry.session_id, &entry.epoch, "capability refused");
                return;
            }
        };

        {
            let mut registry = self.registry.lock().expect("registry mutex");
            if registry.register_ready(&entry.node_id, entry.session_id, entry.epoch) {
                tracing::debug!(node = %entry.node_id, "a newer session replaced an earlier lease");
            }
            for service in &fields.services {
                match registry.publish(
                    &entry.node_id,
                    &entry.session_id,
                    &entry.epoch,
                    &service.name,
                    service.proto,
                    &service.target,
                ) {
                    Ok(revision) => tracing::debug!(
                        node = %entry.node_id,
                        service = %service.name,
                        revision,
                        "service published"
                    ),
                    // A malformed service entry is refused on its own; it must not
                    // take the rest of the registration down with it.
                    Err(error) => tracing::warn!(
                        node = %entry.node_id,
                        service = %service.name,
                        %error,
                        "refusing service registration"
                    ),
                }
            }
        }

        entry.handle.set_state(SessionState::HelloPending);
        // The negotiated list is remembered so a later route can ask whether *this*
        // peer understands it (§7.4's route-bound datagrams, see `on_open`).
        entry.set_capabilities(accepted.clone());
        let hello_ok = HelloOkFields {
            request_id: fields.request_id,
            capabilities: accepted,
        };
        if let Err(error) = entry.handle.send_hello_ok(&hello_ok) {
            tracing::warn!(node = %entry.node_id, %error, "cannot answer Hello");
            self.close_session(&entry.session_id, &entry.epoch, "hello failed");
            return;
        }
        entry.flush_outbound();
        // Section 8: registration changed the directory, so every session — the
        // newcomer included — gets a snapshot of what it may now discover. Sending
        // it here rather than on a timer keeps the barrier's guarantee: a caller
        // that has seen `HelloOk` may already rely on the directory it was given.
        self.broadcast_peer_lists();
    }

    /// Turns an `Open` into an `OpenResult`, authorising before anything else.
    ///
    /// An authorised [`ExitPlan::HubExit`] is handed to the egress data plane,
    /// which dials and answers asynchronously so that a slow target cannot block
    /// the carrier that delivered the `Open` (section 7.1's ten-second leg
    /// budget). An authorised [`ExitPlan::ServiceExit`] or
    /// [`ExitPlan::NodeExit`] is handed to the relay bridge, which terminates the
    /// leg on the publishing node's own session for the same reason.
    ///
    /// An authorised [`ExitPlan::Relay`] is bridged to the *first* hop with the
    /// remaining chain attached to that leg's own `Open`, which is what makes the
    /// star-shaped return path of section 7.1 work: the hop hands the flow back
    /// here rather than dialling the target itself.
    fn on_open(&self, entry: &SharedSession, fields: OpenFields) {
        // Section 5.2 is arbitrated here, before anything is dialled: the table
        // is what turns "the node resends the same `Open` because the answer was
        // lost" into zero extra dials instead of two connections to the target.
        let hash = OperationHash::of(&open_operation_bytes(
            &fields.destination,
            fields.proto,
            &fields.via,
        ));
        match entry.begin_open(fields.request_id, hash) {
            Ok(Admit::Execute) => {}
            Ok(Admit::AlreadyPending) => {
                // An identical operation is in flight and will answer on this
                // same session, so answering here would duplicate the reply.
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    request_id = %hex::encode(fields.request_id),
                    "an identical Open is already in flight; not dialling again"
                );
                return;
            }
            Ok(Admit::Cached(outcome)) => {
                let (status, detail) = crate::session::retry_answer(&outcome);
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    request_id = %hex::encode(fields.request_id),
                    status = status.as_str(),
                    "answering a retried Open from the operation table"
                );
                self.refuse_open(entry, &fields, status, &detail);
                return;
            }
            Err(error) => {
                // A reused `request_id` with different content (§5.2) and an
                // exhausted table are both answered with a conflict: the node
                // learns that this id may not be executed, and nothing dials.
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    request_id = %hex::encode(fields.request_id),
                    %error,
                    "refusing an Open the operation table will not admit"
                );
                self.refuse_open(
                    entry,
                    &fields,
                    OpenStatus::Conflict,
                    "the request_id is not available for this operation",
                );
                return;
            }
        }

        match self.authorize_open(&entry.node_id, &fields) {
            Ok(ExitPlan::HubExit { host, port }) => {
                crate::dataplane::spawn_hub_exit(self, entry, &fields, host, port);
            }
            // Section 7.6: the node named by the destination is the final leg, so
            // the stream is bridged to that node's session rather than dialled
            // from here.
            Ok(ExitPlan::ServiceExit { node_id, .. }) | Ok(ExitPlan::NodeExit { node_id, .. }) => {
                // §7.4/§7.6: on a *service* route the caller has no address to name —
                // the target lives in the publisher's own configuration and the
                // directory deliberately does not disclose it — so the datagrams carry
                // no address and the route's `Open` decides. That shape is only
                // readable by a peer that negotiated it, and this is the one place
                // that can see both ends of the route, so the check lives here rather
                // than being assumed at either end.
                if fields.proto == wsnet_routing::Proto::Udp
                    && matches!(fields.destination, wsnet_routing::Destination::Service { .. })
                {
                    let caller_ready = entry.has_capability(CAPABILITY_DATAGRAM_ROUTE);
                    let publisher_ready = self
                        .session_for_node(&node_id)
                        .map(|session| session.has_capability(CAPABILITY_DATAGRAM_ROUTE))
                        // A publisher with no live session is answered by the bridge
                        // itself, so this is not the place to report it offline.
                        .unwrap_or(true);
                    if !caller_ready || !publisher_ready {
                        let who = if caller_ready { "exit" } else { "caller" };
                        tracing::debug!(
                            session = %hex::encode(entry.session_id),
                            node = %node_id,
                            who,
                            "refusing a datagram route to a peer without {CAPABILITY_DATAGRAM_ROUTE}"
                        );
                        self.refuse_open(
                            entry,
                            &fields,
                            OpenStatus::Denied,
                            "a udp service route needs a peer that carries route-bound datagrams",
                        );
                        return;
                    }
                }
                crate::relay::spawn_relay(self, entry, &fields, &node_id);
            }
            // Section 7.1's chain: the first hop is asked to continue the path.
            Ok(ExitPlan::Relay { hops }) => {
                crate::relay::spawn_relay_chain(self, entry, &fields, &hops);
            }
            Err(refusal) => self.refuse_open(entry, &fields, refusal.status, refusal.detail),
        }
    }

    /// Answers an `Open` that will never carry traffic.
    ///
    /// A non-`Ok` status makes the engine drop the stream state, so a refused
    /// `Open` leaves nothing registered for a later event to find.
    pub(crate) fn refuse_open(
        &self,
        entry: &SharedSession,
        fields: &OpenFields,
        status: OpenStatus,
        detail: &str,
    ) {
        self.answer_open(entry, fields, status, detail);
    }

    /// Sends one `OpenResult` and settles §5.2's operation record with it.
    ///
    /// Every terminal answer about an `Open` goes through here, so the table
    /// always knows how the operation ended and a retry can be answered without
    /// touching the exit again.
    pub(crate) fn answer_open(
        &self,
        entry: &SharedSession,
        fields: &OpenFields,
        status: OpenStatus,
        detail: &str,
    ) {
        let result = OpenResultFields {
            request_id: fields.request_id,
            stream_id: fields.stream_id,
            status,
            detail: detail.to_string(),
        };
        if let Err(error) = entry.handle.send_open_result(&result) {
            tracing::debug!(
                session = %hex::encode(entry.session_id),
                %error,
                "cannot answer Open"
            );
        }
        entry.settle_open(fields.request_id, status, detail);
        entry.flush_outbound();
    }

    /// Decides whether an `Open` may proceed, and to which exit leg (sections 7.1,
    /// 7.6, 9.3).
    ///
    /// The order matters and is the design's:
    ///
    /// 1. the destination union must be valid;
    /// 2. the `via` chain must be a chain (section 7.1's loops, duplicates, hop
    ///    budget, and publisher checks);
    /// 3. the ACL must permit this caller, action, and target, with
    ///    `NodeAddressTarget` requiring its own `connect_node_address` rule, so a
    ///    service rule can never grant raw address access (section 7.6);
    /// 4. a named service must resolve to a live lease with a matching protocol
    ///    and revision;
    /// 5. every relay hop must be both enabled by `relay_allow` and permitted by
    ///    its own `relay` rule (section 9.3 makes `relay_allow` a capability
    ///    switch, not a full authorisation).
    ///
    /// A refusal is never a fallback: no path re-derives the destination or
    /// quietly dials directly when a check fails.
    pub fn authorize_open(
        &self,
        caller: &str,
        fields: &OpenFields,
    ) -> Result<ExitPlan, OpenRefusal> {
        if fields.destination.validate().is_err() {
            return Err(OpenRefusal::denied(DETAIL_INVALID_DESTINATION));
        }
        if let Err(error) = validate_chain(caller, &fields.via, &fields.destination) {
            return Err(OpenRefusal::denied(match error {
                RouteError::TooManyHops { .. } => DETAIL_CHAIN_TOO_LONG,
                RouteError::DuplicateHop(_) => DETAIL_CHAIN_DUPLICATE,
                RouteError::SelfLoop(_) => DETAIL_CHAIN_LOOP,
                RouteError::DestinationInPath(_) => DETAIL_CHAIN_PUBLISHER,
                RouteError::NotASlug(_) | RouteError::InvalidPattern(_) => DETAIL_CHAIN_INVALID,
            }));
        }

        let (action, node, service, ip, port) = match &fields.destination {
            Destination::Address { host, port } => (
                wsnet_routing::AclAction::ConnectAddress,
                None,
                None,
                host.parse::<IpAddr>().ok(),
                Some(*port),
            ),
            Destination::Service { node, name, .. } => (
                wsnet_routing::AclAction::ConnectService,
                Some(node.as_str()),
                Some(name.as_str()),
                None,
                None,
            ),
            Destination::NodeAddress { node, host, port } => (
                wsnet_routing::AclAction::ConnectNodeAddress,
                Some(node.as_str()),
                None,
                host.parse::<IpAddr>().ok(),
                Some(*port),
            ),
        };
        let query = AclQuery {
            caller,
            action,
            node,
            service,
            ip,
            port,
            proto: fields.proto,
        };
        if !self.acl.check(&query).is_allowed() {
            return Err(OpenRefusal::denied(DETAIL_ACL_DENIED));
        }

        if !fields.via.is_empty() {
            for hop in &fields.via {
                if !self.relay.is_allowed(hop) {
                    return Err(OpenRefusal::denied(DETAIL_RELAY_NOT_ALLOWED));
                }
                let relay_query = AclQuery {
                    caller,
                    action: wsnet_routing::AclAction::Relay,
                    node: Some(hop.as_str()),
                    service: None,
                    ip: None,
                    port: None,
                    proto: fields.proto,
                };
                if !self.acl.check(&relay_query).is_allowed() {
                    return Err(OpenRefusal::denied(DETAIL_RELAY_ACL_DENIED));
                }
            }
            return Ok(ExitPlan::Relay {
                hops: fields.via.clone(),
            });
        }

        match &fields.destination {
            Destination::Service {
                node,
                name,
                revision,
            } => {
                let registry = self.registry.lock().expect("registry mutex");
                let lease = registry
                    .lookup(node, name)
                    .ok_or_else(|| OpenRefusal::offline(DETAIL_SERVICE_OFFLINE))?;
                if lease.proto != fields.proto {
                    return Err(OpenRefusal::refused(DETAIL_SERVICE_PROTO));
                }
                if let Some(pinned) = revision {
                    if *pinned != lease.revision {
                        return Err(OpenRefusal::refused(DETAIL_SERVICE_STALE));
                    }
                }
                Ok(ExitPlan::ServiceExit {
                    node_id: lease.node_id.clone(),
                    service_name: lease.service_name.clone(),
                    target: lease.target.clone(),
                    revision: lease.revision,
                })
            }
            Destination::NodeAddress { node, host, port } => {
                // Section 7.6: a raw address is reached *in that node's view*, so
                // the node must have a live lease even though its own ACL rules
                // were already checked above.
                if self
                    .registry
                    .lock()
                    .expect("registry mutex")
                    .node(node)
                    .is_none()
                {
                    return Err(OpenRefusal::offline(DETAIL_SERVICE_OFFLINE));
                }
                Ok(ExitPlan::NodeExit {
                    node_id: node.clone(),
                    host: host.clone(),
                    port: *port,
                })
            }
            Destination::Address { host, port } => Ok(ExitPlan::HubExit {
                host: host.clone(),
                port: *port,
            }),
        }
    }
}

/// Builds the canonical `PeerList` metadata a node's directory reads (section 8).
///
/// The shape is the one the node parses —
/// `{"hub":..,"services":[{"name":..,"node":..,"proto":..,"revision":..}],"version":..}`
/// — and it is built from [`Registry::peer_list`], so it already contains only
/// what that caller may discover. The list is a routing hint, never a
/// permission: the Hub still authorises every `Open` on its own.
///
/// Both revisions are unsigned, so they use `Canonical::u64_decimal`: section 4.1
/// carries signature-relevant unsigned integers as decimal strings, and a value
/// written as a JSON number would be rejected by the reader.
pub(crate) fn peer_list_canonical(list: &PeerList) -> Canonical {
    let mut services = Vec::new();
    for node in &list.nodes {
        for service in &node.services {
            services.push(Canonical::object([
                ("name", Canonical::str(service.service_name.clone())),
                ("node", Canonical::str(service.node_id.clone())),
                ("proto", Canonical::str(service.proto.as_str())),
                ("revision", Canonical::u64_decimal(service.revision)),
            ]));
        }
    }
    Canonical::object([
        ("hub", Canonical::str(list.hub_id.clone())),
        ("services", Canonical::Array(services)),
        ("version", Canonical::u64_decimal(list.revision)),
    ])
}

/// Why a `BindProof` was refused.
#[derive(Debug)]
pub(crate) enum BindFailure {
    /// The header could not be parsed.
    Malformed(BindProofError),
    /// No such session, or it is already torn down.
    UnknownSession,
    /// The proof is outside its validity window.
    Expired,
    /// The MAC did not verify, which includes a proof used on another path.
    BadMac,
    /// The `bind_nonce` was already spent.
    Replayed,
}

impl BindFailure {
    /// A log-safe explanation; never sent to a peer (section 9.1).
    pub(crate) fn reason(&self) -> String {
        match self {
            BindFailure::Malformed(error) => format!("malformed bind proof: {error}"),
            BindFailure::UnknownSession => "unknown session".to_string(),
            BindFailure::Expired => "expired bind proof".to_string(),
            BindFailure::BadMac => "bind mac mismatch".to_string(),
            BindFailure::Replayed => "replayed bind nonce".to_string(),
        }
    }
}

impl From<BindProofError> for BindFailure {
    fn from(error: BindProofError) -> Self {
        BindFailure::Malformed(error)
    }
}

/// Parses and validates the configured listen address (section 9.3).
///
/// Only loopback is accepted. `localhost` is resolved to `127.0.0.1` so a
/// developer document does not need to be rewritten, but any other host name is
/// refused rather than looked up: resolving a name here would make the security
/// property depend on DNS.
fn parse_listen(value: &str) -> Result<SocketAddr, HubStartError> {
    let (host, port_text) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| HubStartError::InvalidListen(value.to_string()))?;
        (
            host,
            tail.strip_prefix(':')
                .ok_or_else(|| HubStartError::InvalidListen(value.to_string()))?,
        )
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| HubStartError::InvalidListen(value.to_string()))?;
        if host.contains(':') {
            // An unbracketed IPv6 literal is ambiguous with the port separator.
            return Err(HubStartError::InvalidListen(value.to_string()));
        }
        (host, port)
    };
    let port = port_text
        .parse::<u16>()
        .map_err(|_| HubStartError::InvalidListen(value.to_string()))?;
    let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        host.parse()
            .map_err(|_| HubStartError::InvalidListen(value.to_string()))?
    };
    if !ip.is_loopback() {
        return Err(HubStartError::NonLoopbackListen(value.to_string()));
    }
    Ok(SocketAddr::new(ip, port))
}

/// A duration helper for the carriers' bounded waits.
pub(crate) fn handshake_budget() -> Duration {
    Duration::from_millis(wsnet_limits::HANDSHAKE_TIMEOUT_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_limits::{MAX_CHAIN_HOPS, PSK_LEN};
    use wsnet_routing::{AclAction, AclRule, Proto as RouteProto};

    const SID: [u8; 16] = [0x51; 16];
    const EPOCH: [u8; 16] = [0x6E; 16];

    fn psk() -> Psk {
        Psk::from_bytes([0x42; PSK_LEN])
    }

    fn config() -> ServerConfig {
        ServerConfig {
            server: ServerSection {
                hub_id: "hub-a".into(),
                listen: "127.0.0.1:8443".into(),
                ..ServerSection::default()
            },
            ..ServerConfig::default()
        }
    }

    fn rule(caller: &str, action: AclAction, node: Option<&str>, service: Option<&str>) -> AclRule {
        AclRule {
            caller: caller.into(),
            action,
            allow: true,
            node: node.map(Into::into),
            service: service.map(Into::into),
            host_cidr: None,
            ports: None,
            proto: None,
        }
    }

    fn hub_with(rules: Vec<AclRule>, relay: Vec<&str>) -> Hub {
        let mut config = config();
        config.acl = rules;
        config.server.relay_allow = relay.into_iter().map(|s| s.to_string()).collect();
        Hub::new(config, NodeSecrets::new().with("client-a", "a-1", psk())).unwrap()
    }

    fn open(destination: Destination, via: Vec<&str>) -> OpenFields {
        OpenFields {
            request_id: [1u8; 16],
            stream_id: 1,
            proto: RouteProto::Tcp,
            destination,
            via: via.into_iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_non_loopback_listener_is_refused_at_construction() {
        for listen in ["0.0.0.0:8443", "192.168.1.10:8443", "[::]:8443"] {
            let mut config = config();
            config.server.listen = listen.to_string();
            let error = Hub::new(config, NodeSecrets::new()).unwrap_err();
            assert!(
                matches!(error, HubStartError::NonLoopbackListen(_)),
                "{listen} produced {error:?}"
            );
        }
        // ...even when an allowlist would otherwise satisfy the configuration.
        let mut config = config();
        config.server.listen = "0.0.0.0:8443".into();
        config.server.allow_from = vec!["10.0.0.0/8".into()];
        assert!(matches!(
            Hub::new(config, NodeSecrets::new()).unwrap_err(),
            HubStartError::NonLoopbackListen(_)
        ));
    }

    #[test]
    fn loopback_forms_are_accepted() {
        for listen in ["127.0.0.1:8443", "localhost:8443", "[::1]:8443"] {
            let mut config = config();
            config.server.listen = listen.to_string();
            assert!(Hub::new(config, NodeSecrets::new()).is_ok(), "{listen}");
        }
        let mut config = config();
        config.server.listen = "example.com:8443".into();
        assert!(matches!(
            Hub::new(config, NodeSecrets::new()).unwrap_err(),
            HubStartError::InvalidListen(_)
        ));
    }

    #[test]
    fn an_empty_acl_denies_every_kind_of_open() {
        let hub = hub_with(vec![], vec![]);
        for destination in [
            Destination::address("example.com", 443),
            Destination::service("client-b", "web"),
            Destination::node_address("client-b", "10.0.0.1", 22),
        ] {
            let refusal = hub.authorize_open("client-a", &open(destination, vec![]));
            assert_eq!(refusal.unwrap_err().status, OpenStatus::Denied);
        }
    }

    #[test]
    fn a_permitted_address_resolves_to_a_hub_exit() {
        let hub = hub_with(
            vec![rule("client-a", AclAction::ConnectAddress, None, None)],
            vec![],
        );
        let plan = hub
            .authorize_open(
                "client-a",
                &open(Destination::address("example.com", 443), vec![]),
            )
            .unwrap();
        assert_eq!(
            plan,
            ExitPlan::HubExit {
                host: "example.com".into(),
                port: 443
            }
        );
    }

    #[test]
    fn a_service_rule_does_not_grant_raw_node_addresses() {
        let hub = hub_with(
            vec![rule(
                "client-a",
                AclAction::ConnectService,
                Some("client-b"),
                Some("web"),
            )],
            vec![],
        );
        let refusal = hub
            .authorize_open(
                "client-a",
                &open(
                    Destination::node_address("client-b", "127.0.0.1", 22),
                    vec![],
                ),
            )
            .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
        assert_eq!(refusal.detail, DETAIL_ACL_DENIED);

        // With its own rule the same target resolves.
        let hub = hub_with(
            vec![rule(
                "client-a",
                AclAction::ConnectNodeAddress,
                Some("client-b"),
                None,
            )],
            vec![],
        );
        // A raw address is reached in the named node's view, so it must have a
        // live lease (section 7.6).
        assert_eq!(
            hub.authorize_open(
                "client-a",
                &open(
                    Destination::node_address("client-b", "127.0.0.1", 22),
                    vec![]
                )
            )
            .unwrap_err()
            .status,
            OpenStatus::Offline
        );
        {
            let mut registry = hub.registry.lock().unwrap();
            registry.register_ready("client-b", SID, EPOCH);
        }
        assert_eq!(
            hub.authorize_open(
                "client-a",
                &open(
                    Destination::node_address("client-b", "127.0.0.1", 22),
                    vec![]
                )
            )
            .unwrap(),
            ExitPlan::NodeExit {
                node_id: "client-b".into(),
                host: "127.0.0.1".into(),
                port: 22
            }
        );
    }

    #[test]
    fn an_unpublished_service_is_offline_and_a_stale_revision_is_refused() {
        let hub = hub_with(
            vec![rule(
                "client-a",
                AclAction::ConnectService,
                Some("client-b"),
                Some("web"),
            )],
            vec![],
        );
        let refusal = hub
            .authorize_open(
                "client-a",
                &open(Destination::service("client-b", "web"), vec![]),
            )
            .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Offline);

        // Publish it, and the same request resolves to the publisher's target.
        {
            let mut registry = hub.registry.lock().unwrap();
            registry.register_ready("client-b", SID, EPOCH);
            registry
                .publish(
                    "client-b",
                    &SID,
                    &EPOCH,
                    "web",
                    RouteProto::Tcp,
                    "127.0.0.1:8080",
                )
                .unwrap();
        }
        assert_eq!(
            hub.authorize_open(
                "client-a",
                &open(Destination::service("client-b", "web"), vec![])
            )
            .unwrap(),
            ExitPlan::ServiceExit {
                node_id: "client-b".into(),
                service_name: "web".into(),
                target: "127.0.0.1:8080".into(),
                revision: 1
            }
        );

        // A pinned revision that no longer matches is refused rather than
        // re-resolved onto whatever is published now (section 7.6).
        let mut pinned = open(Destination::service("client-b", "web"), vec![]);
        pinned.destination = Destination::Service {
            node: "client-b".into(),
            name: "web".into(),
            revision: Some(9),
        };
        assert_eq!(
            hub.authorize_open("client-a", &pinned).unwrap_err().status,
            OpenStatus::Refused
        );
    }

    #[test]
    fn bad_via_chains_are_refused_before_any_acl_question() {
        let hub = hub_with(vec![], vec!["client-b"]);
        let too_long: Vec<&str> = vec!["h1", "h2", "h3", "h4", "h5"];
        assert_eq!(too_long.len(), MAX_CHAIN_HOPS + 1);

        for (via, expected) in [
            (vec!["client-a"], DETAIL_CHAIN_LOOP),
            (vec!["client-b", "client-b"], DETAIL_CHAIN_DUPLICATE),
            (too_long, DETAIL_CHAIN_TOO_LONG),
            (vec!["not a slug"], DETAIL_CHAIN_INVALID),
        ] {
            let refusal = hub
                .authorize_open(
                    "client-a",
                    &open(Destination::address("example.com", 443), via),
                )
                .unwrap_err();
            assert_eq!(refusal.status, OpenStatus::Denied);
            assert_eq!(refusal.detail, expected);
        }
    }

    #[test]
    fn a_valid_chain_still_needs_relay_permission() {
        // `relay_allow` names the hop, but no `[[acl]]` relay rule exists.
        let hub = hub_with(
            vec![rule("client-a", AclAction::ConnectAddress, None, None)],
            vec!["client-b"],
        );
        let refusal = hub
            .authorize_open(
                "client-a",
                &open(Destination::address("example.com", 443), vec!["client-b"]),
            )
            .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
        assert_eq!(refusal.detail, DETAIL_RELAY_ACL_DENIED);

        // Without `relay_allow` the same chain is refused earlier.
        let hub = hub_with(
            vec![
                rule("client-a", AclAction::ConnectAddress, None, None),
                rule("client-a", AclAction::Relay, Some("client-b"), None),
            ],
            vec![],
        );
        assert_eq!(
            hub.authorize_open(
                "client-a",
                &open(Destination::address("example.com", 443), vec!["client-b"])
            )
            .unwrap_err()
            .detail,
            DETAIL_RELAY_NOT_ALLOWED
        );

        // With both gates open the chain resolves to a relay plan.
        let hub = hub_with(
            vec![
                rule("client-a", AclAction::ConnectAddress, None, None),
                rule("client-a", AclAction::Relay, Some("client-b"), None),
            ],
            vec!["client-b"],
        );
        assert_eq!(
            hub.authorize_open(
                "client-a",
                &open(Destination::address("example.com", 443), vec!["client-b"])
            )
            .unwrap(),
            ExitPlan::Relay {
                hops: vec!["client-b".into()]
            }
        );
    }

    #[test]
    fn a_service_chain_must_not_name_the_publisher() {
        let hub = hub_with(
            vec![rule(
                "client-a",
                AclAction::ConnectService,
                Some("client-b"),
                Some("web"),
            )],
            vec![],
        );
        let refusal = hub
            .authorize_open(
                "client-a",
                &open(Destination::service("client-b", "web"), vec!["client-b"]),
            )
            .unwrap_err();
        assert_eq!(refusal.detail, DETAIL_CHAIN_PUBLISHER);
    }

    #[test]
    fn an_invalid_destination_is_refused() {
        let hub = hub_with(
            vec![rule("client-a", AclAction::ConnectAddress, None, None)],
            vec![],
        );
        let mut fields = open(Destination::address("example.com", 443), vec![]);
        fields.destination = Destination::address("example.com", 0);
        assert_eq!(
            hub.authorize_open("client-a", &fields).unwrap_err().detail,
            DETAIL_INVALID_DESTINATION
        );
    }

    #[test]
    fn node_secrets_refuse_a_key_that_belongs_to_another_node_or_hub() {
        let secrets = NodeSecrets::new().with("client-a", "a-1", psk());
        assert!(secrets.get("a-1", "client-a").is_some());
        assert!(secrets.get("a-1", "client-b").is_none());
        assert!(secrets.get("a-2", "client-a").is_none());
        assert_eq!(secrets.len(), 1);
        assert!(!secrets.is_empty());
    }

    #[test]
    fn a_hub_without_credentials_starts_but_registers_nobody() {
        // A Hub with no credentials accepts nobody, but it must still start: the
        // refusal belongs to the authentication path, not to construction.
        let hub = Hub::new(config(), NodeSecrets::new()).unwrap();
        assert!(!hub.is_node_registered("client-a"));
        assert_eq!(hub.registered_node_count(), 0);
        assert_eq!(hub.session_count(), 0);
    }

    /// Section 8: the snapshot a node's directory reads carries the fields it
    /// parses, and it is filtered by the caller's own ACL rather than handed out
    /// whole.
    #[test]
    fn the_peer_list_snapshot_is_canonical_and_acl_scoped() {
        let hub = hub_with(
            vec![rule(
                "client-b",
                AclAction::ConnectService,
                Some("client-a"),
                Some("web"),
            )],
            vec![],
        );
        {
            let mut registry = hub.registry.lock().expect("registry mutex");
            assert!(!registry.register_ready("client-a", SID, EPOCH));
            registry
                .publish("client-a", &SID, &EPOCH, "web", RouteProto::Tcp, "127.0.0.1:80")
                .expect("the service must publish");
        }

        let permitted = hub
            .registry
            .lock()
            .expect("registry mutex")
            .peer_list("client-b", &hub.acl);
        let document = peer_list_canonical(&permitted);
        let services = document.get_array("services").expect("a services array");
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].get_str("node").unwrap(), "client-a");
        assert_eq!(services[0].get_str("name").unwrap(), "web");
        assert_eq!(services[0].get_str("proto").unwrap(), "tcp");
        assert!(services[0].get_u64("revision").is_ok());
        assert_eq!(document.get_str("hub").unwrap(), "hub-a");
        assert!(document.get_u64("version").is_ok());

        // The canonical form is a wire contract, so it must survive the encoder
        // the carrier actually uses, byte for byte.
        let bytes = document.to_bytes();
        assert_eq!(Canonical::from_bytes(&bytes).expect("decodable"), document);
        assert!(Canonical::is_canonical(&bytes).expect("checkable"));

        // A caller with no rule sees an empty snapshot, never the full directory:
        // section 9.3 makes an unlisted service indistinguishable from an absent
        // one, so the Hub must not send it at all.
        let stranger = hub
            .registry
            .lock()
            .expect("registry mutex")
            .peer_list("client-c", &hub.acl);
        let stranger_document = peer_list_canonical(&stranger);
        assert!(stranger_document
            .get_array("services")
            .expect("a services array")
            .is_empty());
    }
}
