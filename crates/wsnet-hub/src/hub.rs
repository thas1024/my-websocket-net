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

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use bytes::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tower_service::Service;
use wsnet_auth_store::shared::NonceAuthoritySnapshot;
use wsnet_auth_store::{
    AuthStoreError, DurableNonceStore, NetworkedNonceStore, NonceAuthority, NonceKey,
    NonceStoreConfig, Now, SharedNonceStore,
};
use wsnet_config::{ConfigError, ServerConfig, ServerSection};
use wsnet_crypto::Psk;
use wsnet_limits::BIND_PROOF_TTL_SECS;
use wsnet_operation::{Admit, OperationHash, OperationState};
use wsnet_protocol::{Canonical, MessageKind, Record};
use wsnet_registry::{PeerList, Registry};
use wsnet_routing::{validate_chain, AclQuery, AclTable, Destination, RelayAllow, RouteError};
use wsnet_session::{
    authok_mac, fresh_epoch, fresh_nonce, fresh_session_id, negotiate_capabilities,
    open_operation_bytes, session_keys, verify_auth, AuthFields, AuthOkFields, DatagramFields,
    HelloFields, HelloOkFields, IssueKind, LiabilityPhase, OpenFields, OpenResultFields,
    OpenStatus, ResetReason, ResumeFields, Session, SessionConfig, SessionError, SessionState,
    Side, CAPABILITY_DATAGRAM_ROUTE,
};
use wsnet_site::{FailureStage, Response as SiteResponse, Site, StageResponse};
use wsnet_transport::Carrier;

use crate::admin::Admin;
use crate::bind::{verify_binding_mac, BindProof, BindProofError, BindProofRegistry, BindTarget};
use crate::dataplane::{system_resolver, AddressResolver};
use crate::egress::EgressPolicy;
use crate::enroll::Enrollment;
use crate::error::HubStartError;
use crate::gate::Gate;
use crate::guard::{
    AcceptPermit, BodyReadPermit, DosGuards, EntryAdmission, EntryLimits, EntryRefusal, GuardError,
    PreauthSnapshot, ResponsePermit, UnauthenticatedConnection,
};
use crate::server;
use crate::session::{state_name, SessionEntry, Sessions, SharedSession};

/// One accepted socket together with the accepted-connection charge it holds.
///
/// The charge is carried by the socket's IO rather than by the connection task
/// because hyper **moves** the IO into `Upgraded` when a request upgrades: a
/// WebSocket connection is still one open socket, so it must still be inside the
/// accepted-connection bound. `Drop` therefore runs exactly when the last owner
/// of the socket — the HTTP connection, or the upgraded protocol that took it
/// over — releases it, and that is when the charge returns.
#[derive(Debug)]
struct ChargedStream {
    stream: tokio::net::TcpStream,
    _permit: AcceptPermit,
}

impl ChargedStream {
    fn new(stream: tokio::net::TcpStream, permit: AcceptPermit) -> Self {
        ChargedStream {
            stream,
            _permit: permit,
        }
    }
}

impl AsyncRead for ChargedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChargedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    /// Forwards the inner stream's vectored-write capability.
    ///
    /// This is not cosmetic. hyper picks its HTTP/1 write strategy from exactly this
    /// method (`hyper::proto::h1::io::Buffered::new`): vectored IO queues the caller's
    /// buffers and writes them as-is, while a non-vectored IO is *flattened* into
    /// hyper's own header buffer — a copy that drops the caller's buffer immediately.
    /// R13's response budget rides on the response bytes themselves
    /// (`server::build_permitted`), so a wrapper that silently reports `false` would
    /// release the charge as soon as the bytes were copied, and a peer that stopped
    /// reading would never be reflected in the budget. The wrapper must therefore
    /// report and forward what the socket can actually do.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// How often the Hub's supervisor looks for a stalled stream.
pub const RECOVERY_SUPERVISOR_INTERVAL_MS: u64 = 250;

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
///
/// `/api/stream` sits in the same namespace as the JSON profile's `/api/events`
/// — one ingest endpoint and one stream endpoint is what a site with telemetry
/// looks like, and neither collides with the site's own resources.
pub const CARRIER_PATHS: [&str; 3] = ["/m", "/api/stream", "/ws"];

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
    /// This candidate group already has a winner or reached its two-attempt limit.
    CandidateUnavailable,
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
            AuthFailure::CandidateUnavailable => {
                "authentication candidate group is settled or full".to_string()
            }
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
            page: "/static/app.html".to_string(),
            script: "/static/app.js".to_string(),
            style: "/static/app.css".to_string(),
            json: "/api/events".to_string(),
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

/// Server-side arbitration state for one client-selected group of at most two Auth attempts.
struct CandidateGroup {
    expires_at_ms: u64,
    candidates: HashMap<[u8; 16], [u8; 16]>, // attempt_id -> session_id
    cancelled: HashSet<[u8; 16]>,
    winner: Option<[u8; 16]>,
}

/// Snapshot of current authenticated WebSocket and SSE owner counts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CarrierOwnerCounts {
    /// Sessions whose bootstrap WebSocket currently owns the session.
    pub websocket: usize,
    /// Sessions whose current SSE subscription owns the session.
    pub sse: usize,
}

/// Cumulative Auth/Open callbacks observed by this Hub process.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AuthOpenCounts {
    /// Calls entering Hub authentication, including attempts later rejected.
    pub auth_attempts: usize,
    /// Decoded Open records dispatched to Hub open handling.
    pub opens_received: usize,
}

/// What one [`Hub::feed_records`] call established about the envelopes it saw.
///
/// This is the Hub's trusted-ingestion receipt and nothing else: it carries no
/// decrypted content, no key material, no permit and no budget. It is what a
/// carrier may use as section 5.3's carrier barrier — never the raw frame bytes,
/// an HTTP 101, a Pong or a local flush — so it is deliberately a fact about the
/// engine's own verdict rather than anything the peer asserts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FeedReceipt {
    /// Set when at least one envelope was opened under THIS session's receive key
    /// and handled as a genuinely new record for the session: either admitted for
    /// dispatch or explicitly answered as an unknown stream. A duplicate, a
    /// forgery, a malformed frame, a cross-session envelope and a full event FIFO
    /// all leave it unset.
    authenticated_record: bool,
}

impl FeedReceipt {
    /// Whether this batch proved its sender is a carrier of this very session.
    pub(crate) fn authenticated_record(self) -> bool {
        self.authenticated_record
    }
}

/// Snapshot of manually spawned Hub-owned background tasks.
///
/// The three fields are loaded independently, so this is not one globally atomic
/// snapshot. Axum-managed HTTP carrier handlers are intentionally not included.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HubTaskCounts {
    /// Live TCP, UDP, and relay data-plane task futures.
    pub stream_tasks: usize,
    /// Live recovery supervisors started by `Hub::serve`.
    pub recovery_supervisors: usize,
    /// Live carrier-grace session-close timers.
    pub carrier_grace_timers: usize,
}

/// Read-only residence figures for one live Hub-side node session.
///
/// R08's end-to-end account has to combine the Hub's own record owners with the
/// engine's byte pools for the *same* session, and this value is that composition:
/// every field comes from an existing counter or semaphore, so reading it neither
/// grants, reserves, refunds nor advances budget, credit, admission or carrier
/// state. It holds no permit, ticket, callback or session reference, and no Hub
/// lock is held across the read: the engine snapshot is taken from a cloned
/// [`wsnet_session::SessionHandle`] after the registry/session/pump locks are
/// released.
///
/// The numbers are owners, not RSS. A shared alias is reported once, where it
/// lives: `session.downlink_records` is the fan-out ring shared by every
/// subscriber, and `session.post_pending_*` is the response-only queue. Sealed
/// bytes still inside a carrier's kernel socket buffer, TLS records and allocator
/// overhead are outside this process's own accounting and are excluded honestly
/// rather than folded into the engine's byte pools.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HubResidency {
    /// The engine's byte/record pools for this session and direction.
    pub engine: wsnet_session::QueueResidency,
    /// The Hub's own record owners for this session.
    pub session: crate::SessionResidency,
    /// Manually spawned Hub-owned task futures at the same instant.
    pub tasks: HubTaskCounts,
    /// Sessions whose bootstrap WebSocket currently owns them.
    pub websocket_owners: usize,
    /// Sessions whose current SSE subscription owns them.
    pub sse_owners: usize,
}

#[derive(Debug, Default)]
struct HubTaskCounters {
    stream_tasks: AtomicUsize,
    recovery_supervisors: AtomicUsize,
    carrier_grace_timers: AtomicUsize,
}

#[derive(Clone, Copy)]
pub(crate) enum HubTaskKind {
    Stream,
    RecoverySupervisor,
    CarrierGraceTimer,
}

pub(crate) struct HubTaskGuard {
    counters: Arc<HubTaskCounters>,
    kind: HubTaskKind,
}

impl HubTaskCounters {
    fn track(self: &Arc<Self>, kind: HubTaskKind) -> HubTaskGuard {
        self.counter(kind).fetch_add(1, Ordering::SeqCst);
        HubTaskGuard {
            counters: Arc::clone(self),
            kind,
        }
    }

    fn counter(&self, kind: HubTaskKind) -> &AtomicUsize {
        match kind {
            HubTaskKind::Stream => &self.stream_tasks,
            HubTaskKind::RecoverySupervisor => &self.recovery_supervisors,
            HubTaskKind::CarrierGraceTimer => &self.carrier_grace_timers,
        }
    }

    fn snapshot(&self) -> HubTaskCounts {
        HubTaskCounts {
            stream_tasks: self.stream_tasks.load(Ordering::SeqCst),
            recovery_supervisors: self.recovery_supervisors.load(Ordering::SeqCst),
            carrier_grace_timers: self.carrier_grace_timers.load(Ordering::SeqCst),
        }
    }
}

impl Drop for HubTaskGuard {
    fn drop(&mut self) {
        let previous = self
            .counters
            .counter(self.kind)
            .fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0, "Hub task counter underflow");
    }
}

/// The deployment's immutable HTTP pre-authentication failure page.
///
/// §9.1 requires one appearance for every pre-auth failure and §9.2 caps it at
/// 16 KiB; the Hub freezes exactly one of these and every failure path shares it,
/// so an over-budget failure is byte-identical to a low-load one and its bytes
/// are counted once rather than once per request.
#[derive(Debug, Clone)]
pub(crate) struct FailurePage {
    /// HTTP status of the failure appearance.
    pub(crate) status: u16,
    /// `Content-Type` of the failure appearance.
    pub(crate) content_type: &'static str,
    /// `Cache-Control` of the failure appearance (`no-store`).
    pub(crate) cache_control: &'static str,
    /// The bounded body, held once behind a reference-counted handle.
    pub(crate) body: Bytes,
}

/// How many closed-session leg snapshots one Hub retains (R10 F1 close).
///
/// The retention is a fixed number, never a growth knob: a deployment that tears
/// sessions down continuously holds at most this many records, and the oldest is
/// evicted and counted instead of the queue growing.
const CLOSED_LEG_SNAPSHOT_SLOTS: usize = 8;

/// The bounded, numeric residue of one session's own per-leg release (R10 F1 close).
///
/// The Hub's live observation surfaces resolve a session through
/// `Hub::session_for_node`, which answers `None` from the instant a session leaves
/// the table — including in the very same synchronous teardown that first released
/// the session's legs through the engine's own release edge. This record is a
/// **numeric copy** of that release, taken at the write point inside
/// `Hub::close_session`, so the `Retired` edges stay observable after the session
/// is unresolvable: the fact was never absent, only unreadable.
///
/// Every field is data: no `SessionHandle`, no `SharedSession`, no lease, permit,
/// ticket or `Arc<Hub>` is reachable through it, and no callback is stored. It
/// grants, reserves, refunds and advances nothing, and nothing in the Hub consults
/// it.
struct ClosedLegSnapshot {
    /// The node the closed session belonged to (R10 F1 close).
    node_id: String,
    /// The engine's own numeric ids of the legs this teardown really retired, in
    /// the engine's own sequence — which is the reverse of their installation
    /// order, because that is the order `release_installed_streams_reverse`
    /// releases them in.
    ///
    /// This is a *selection* of the `Retired` records the copied trace holds, taken
    /// above the sequence the last pre-release read had reached: an older release
    /// still sitting in the bounded ring is never attributed to this teardown, and
    /// no id, phase or sequence is ever written by hand.
    retired_stream_ids: Vec<u64>,
    /// The engine's bounded phase trace as copied on the release edge.
    trace: wsnet_session::StreamPhaseTrace,
    /// The engine's lifecycle counters as copied on the release edge.
    counts: wsnet_session::StreamLifecycleCounts,
    /// The engine's own bounded byte/record pools as copied on the release edge
    /// (R10 E2-d).
    ///
    /// The same read-only `queue_residency()` numbers the live observation uses,
    /// taken at the same write point as the trace above: after the existing
    /// `release_installed_streams_reverse()` has really run and before the session
    /// leaves the table. It is a `Copy` numeric value with no handle, permit,
    /// lease or callback in it, and it is never set by hand: whatever the engine
    /// reports is what is retained, including a non-zero figure.
    residency: wsnet_session::QueueResidency,
}

/// R11 E2: the test-only hold for one production `close_session` → `Registry::unregister`
/// attempt (§5.5's stale-teardown guard, reordered on purpose).
///
/// The subject of the hold is an *action the producer really reached*: [`Hub::close_session`]
/// captures the node id and the `(session_id, epoch)` of the session its own teardown is
/// about to release and, while this gate is armed for exactly that identity, returns
/// before the mutation. Nothing here is a public injection surface — no callback, ticket,
/// permit, `Inner`, feature flag or URI — and the whole item is absent from a non-test
/// build, so the production path keeps its immediate unregister semantics byte for byte.
///
/// The state is per-`Hub`: `bounded` is one pending action at most, the pending record holds
/// only the pure identity (`node_id`, `session_id`, `epoch`) plus the registry revision that
/// was current when the producer reached the point, and it never holds a strong `Hub`,
/// session, lease, ticket, permit or `Inner`. The mutex is never held across an `await`, and
/// the resume takes the pending record and drops the lock before touching the registry.
#[cfg(test)]
struct CloseSessionGate {
    /// The identity this gate holds, or `None` while disarmed.
    expected: Option<([u8; 16], [u8; 16])>,
    /// Whether the identity has been seen, so a second teardown of the same id is not held.
    hit: bool,
    /// The single deferred unregister the producer captured (capacity one).
    pending: Option<DeferredUnregister>,
    /// How many real producer attempts this gate held.
    hit_count: u64,
    /// How many times the held action was resumed through the production entry point.
    resume_attempted: u64,
    /// Registry `unregister_refused_stale` delta observed across the resumed attempt.
    resume_refused_delta: u64,
    /// Registry `unregister_applied` delta observed across the resumed attempt.
    resume_applied_delta: u64,
    /// Whether the resumed attempt found the node's lease gone (`NodeNotRegistered`).
    resume_not_registered: bool,
}

/// The pure identity of one deferred `close_session` teardown.
#[cfg(test)]
struct DeferredUnregister {
    node_id: String,
    session_id: [u8; 16],
    epoch: [u8; 16],
    /// Registry revision immediately before the ordinary unregister would have run.
    lease_revision_before: u64,
}

#[cfg(test)]
impl CloseSessionGate {
    fn new() -> Self {
        CloseSessionGate {
            expected: None,
            hit: false,
            pending: None,
            hit_count: 0,
            resume_attempted: 0,
            resume_refused_delta: 0,
            resume_applied_delta: 0,
            resume_not_registered: false,
        }
    }

    /// Arms the gate for one real `(session_id, epoch)` and clears the previous observation.
    fn arm(&mut self, session_id: [u8; 16], epoch: [u8; 16]) {
        self.expected = Some((session_id, epoch));
        self.hit = false;
        self.pending = None;
        self.hit_count = 0;
        self.resume_attempted = 0;
        self.resume_refused_delta = 0;
        self.resume_applied_delta = 0;
        self.resume_not_registered = false;
    }
}

/// The Hub: one process, one `hub_id`, one loopback listener.
pub struct Hub {
    config: ServerConfig,
    /// One downlink budget for the entire Hub, including reconnects.
    downlink_padding: wsnet_session::PaddingPolicy,
    downlink_budget: Option<Arc<wsnet_session::ExtraBudget>>,
    hub_id: String,
    listen: SocketAddr,
    secrets: NodeSecrets,
    site: Site,
    profiles: ProfilePaths,
    /// The compiled ACL.
    ///
    /// Behind a lock rather than frozen at start-up because the management page can
    /// add or remove a rule while the Hub is serving: an ACL change that needs a
    /// restart is an ACL change the operator will forget they made. Reads are the
    /// common case and a `RwLock` read is a counter, not a syscall.
    acl: RwLock<AclTable>,
    relay: RelayAllow,
    /// Section 9.3's egress guard, derived from the same ACL rules.
    ///
    /// Rebuilt together with the ACL, so a rule added on the management page
    /// permits an egress address as well as an `Open`. Connections already dialing
    /// keep the snapshot they started with; the next one sees the new table.
    egress: RwLock<EgressPolicy>,
    /// Resolver used by every Hub-exit TCP and UDP dial.
    resolver: Arc<dyn AddressResolver>,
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
    /// Pending/settled candidate groups, retained for the ten-second loser TTL.
    candidate_groups: Mutex<HashMap<(String, [u8; 16]), CandidateGroup>>,
    sessions: Sessions,
    /// The bounded numeric residue of the release edges closed sessions really
    /// performed (R10 F1 close).
    ///
    /// Fixed at [`CLOSED_LEG_SNAPSHOT_SLOTS`]: a full queue evicts its oldest entry
    /// and counts the eviction rather than growing, so continuous teardown cannot
    /// leak. See [`ClosedLegSnapshot`] for what is (and is not) retained.
    closed_leg_snapshots: Mutex<VecDeque<ClosedLegSnapshot>>,
    /// How many closed-session leg snapshots the bounded retention above evicted
    /// (R10 F1 close). A number, never a policy.
    closed_leg_snapshots_evicted: AtomicU64,
    auth_attempts: AtomicUsize,
    opens_received: AtomicUsize,
    task_counters: Arc<HubTaskCounters>,
    /// Wakes the existing supervisor for a bounded pending Pong, without a new task.
    pong_retry: Arc<tokio::sync::Notify>,
    guards: Arc<DosGuards>,
    /// R13's entry-resource boundary: the process-wide one by default, so every
    /// Hub and listener in this process shares the same caps.
    admission: Arc<EntryAdmission>,
    /// The deployment's HTTP pre-auth failure page, frozen at construction.
    ///
    /// §9.1 requires one appearance for every pre-auth failure, and §9.2 caps it
    /// at 16 KiB. Freezing the status, headers and bytes here means an
    /// over-budget failure response is byte-identical to a low-load one *and*
    /// shares this single buffer, so serving more concurrent failures cannot grow
    /// the failure footprint and no failure path allocates a second copy.
    failure_page: FailurePage,
    /// The deployment's front door (§9.3): the second, deployment-wide credential
    /// that decides whether a request is allowed to reach the router at all.
    ///
    /// Resolved once here — including a `key_file` read — so that a missing key
    /// file is a startup error rather than a first-request surprise.
    front_door: Gate,
    /// The management listener's credential (`[server.admin]`), when it is enabled.
    ///
    /// `None` means no management port is served at all — the page is not merely
    /// protected, it does not exist.
    admin: Option<Admin>,
    /// The self-service enrollment table (`[server.enroll]`), when it is enabled.
    ///
    /// `None` means `POST /enroll` does not exist. Its admitted nodes are merged
    /// into `secrets` at construction, so an enrolled node authenticates exactly
    /// like one the operator added by hand — there is no second code path.
    enrollment: Option<Enrollment>,
    /// The path to the admin overlay JSON file. `None` when the admin page is
    /// not enabled, or when the Hub was built without an overlay path (tests).
    overlay_path: Option<std::path::PathBuf>,
    /// The TOML bootstrap configuration, preserved as the admin page needs to
    /// show which fields came from `server.toml` and cannot be changed at
    /// runtime.
    bootstrap: ServerConfig,
    clock: Clock,
    session_ttl_secs: i64,
    /// R11 E2: the private per-Hub hold for one real teardown (test builds only).
    #[cfg(test)]
    gate: Mutex<CloseSessionGate>,
}

impl core::fmt::Debug for Hub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hub")
            .field("hub_id", &self.hub_id)
            .field("listen", &self.listen)
            .field("nodes", &self.secrets.len())
            .field("acl_rules", &self.acl_len())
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

    /// Builds a Hub with an explicit R13 entry-resource policy.
    ///
    /// The rule is deliberately one line: **the approved default policy is one
    /// process-wide boundary**, so passing [`EntryLimits::default`] shares the
    /// caps that every other default Hub in this process uses, and a process can
    /// never end up with two quotas each claiming to be its hard limit. Any
    /// *different* policy is an explicit, isolated boundary — which is what lets
    /// a test drive small deterministic capacities without starving the rest of
    /// the process, and what lets an embedder choose a boundary rather than
    /// inherit one.
    pub fn with_entry_limits(
        config: ServerConfig,
        secrets: NodeSecrets,
        limits: EntryLimits,
    ) -> Result<Self, HubStartError> {
        Self::with_profiles_and_limits(
            config,
            secrets,
            ProfilePaths::default(),
            system_resolver(),
            limits,
        )
    }

    /// Builds a Hub with an explicit set of profile paths (section 6.4).
    pub fn with_profiles(
        config: ServerConfig,
        secrets: NodeSecrets,
        profiles: ProfilePaths,
    ) -> Result<Self, HubStartError> {
        Self::with_profiles_and_resolver(config, secrets, profiles, system_resolver())
    }

    /// Builds a Hub with an injected resolver for deterministic data-plane tests.
    #[cfg(test)]
    pub(crate) fn with_resolver(
        config: ServerConfig,
        secrets: NodeSecrets,
        resolver: Arc<dyn AddressResolver>,
    ) -> Result<Self, HubStartError> {
        Self::with_profiles_and_resolver(config, secrets, ProfilePaths::default(), resolver)
    }

    fn with_profiles_and_resolver(
        config: ServerConfig,
        secrets: NodeSecrets,
        profiles: ProfilePaths,
        resolver: Arc<dyn AddressResolver>,
    ) -> Result<Self, HubStartError> {
        Self::with_profiles_and_limits(config, secrets, profiles, resolver, EntryLimits::default())
    }

    fn with_profiles_and_limits(
        mut config: ServerConfig,
        secrets: NodeSecrets,
        profiles: ProfilePaths,
        resolver: Arc<dyn AddressResolver>,
        limits: EntryLimits,
    ) -> Result<Self, HubStartError> {
        let listen = parse_listen(&config.server.listen)?;
        config.validate().map_err(HubStartError::Config)?;
        let (downlink_padding, downlink_budget) = match &config.server.length_privacy {
            None => (wsnet_session::PaddingPolicy::disabled(), None),
            Some(limits) => {
                let policy = wsnet_session::PaddingPolicy::grouped(limits.max_padding_bytes)
                    .map_err(|message| {
                        HubStartError::Config(ConfigError::InvalidValue {
                            field: "server.length_privacy".into(),
                            message: message.into(),
                        })
                    })?;
                let budget = wsnet_session::ExtraBudget::new(limits.max_bytes_per_sec);
                (policy, Some(Arc::new(budget)))
            }
        };

        // The two newer sections are resolved before anything is compiled from the
        // configuration, because both of them *contribute* to it: enrolled nodes
        // authenticate against the enrollment table and management-page rules join
        // the ACL.
        let front_door = Gate::from_section(&config.server.gate).map_err(HubStartError::Config)?;
        let admin = Admin::from_section(&config.server.admin)?;
        let enrollment = if config.server.enroll.enabled {
            let enrollment = Enrollment::open(&config.server.enroll)?;
            // The enrollment table is **not** copied into `secrets`. Copying it here
            // was the obvious thing and the wrong one: the copy is a snapshot, so a
            // node approved on the management page would authenticate only after a
            // restart, and — worse — a node *revoked* on that page would keep
            // working until one. `secrets` stays what `server.toml` says, and the
            // table is consulted live during `Auth`.
            config.acl.extend(enrollment.acl_rules());
            Some(enrollment)
        } else {
            None
        };

        // §6.5: the site is the deployment's face. `decoy_site` names a template
        // this build embedded; `builtin` is the one that needs no files. A name the
        // configuration accepted but the binary does not carry is a build problem,
        // so it stops startup rather than quietly serving the built-in page — the
        // operator asked for a personality, and a Hub that answers with a different
        // one is a Hub that lies about its own configuration.
        let mut site = match config.server.decoy_site.as_str() {
            "builtin" => Site::builtin(),
            template => match crate::assets::site_files(template) {
                Some(files) => {
                    // The label has to be `'static`, and the configured name is not:
                    // take the one from the table so `Site::template()` reports the
                    // name the build actually carries rather than a copy of it.
                    let label = wsnet_config::SITE_TEMPLATES
                        .iter()
                        .copied()
                        .find(|name| *name == template)
                        .unwrap_or("custom");
                    Site::from_files(label, files)?
                }
                None => {
                    return Err(HubStartError::Config(ConfigError::UnknownSite {
                        field: "server.decoy_site".to_string(),
                        value: template.to_string(),
                        known: wsnet_config::SITE_TEMPLATES.join(", "),
                    }))
                }
            },
        };
        for path in CARRIER_PATHS {
            site.reserve_path(path);
        }
        for (path, _) in profiles.entries() {
            site.reserve_path(path);
        }
        // R13: freeze the failure page before the site is moved into the Hub. It
        // is the same page `Hub::http_failure_response` produces, bounded by
        // §9.2's 16 KiB.
        let failure_page = match site.failure(FailureStage::HttpPreAuth) {
            StageResponse::Http(response) => FailurePage {
                status: response.status,
                content_type: response.content_type,
                cache_control: response.cache_control,
                body: Bytes::from(response.body),
            },
            _ => FailurePage {
                status: 404,
                content_type: "text/html; charset=utf-8",
                cache_control: "no-store",
                body: Bytes::new(),
            },
        };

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
            // Each Hub host keeps an explicit durable local witness even though the
            // nonce authority itself is remote. Config validation requires this path
            // to be set alongside the DSN.
            let witness = config
                .server
                .auth_nonce_witness
                .as_ref()
                .expect("validated PostgreSQL witness path");
            NonceAuthority::Networked(Box::new(NetworkedNonceStore::connect_with_witness(
                dsn,
                nonce_config,
                clock.now(),
                witness,
            )?))
        } else {
            NonceAuthority::Log(Box::new(DurableNonceStore::in_memory(nonce_config)?))
        };
        if let Some(reason) = nonces.loss_reason(clock.now().wall_secs) {
            // Authentication is closed for 2W + margin and reopens by itself;
            // the operator still needs to know the nonce authority was lost.
            tracing::warn!(
                path = ?nonces.path(),
                endpoint = ?nonces.endpoint(),
                "authentication nonce authority is quarantined: {reason}; refusing new \
                 authentications until the hold expires (§5.1)"
            );
        }

        // R13: one process-wide entry-resource boundary unless this Hub was
        // built with explicit limits. Two default Hubs therefore share the same
        // 64 body slots, the same 64 site responses and the same 64 failure
        // responses, instead of each creating a quota that only looks like a
        // process hard limit.
        let admission = if limits == EntryLimits::default() {
            EntryAdmission::process_shared()
        } else {
            Arc::new(EntryAdmission::new(limits))
        };

        Ok(Hub {
            hub_id: config.server.hub_id.clone(),
            downlink_padding,
            downlink_budget,
            listen,
            secrets,
            site,
            profiles,
            acl: RwLock::new(acl),
            relay,
            egress: RwLock::new(egress),
            resolver,
            nonces: Mutex::new(nonces),
            binds: Mutex::new(BindProofRegistry::new()),
            registry: Mutex::new(Registry::new(config.server.hub_id.clone())),
            active_sessions: Mutex::new(BTreeMap::new()),
            candidate_groups: Mutex::new(HashMap::new()),
            sessions: Sessions::new(),
            closed_leg_snapshots: Mutex::new(VecDeque::new()),
            closed_leg_snapshots_evicted: AtomicU64::new(0),
            auth_attempts: AtomicUsize::new(0),
            opens_received: AtomicUsize::new(0),
            task_counters: Arc::new(HubTaskCounters::default()),
            pong_retry: Arc::new(tokio::sync::Notify::new()),
            guards: Arc::new(DosGuards::with_source_cap(limits.max_source_buckets)),
            admission,
            failure_page,
            front_door,
            admin,
            enrollment,
            overlay_path: None,
            bootstrap: config.clone(),
            clock,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            config,
            #[cfg(test)]
            gate: Mutex::new(CloseSessionGate::new()),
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

    /// The TOML bootstrap configuration — the config before any admin overlay
    /// was applied. The admin page shows this alongside the effective config so
    /// an operator can tell which fields came from the file and which from the
    /// page.
    pub fn bootstrap_config(&self) -> &ServerConfig {
        &self.bootstrap
    }

    /// The path to the admin overlay JSON file, when the admin page is enabled
    /// and a path was supplied to [`Hub::set_overlay_path`].
    pub fn overlay_path(&self) -> Option<&std::path::Path> {
        self.overlay_path.as_deref()
    }

    /// Sets the path the admin page reads and writes overlay overrides to.
    /// Called by the binary after construction, before serving.
    pub fn set_overlay_path(&mut self, path: std::path::PathBuf) {
        self.overlay_path = Some(path);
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

    /// Whether this Hub serves its own browser client and downloads.
    ///
    /// `server.portal = false` is the pure-decoy deployment of DESIGN.md §6.5:
    /// the site answers every path it does not own with a 404, and nothing on the
    /// Hub admits to being a wsnet deployment. Turning it on is what makes the
    /// Hub a distribution point — and what makes it identifiable, which is why
    /// the choice belongs to the operator rather than to the build.
    pub fn portal_enabled(&self) -> bool {
        self.config.server.portal && crate::assets::is_bundled()
    }

    /// The deployment's front door (§9.3).
    pub(crate) fn gate(&self) -> &Gate {
        &self.front_door
    }

    /// The management listener's credential, when `[server.admin]` enabled it.
    pub(crate) fn admin(&self) -> Option<&Admin> {
        self.admin.as_ref()
    }

    /// Whether this deployment serves a management page.
    pub fn admin_enabled(&self) -> bool {
        self.admin.is_some()
    }

    /// The address the management listener should bind.
    ///
    /// Always the configured value; `[server.admin] listen` is validated at load
    /// time (loopback unless `allow_from` names the sources), so this never returns
    /// an address the operator did not write down. `allow_from` is not merely
    /// validated: the listener enforces it per request, so the two together are a
    /// boundary rather than a description of one.
    pub fn admin_bind_address(&self) -> Option<String> {
        self.admin.as_ref()?;
        Some(self.config.server.admin.bind_address())
    }

    /// Serves the management listener until it stops.
    ///
    /// Separate from [`Hub::serve`] because it is a separate port with a separate
    /// credential: sharing one accept loop would also mean sharing its connection
    /// budget, and a management page competing with client traffic for admission is
    /// the wrong failure mode.
    pub async fn serve_admin(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
    ) -> std::io::Result<()> {
        crate::admin::serve(self, listener).await
    }

    /// The self-service enrollment table, when `[server.enroll]` enabled it.
    pub(crate) fn enrollment(&self) -> Option<&Enrollment> {
        self.enrollment.as_ref()
    }

    /// The PSK for one node, from whichever table knows it.
    ///
    /// Two sources, deliberately ordered: `server.toml` first, because a node the
    /// operator wrote down by hand is the one an approval must not be able to
    /// shadow; the enrollment table second, read **live** so that an approval and a
    /// revocation both take effect on the next `Auth` instead of the next restart.
    ///
    /// The key id has to match as well as the node id, exactly as
    /// [`NodeSecrets::get`] requires: a revoked node that re-enrolls is minted a
    /// new key id, and the old one must stop authenticating immediately.
    fn node_psk(&self, key_id: &str, node_id: &str) -> Option<Psk> {
        if let Some(psk) = self.secrets.get(key_id, node_id) {
            // A copy of 32 bytes, once per `Auth`. Worth it to keep one return type
            // for both tables: the enrollment branch has to own what it returns, and
            // threading a borrow through the two sources would tie the auth path to
            // the lifetime of a mutex guard.
            return Some(psk.clone());
        }
        self.enrollment
            .as_ref()
            .and_then(|enrollment| enrollment.psk_for(key_id, node_id))
    }

    /// Whether `POST /enroll` exists on this deployment.
    pub fn enrollment_enabled(&self) -> bool {
        self.enrollment.is_some()
    }

    /// Whether this deployment is gated at all.
    ///
    /// Public because the CLI reports it at startup: an operator who meant to gate
    /// a deployment and accidentally left `[server.gate]` empty should hear about it
    /// from `wsnet hub check`, not from a scanner.
    pub fn gate_enabled(&self) -> bool {
        self.front_door.is_enabled()
    }

    /// The current wall clock, in seconds since the Unix epoch.
    ///
    /// The gate's cookie expiry is wall-clock, not monotonic: the cookie has to
    /// mean the same thing after a restart.
    pub(crate) fn wall_secs(&self) -> i64 {
        self.clock.now().wall_secs
    }

    /// The carrier one path is served with.
    pub(crate) fn carrier_for_path(&self, path: &str) -> Carrier {
        if path == "/m" {
            return Carrier::Post;
        }
        self.profiles.carrier_for(path).unwrap_or(Carrier::Post)
    }

    /// Section 9.3's egress guard, as the data plane uses it.
    ///
    /// Cloned rather than borrowed: the data plane keeps one policy per connection,
    /// which is also what makes a rule added later apply to the next dial instead of
    /// rewriting a connection that is already running.
    pub(crate) fn egress_policy(&self) -> EgressPolicy {
        self.egress.read().expect("egress lock").clone()
    }

    /// Number of compiled ACL rules, from `server.toml` plus the management page.
    pub(crate) fn acl_len(&self) -> usize {
        self.acl.read().expect("acl lock").len()
    }

    /// Recompiles the ACL from `server.toml`'s rules plus the management page's.
    ///
    /// Called after the page adds or removes a rule, so the change is in force for
    /// the next `Open` rather than for the next restart. A rule the page accepted is
    /// already compiled once by the caller, so a failure here can only mean the
    /// combined table is invalid — in which case the previous table is kept, which
    /// is the safe direction: the deployment continues with the rules it had.
    ///
    /// Returns the new rule count, so the page can report it.
    pub(crate) fn reload_acl(&self) -> Result<usize, String> {
        let mut rules = self.config.acl.clone();
        if let Some(enrollment) = self.enrollment.as_ref() {
            rules.extend(enrollment.acl_rules());
        }
        // The egress guard is derived from the *same* combined list, exactly as it
        // is at start-up: a rule that permits an `Open` to a reserved range is also
        // the rule that permits dialing it.
        let egress = EgressPolicy::from_rules(&rules);
        let table = AclTable::new(rules).map_err(|error| error.to_string())?;
        let count = table.len();
        *self.acl.write().expect("acl lock") = table;
        *self.egress.write().expect("egress lock") = egress;
        Ok(count)
    }

    /// Resolver used for Hub-exit targets; cloned into each dialing task.
    pub(crate) fn address_resolver(&self) -> Arc<dyn AddressResolver> {
        Arc::clone(&self.resolver)
    }

    /// Number of live sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Who is online right now, as the portal's network view reports it.
    ///
    /// Read from the registry rather than the session table, because a node is
    /// "here" from the moment its `Ready` registers the lease until the lease is
    /// withdrawn — which is exactly the window in which another node can reach it.
    /// A session with no registered lease is still bootstrapping and cannot be
    /// dialled, so listing it would promise something the Hub will not honour.
    ///
    /// Unfiltered by ACL: the caller is the deployment's own portal, and the
    /// endpoint only exists when `server.gate.expose_peers` says so.
    pub fn peer_directory(&self) -> Vec<wsnet_registry::PeerNode> {
        self.registry.lock().expect("registry mutex").directory()
    }

    /// Snapshot the number of registered Hub data-plane stream tasks.
    ///
    /// Each TCP/UDP exit or relay task claims one per-session stream slot before it
    /// starts and unregisters it when it ends. This is not a count of HTTP carrier
    /// handlers or Hub-wide timer tasks; the aggregate is not globally atomic while
    /// sessions are changing.
    pub fn active_stream_task_count(&self) -> usize {
        self.sessions
            .snapshot()
            .into_iter()
            .map(|entry| entry.live_streams())
            .sum()
    }

    /// Snapshot manually spawned Hub-owned task futures.
    pub fn task_counts(&self) -> HubTaskCounts {
        self.task_counters.snapshot()
    }

    pub(crate) fn track_task(&self, kind: HubTaskKind) -> HubTaskGuard {
        self.task_counters.track(kind)
    }

    /// Snapshot the number of current WebSocket and SSE session owners.
    ///
    /// Each entry's two flags are read under one pump lock; the entire set is not
    /// globally atomic while sessions or carriers change concurrently.
    pub fn carrier_owner_counts(&self) -> CarrierOwnerCounts {
        self.sessions.snapshot().into_iter().fold(
            CarrierOwnerCounts::default(),
            |mut counts, entry| {
                let (websocket, sse) = entry.carrier_owner_flags();
                counts.websocket += usize::from(websocket);
                counts.sse += usize::from(sse);
                counts
            },
        )
    }

    /// Cumulative authentication and Open callbacks since this Hub was created.
    pub fn auth_open_counts(&self) -> AuthOpenCounts {
        AuthOpenCounts {
            auth_attempts: self.auth_attempts.load(Ordering::SeqCst),
            opens_received: self.opens_received.load(Ordering::SeqCst),
        }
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

    /// R11 E2: a read-only scalar snapshot of the registry's mutation history.
    ///
    /// Observation only — no caller feeds a counter back into a decision. It is
    /// what lets a test show that a late callback from a superseded
    /// `(session_id, epoch)` really reached the registry and was refused there,
    /// instead of only asserting that the newer lease happened to survive.
    pub fn registry_snapshot(&self) -> wsnet_registry::RegistryMutationCounts {
        self.registry
            .lock()
            .expect("registry mutex")
            .mutation_counts()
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

    /// Read-only observation of one live node session's sending-direction recovery budget.
    ///
    /// The entry is resolved with the same registry-lease/session-table lookup the
    /// Hub already uses for a node's session, so a missing, closed, or replaced
    /// session resolves to `None` instead of to a stale entry; a returned snapshot
    /// can therefore never describe a different session's or epoch's accounting.
    ///
    /// The session handle is cloned and every Hub lock (registry, session table, pump)
    /// has already been released before the core is read, so this observation holds no
    /// Hub lock across the query and creates no strong reference from the session back
    /// to the Hub.
    ///
    /// This is an observation only. It never grants, reserves, refunds, resets, or
    /// advances budget, admission, clocks, or carrier state, and a snapshot's optimistic
    /// pending aggregates must not be read as an admission decision.
    pub fn submission_snapshot(
        &self,
        node_id: &str,
    ) -> Option<wsnet_session::RecoveryBudgetSnapshot> {
        // The temporary `SharedSession` is dropped at the end of this statement, so the
        // registry and session-table locks are gone and no `Hub` lock is held below.
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.submission().snapshot())
    }

    /// Read-only residence figures for one live node session.
    ///
    /// The session is resolved with the same registry-lease/session-table lookup the
    /// Hub already uses, so a missing, closed or replaced session resolves to `None`
    /// instead of a stale entry. Every lock (registry, session table, pump) is
    /// released before the engine snapshot is taken, so the read holds no Hub lock
    /// across the query, creates no strong reference from the session back to the
    /// Hub, and never runs a callback under a lock.
    ///
    /// This is an observation only: it grants, reserves, refunds and advances
    /// nothing. Because the engine and session figures are read in two separate
    /// steps, a session changing concurrently can make them differ by the traffic in
    /// between; that is why a caller reads it twice and treats equality as a
    /// quiescence check rather than as an atomic total.
    pub fn residency_snapshot(&self, node_id: &str) -> Option<HubResidency> {
        let entry = self.session_for_node(node_id)?;
        let engine = entry.handle.clone();
        let session = entry.residency_snapshot();
        let owners = self.carrier_owner_counts();
        Some(HubResidency {
            engine: engine.queue_residency(),
            session,
            tasks: self.task_counts(),
            websocket_owners: owners.websocket,
            sse_owners: owners.sse,
        })
    }

    /// The live stream ids of one node session's engine (R10 D5-d, read-only).
    ///
    /// The session is resolved through the same registry-lease/session-table lookup
    /// [`Self::residency_snapshot`] uses, so a missing, closed or replaced session
    /// resolves to `None` rather than a stale entry, and every Hub lock is released
    /// before the engine is read. These are the engine's own ids: the per-leg
    /// association a session-wide total cannot give. The call grants, reserves and
    /// refunds nothing and exposes no handle, permit or callback.
    pub fn stream_ids(&self, node_id: &str) -> Option<Vec<u64>> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.stream_ids())
    }

    /// Read-only numeric counters of one live node session's responsibility pool.
    ///
    /// The session is resolved through the same registry-lease/session-table
    /// lookup as [`Self::stream_ids`], so a missing, closed or replaced session is
    /// `None` rather than a stale reading. These are the pool's own existing
    /// counters and occupancy; the call grants, refuses, retires and evicts
    /// nothing.
    pub fn liability_pool_counters(
        &self,
        node_id: &str,
    ) -> Option<wsnet_session::LiabilityPoolCounters> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.liability_pool_counters())
    }

    /// Read-only numeric sizes of one live node session's applied-receiver tables.
    ///
    /// Same resolution and same limits as [`Self::liability_pool_counters`]:
    /// lengths and watermarks of bounded tables the session already owns, with no
    /// table created, dropped or mutated.
    pub fn liability_receiver_table_sizes(
        &self,
        node_id: &str,
    ) -> Option<wsnet_session::ReceiverTableSizes> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.liability_receiver_table_sizes())
    }

    /// Read-only liability counters of one live node session's engine (R06).
    pub fn liability_counters(&self, node_id: &str) -> Option<wsnet_session::LiabilityCounters> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.liability_counters())
    }

    /// One live stream's numeric engine figures in one node session (R10 D5-d).
    ///
    /// `None` when the session is gone or the stream is no longer live. Read-only
    /// observation of the engine's own counters; it is not an admission decision.
    pub fn stream_numbers(
        &self,
        node_id: &str,
        stream_id: u64,
    ) -> Option<wsnet_session::StreamNumbers> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        handle.stream_numbers(stream_id)
    }

    /// One node session's read-only stream lifecycle counters (R10 D5-d).
    pub fn stream_lifecycle_counts(
        &self,
        node_id: &str,
    ) -> Option<wsnet_session::StreamLifecycleCounts> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.stream_lifecycle_counts())
    }

    /// One node session's bounded read-only phase trace (R10 D5-d).
    ///
    /// The fixed numeric `(stream_id, phase, seq)` ring of that session's engine,
    /// plus its overflow count. Session-scoped on purpose: the Hub builds a chain
    /// from several sessions, and a single per-session sequence is what makes
    /// "which leg was created first and retired first" an integer comparison inside
    /// one engine instead of a guess across engines.
    pub fn stream_phase_trace(&self, node_id: &str) -> Option<wsnet_session::StreamPhaseTrace> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.stream_phase_trace())
    }

    /// A cloneable, non-owning, read-only probe of one live node session's
    /// owner-release end points (R10 E2-d, Hub side).
    ///
    /// [`Self::stream_phase_trace`] and the numeric snapshots above resolve through
    /// [`Self::session_for_node`], so they cannot answer once the session leaves the
    /// Hub's table — and the retained closed-session record is a copy taken at the
    /// release edge, *before* the session's own pump (with its bounded retained-POST
    /// fallback queue and accounted backlog) drops. So neither surface can show
    /// whether the engine's own byte owners really returned afterwards.
    ///
    /// [`wsnet_session::SessionOwnerProbe`] is exactly that observation: it holds no
    /// `SessionHandle`, no `Inner`, no permit and no lease, only the session's three
    /// `Arc<Semaphore>` allocations (so `available_permits()` stays readable once the
    /// session is dropped) and a `Weak` to the bounded event FIFO, so it can neither
    /// keep a session alive nor release anything. This accessor mirrors the Node's
    /// existing `HubSession::owner_probe` for the Hub side: it resolves the live
    /// session through the same registry-lease/session-table lookup, clones the
    /// handle, and every Hub lock is released before the probe is built.
    ///
    /// It is an observation only: it grants, reserves, refunds, resets and advances
    /// nothing, and nothing in the Hub consults it.
    pub fn session_owner_probe(&self, node_id: &str) -> Option<wsnet_session::SessionOwnerProbe> {
        let handle = self.session_for_node(node_id)?.handle.clone();
        Some(handle.owner_probe())
    }

    /// The retained numeric release record of the most recently closed session for
    /// `node_id` (R10 F1 close, read-only).
    ///
    /// [`Self::stream_phase_trace`] resolves its session through
    /// [`Self::session_for_node`], so it stops answering the instant the session
    /// leaves the Hub's table — including in the one synchronous teardown that
    /// first released the session's legs through the engine's own release edge.
    /// This accessor is the bounded residue of that same release: the engine's own
    /// phase trace, copied at the write point inside `Hub::close_session`, so the
    /// `Retired` edges remain observable after the session is unresolvable.
    ///
    /// It returns the most recent snapshot retained for this node id, or `None`
    /// when no teardown was retained. It copies numbers only, holds no Hub lock
    /// across a query, takes no engine lock across an `await`, creates no strong
    /// reference from a session back to the Hub, and does not change what
    /// [`Self::session_for_node`] resolves — relay and data-plane behaviour are
    /// untouched.
    pub fn retained_closed_stream_phase_trace(
        &self,
        node_id: &str,
    ) -> Option<wsnet_session::StreamPhaseTrace> {
        let snapshots = self
            .closed_leg_snapshots
            .lock()
            .expect("closed leg snapshots mutex");
        snapshots
            .iter()
            .rev()
            .find(|snapshot| snapshot.node_id == node_id)
            .map(|snapshot| snapshot.trace.clone())
    }

    /// The engine's own owned-pool numbers as copied at the same real release edge
    /// [`Self::retained_closed_stream_phase_trace`] reads (R10 E2-d, read-only).
    ///
    /// Same shape and the same bounds as that accessor: the most recent retained row
    /// for this node id, copied numbers only, no Hub lock held across a query, no
    /// engine lock across an `await`, and no strong reference back to a session. A
    /// missing or evicted row is `None`, which must never be read as zero: the
    /// distinction is printed and asserted separately by its callers.
    pub fn retained_closed_stream_residency(
        &self,
        node_id: &str,
    ) -> Option<wsnet_session::QueueResidency> {
        let snapshots = self
            .closed_leg_snapshots
            .lock()
            .expect("closed leg snapshots mutex");
        snapshots
            .iter()
            .rev()
            .find(|snapshot| snapshot.node_id == node_id)
            .map(|snapshot| snapshot.residency)
    }

    /// How many closed-session leg snapshots the bounded retention evicted so far
    /// (R10 F1 close, read-only number). Non-zero means more teardowns were retained
    /// than [`CLOSED_LEG_SNAPSHOT_SLOTS`] holds and the oldest record was dropped
    /// rather than the retention growing.
    pub fn closed_leg_snapshot_evictions(&self) -> u64 {
        self.closed_leg_snapshots_evicted.load(Ordering::Acquire)
    }

    /// How many closed-session leg snapshots the bounded retention currently holds
    /// (R10 F1 close, read-only number, never more than
    /// [`CLOSED_LEG_SNAPSHOT_SLOTS`]).
    pub fn closed_leg_snapshots_retained(&self) -> usize {
        self.closed_leg_snapshots
            .lock()
            .expect("closed leg snapshots mutex")
            .len()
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

    /// The Hub's immutable pre-auth failure page, bounded by §9.2's 16 KiB.
    ///
    /// This is the exact page [`Hub::http_failure_response`] builds, frozen once
    /// so an over-budget failure response is byte-identical to a low-load one and
    /// shares this single buffer instead of allocating another copy. The cloned
    /// `Bytes` is a reference-counted handle to that one buffer.
    pub(crate) fn failure_page(&self) -> FailurePage {
        self.failure_page.clone()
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
    ///
    /// The charge is taken *before* a POST body is collected, so the per-source
    /// cap protects the read itself and not merely the decode that follows it.
    pub(crate) fn begin_unauthenticated(
        &self,
        ip: IpAddr,
    ) -> Result<UnauthenticatedConnection, GuardError> {
        self.guards
            .begin_unauthenticated(ip, self.clock.now().monotonic_ms)
    }

    /// Charges one body read against the process-wide body budget (R13).
    pub(crate) fn begin_body_read(&self) -> Result<BodyReadPermit, EntryRefusal> {
        self.admission.begin_body_read()
    }

    /// Charges one normal-site response against the process-wide budget (R13).
    pub(crate) fn begin_site_response(&self) -> Result<ResponsePermit, EntryRefusal> {
        self.admission.begin_site_response()
    }

    /// Charges one failure-appearance response against its own budget (R13).
    pub(crate) fn begin_failure_response(&self) -> Result<ResponsePermit, EntryRefusal> {
        self.admission.begin_failure_response()
    }

    /// Charges one embedded-asset response against its own slot budget (R13).
    pub(crate) fn begin_asset_response(&self) -> Result<ResponsePermit, EntryRefusal> {
        self.admission.begin_asset_response()
    }

    /// Records one body read that ended at the existing handshake deadline.
    pub(crate) fn note_body_timeout(&self) {
        self.admission.note_body_timeout();
    }

    /// A read-only numeric snapshot of the R13 entry budgets.
    ///
    /// This is an observation only: it grants, reserves, refunds and advances
    /// nothing. It reports owner counts, byte reservations, capacities and
    /// cumulative refusals/timeouts — never a secret, a nonce, a permit, a
    /// ticket, an engine `Inner` or a callback. The per-source half comes from
    /// this Hub's own table; the global half comes from the shared boundary, so
    /// two Hubs in one process report the same body/site/failure numbers.
    ///
    /// The accepted-connection numbers come from the same boundary that
    /// [`Hub::serve`] charges *before* `accept()`, so a socket that has not sent
    /// a header is included. `accepted_connections_current` counts owned sockets
    /// while `accept_reservations_current` counts policy slots that have not
    /// become a socket yet (an idle accept loop holds one): the sum is the hard
    /// bound, and only the former is the socket gauge.
    pub fn preauth_snapshot(&self) -> PreauthSnapshot {
        self.admission.snapshot_with(&self.guards)
    }

    /// A read-only numeric snapshot of the §5.1 nonce authority.
    ///
    /// Pure counts and capacities only: the record count, the per-node and
    /// global caps, whether authentication is on hold, and the configured hold
    /// window. No key, nonce, credential or record is read out, and the call
    /// neither registers, purges nor advances anything.
    pub fn nonce_snapshot(&self) -> NonceAuthoritySnapshot {
        let now = self.clock.now();
        self.nonces.lock().expect("nonce mutex").snapshot(now)
    }

    /// The router serving every endpoint (section 11).
    pub fn router(self: &Arc<Self>) -> Router {
        server::router(self)
    }

    /// Serves the router until the process ends.
    ///
    /// Connection information is required for section 9.2's per-source budgets, so
    /// the service is built with connect info rather than a bare make-service.
    ///
    /// # R13: the accepted-connection bound is enforced before `accept()`
    ///
    /// This loop is the same accept →
    /// `auto::Builder::serve_connection_with_upgrades` shape `axum::serve` uses
    /// (`axum-0.7.9/src/serve.rs`), with the two changes §719 requires:
    ///
    /// * the charge is a **reservation taken before `accept()`**, so a peer that
    ///   connects and never sends a header owns a charged socket, no socket is
    ///   ever owned uncharged, and `reservations + owned <= max_accepted_connections`;
    /// * every connection task is owned by this `JoinSet`, so cancelling `serve`
    ///   aborts and releases the tasks (and their charges) instead of detaching
    ///   them with no owner.
    ///
    /// At the bound the loop takes **no socket at all**: the pending peer waits in
    /// the kernel accept queue (or the kernel drops it when that queue is full).
    /// There is no request at that point, so no HTTP bytes — and therefore no 404
    /// — are written for a refused connection.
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
            let task = self.track_task(HubTaskKind::RecoverySupervisor);
            tokio::spawn(async move {
                let _task = task;
                Self::supervise_recovery(hub).await;
            });
        }

        let mut connections: JoinSet<()> = JoinSet::new();
        loop {
            // A finished task has already returned its charge; reaping it here just
            // drops the handle so the set does not accumulate them.
            while let Some(joined) = connections.try_join_next() {
                let _ = joined;
            }

            // Reserve before accepting: this is the hard bound on owned sockets.
            let permit = match self.admission.reserve_accept() {
                Ok(permit) => permit,
                Err(EntryRefusal::Connections) => {
                    // At the bound: accept nothing. A slot can only come back from
                    // an owned connection task, so wait for one to finish. When
                    // the set is empty the capacity is held outside this loop and
                    // the only safe thing left is to yield rather than spin.
                    if connections.is_empty() {
                        tokio::task::yield_now().await;
                    } else {
                        let _ = connections.join_next().await;
                    }
                    continue;
                }
                Err(_) => unreachable!("only the connection budget refuses a reservation"),
            };

            let (tcp_stream, remote_addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    drop(permit);
                    // The policy axum's accept loop applies: transient socket
                    // errors are retried immediately, anything else is reported
                    // and retried after a second.
                    if !matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) {
                        tracing::error!(error = %error, "accept error");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            };

            let permit = permit.bind();
            let token = permit.task_token();
            let connection_router = router.clone();
            connections.spawn(async move {
                // The charge travels *inside* the socket wrapper, so it follows
                // the socket even when hyper hands it to an upgraded protocol
                // (an upgraded connection therefore stays inside the bound for as
                // long as its socket is open). The token is this task's own
                // classification handle: it counts `retired` if the task reaches
                // the end of its own IO, `cancelled` if this task is aborted.
                let socket = ChargedStream::new(tcp_stream, permit);
                // `ConnectInfo` is what section 9.2's per-source budget reads, and
                // it is the *socket* peer address. This inserts the same
                // `ConnectInfo::<SocketAddr>` extension
                // `Router::into_make_service_with_connect_info` inserts, using
                // public API only (`IncomingStream` has private fields).
                let service = hyper::service::service_fn(
                    move |mut request: axum::http::Request<hyper::body::Incoming>| {
                        let mut router = connection_router.clone();
                        request
                            .extensions_mut()
                            .insert(axum::extract::ConnectInfo(remote_addr));
                        // `Router`'s own future already resolves to
                        // `Ok(Response)`; the trait's `Error` is `Infallible`.
                        async move { router.call(request).await }
                    },
                );
                let result = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    // upgrades are needed for websockets
                    .serve_connection_with_upgrades(TokioIo::new(socket), service)
                    .await;
                // The task reached the end of its own IO (EOF, error or a
                // completed upgrade): classify it as retired rather than
                // cancelled.
                token.finished();
                match result {
                    Ok(()) => {}
                    Err(_error) => {
                        // This is what a client that connects and leaves without
                        // sending a request looks like.
                    }
                }
            });
        }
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
        let Some(notify) = hub.upgrade().map(|hub| Arc::clone(&hub.pong_retry)) else {
            return;
        };
        let mut recovery = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        recovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut retry_at = None;
        loop {
            let recovery_due = tokio::select! {
                _ = recovery.tick() => true,
                _ = notify.notified() => false,
                _ = async {
                    match retry_at {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => false,
            };
            let Some(hub) = hub.upgrade() else {
                // The Hub is gone; so is everything this task could act on.
                return;
            };
            if recovery_due {
                hub.reap_candidate_groups();
            }
            let mut pending = false;
            for entry in hub.sessions.snapshot() {
                pending |= entry.retry_pending_pong();
                if entry.is_closed() {
                    continue;
                }
                if !recovery_due {
                    continue;
                }
                // §7.5's coalesced `Progress`, on the Hub's own tick: the Hub's
                // readers are relay tasks, so a consumption-driven flush would be
                // late exactly when a stream is stalled.
                if entry.handle.flush_progress() > 0 {
                    entry.flush_outbound();
                }
                // Liability clocks and the Hub→node proof challenge: on this
                // independent timer, so a peer that stops sending is still judged
                // on the frozen 2 s due / 12 s expiry instead of being believed.
                hub.liability_tick(&entry);
                if entry.is_closed() {
                    continue;
                }
                entry.resume_stalled_streams();
                hub.fail_unrecoverable_streams(&entry);
            }
            retry_at = pending.then(|| tokio::time::Instant::now() + Duration::from_millis(5));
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
            if let Err(error) = entry.handle.send_reset_observed(
                stream_id,
                wsnet_session::ResetReason::Timeout,
                "hub_fail_unrecoverable_timeout",
            ) {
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
        if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
            eprintln!(
                "A1_TERMINAL event=hub_close node={} sid={session_id:?} reason={reason:?} at={:?}",
                entry.node_id,
                std::time::Instant::now()
            );
        }
        // R10 F1/G1: section 5.3 tears this session down without waiting for its
        // peer, and section 7.1 gives every leg its own local mapping — so each leg
        // this session still has installed is released through the engine's own
        // release edge, in the strict reverse of the order the legs were installed.
        // That is the local teardown order the account fixes, and it runs before
        // the session is removed from the table or its stream tasks lose their
        // sinks, so a leg is never released only as a side effect of a task ending.
        // The order comes from the session's own installation record and never from
        // numeric stream ids, which are allocated per direction.
        // The sequence the engine's bounded ring had reached *before* the release.
        // It is the border that separates the `Retired` records this teardown is
        // about to publish from an earlier release that is still in the ring, so
        // the retained record below can never attribute an old edge to this
        // session's teardown.
        let release_border = entry
            .handle
            .stream_phase_trace()
            .entries
            .iter()
            .map(|event| event.seq)
            .max()
            .unwrap_or(0);
        entry.release_installed_streams_reverse();
        // R10 F1 close: the release this teardown just performed must stay
        // observable after the session leaves the table, because every live
        // observation surface (`stream_phase_trace`, `stream_ids`,
        // `stream_lifecycle_counts`, ...) resolves through `session_for_node`,
        // which stops answering at `remove_if_epoch` below. What is retained is a
        // pure numeric copy — the engine's own bounded trace and counters, plus the
        // ids of the `Retired` records the release itself published — so a `Retired`
        // edge is only ever the engine's own record for a real numeric stream id.
        // Nothing is fabricated, no sequence is filled in, and nothing here grants,
        // reserves, refunds or advances any budget, credit, deadline or admission.
        let release_trace = entry.handle.stream_phase_trace();
        let release_counts = entry.handle.stream_lifecycle_counts();
        // R10 E2-d: the engine's own owned-pool numbers on the same real release
        // edge. Copied, never recomputed and never forced to zero, so a retained
        // row that is non-zero is an honest non-zero reading.
        let release_residency = entry.handle.queue_residency();
        let retired_stream_ids: Vec<u64> = release_trace
            .entries
            .iter()
            .filter(|event| {
                event.phase == wsnet_session::StreamPhase::Retired && event.seq > release_border
            })
            .map(|event| event.stream_id)
            .collect();
        let snapshot = ClosedLegSnapshot {
            node_id: entry.node_id.clone(),
            retired_stream_ids,
            trace: release_trace,
            counts: release_counts,
            residency: release_residency,
        };
        tracing::debug!(
            node_id = %snapshot.node_id,
            reason,
            released_legs = snapshot.retired_stream_ids.len(),
            close_stream_calls = snapshot.counts.close_stream_calls,
            ring_overflow = snapshot.trace.overflow,
            "retaining the closed session's per-leg release record (bounded, numeric)"
        );
        // The push is the only mutation, it is bounded, and it holds no `await`:
        // a full queue evicts its oldest entry and counts the eviction.
        if let Ok(mut snapshots) = self.closed_leg_snapshots.lock() {
            while snapshots.len() >= CLOSED_LEG_SNAPSHOT_SLOTS {
                snapshots.pop_front();
                self.closed_leg_snapshots_evicted
                    .fetch_add(1, Ordering::AcqRel);
            }
            snapshots.push_back(snapshot);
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
        let released = self.lease_unregister_attempt(&node_id, session_id, epoch);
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

    /// The one production entry point that releases a node lease for a teardown (§5.5).
    ///
    /// Every teardown path — the ordinary one and the test-only deferred resume, which
    /// re-enters *this* function with the identity the producer captured — releases the
    /// lease here, so the registry's own `(session_id, epoch)` guard is the only thing
    /// that decides whether the mutation applies.
    fn lease_unregister_attempt(
        &self,
        node_id: &str,
        session_id: &[u8; 16],
        epoch: &[u8; 16],
    ) -> bool {
        #[cfg(test)]
        if self.hold_deferred_unregister(node_id, session_id, epoch) {
            // The producer really reached its unregister stage for this identity;
            // the action is held (bounded, capacity one) so the caller's next
            // generation can register first. The registry is untouched here, its
            // mutex is not held, and no lock is held across an `await`.
            return false;
        }
        let mut registry = self.registry.lock().expect("registry mutex");
        matches!(registry.unregister(node_id, session_id, epoch), Ok(true))
    }

    /// R11 E2: holds one real teardown for the identity the test armed.
    ///
    /// Returns `true` only for the first attempt that matches exactly the armed
    /// `(session_id, epoch)`: the producer's own `node_id` and identity are recorded
    /// as the pending action (pure fields, capacity one) and the ordinary unregister
    /// is skipped. A later resume re-enters [`Hub::lease_unregister_attempt`] with the
    /// same identity, and this returns `false` so the real guard runs.
    #[cfg(test)]
    fn hold_deferred_unregister(
        &self,
        node_id: &str,
        session_id: &[u8; 16],
        epoch: &[u8; 16],
    ) -> bool {
        let mut gate = self.gate.lock().expect("close-session gate mutex");
        if gate.hit || gate.expected != Some((*session_id, *epoch)) {
            return false;
        }
        let lease_revision_before = self.registry_revision();
        gate.hit = true;
        gate.hit_count += 1;
        gate.pending = Some(DeferredUnregister {
            node_id: node_id.to_string(),
            session_id: *session_id,
            epoch: *epoch,
            lease_revision_before,
        });
        true
    }

    /// R11 E2: the registry revision the deferred action observed.
    #[cfg(test)]
    fn registry_revision(&self) -> u64 {
        self.registry
            .lock()
            .expect("registry mutex")
            .mutation_counts()
            .revision
    }

    /// R11 E2: resumes the single held teardown through [`Hub::lease_unregister_attempt`].
    ///
    /// The pending action is taken out and the gate lock is dropped before the registry
    /// is touched, so the resume never waits while holding a Hub lock. The before/after
    /// registry snapshots describe what the real guard did with the *old* identity: an
    /// applied delta of zero with a refused-stale delta of one is the stale refusal.
    #[cfg(test)]
    fn resume_deferred_unregister(&self) -> Option<DeferredUnregister> {
        let pending = {
            let mut gate = self.gate.lock().expect("close-session gate mutex");
            gate.pending.take()?
        };
        {
            let mut gate = self.gate.lock().expect("close-session gate mutex");
            gate.resume_attempted += 1;
        }
        let before = self.registry_snapshot();
        let released =
            self.lease_unregister_attempt(&pending.node_id, &pending.session_id, &pending.epoch);
        let after = self.registry_snapshot();
        {
            let mut gate = self.gate.lock().expect("close-session gate mutex");
            gate.resume_refused_delta = after
                .unregister_refused_stale
                .saturating_sub(before.unregister_refused_stale);
            gate.resume_applied_delta = after
                .unregister_applied
                .saturating_sub(before.unregister_applied);
            gate.resume_not_registered = !released
                && !self.is_node_registered(&pending.node_id)
                && after.unregister_applied == before.unregister_applied;
        }
        Some(pending)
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
            // The ACL is read under its lock for the length of one list build.
            // Lock order is acl-then-registry everywhere, so a management-page write
            // can never wait on a registry mutex while holding the ACL.
            let acl = self.acl.read().expect("acl lock");
            let list = self
                .registry
                .lock()
                .expect("registry mutex")
                .peer_list(&entry.node_id, &acl);
            drop(acl);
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
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if record.kind != MessageKind::Auth || !record.payload.is_empty() {
            return Err(AuthFailure::Malformed);
        }
        let (fields, _presented) =
            AuthFields::from_canonical(&record.metadata).map_err(|_| AuthFailure::Malformed)?;

        let now = self.clock.now();
        self.reap_candidate_groups();
        self.guards
            .spend_auth_token(peer, now.monotonic_ms)
            .map_err(|_| AuthFailure::RateLimited)?;

        // Section 5.5: a Hub id is a separate trust domain, so an `Auth` that
        // names another Hub never resolves here even when the PSK matches.
        if fields.hub_id != self.hub_id {
            return Err(AuthFailure::UnknownNode);
        }
        let psk = self
            .node_psk(&fields.key_id, &fields.node_id)
            .ok_or(AuthFailure::UnknownNode)?;

        // Section 5.1: the MAC is checked in constant time before the nonce is
        // spent, so forged records cannot burn replay-window entries.
        verify_auth(&psk, &record.metadata).map_err(|_| AuthFailure::BadMac)?;
        let capabilities = negotiate_capabilities(&fields.capabilities)
            .map_err(|_| AuthFailure::UnsupportedCapability)?;
        let auth_mac = wsnet_session::auth_mac(&psk, &fields);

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
        // Auth only stages a candidate. Ownership changes later, atomically, after
        // the candidate proves a carrier binding (or completes WS bootstrap).
        let group_key = (fields.node_id.clone(), fields.candidate_group_id);
        {
            let mut groups = self.candidate_groups.lock().expect("candidate group mutex");
            if !groups.contains_key(&group_key)
                && groups.iter().any(|((node, _), group)| {
                    node == &fields.node_id
                        && group.winner.is_none()
                        && group.expires_at_ms > now.monotonic_ms
                })
            {
                return Err(AuthFailure::CandidateUnavailable);
            }
            let group = groups.entry(group_key).or_insert_with(|| CandidateGroup {
                expires_at_ms: now.monotonic_ms.saturating_add(10_000),
                candidates: HashMap::new(),
                cancelled: HashSet::new(),
                winner: None,
            });
            if group.expires_at_ms <= now.monotonic_ms {
                *group = CandidateGroup {
                    expires_at_ms: now.monotonic_ms.saturating_add(10_000),
                    candidates: HashMap::new(),
                    cancelled: HashSet::new(),
                    winner: None,
                };
            }
            if group.winner.is_some()
                || group.cancelled.contains(&fields.attempt_id)
                || group.candidates.len() >= 2
                || group.candidates.contains_key(&fields.attempt_id)
            {
                return Err(AuthFailure::CandidateUnavailable);
            }
            group.candidates.insert(fields.attempt_id, session_id);
        }
        // V3-6 fix (2026-11-27, user-authorized): the session lifetime must not
        // form a stable, externally observable reconnection period. A fixed TTL
        // made five successive session-level reconnects land 901–902 s apart
        // (jitter < 0.2%), i.e. a passive observer could predict the cycle.
        // Draw each session's absolute expiry deadline uniformly from
        // [450, 1350] s (±50% around the 900 s nominal). This changes only the
        // signed expires_at field of AuthOk — every downstream deadline,
        // capability and MAC is derived from this one value, so authentication
        // integrity is preserved. DEFAULT_SESSION_TTL_SECS stays the documented
        // nominal; neither the two 250 ms driver periods nor the 20 s keepalive
        // phase gate are touched. See tmp/r8-work/v3-6-reconnect-finding.md and
        // v3-6-jitter-feasibility.md for the measurement and sizing study.
        let ttl_secs = {
            use rand::Rng as _;
            // ±50% around the configured/nominal TTL (900 s by default →
            // [450, 1350] s). Keeping the field as the centre preserves its
            // meaning and any future configuration knob.
            let nominal = self.session_ttl_secs;
            rand::thread_rng().gen_range(nominal / 2..=nominal * 3 / 2)
        };
        let authok = AuthOkFields {
            session_id,
            session_epoch,
            attempt_id: fields.attempt_id,
            server_nonce: fresh_nonce(),
            expires_at: now.wall_secs + ttl_secs,
            capabilities,
        };
        let mac = authok_mac(&psk, &auth_mac, &authok);
        let authok_record = Record::new(MessageKind::AuthOk, authok.to_canonical(&mac));

        let keys = Arc::new(session_keys(&psk, &fields, &authok));
        let config = SessionConfig {
            // A's wiring: the Hub's §7.5 windows are the configured ones. The
            // defaults of both keys are the shipped constants, so an unchanged
            // document keeps exactly `SessionConfig::new`'s budgets.
            flow_window: self.config.server.flow_window_bytes,
            session_window_bytes: self.config.server.session_window_bytes,
            padding: self.downlink_padding,
            extra_budget: self.downlink_budget.clone(),
            ..SessionConfig::new(
                self.hub_id.clone(),
                fields.node_id.clone(),
                session_id,
                session_epoch,
                Side::Hub,
            )
        };
        let session = Session::new(config, session_keys(&psk, &fields, &authok));
        // Strict liability gate, phase one: the accepted `Auth` capability list is
        // installed before `Hello`; the accepted `Hello` list completes it and a
        // peer without both mandatory capabilities is refused at the Ready
        // barrier instead of being silently served by the legacy path.
        session
            .handle
            .liability_activate(authok.capabilities.clone(), Vec::new());
        session.handle.set_state(SessionState::Binding);
        let entry = Arc::new(SessionEntry::new(
            session_id,
            session_epoch,
            fields.node_id.clone(),
            fields.key_id.clone(),
            fields.attempt_id,
            fields.candidate_group_id,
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

    /// Promotes the first successfully bound candidate and releases its loser.
    pub(crate) fn claim_candidate(&self, entry: &SharedSession) -> Result<(), BindFailure> {
        // Arbitration expires independently of the winning session. A fresh carrier
        // may bind its established winner after the group's tombstone is reaped,
        // but a closed or stale epoch must never regain ownership through this path.
        if entry.is_closed()
            || !self
                .sessions
                .get(&entry.session_id)
                .is_some_and(|current| current.epoch == entry.epoch && !current.is_closed())
        {
            return Err(BindFailure::CandidateLost);
        }
        if self.is_active_session(&entry.node_id, &entry.session_id) {
            return Ok(());
        }
        let now = self.clock.now().monotonic_ms;
        let key = (entry.node_id.clone(), entry.candidate_group_id);
        let loser_sessions = {
            let mut groups = self.candidate_groups.lock().expect("candidate group mutex");
            let group = groups.get_mut(&key).ok_or(BindFailure::CandidateLost)?;
            if group.expires_at_ms <= now || group.cancelled.contains(&entry.attempt_id) {
                return Err(BindFailure::CandidateLost);
            }
            if group.candidates.get(&entry.attempt_id) != Some(&entry.session_id) {
                return Err(BindFailure::CandidateLost);
            }
            match group.winner {
                Some(winner) if winner != entry.session_id => {
                    return Err(BindFailure::CandidateLost)
                }
                Some(_) => Vec::new(),
                None => {
                    group.winner = Some(entry.session_id);
                    let losers = group
                        .candidates
                        .iter()
                        .filter_map(|(attempt, session)| {
                            (*attempt != entry.attempt_id).then_some((*attempt, *session))
                        })
                        .collect::<Vec<_>>();
                    for (attempt, _) in &losers {
                        group.cancelled.insert(*attempt);
                    }
                    group
                        .candidates
                        .retain(|attempt, _| *attempt == entry.attempt_id);
                    losers
                        .into_iter()
                        .map(|(_, session)| session)
                        .collect::<Vec<_>>()
                }
            }
        };

        let previous = self
            .active_sessions
            .lock()
            .expect("active session mutex")
            .insert(entry.node_id.clone(), entry.session_id);
        if let Some(previous) = previous.filter(|session_id| *session_id != entry.session_id) {
            if let Some(old) = self.sessions.get(&previous) {
                self.close_session(
                    &old.session_id,
                    &old.epoch,
                    "candidate replaced active session",
                );
            }
        }
        for session_id in loser_sessions {
            if let Some(loser) = self.sessions.get(&session_id) {
                self.close_session(
                    &loser.session_id,
                    &loser.epoch,
                    "lost Auth candidate arbitration",
                );
            }
        }
        tracing::info!(
            node = %entry.node_id,
            winner_attempt = %hex::encode(entry.attempt_id),
            group = %hex::encode(entry.candidate_group_id),
            "Auth candidate won after carrier binding"
        );
        Ok(())
    }

    /// Applies the ten-second candidate reclamation deadline.
    fn reap_candidate_groups(&self) {
        let now = self.clock.now().monotonic_ms;
        let expired = {
            let mut groups = self.candidate_groups.lock().expect("candidate group mutex");
            let keys = groups
                .iter()
                .filter_map(|(key, group)| (group.expires_at_ms <= now).then_some(key.clone()))
                .collect::<Vec<_>>();
            keys.into_iter()
                .filter_map(|key| groups.remove(&key))
                .flat_map(|group| {
                    let winner = group.winner;
                    group
                        .candidates
                        .into_values()
                        .filter(move |session| Some(*session) != winner)
                })
                .collect::<Vec<_>>()
        };
        for session_id in expired {
            if let Some(entry) = self.sessions.get(&session_id) {
                self.close_session(&entry.session_id, &entry.epoch, "candidate TTL expired");
            }
        }
    }

    /// Cancels the target attempt only when the sender is this group's active winner.
    fn cancel_candidate(&self, winner: &SharedSession, attempt_id: [u8; 16]) {
        let key = (winner.node_id.clone(), winner.candidate_group_id);
        let target = {
            let mut groups = self.candidate_groups.lock().expect("candidate group mutex");
            let Some(group) = groups.get_mut(&key) else {
                return;
            };
            if group.winner != Some(winner.session_id) || attempt_id == winner.attempt_id {
                return;
            }
            if group.cancelled.len() < 2 {
                group.cancelled.insert(attempt_id);
            }
            group.candidates.remove(&attempt_id)
        };
        if let Some(session_id) = target {
            if let Some(loser) = self.sessions.get(&session_id) {
                self.close_session(&loser.session_id, &loser.epoch, "CancelCandidate received");
            }
        }
        tracing::info!(
            node = %winner.node_id,
            winner_attempt = %hex::encode(winner.attempt_id),
            cancelled_attempt = %hex::encode(attempt_id),
            "Auth loser cancellation processed"
        );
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
        self.claim_candidate(&entry)?;
        Ok(entry)
    }

    // -----------------------------------------------------------------------
    // Leases and events
    // -----------------------------------------------------------------------

    /// Feeds sealed envelopes into a session and arbitrates whatever they produce.
    ///
    /// The returned [`FeedReceipt`] is the trusted-ingestion receipt for this
    /// batch. It is the only thing a carrier may use as the section 5.3 carrier
    /// barrier: the bytes themselves prove nothing, and neither does an HTTP 101,
    /// a Pong or a local flush.
    pub(crate) fn feed_records(&self, entry: &SharedSession, envelopes: &[Vec<u8>]) -> FeedReceipt {
        let mut receipt = FeedReceipt::default();
        for envelope in envelopes {
            match entry.handle.feed(envelope) {
                Ok(()) => receipt.authenticated_record = true,
                // Section 4.2 and section 7.3: a duplicated envelope is normal on
                // a lossy carrier, so it is dropped rather than treated as an
                // attack, and the rest of the batch still counts. It is NOT an
                // authentication proof for a carrier: the peer is echoing an
                // envelope this session already consumed.
                Err(SessionError::Replay(_)) => tracing::trace!(
                    session = %hex::encode(entry.session_id),
                    "dropping a replayed envelope"
                ),
                // Section 8: an unknown stream is refused explicitly. The engine
                // has already declined to create anything for it, so this is an
                // answer, never a new dial. The envelope was still opened under
                // this session's receive key and passed the replay window, so it
                // is a genuine same-session record and counts as a carrier proof.
                Err(SessionError::UnknownStream(stream_id)) => {
                    receipt.authenticated_record = true;
                    tracing::debug!(
                        session = %hex::encode(entry.session_id),
                        stream_id,
                        "resetting a record for an unknown stream"
                    );
                    let _ = entry.handle.send_reset_observed(
                        stream_id,
                        ResetReason::ProtocolError,
                        "hub_feed_unknown_stream",
                    );
                }
                // Section 9.1: a forged or malformed record is counted and
                // dropped; it never reaches business state. It is also not a
                // carrier proof.
                // The reason is logged rather than discarded: a dropped record
                // is the one event an operator has to act on, and "an envelope
                // was dropped" without the error leaves the two real causes — a
                // wrong key and a stale peer — looking identical. Not
                // hypothetical: a binary that embedded a browser core built
                // before a protocol change failed exactly here, and the bare
                // message is why it took a wire capture to tell which.
                Err(error) => tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    %error,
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
        receipt
    }

    /// Moves engine output to the downlink fan-out and handles the events a Hub
    /// must respond to.
    pub(crate) fn pump_session(&self, entry: &SharedSession) {
        // `drain()` protects only the event receiver. Keep this distinct session
        // lock across the full drain-and-dispatch cycle so concurrent carriers
        // cannot route later Session FIFO events before earlier ones. Do not hold
        // `pump`: stream routing may lock it again while installing an owner.
        let _dispatch = entry.dispatch.lock().expect("session dispatch mutex");
        for _ in 0..MAX_PUMP_ROUNDS {
            let round = entry.drain();
            #[cfg(test)]
            let hook = {
                entry
                    .after_drain_hook
                    .lock()
                    .expect("after-drain test hook mutex")
                    .clone()
            };
            #[cfg(test)]
            if let Some(hook) = hook {
                hook();
            }
            // The accounted business backlog is a bounded single-owner ledger; a
            // refused push is recorded rather than silently dropped, and the session
            // must fail loudly instead of continuing with a lost unstarted copy.
            // This is the one place every carrier path passes through, so a
            // WebSocket-only session cannot hide the overflow from a later POST.
            if entry.accounted_backlog_overflowed() {
                tracing::warn!(
                    session = %hex::encode(entry.session_id),
                    "accounted business backlog exceeded its frozen bound; closing the session"
                );
                self.close_session(
                    &entry.session_id,
                    &entry.epoch,
                    "accounted business backlog overflow",
                );
                return;
            }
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

    /// Re-check proof-applied terminals after delivery progress and supervisor ticks.
    /// Missing Fin prefixes remain in the existing bounded receiver responsibility slot;
    /// the original debt clock, not the first proof, decides eventual failure.
    fn deliver_ready_liability_terminals(&self, entry: &SharedSession) {
        for (stream_id, kind, frontier) in entry.handle.liability_takeover_terminals() {
            match kind {
                wsnet_session::RowKind::TermFin
                    if entry.handle.liability_delivered(stream_id) < frontier => {}
                wsnet_session::RowKind::TermFin => {
                    // R06 E2: this terminal is synthetic, and the guard above has
                    // already proved the full prefix reached the local stream task
                    // (`liability_delivered >= frontier`). A natural retirement
                    // unregisters the stream task before the engine releases the
                    // core, so when this row is settled the route is frequently
                    // gone; the old unknown-stream fallback then answered with a
                    // ProtocolError Reset — a peer-visible kill of a stream the
                    // peer had already legally finished, which the Node adopted as
                    // `failed_unresolved`. Routing it directly preserves the live
                    // owner's delivery; with no live owner the synthetic terminal
                    // produces no peer-visible event, and the responsibility is
                    // still settled by `liability_consume_terminal` below. Real
                    // unknown Data/Fin/Ready/OpenResult events do not come through
                    // this path and keep their Reset fallback unchanged.
                    let event = wsnet_session::SessionEvent::Fin(wsnet_session::FinFields {
                        stream_id,
                        final_offset: frontier,
                    });
                    if !entry.route_stream_event(stream_id, event) {
                        tracing::trace!(
                            session = %hex::encode(entry.session_id),
                            stream_id,
                            "dropping a synthetic terminal for a stream that already retired"
                        );
                    }
                    entry.handle.liability_consume_terminal(stream_id);
                }
                _ => {
                    self.on_stream_event(
                        entry,
                        wsnet_session::SessionEvent::Reset(wsnet_session::ResetFields {
                            stream_id,
                            reason: ResetReason::Timeout,
                        }),
                    );
                    entry.handle.liability_consume_terminal(stream_id);
                }
            }
        }
    }

    fn on_session_event(&self, entry: &SharedSession, event: wsnet_session::SessionEvent) {
        // R2: the Hub's single inbound dispatch entry. Both endpoints use the
        // same `SessionEvent::is_business_activity` classifier, so their idle
        // windows are computed from identical facts. Control records are
        // excluded — a node keepalive must not re-arm the proof cadence here.
        if event.is_business_activity() {
            entry.handle.liability_note_business_activity();
        }
        use wsnet_session::SessionEvent as Event;
        match event {
            Event::Hello(fields) => self.on_hello(entry, fields),
            Event::Open(fields) => self.on_open(entry, fields),
            Event::CancelCandidate(fields) => {
                if fields.candidate_group_id == entry.candidate_group_id {
                    self.cancel_candidate(entry, fields.attempt_id);
                }
            }
            Event::Ping => {
                if entry.answer_ping() {
                    self.pong_retry.notify_one();
                }
            }
            Event::LiabilityPing(fields) => self.on_liability_ping(entry, fields),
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
            Event::LiabilityProofApplied { round, cut } => {
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    round,
                    cut,
                    "a complete node proof was applied atomically"
                );
                // The complete proof has applied, but a missing FIN prefix is still
                // recoverable. Keep it in the receiver's bounded terminal slot until
                // Data progress or the original debt deadline resolves it.
                self.deliver_ready_liability_terminals(entry);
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

    /// One typed liability round from the node: answer it with the frozen-cut
    /// snapshot of what the Hub really committed, on the same engine code the node
    /// challenger uses.
    ///
    /// The clocks themselves are advanced by [`Self::supervise_recovery`], because
    /// the Hub has no per-session loop and a missing *uplink* means no `Ping` will
    /// arrive at all — a ping-driven tick would miss exactly the failure it has to
    /// detect. This handler therefore does no deadline work of its own.
    fn on_liability_ping(&self, entry: &SharedSession, fields: wsnet_session::PingFields) {
        let now = entry.handle.liability_now_ms();
        if let Err(reason) = entry.handle.liability_service_attestor(now, &fields) {
            tracing::debug!(
                session = %hex::encode(entry.session_id),
                reason,
                "the Hub attestor could not complete this round yet"
            );
        }
        entry.flush_outbound();
    }

    /// Advances one session's liability clocks and acts on them (Hub side).
    ///
    /// Called from the Hub's own supervisor timer, so the outcome does not depend
    /// on the peer sending anything: that is what makes a missing uplink (no proof
    /// answers, no attestor snapshots) fail on the frozen 2 s/12 s bound instead of
    /// hanging, and a missing downlink (peer's challenges and its attestor
    /// snapshots never arrive) fail on the same bound from this side.
    fn liability_tick(&self, entry: &SharedSession) {
        let now = entry.handle.liability_now_ms();
        let tick = entry.handle.liability_tick(now);

        if tick.proof_expired {
            tracing::warn!(
                session = %hex::encode(entry.session_id),
                "the independent liability proof scope expired"
            );
            self.close_session(&entry.session_id, &entry.epoch, "liability proof expired");
            return;
        }
        for stream_id in tick.expired_debts {
            tracing::warn!(
                session = %hex::encode(entry.session_id),
                stream_id,
                "the first full delivery-debt window expired without contiguous progress"
            );
            let _ = entry.handle.send_reset_observed(
                stream_id,
                ResetReason::Timeout,
                "hub_debt_expired",
            );
            self.on_stream_event(
                entry,
                wsnet_session::SessionEvent::Reset(wsnet_session::ResetFields {
                    stream_id,
                    reason: ResetReason::Timeout,
                }),
            );
            entry.handle.liability_clear_debt(stream_id);
            entry.handle.liability_consume_terminal(stream_id);
        }
        self.deliver_ready_liability_terminals(entry);
        // The Hub is a challenger too: same clock, same 2 s due / 12 s expiry, one
        // round in flight. This is the reverse direction the earlier report left as
        // a RESIDUAL; here it is a real periodic driver on an independent timer.
        // While a round is outstanding its same challenge is re-sent on the bounded
        // retry spacing, because the attestor emits a frozen cut through the shared
        // staged-instance cap a few records at a time and needs one pump per record.
        // R2: the Hub is a challenger on its own 250 ms supervisor, so it must
        // apply the *same* Idle gate as the Node in the same batch. If only the
        // Node stops issuing, the Hub keeps sending challenges and the Node's
        // attestor keeps answering — the 1 Hz upstream cadence survives. This
        // gate is the real reason R2 requires a same-batch upgrade.
        if entry.handle.liability_active()
            && !tick.proof_expired
            && entry.handle.liability_phase() == LiabilityPhase::Active
        {
            let sent = if entry.handle.liability_current_round().is_none() {
                entry
                    .handle
                    .liability_issue_round(now, IssueKind::Prompt)
                    .is_ok()
            } else {
                entry.handle.liability_retry_round(now).is_ok()
            };
            if sent {
                entry.flush_outbound();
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
                if resent > 0 {
                    entry
                        .resume_dispatch_generation
                        .fetch_add(1, Ordering::AcqRel);
                }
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
                if let Err(error) = entry.handle.send_open_result_business(&result) {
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
    fn route_datagram(
        &self,
        entry: &SharedSession,
        stream_id: u64,
        event: wsnet_session::SessionEvent,
    ) {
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
        let is_data = matches!(&event, Event::Data { .. });
        let is_progress = matches!(&event, Event::Progress(_));
        let liability_progress = match &event {
            Event::Data {
                stream_id,
                offset,
                payload,
                ..
            } => Some((*stream_id, offset.saturating_add(payload.len() as u64))),
            _ => None,
        };
        // Observation only: the kind label is captured before the event is moved
        // into the route below, so a failed route can tag the reset it causes.
        let unowned_kind: &'static str = match &event {
            Event::Data { .. } => "data",
            Event::Fin(_) => "fin",
            Event::Progress(_) => "progress",
            Event::Ready(_) => "ready",
            Event::OpenResult(_) => "openresult",
            _ => "other",
        };
        if entry.route_stream_event(stream_id, event) {
            // The event has entered the owning stream task's bounded queue. This
            // endpoint is the receiver of the peer's committed prefix too: report
            // only the contiguous same-stream frontier actually handed to that
            // consumer, so the peer's attestor gets symmetric delivery evidence.
            if let Some((stream_id, contiguous_end)) = liability_progress {
                entry
                    .handle
                    .liability_note_delivered(stream_id, contiguous_end);
            }
            if is_data {
                self.deliver_ready_liability_terminals(entry);
            }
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
        if is_progress {
            // R06 post-retirement Reset root cause: a late cumulative `Progress`
            // for a stream this session no longer owns is the same benign race as
            // a late `Reset` or `Resume`, not an unknown-stream protocol violation.
            // §7.5 requires duplicate/out-of-date `Progress` to be tolerated and
            // only a legal cumulative value taken; with no live stream there is no
            // value to take, so it is dropped. Answering it with a `Reset` (the
            // old fallback) killed a stream the peer had already legally finished
            // and could never recover credit. Dropped progress creates nothing,
            // grants nothing and refunds nothing.
            tracing::trace!(
                session = %hex::encode(entry.session_id),
                stream_id,
                "dropping a progress for a stream that is already gone"
            );
            return;
        }
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            stream_id,
            "resetting an event for an unknown stream"
        );
        // Observation only: the bounded trace's ResetSent tag keeps the kind of
        // event that found no live owner and whether the session's own engine
        // still held the stream. Both are read-only; neither changes the reset.
        let core_live = entry.handle.stream_numbers(stream_id).is_some();
        let cause = match (unowned_kind, core_live) {
            ("data", true) => "hub_unowned_data_core_live",
            ("data", false) => "hub_unowned_data_core_gone",
            ("fin", true) => "hub_unowned_fin_core_live",
            ("fin", false) => "hub_unowned_fin_core_gone",
            ("progress", true) => "hub_unowned_progress_core_live",
            ("progress", false) => "hub_unowned_progress_core_gone",
            ("ready", true) => "hub_unowned_ready_core_live",
            ("ready", false) => "hub_unowned_ready_core_gone",
            ("openresult", true) => "hub_unowned_openresult_core_live",
            ("openresult", false) => "hub_unowned_openresult_core_gone",
            _ => "hub_stream_event_unowned",
        };
        let _ = entry
            .handle
            .send_reset_observed(stream_id, ResetReason::ProtocolError, cause);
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

        entry.handle.set_state(SessionState::HelloPending);
        // Strict liability gate, phase two: both accepted lists must carry both
        // mandatory capabilities, or the Hub refuses the session instead of
        // lifting the business barrier onto the legacy path.
        if entry.handle.liability_gate_installed()
            && !entry.handle.liability_confirm_hello(accepted.clone())
        {
            tracing::warn!(
                node = %entry.node_id,
                "refusing to lift the business barrier: the peer lacks the liability capabilities"
            );
            let _ = entry
                .handle
                .send_bye("liability capabilities are not available on this peer");
            self.close_session(&entry.session_id, &entry.epoch, "liability capabilities");
            return;
        }

        // Publish only after both capability lists pass. A lease visible even
        // briefly can be discovered by another session before teardown.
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
        self.opens_received.fetch_add(1, Ordering::SeqCst);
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
                    && matches!(
                        fields.destination,
                        wsnet_routing::Destination::Service { .. }
                    )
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
        if let Err(error) = entry.handle.send_open_result_business(&result) {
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
                RouteError::NotASlug(_)
                | RouteError::InvalidPattern(_)
                | RouteError::NotAnExitRef(_) => DETAIL_CHAIN_INVALID,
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
        // Scoped so the read guard is dropped before anything below can await: the
        // check itself is a pure function over the compiled table.
        {
            let acl = self.acl.read().expect("acl lock");
            if !acl.check(&query).is_allowed() {
                return Err(OpenRefusal::denied(DETAIL_ACL_DENIED));
            }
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
                {
                    let acl = self.acl.read().expect("acl lock");
                    if !acl.check(&relay_query).is_allowed() {
                        return Err(OpenRefusal::denied(DETAIL_RELAY_ACL_DENIED));
                    }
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
    /// Another candidate in this group already won or this attempt was cancelled.
    CandidateLost,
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
            BindFailure::CandidateLost => "candidate was cancelled or lost arbitration".to_string(),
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
    use std::io::Read as _;
    use wsnet_crypto::{Direction, EnvelopeContext, PacketNoAllocator, SessionKeys};
    use wsnet_limits::{MAX_CHAIN_HOPS, PSK_LEN};
    use wsnet_protocol::Canonical;
    use wsnet_routing::{AclAction, AclRule, Proto as RouteProto};
    use wsnet_session::DataFields;

    use crate::dataplane::tests::harness_capabilities;

    /// E-D 已闭环（2026-10-22）：[`RECOVERY_SUPERVISOR_INTERVAL_MS`] 是跨端点 505 ms
    /// 容差推导里的 Hub 采样 tick —— Node tick 250 ms + Hub tick 250 ms + 5 ms 观测
    /// 容差 = 505 ms。该常量已是 `pub const` 并经 crate 根重导出，`carrier_fault`
    /// 直接引用它（不再是测试侧镜像字面量），改值会让那条跨 crate 的容差当场变红。
    /// 本 crate 内这条断言保留为本地值钉住：常量一旦变形，这里也先红。
    #[test]
    fn recovery_supervisor_interval_pins_the_hub_half_of_the_cross_endpoint_tolerance() {
        assert_eq!(RECOVERY_SUPERVISOR_INTERVAL_MS, 250);
    }

    const SID: [u8; 16] = [0x51; 16];
    const EPOCH: [u8; 16] = [0x6E; 16];

    #[derive(Default)]
    struct TestDispatchGate {
        released: std::sync::Mutex<bool>,
        changed: std::sync::Condvar,
    }

    impl TestDispatchGate {
        fn wait(&self) {
            let mut released = self.released.lock().expect("test dispatch gate mutex");
            while !*released {
                released = self
                    .changed
                    .wait(released)
                    .expect("test dispatch gate condition variable");
            }
        }

        fn release(&self) {
            *self.released.lock().expect("test dispatch gate mutex") = true;
            self.changed.notify_all();
        }
    }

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

    #[cfg(feature = "length-privacy")]
    #[tokio::test]
    async fn downlink_privacy_reuses_a_single_budget_across_session_replacement() {
        let ordinary = hub_with(vec![], vec![]);
        assert!(ordinary.downlink_budget.is_none());
        assert!(!ordinary.downlink_padding.is_enabled());
        let mut cfg = config();
        cfg.server.length_privacy = Some(wsnet_config::DownlinkPrivacy {
            max_padding_bytes: 512,
            max_bytes_per_sec: 2048,
        });
        let hub = Hub::new(cfg, NodeSecrets::new().with("client-a", "a-1", psk())).unwrap();
        let budget = hub.downlink_budget.as_ref().unwrap();
        assert_eq!(budget.limit_bytes_per_sec(), 2048);
        for i in [1u8, 2] {
            let segment = SessionSegment::establish(&hub, [i; 16], [i + 8; 16], [i + 16; 32]);
            let settings = segment.entry.handle.config();
            assert_eq!(
                settings.padding,
                wsnet_session::PaddingPolicy::grouped(512).unwrap()
            );
            assert!(Arc::ptr_eq(settings.extra_budget.as_ref().unwrap(), budget));
        }
    }

    /// Every template directory the build embedded is a name configuration can
    /// select, and every name configuration accepts is either the built-in site or
    /// a template the build embedded.
    ///
    /// The two lists live in different crates — the names in `wsnet-config`
    /// because `hub check` validates before a Hub exists, the files in this crate
    /// because that is where `build.rs` runs — so the only way they stay in step is
    /// a test that compares them. Without this, adding `web/site/blog/` would
    /// produce a template nobody can select, and adding `"blog"` to the list would
    /// produce a name that fails at startup.
    #[test]
    fn the_embedded_templates_and_the_configured_names_agree() {
        let embedded: Vec<&str> = crate::assets::site_templates().to_vec();
        for name in &embedded {
            assert!(
                wsnet_config::SITE_TEMPLATES.contains(name),
                "`{name}` is embedded but configuration does not accept it"
            );
        }
        for name in wsnet_config::SITE_TEMPLATES {
            if name == "builtin" {
                continue;
            }
            assert!(
                embedded.contains(&name),
                "`{name}` is configurable but this build embeds no such template"
            );
        }
    }

    /// A configured personality is the site the Hub actually serves, and the
    /// carrier paths stay reserved inside it.
    #[test]
    fn the_configured_site_is_the_site_the_hub_serves() {
        let mut config = config();
        config.server.decoy_site = "forum".into();
        let hub = Hub::new(config, NodeSecrets::new()).unwrap();

        assert_eq!(hub.site().template(), "forum");
        // A template asset, with the type its extension implies.
        let css = hub
            .site()
            .route("/style.css")
            .expect("the template ships it");
        assert_eq!(css.status, 200);
        assert_eq!(css.content_type, "text/css; charset=utf-8");
        // The template's own 404 page, not the built-in one.
        let missing = hub.site().route("/no/such/thread").unwrap();
        assert_eq!(missing.status, 404);
        assert!(
            String::from_utf8_lossy(&missing.body).contains("Hollow"),
            "the forum's 404 should be the forum's"
        );
        // And the carrier paths are still the proxy's, not the site's.
        for path in CARRIER_PATHS {
            assert!(
                hub.site().route(path).is_none(),
                "{path} belongs to the carrier, not the site"
            );
        }
    }

    /// A name the configuration accepted but the binary does not carry stops
    /// startup. Falling back to `builtin` would leave a deployment looking
    /// configured while serving the default page.
    #[test]
    fn an_unavailable_personality_stops_startup() {
        let mut config = config();
        // `hub check` would have refused this, so build the section directly.
        config.server.decoy_site = "no-such-site".into();
        match Hub::new(config, NodeSecrets::new()) {
            Err(HubStartError::Config(ConfigError::UnknownSite { value, .. })) => {
                assert_eq!(value, "no-such-site")
            }
            Err(other) => panic!("expected UnknownSite, got {other:?}"),
            Ok(_) => panic!("a personality this build does not carry must not start"),
        }
    }

    /// A Hub with enrollment on and the gate it requires, for the tests below.
    fn enrolling_hub() -> Hub {
        let mut config = config();
        config.server.gate = wsnet_config::GateSection {
            key: "0123456789abcdef".into(),
            ..wsnet_config::GateSection::default()
        };
        config.server.enroll = wsnet_config::EnrollSection {
            enabled: true,
            ..wsnet_config::EnrollSection::default()
        };
        Hub::new(config, NodeSecrets::new()).expect("an enrolling Hub must start")
    }

    /// The property the management page exists for: a decision made while the Hub is
    /// serving takes effect on the **next** `Auth`, without a restart.
    ///
    /// The earlier version of this code copied the table into `NodeSecrets` at
    /// start-up, which made every approval and every revocation wait for a restart —
    /// the one thing an approval queue cannot ask for, because the client is sitting
    /// there polling.
    #[test]
    fn an_approval_and_a_revocation_are_both_live() {
        let hub = enrolling_hub();
        let enrollment = hub.enrollment().expect("enrollment is on");

        let request = enrollment
            .request("node-live-1", "linux-x86_64", "a test", hub.wall_secs())
            .expect("the request is accepted");
        let node = enrollment
            .approve(&request.request_id, hub.wall_secs())
            .expect("the request is approved");

        assert!(
            hub.node_psk(&node.key_id, &node.node_id).is_some(),
            "an approved node must authenticate without a restart"
        );
        assert!(
            hub.node_psk(&node.key_id, "node-other").is_none(),
            "the node id is part of the credential, not just the key id"
        );
        assert!(
            hub.node_psk("auto-00000000", &node.node_id).is_none(),
            "a stale key id must not authenticate the same node"
        );

        enrollment
            .revoke(&node.node_id)
            .expect("the node is revoked");
        assert!(
            hub.node_psk(&node.key_id, &node.node_id).is_none(),
            "a revoked node must stop authenticating without a restart"
        );
    }

    /// `server.toml`'s credentials are not shadowed by an enrollment with the same
    /// node id: the operator's static baseline wins, which is what makes an approval
    /// unable to take over a node that was written down by hand.
    #[test]
    fn a_configured_node_is_not_shadowed_by_an_enrollment() {
        let mut config = config();
        config.server.gate = wsnet_config::GateSection {
            key: "0123456789abcdef".into(),
            ..wsnet_config::GateSection::default()
        };
        config.server.enroll = wsnet_config::EnrollSection {
            enabled: true,
            ..wsnet_config::EnrollSection::default()
        };
        let hub = Hub::new(config, NodeSecrets::new().with("client-a", "a-1", psk()))
            .expect("the Hub must start");
        let enrollment = hub.enrollment().expect("enrollment is on");

        let request = enrollment
            .request("client-a", "linux-x86_64", "", hub.wall_secs())
            .unwrap();
        let minted = enrollment
            .approve(&request.request_id, hub.wall_secs())
            .unwrap();

        let resolved = hub
            .node_psk("a-1", "client-a")
            .expect("the configured credential still resolves");
        assert_eq!(resolved, psk(), "server.toml's key must be the one used");
        assert_ne!(minted.key_id, "a-1");
        assert!(
            hub.node_psk(&minted.key_id, "client-a").is_some(),
            "the minted key is a second credential for the same node"
        );
    }

    /// A rule added on the management page is in force for the next `Open`.
    #[test]
    fn a_management_rule_reaches_the_live_acl() {
        let hub = enrolling_hub();
        assert_eq!(hub.acl_len(), 0, "the Hub is default-deny");

        let enrollment = hub.enrollment().expect("enrollment is on");
        let rule = rule(
            "client-a",
            AclAction::ConnectService,
            Some("client-b"),
            Some("web"),
        );
        let index = enrollment.add_acl(rule).expect("the rule is stored");
        assert_eq!(hub.reload_acl().expect("the table compiles"), 1);
        assert_eq!(hub.acl_len(), 1, "the page's rule is in the live table");

        enrollment.remove_acl(index).expect("the rule is removed");
        assert_eq!(hub.reload_acl().expect("the table compiles"), 0);
        assert_eq!(hub.acl_len(), 0);
    }

    #[tokio::test]
    async fn recovery_supervisor_retires_after_the_hub_is_dropped() {
        let hub = Arc::new(hub_with(vec![], vec![]));
        let counters = Arc::clone(&hub.task_counters);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serve = tokio::spawn(Arc::clone(&hub).serve(listener));

        tokio::time::timeout(Duration::from_secs(2), async {
            while counters.snapshot().recovery_supervisors != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Hub::serve starts one recovery supervisor");

        serve.abort();
        let _ = serve.await;
        drop(hub);
        tokio::time::timeout(Duration::from_secs(2), async {
            while counters.snapshot().recovery_supervisors != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the weakly-owned recovery supervisor retires after Hub drop");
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

    fn candidate_auth(group: [u8; 16], attempt: [u8; 16], nonce: [u8; 32]) -> Record {
        candidate_auth_fields(group, attempt, nonce, harness_capabilities()).0
    }

    /// The same real `Auth` together with the fields it signed.
    ///
    /// The derived `SessionKeys` come from `session_keys(psk, fields, authok)`, so a
    /// fixture that wants to seal records as this session needs both halves rather than
    /// just the record it posts.
    fn candidate_auth_fields(
        group: [u8; 16],
        attempt: [u8; 16],
        nonce: [u8; 32],
        capabilities: Vec<String>,
    ) -> (Record, AuthFields) {
        let fields = AuthFields {
            version: 1,
            hub_id: "hub-a".into(),
            key_id: "a-1".into(),
            node_id: "client-a".into(),
            attempt_id: attempt,
            candidate_group_id: group,
            ts: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system time")
                .as_secs() as i64,
            nonce,
            capabilities,
        };
        let mac = wsnet_session::auth_mac(&psk(), &fields);
        (
            Record::new(MessageKind::Auth, fields.to_canonical(&mac)),
            fields,
        )
    }

    #[test]
    fn concurrent_auth_candidates_have_one_bound_winner_and_release_the_loser() {
        let hub = Arc::new(hub_with(vec![], vec![]));
        let group = [0x31; 16];
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles = [[0x41; 16], [0x42; 16]].map(|attempt| {
            let hub = Arc::clone(&hub);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let auth = candidate_auth(group, attempt, [attempt[0]; 32]);
                barrier.wait();
                hub.authenticate(&auth, IpAddr::from([127, 0, 0, 1]))
                    .expect("both distinct Auth attempts should stage")
            })
        });
        let mut successes = handles.into_iter().map(|handle| handle.join().unwrap());
        let first = successes.next().unwrap();
        let second = successes.next().unwrap();
        assert_ne!(first.entry.attempt_id, second.entry.attempt_id);
        assert_ne!(first.entry.session_id, second.entry.session_id);
        assert_eq!(hub.session_count(), 2, "both Auth sessions are staged");
        assert_eq!(
            hub.candidate_groups
                .lock()
                .expect("candidate group mutex")
                .get(&("client-a".into(), group))
                .expect("candidate group")
                .candidates
                .len(),
            2,
            "both independent attempts are concurrently registered"
        );
        let excess = candidate_auth(group, [0x43; 16], [0x43; 32]);
        assert!(matches!(
            hub.authenticate(&excess, IpAddr::from([127, 0, 0, 1])),
            Err(AuthFailure::CandidateUnavailable)
        ));
        assert_eq!(hub.session_count(), 2, "a third candidate is never staged");

        hub.claim_candidate(&first.entry)
            .expect("the first bound candidate becomes the unique winner");
        assert!(matches!(
            hub.claim_candidate(&second.entry),
            Err(BindFailure::CandidateLost)
        ));
        assert_eq!(hub.session_count(), 1, "the unbound loser is reclaimed");
        assert_eq!(
            hub.candidate_groups
                .lock()
                .expect("candidate group mutex")
                .get(&("client-a".into(), group))
                .and_then(|candidate_group| candidate_group.winner),
            Some(first.entry.session_id)
        );
    }

    fn bind_candidate_for_test(
        hub: &Hub,
        entry: &SharedSession,
        nonce: u8,
    ) -> Result<SharedSession, BindFailure> {
        let target = BindTarget {
            method: "POST",
            path: "/m",
            hub_id: &hub.hub_id,
            session_id: entry.session_id,
            session_epoch: entry.epoch,
            channel_id: [nonce; 16],
            bind_nonce: [nonce; 16],
            body_hash: [0; 32],
            expires_at: (hub.clock.now().wall_secs + 20).min(entry.expires_at),
        };
        let proof = BindProof {
            session_id: target.session_id,
            channel_id: target.channel_id,
            bind_nonce: target.bind_nonce,
            expires_at: target.expires_at,
            mac: crate::bind::binding_mac(entry.keys.bind_key(), &target),
        };
        hub.verify_binding("POST", "/m", &proof.encode(), target.body_hash)
    }

    /// The one generation of the same real node id a fixture drives.
    ///
    /// The keys come from the Hub's own `AuthOk` answer (`session_keys`), so every
    /// record sealed through this struct is a record the session's engine really
    /// authenticates — no fixture-only key material and no bypass of `feed_records`.
    struct SessionSegment {
        entry: SharedSession,
        keys: SessionKeys,
        ctx: EnvelopeContext,
        alloc: PacketNoAllocator,
    }

    impl SessionSegment {
        /// Authenticates one real generation and binds it through the production
        /// `verify_binding` → `claim_candidate` path (the teardown producer's own caller).
        fn establish(hub: &Hub, group: [u8; 16], attempt: [u8; 16], nonce: [u8; 32]) -> Self {
            Self::with_capabilities(hub, group, attempt, nonce, harness_capabilities())
        }

        fn with_capabilities(
            hub: &Hub,
            group: [u8; 16],
            attempt: [u8; 16],
            nonce: [u8; 32],
            capabilities: Vec<String>,
        ) -> Self {
            let (record, fields) = candidate_auth_fields(group, attempt, nonce, capabilities);
            let success = hub
                .authenticate(&record, IpAddr::from([127, 0, 0, 1]))
                .expect("the real Auth must be accepted");
            let (authok, _) =
                AuthOkFields::from_canonical(&success.authok.metadata).expect("AuthOk metadata");
            let keys = session_keys(&psk(), &fields, &authok);
            let ctx = EnvelopeContext::new(
                hub.hub_id.clone(),
                success.entry.session_id,
                success.entry.epoch,
            );
            bind_candidate_for_test(hub, &success.entry, attempt[0])
                .expect("the real binding must claim the candidate");
            SessionSegment {
                entry: success.entry,
                keys,
                ctx,
                alloc: PacketNoAllocator::new(),
            }
        }

        fn seal(&self, kind: MessageKind, metadata: Canonical, payload: Vec<u8>) -> Vec<u8> {
            let record = if payload.is_empty() && !kind.carries_payload() {
                Record::new(kind, metadata)
            } else {
                Record::with_payload(kind, metadata, payload)
            };
            let packet_no = self.alloc.allocate().expect("packet numbers");
            wsnet_crypto::seal(
                self.keys.message_key(Direction::ClientToServer),
                &self.ctx,
                Direction::ClientToServer,
                packet_no,
                &record.encode().expect("an encodable record"),
            )
            .expect("the record must seal under the session keys")
        }
    }

    #[tokio::test]
    async fn a_peer_missing_a_required_capability_never_enters_the_directory() {
        for missing in wsnet_session::LIABILITY_REQUIRED_CAPABILITIES {
            for omit_in_auth in [true, false] {
                let hub = hub_with(vec![], vec![]);
                let mut auth = harness_capabilities();
                let mut hello = harness_capabilities();
                if omit_in_auth {
                    auth.retain(|cap| cap != missing);
                } else {
                    hello.retain(|cap| cap != missing);
                }
                let segment = SessionSegment::with_capabilities(
                    &hub, [0x31; 16], [0x41; 16], [0x51; 32], auth,
                );
                let fields = HelloFields {
                    request_id: [0x61; 16],
                    services: vec![wsnet_session::ServiceRegistration {
                        name: "web".into(),
                        proto: RouteProto::Tcp,
                        target: "127.0.0.1:1".into(),
                    }],
                    capabilities: hello,
                };
                let before = hub.registry_snapshot();
                hub.feed_records(
                    &segment.entry,
                    &[segment.seal(MessageKind::Hello, fields.to_canonical(), Vec::new())],
                );
                assert!(segment.entry.closed.load(Ordering::SeqCst));
                assert!(!hub.is_node_registered("client-a"));
                // Testing the final directory alone would miss a transient lease
                // and publication immediately undone by session teardown.
                assert_eq!(
                    hub.registry_snapshot(),
                    before,
                    "missing {missing}, omit_in_auth={omit_in_auth}"
                );
            }
        }
    }

    #[tokio::test]
    async fn refused_pong_survives_until_real_staging_owners_release() {
        let hub = Arc::new(hub_with(vec![], vec![]));
        let segment = SessionSegment::establish(&hub, [0xa1; 16], [0xa2; 16], [0xa3; 32]);
        segment.entry.handle.set_state(SessionState::Ready);
        let mut downlink = segment.entry.downlink.subscribe();
        let mut owners = Vec::new();
        for _ in 0..wsnet_session::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            segment.entry.handle.send_pong().unwrap();
            segment.entry.flush_outbound();
            owners.push(downlink.try_recv().unwrap());
        }
        let supervisor = tokio::spawn(Hub::supervise_recovery(Arc::downgrade(&hub)));
        hub.on_session_event(&segment.entry, wsnet_session::SessionEvent::Ping);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(downlink.try_recv().is_err(), "no owner has released a slot");
        drop(owners);
        let answer = tokio::time::timeout(Duration::from_millis(100), downlink.recv()).await;
        supervisor.abort();
        let _ = supervisor.await;
        let answer = answer
            .expect("the original Ping must survive staging refusal without another request")
            .unwrap();
        let direction = Direction::ServerToClient;
        let opened = wsnet_crypto::open(
            segment.keys.message_key(direction),
            &segment.ctx,
            direction,
            answer.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            Record::decode(&opened.plaintext).unwrap().kind,
            MessageKind::Pong
        );
        drop(answer);
        assert_eq!(
            segment
                .entry
                .handle
                .liability_ownership_snapshot()
                .staged_ordinary_control_instances,
            0
        );

        // Closing while admission is blocked must discard the retained intent.
        let mut owners = Vec::new();
        for _ in 0..wsnet_session::liability::ORDINARY_CONTROL_RESERVE_SLOTS {
            segment.entry.handle.send_pong().unwrap();
            segment.entry.flush_outbound();
            owners.push(downlink.try_recv().unwrap());
        }
        hub.on_session_event(&segment.entry, wsnet_session::SessionEvent::Ping);
        segment.entry.closed.store(true, Ordering::SeqCst);
        drop(owners);
        assert!(!segment.entry.retry_pending_pong());
        assert!(downlink.try_recv().is_err());
    }

    #[test]
    fn only_fresh_resume_that_queues_retained_data_authorizes_response_takeover() {
        let hub = hub_with(vec![], vec![]);
        let segment = SessionSegment::establish(&hub, [0x91; 16], [0x92; 16], [0x93; 32]);
        segment.entry.handle.set_state(SessionState::Ready);
        let (stream_id, _) = segment
            .entry
            .handle
            .open(
                Destination::address("127.0.0.1", 80),
                Vec::new(),
                RouteProto::Tcp,
                [0x94; 16],
            )
            .unwrap();
        // Legacy bytes isolate the replay/authority boundary; real accounted
        // recovery is exercised by the native finless SSE-blackhole integration.
        assert_eq!(
            segment
                .entry
                .handle
                .send_data(stream_id, b"retained")
                .unwrap(),
            8
        );
        segment.entry.flush_outbound();
        let before = segment
            .entry
            .resume_dispatch_generation
            .load(Ordering::Acquire);
        let resume = segment.seal(
            MessageKind::Resume,
            ResumeFields {
                stream_id,
                received_offset: 0,
            }
            .to_canonical(),
            Vec::new(),
        );
        hub.feed_records(&segment.entry, std::slice::from_ref(&resume));
        let accepted = segment
            .entry
            .resume_dispatch_generation
            .load(Ordering::Acquire);
        assert!(
            accepted > before,
            "accepted Resume enqueued real retained bytes"
        );
        hub.feed_records(&segment.entry, &[resume]);
        assert_eq!(
            segment
                .entry
                .resume_dispatch_generation
                .load(Ordering::Acquire),
            accepted,
            "a captured duplicate cannot authorize another takeover"
        );
        let no_tail = segment.seal(
            MessageKind::Resume,
            ResumeFields {
                stream_id,
                received_offset: 8,
            }
            .to_canonical(),
            Vec::new(),
        );
        hub.feed_records(&segment.entry, &[no_tail]);
        assert_eq!(
            segment
                .entry
                .resume_dispatch_generation
                .load(Ordering::Acquire),
            accepted,
            "a fresh Resume with no missing bytes cannot authorize takeover"
        );
        let unknown = segment.seal(
            MessageKind::Resume,
            ResumeFields {
                stream_id: stream_id + 200,
                received_offset: 0,
            }
            .to_canonical(),
            Vec::new(),
        );
        hub.feed_records(&segment.entry, &[unknown]);
        assert_eq!(
            segment
                .entry
                .resume_dispatch_generation
                .load(Ordering::Acquire),
            accepted,
            "an unknown stream cannot authorize recovery routing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_session_pumps_keep_open_before_data_for_hub_exit_target() {
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind target");
        let target_address = target.local_addr().expect("target address");
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
        let (bytes_tx, bytes_rx) = std::sync::mpsc::channel();
        let payload = vec![0x22; 1_024];
        let expected = payload.clone();
        let expected_len = expected.len();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = target.accept() else {
                return;
            };
            let _ = accepted_tx.send(());
            let mut bytes = vec![0; expected_len];
            if socket.read_exact(&mut bytes).is_ok() {
                let _ = bytes_tx.send(bytes);
            }
        });

        let mut target_rule = rule("client-a", AclAction::ConnectAddress, None, None);
        target_rule.host_cidr = Some("127.0.0.1/32".into());
        target_rule.ports = Some(vec![target_address.port()]);
        let hub = Arc::new(hub_with(vec![target_rule], vec![]));
        let segment = SessionSegment::establish(&hub, [0x31; 16], [0x41; 16], [0x41; 32]);
        let hello = HelloFields {
            request_id: [0x90; 16],
            services: Vec::new(),
            capabilities: harness_capabilities(),
        };
        hub.feed_records(
            &segment.entry,
            &[segment.seal(MessageKind::Hello, hello.to_canonical(), Vec::new())],
        );
        assert!(hub.is_node_registered("client-a"));
        let stream_id = 17;
        let open = OpenFields {
            request_id: [0x91; 16],
            stream_id,
            proto: RouteProto::Tcp,
            destination: Destination::address(
                target_address.ip().to_string(),
                target_address.port(),
            ),
            via: Vec::new(),
        };
        let first_gate = Arc::new(TestDispatchGate::default());
        let second_gate = Arc::new(TestDispatchGate::default());
        let (first_paused_tx, first_paused_rx) = std::sync::mpsc::channel();
        let (second_drained_tx, second_drained_rx) = std::sync::mpsc::channel();
        let hook_call = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        *segment
            .entry
            .after_drain_hook
            .lock()
            .expect("install after-drain hook") = Some(Arc::new({
            let first_gate = Arc::clone(&first_gate);
            let second_gate = Arc::clone(&second_gate);
            move || match hook_call.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    first_paused_tx.send(()).expect("first pump pause receiver");
                    first_gate.wait();
                }
                1 => {
                    second_drained_tx.send(()).expect("second drain receiver");
                    second_gate.wait();
                }
                _ => {}
            }
        }));

        let first_record = segment.seal(MessageKind::Open, open.to_canonical(), Vec::new());
        let first_hub = Arc::clone(&hub);
        let first_entry = Arc::clone(&segment.entry);
        let first_runtime = tokio::runtime::Handle::current();
        let first_pump = std::thread::spawn(move || {
            let _runtime = first_runtime.enter();
            first_hub.feed_records(&first_entry, &[first_record]);
        });
        first_paused_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the first pump paused after its FIFO drain");

        let second_record = segment.seal(
            MessageKind::Data,
            DataFields {
                stream_id,
                offset: 0,
            }
            .to_canonical(),
            payload,
        );
        let second_hub = Arc::clone(&hub);
        let second_entry = Arc::clone(&segment.entry);
        let second_runtime = tokio::runtime::Handle::current();
        let (second_done_tx, second_done_rx) = std::sync::mpsc::channel();
        let second_pump = std::thread::spawn(move || {
            let _runtime = second_runtime.enter();
            second_hub.feed_records(&second_entry, &[second_record]);
            let _ = second_done_tx.send(());
        });

        // On the unguarded preimage, the second drain reaches this barrier while
        // the first dispatch is paused. Releasing the later Data first routes it
        // before the Open has installed its real HubExit owner, so the Hub refuses
        // the stream event and the target receives no bytes. With the per-session
        // dispatch guard, Open is routed before the second drain can dispatch Data.
        let second_drained_while_first_paused =
            match second_drained_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(()) => {
                    second_gate.release();
                    second_done_rx
                        .recv_timeout(Duration::from_secs(5))
                        .expect("second unguarded pump completes before first resumes");
                    first_gate.release();
                    true
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    first_gate.release();
                    second_gate.release();
                    false
                }
                Err(error) => panic!("second pump hook disconnected: {error}"),
            };

        first_pump.join().expect("first pump thread");
        second_pump.join().expect("second pump thread");
        let target_accepted = accepted_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        let received = bytes_rx.recv_timeout(Duration::from_secs(5)).ok();
        println!(
            "SECOND_DRAINED_WHILE_FIRST_PAUSED={second_drained_while_first_paused} TARGET_ACCEPTED={target_accepted} TARGET_BYTES={}",
            received.as_ref().map_or(0, Vec::len)
        );
        assert!(
            !second_drained_while_first_paused,
            "the second Hub drain must not overtake the first dispatch"
        );
        assert!(
            target_accepted,
            "the real HubExit task connected to the target"
        );
        assert_eq!(received, Some(expected), "target bytes must arrive intact");
    }

    #[test]
    fn hub_advances_delivered_frontier_only_after_owner_accepts_data() {
        let hub = hub_with(vec![], vec![]);
        let segment = SessionSegment::establish(&hub, [0x31; 16], [0x41; 16], [0x41; 32]);
        let stream_id = 17;
        let (owner_tx, mut owner_rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(segment.entry.claim_stream(stream_id, owner_tx));
        segment.entry.handle.liability_note_delivered(stream_id, 11);

        let payload = vec![0xA5; 7];
        hub.on_session_event(
            &segment.entry,
            wsnet_session::SessionEvent::Data {
                stream_id,
                offset: 11,
                payload: payload.clone(),
            },
        );
        match owner_rx
            .try_recv()
            .expect("accepted Data is queued to its owner")
        {
            wsnet_session::SessionEvent::Data {
                stream_id: actual_stream,
                offset,
                payload: actual_payload,
            } => {
                assert_eq!(actual_stream, stream_id);
                assert_eq!(offset, 11);
                assert_eq!(actual_payload, payload);
            }
            event => panic!("owner received {event:?}, expected Data"),
        }
        assert_eq!(segment.entry.handle.liability_delivered(stream_id), 18);

        hub.on_session_event(
            &segment.entry,
            wsnet_session::SessionEvent::Fin(wsnet_session::FinFields {
                stream_id,
                final_offset: 18,
            }),
        );
        assert!(matches!(
            owner_rx.try_recv().expect("Fin is queued to its owner"),
            wsnet_session::SessionEvent::Fin(wsnet_session::FinFields {
                stream_id: actual_stream,
                final_offset: 18,
            }) if actual_stream == stream_id
        ));
        assert_eq!(segment.entry.handle.liability_delivered(stream_id), 18);

        let closed_owner_stream = 19;
        let (closed_owner_tx, closed_owner_rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(segment
            .entry
            .claim_stream(closed_owner_stream, closed_owner_tx));
        segment
            .entry
            .handle
            .liability_note_delivered(closed_owner_stream, 5);
        drop(closed_owner_rx);
        hub.on_session_event(
            &segment.entry,
            wsnet_session::SessionEvent::Data {
                stream_id: closed_owner_stream,
                offset: 5,
                payload: vec![0x5A; 3],
            },
        );
        assert_eq!(
            segment
                .entry
                .handle
                .liability_delivered(closed_owner_stream),
            5,
            "rejected queue delivery must not advance the receipt frontier"
        );
    }

    #[test]
    fn an_established_winner_binds_after_candidate_expiry_and_reaping() {
        let hub = hub_with(vec![], vec![]);
        let group = [0x31; 16];
        let winner = hub
            .authenticate(
                &candidate_auth(group, [0x41; 16], [0x41; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        let loser = hub
            .authenticate(
                &candidate_auth(group, [0x42; 16], [0x42; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        bind_candidate_for_test(&hub, &winner.entry, 1).unwrap();
        hub.candidate_groups
            .lock()
            .unwrap()
            .get_mut(&("client-a".into(), group))
            .unwrap()
            .expires_at_ms = 0;
        bind_candidate_for_test(&hub, &winner.entry, 2)
            .expect("the winner's session outlives its candidate deadline");
        assert!(matches!(
            hub.claim_candidate(&loser.entry),
            Err(BindFailure::CandidateLost)
        ));
        hub.reap_candidate_groups();
        assert!(hub.candidate_groups.lock().unwrap().is_empty());
        assert_eq!(hub.session_count(), 1);
        bind_candidate_for_test(&hub, &winner.entry, 3)
            .expect("fresh authenticated binding does not need the reaped arbitration group");
        assert!(matches!(
            hub.claim_candidate(&loser.entry),
            Err(BindFailure::CandidateLost)
        ));
    }

    #[test]
    fn an_unbound_candidate_is_refused_at_expiry_and_reclaimed() {
        let hub = hub_with(vec![], vec![]);
        let group = [0x31; 16];
        let pending = hub
            .authenticate(
                &candidate_auth(group, [0x41; 16], [0x41; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        hub.candidate_groups
            .lock()
            .unwrap()
            .get_mut(&("client-a".into(), group))
            .unwrap()
            .expires_at_ms = 0;
        assert!(matches!(
            bind_candidate_for_test(&hub, &pending.entry, 1),
            Err(BindFailure::CandidateLost)
        ));
        hub.reap_candidate_groups();
        assert_eq!(hub.session_count(), 0);
        assert!(pending.entry.is_closed());
        assert!(matches!(
            hub.claim_candidate(&pending.entry),
            Err(BindFailure::CandidateLost)
        ));
    }

    #[test]
    fn a_stale_winner_epoch_cannot_bypass_candidate_arbitration() {
        let hub = hub_with(vec![], vec![]);
        let first = hub
            .authenticate(
                &candidate_auth([0x31; 16], [0x41; 16], [0x41; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        hub.claim_candidate(&first.entry).unwrap();
        let mut newer = hub
            .authenticate(
                &candidate_auth([0x32; 16], [0x42; 16], [0x42; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        // Model the registry's epoch guard independently of normal replacement,
        // which also closes the old entry and would mask a missing epoch check.
        assert!(hub
            .sessions
            .remove_if_epoch(&newer.entry.session_id, &newer.entry.epoch));
        Arc::get_mut(&mut newer.entry).unwrap().session_id = first.entry.session_id;
        assert_ne!(newer.entry.epoch, first.entry.epoch);
        hub.sessions.insert(Arc::clone(&newer.entry));
        assert!(!first.entry.is_closed());
        assert!(hub.is_active_session("client-a", &first.entry.session_id));
        assert!(matches!(
            hub.claim_candidate(&first.entry),
            Err(BindFailure::CandidateLost)
        ));
        assert_eq!(
            hub.sessions.get(&first.entry.session_id).unwrap().epoch,
            newer.entry.epoch
        );
    }

    #[test]
    fn a_closed_or_superseded_winner_cannot_reclaim_active_ownership() {
        let hub = hub_with(vec![], vec![]);
        let first = hub
            .authenticate(
                &candidate_auth([0x31; 16], [0x41; 16], [0x41; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        hub.claim_candidate(&first.entry).unwrap();
        let replacement = hub
            .authenticate(
                &candidate_auth([0x32; 16], [0x42; 16], [0x42; 32]),
                IpAddr::from([127, 0, 0, 1]),
            )
            .unwrap();
        hub.claim_candidate(&replacement.entry).unwrap();
        assert!(first.entry.is_closed());
        assert!(matches!(
            hub.claim_candidate(&first.entry),
            Err(BindFailure::CandidateLost)
        ));
        assert!(hub.is_active_session("client-a", &replacement.entry.session_id));
        hub.close_session(
            &replacement.entry.session_id,
            &replacement.entry.epoch,
            "test close",
        );
        assert!(
            hub.is_active_session("client-a", &replacement.entry.session_id),
            "the retained active identity alone must not authorize a closed entry"
        );
        assert!(matches!(
            hub.claim_candidate(&replacement.entry),
            Err(BindFailure::CandidateLost)
        ));
        assert_eq!(hub.session_count(), 0);
    }

    /// R11 E2's required row, on the real Hub producer: a teardown the producer really
    /// reached is held, the next generation registers Ready and publishes, and the held
    /// attempt then resumes through the *same* production entry point and is refused as
    /// stale, leaving the newest lease and its directory entry alive and reachable.
    ///
    /// The hold is not a fabricated callback: `SessionSegment::establish` binds through
    /// the production `verify_binding` → `claim_candidate`, so the held action is exactly
    /// the `close_session` → `Registry::unregister` attempt the Hub performs when a new
    /// candidate replaces the active session. Nothing in the fixture calls
    /// `Registry::unregister` itself, invents an epoch or node id, or resets the registry.
    #[tokio::test]
    async fn a_deferred_real_teardown_resumes_after_the_new_lease_is_ready_and_is_refused_stale() {
        // A real loopback target the Hub is authorised to dial. It accepts, counts the
        // accepted socket and records the bytes that reach it.
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a real target");
        let target_address = target.local_addr().expect("the target address");
        let (bytes_tx, mut bytes_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (accept_tx, mut accept_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        std::thread::spawn(move || {
            for incoming in target.incoming().take(1) {
                let _ = accept_tx.send(());
                let Ok(mut socket) = incoming else { continue };
                let mut buffer = [0u8; 64];
                if let Ok(size) = socket.read(&mut buffer) {
                    let _ = bytes_tx.send(buffer[..size].to_vec());
                }
            }
        });

        let mut acl = [
            rule(
                "client-a",
                AclAction::ConnectService,
                Some("client-a"),
                Some("web"),
            ),
            rule("client-a", AclAction::ConnectAddress, None, None),
        ]
        .to_vec();
        acl[1].host_cidr = Some("127.0.0.1/32".to_string());
        acl[1].ports = Some(vec![target_address.port()]);
        let hub = hub_with(acl, vec![]);

        // Generation 1: a real Auth and binding, then the real §5.3 registration that
        // publishes `web` at the Hub's own service path (the same `on_hello` a carrier
        // drives), so a live lease exists for the hold to defer.
        let generation_one = SessionSegment::establish(&hub, [0x31; 16], [0x41; 16], [0x41; 32]);
        let hello = HelloFields {
            request_id: [0x31; 16],
            services: vec![wsnet_session::ServiceRegistration {
                name: "web".into(),
                proto: RouteProto::Tcp,
                target: "127.0.0.1:1".into(),
            }],
            capabilities: harness_capabilities(),
        };
        hub.feed_records(
            &generation_one.entry,
            &[generation_one.seal(MessageKind::Hello, hello.to_canonical(), Vec::new())],
        );
        assert!(hub.is_node_registered("client-a"));
        assert_eq!(hub.registered_services("client-a"), vec!["web".to_string()]);

        // Arm the private per-Hub hold for exactly the identity generation 1 really owns.
        let old_session = generation_one.entry.session_id;
        let old_epoch = generation_one.entry.epoch;
        hub.gate
            .lock()
            .expect("close-session gate mutex")
            .arm(old_session, old_epoch);
        let before_hold = hub.registry_snapshot();

        // Generation 2: a real Auth, and its real binding replaces the active session.
        // That is the production `close_session` → unregister stage the hold intercepts.
        let generation_two = SessionSegment::establish(&hub, [0x32; 16], [0x42; 16], [0x42; 32]);
        let held = {
            let gate = hub.gate.lock().expect("close-session gate mutex");
            gate.pending.as_ref().map(|pending| {
                (
                    pending.node_id.clone(),
                    pending.session_id,
                    pending.epoch,
                    pending.lease_revision_before,
                )
            })
        };
        let (pending_node, pending_session, pending_epoch, lease_revision_before) = held
            .clone()
            .expect("the producer's own teardown must have been held");
        // Every printed field is emitted before the assertions it describes, so the raw
        // log is evidence about the run itself rather than a summary reconstructed after
        // a green result: a red run still shows the identity the producer really held.
        let held_hit_count = {
            let gate = hub.gate.lock().expect("close-session gate mutex");
            gate.hit_count
        };
        println!(
            "OLD_NODEID={pending_node} SID_EPOCH={} oldLEASE_REV={lease_revision_before} HIT_PENDING/HOLD=true HIT_COUNT={held_hit_count}",
            hex::encode(old_epoch)
        );
        {
            let gate = hub.gate.lock().expect("close-session gate mutex");
            assert_eq!(
                gate.hit_count, 1,
                "exactly one real teardown attempt is held"
            );
            assert!(
                gate.pending.is_some(),
                "capacity one: the action is still pending"
            );
        }
        assert_eq!(pending_node, "client-a");
        assert_eq!(pending_session, old_session);
        assert_eq!(pending_epoch, old_epoch);
        // The two phases are distinct and both real: the old *session* teardown ran
        // (the entry is closed and out of the session table), while the *lease*
        // unregister this same producer was about to perform is the held action.
        assert!(
            generation_one.entry.is_closed(),
            "the old session teardown still ran; only the lease mutation is deferred"
        );
        assert!(hub.sessions.get(&old_session).is_none());

        // The hold did not touch the registry: the old lease and its service are still
        // the directory's current truth while the new generation registers.
        assert!(hub.is_node_registered("client-a"));
        assert_eq!(hub.registered_services("client-a"), vec!["web".to_string()]);
        assert_eq!(hub.registry_snapshot(), before_hold);

        // Generation 2 registers Ready and publishes its own service revision.
        let hello_two = HelloFields {
            request_id: [0x32; 16],
            services: vec![wsnet_session::ServiceRegistration {
                name: "web".into(),
                proto: RouteProto::Tcp,
                target: "127.0.0.1:2".into(),
            }],
            capabilities: harness_capabilities(),
        };
        hub.feed_records(
            &generation_two.entry,
            &[generation_two.seal(MessageKind::Hello, hello_two.to_canonical(), Vec::new())],
        );
        let after_new_ready = hub.registry_snapshot();
        println!(
            "NEW_AUTH_EPOCH={} REGISTERED_READY={} SERVICE_REV={}",
            hex::encode(generation_two.entry.epoch),
            after_new_ready.register_ready,
            after_new_ready.revision
        );
        assert_eq!(
            after_new_ready.register_ready, 2,
            "both generations registered"
        );
        assert_eq!(
            after_new_ready.unregister_applied, 0,
            "the hold suppressed the mutation"
        );
        assert_eq!(after_new_ready.unregister_refused_stale, 0);

        // Resume the held action through the production entry point with the identity the
        // producer captured: the registry's own `(session_id, epoch)` guard refuses it.
        let resumed = hub
            .resume_deferred_unregister()
            .expect("the held action is resumed exactly once");
        assert_eq!(resumed.session_id, old_session);
        assert_eq!(resumed.epoch, old_epoch);
        let after_resume = hub.registry_snapshot();
        let (resume_attempted, refused_delta, applied_delta) = {
            let gate = hub.gate.lock().expect("close-session gate mutex");
            (
                gate.resume_attempted,
                gate.resume_refused_delta,
                gate.resume_applied_delta,
            )
        };
        println!(
            "RESUME expectedOld={} REFUSED_DELTA={refused_delta} APPLIED_DELTA={applied_delta} counts_before=({}, {}) counts_after=({}, {})",
            hex::encode(old_epoch),
            after_new_ready.unregister_refused_stale,
            after_new_ready.unregister_applied,
            after_resume.unregister_refused_stale,
            after_resume.unregister_applied
        );
        assert_eq!(resume_attempted, 1);
        assert_eq!(
            refused_delta, 1,
            "the stale teardown really reached the guard"
        );
        assert_eq!(applied_delta, 0, "the stale teardown applied nothing");
        assert_eq!(
            after_resume.unregister_applied,
            after_new_ready.unregister_applied
        );
        assert_eq!(
            after_resume.unregister_refused_stale,
            after_new_ready.unregister_refused_stale + 1
        );
        println!(
            "ACTUAL_CURRENT_SID_EPOCH={} serviceRev={} listed={:?}",
            hex::encode(generation_two.entry.epoch),
            after_resume.revision,
            hub.registered_services("client-a")
        );
        assert!(hub.is_node_registered("client-a"));
        assert_eq!(hub.registered_services("client-a"), vec!["web".to_string()]);
        assert_eq!(
            hub.session_for_node("client-a")
                .map(|session| (session.session_id, session.epoch)),
            Some((generation_two.entry.session_id, generation_two.entry.epoch)),
            "the newest lease still owns the node"
        );
        assert!(
            after_resume.revision >= after_new_ready.revision,
            "revision never rolls back"
        );

        // Real reachability after the stale refusal: generation 2 opens a real local
        // target through the Hub's egress data plane and the target records the bytes
        // that reached it. This is the new generation's own delivery leg, not a
        // component count: the Hub dials the target and the payload arrives.
        let open = OpenFields {
            request_id: [0x71; 16],
            stream_id: 7,
            proto: RouteProto::Tcp,
            destination: Destination::address(
                target_address.ip().to_string(),
                target_address.port(),
            ),
            via: Vec::new(),
        };
        hub.feed_records(
            &generation_two.entry,
            &[generation_two.seal(MessageKind::Open, open.to_canonical(), Vec::new())],
        );
        let payload = b"E2-STALE-REFUSED-TARGET-BYTE".to_vec();
        hub.feed_records(
            &generation_two.entry,
            &[generation_two.seal(
                MessageKind::Data,
                DataFields {
                    stream_id: open.stream_id,
                    offset: 0,
                }
                .to_canonical(),
                payload.clone(),
            )],
        );
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let accepted = loop {
            match accept_rx.try_recv() {
                Ok(()) => break true,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(_) => break false,
            }
        };
        assert!(accepted, "the Hub must dial the real target");
        let served = tokio::time::timeout(std::time::Duration::from_secs(5), bytes_rx.recv())
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        println!(
            "TARGET_ACCEPTS={} SERVED_BYTES={} NEW_TAG={} target={target_address}",
            u8::from(accepted),
            served.len(),
            String::from_utf8_lossy(&served)
        );
        assert_eq!(
            served, payload,
            "the new generation's bytes must reach the real target"
        );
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
                .publish(
                    "client-a",
                    &SID,
                    &EPOCH,
                    "web",
                    RouteProto::Tcp,
                    "127.0.0.1:80",
                )
                .expect("the service must publish");
        }

        let acl = hub.acl.read().expect("acl lock");
        let permitted = hub
            .registry
            .lock()
            .expect("registry mutex")
            .peer_list("client-b", &acl);
        drop(acl);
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
        let acl = hub.acl.read().expect("acl lock");
        let stranger = hub
            .registry
            .lock()
            .expect("registry mutex")
            .peer_list("client-c", &acl);
        drop(acl);
        let stranger_document = peer_list_canonical(&stranger);
        assert!(stranger_document
            .get_array("services")
            .expect("a services array")
            .is_empty());
    }
}
