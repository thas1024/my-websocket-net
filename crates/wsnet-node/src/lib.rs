#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! The wsnet node client: hub sessions, carriers, SOCKS5, and Local Forward.
//!
//! A node is built from a [`wsnet_config::ClientConfig`] and owns three things:
//!
//! * one [`HubSession`] per configured `[[servers]]` entry, each of which
//!   authenticates (DESIGN.md section 5.1), binds at least one carrier pair
//!   (section 5.3), registers its published services with `Hello`, and only then
//!   becomes `Ready` for business traffic (section 6.1);
//! * the inbound SOCKS5 listener of DESIGN.md section 9.3, whose handler maps a
//!   SOCKS request onto a hub `Open` and keeps a domain target unresolved so the
//!   exit resolves it (section 7.1);
//! * the `[[forwards]]` Local Forward listeners of section 7.6, driven by the
//!   same hub sessions.
//!
//! Two seams keep the interesting behaviour testable without a live Hub:
//!
//! * [`HubTransport`] is everything the node needs from one Hub's plumbing. The
//!   shipped [`HttpTransport`] speaks `POST /m` for authentication and uplink
//!   plus `GET /api/stream` SSE for downlink, and [`WsTransport`] speaks the `GET /w`
//!   WebSocket carrier of DESIGN.md section 6.1; a test can supply its own.
//! * [`FlowOpener`] is what the local entry points call to obtain a remote
//!   stream, so the SOCKS5 and Local Forward layers never touch a session
//!   directly.
//!
//! The node never logs a pre-shared key or a session key. Secrets are loaded from
//! the configured `secret_file` (or injected through [`NodeOptions`]) and only
//! ever handed to the handshake.

use std::future::Future;
use std::pin::Pin;

pub(crate) mod browser_tls;
pub mod background;
pub(crate) mod browser_exit;
pub mod carrier;
pub mod endpoint;
pub mod forward;
pub mod gate;
pub mod health;
pub mod http;
pub mod http_inbound;
pub mod hub;
pub mod identity;
pub mod inbound;
pub mod node;
pub mod select;
pub mod socks;
pub mod stream;
pub mod tls;
pub mod transport_policy;
pub mod udp;
pub mod ws;

pub use background::{BackgroundObservation, BackgroundRound};
pub use carrier::{
    CarrierIo, CarrierKind, CarrierRecord, InboundBudget, InboundCharge, InboundResidency,
    IngressError, IngressSender, IngressTryError, PostLaneCounts, PostLaneId, StagedRecord,
    CONTROL_HEADROOM_BYTES, MAX_ENVELOPE_BYTES, SESSION_INBOUND_BYTES, SESSION_INBOUND_RECORDS,
    STAGED_BYTES_CAPACITY, STAGED_RECORDS_CAPACITY, STAGED_RESPONSE_BYTES, STAGED_RESPONSE_RECORDS,
};
pub use endpoint::{BoundSession, CarrierAccounting, HubEndpoint, HubTransport, TransportFactory};
pub use forward::ForwardBridge;
pub use gate::GateKeys;
pub use health::HealthTracker;
pub use http::{
    HttpTransport, HttpTransportFactory, MAX_PARKED_POST_BATCHES, MAX_PARKED_PROBE_BATCHES,
    MAX_RESPONSE_BODY_BYTES, MAX_RETAINED_POST_RECORDS,
};
pub use http_inbound::LocalCa;
pub use hub::{HubSession, SessionBudgets, SessionParams};
pub use identity::{IdSource, Identity, IdentityError};
pub use inbound::{
    plan_inbound, resolve_inbound, ChainLeg, InboundPlan, InboundPolicy, InboundRefusal,
    ResolvedTarget,
};
pub use node::{FlowOpener, Node, NodeError, NodeOptions, NodeRuntime};
pub use select::{select_hub, Candidate, HubChoice, ServiceDirectory};
pub use socks::{destination_for, SocksBridge};
pub use stream::{DatagramSender, SessionStream};
pub use tls::{certificates_from_pem, client_config, compiled_public_root_count, TrustConfig};
pub use transport_policy::{
    carrier_for_profile, path_for_carrier, user_agent_value, ProfilePlan, R15Metering, BINARY_PATH,
    DEFAULT_USER_AGENT, JSON_PATH, PAGE_PATH, SCRIPT_PATH, STYLE_PATH,
};
pub use udp::{UdpAssociation, UdpRouteStats, UdpRouteStatsSnapshot};
pub use ws::{factory_for, WsTransport, WsTransportFactory};

/// A boxed, `Send`, borrowing future.
///
/// The transport and opener seams are object safe through this alias; an
/// `async fn` in a trait would leave them unusable behind `dyn`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Current UTC time in whole seconds, which is what the handshake signs.
pub(crate) fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// A monotonic millisecond counter for the operation table.
pub(crate) fn now_ms() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Locks a bookkeeping mutex, recovering the value if an unrelated task panicked.
pub(crate) fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}
