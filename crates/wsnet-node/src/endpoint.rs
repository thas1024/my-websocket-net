//! The seam between the node and one Hub's plumbing.
//!
//! DESIGN.md section 5.3 requires at least one carrier pair that can send and
//! receive (`WS`, or `POST` uplink plus an `SSE`/`POST` response downlink), and
//! section 4.4 fixes where the bootstrap lives: `/m` accepts only the `Auth`
//! bootstrap before authentication. Both facts are expressed here as three
//! transport operations, so the session logic in [`crate::hub`] never mentions
//! HTTP, WebSocket, or any other framing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::Notify;
use wsnet_session::{
    AuditedSink, BusinessRecord, FrozenPostBatch, PreparedInstance, SessionHandle, StartReceipt,
    SubmissionCore, SubmissionError,
};

use crate::{BoxFuture, InboundBudget, NodeError};

/// One configured `[[servers]]` entry, as a transport needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubEndpoint {
    /// Hub identity, matched against the Hub's own `hub_id`.
    pub hub_id: String,
    /// Absolute `http`/`https` base URL of the Hub.
    pub url: String,
    /// Key identifier presented during authentication.
    pub key_id: String,
    /// Failover order; lower is tried first (DESIGN.md section 8).
    pub priority: u32,
}

/// What a transport needs to address an already authenticated session.
///
/// The session id is a routing label, never a bearer credential (DESIGN.md
/// section 4.4), which is why it is safe to hand to a transport purely so that
/// requests land in the right per-session queue.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundSession {
    /// Hub the session belongs to.
    pub hub_id: String,
    /// Node identity that authenticated.
    pub node_id: String,
    /// Assigned session id.
    pub session_id: [u8; 16],
    /// Session key epoch.
    pub session_epoch: [u8; 16],
    /// Authenticated absolute expiry from AuthOk; carrier proofs cannot outlive it.
    pub expires_at: i64,
    /// The binding key `K_bind` from section 4.2.
    ///
    /// Section 4.4 requires every authenticated carrier request to present a
    /// `BindProof` MACed with this key, and the transport is where that proof is
    /// built, so the key has to reach it. It never leaves this process, and the
    /// manual `Debug` below keeps it out of logs.
    pub bind_key: [u8; 32],
}

impl core::fmt::Debug for BoundSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoundSession")
            .field("hub_id", &self.hub_id)
            .field("node_id", &self.node_id)
            .field("session_id", &hex::encode(self.session_id))
            .field("session_epoch", &hex::encode(self.session_epoch))
            .field("expires_at", &self.expires_at)
            .field("bind_key", &"<redacted>")
            .finish()
    }
}

/// One carrier generation's termination signal (R10 E2-d).
///
/// The bound WS carrier is a *detached task*: it owns the carrier's
/// [`CarrierAccounting`] — and with it a strong `SessionHandle` — plus the
/// outbound queue receiver, so a pump that outlives its session is the last real
/// owner of that session's `Inner`, of its bounded event FIFO and of the sealed
/// business records still parked on its lane. Nothing in the session's own
/// deadlines reaches that task, so it needs an explicit end: this signal is it.
///
/// It is control-only and private to this crate. It can be fired and waited on,
/// and nothing else: it holds no session, no handle, no queue, no permit, no
/// lease, no ticket and no callback, it grants no execution right, and no budget,
/// credit, FIFO lane, deadline, admission or routing decision reads it. Firing it
/// ends a *producer task*, never business: every byte already handed over keeps
/// the owner and the accounting it already had, and the existing drop paths
/// release exactly what they always released.
#[derive(Debug)]
pub(crate) struct CarrierCancel {
    cancelled: AtomicBool,
    notify: Notify,
}

impl Default for CarrierCancel {
    fn default() -> Self {
        CarrierCancel {
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }
}

impl CarrierCancel {
    /// Fires the signal; a later fire is a no-op.
    fn fire(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Whether the signal has fired.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Resolves once the signal has fired.
    ///
    /// The waiter registers with the signal *before* it reads the flag, so a fire
    /// that lands between creating the wait and its first poll cannot be lost.
    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Owns one carrier binding's termination right (R10 E2-d).
///
/// The session's driver keeps this guard for as long as the session lives, and
/// drops it exactly when the driver reaches its terminal state (a deliberate
/// `Command::Close`, the expiry of §5.3's grace, or any other end of the driver
/// loop). Dropping it fires the binding's signal, so every producer task of that
/// binding ends with the session instead of outliving it.
///
/// It is a guard over a signal, never over business: dropping it drains, clears,
/// refunds, re-seals and closes nothing.
#[derive(Debug)]
pub(crate) struct CarrierCancelGuard {
    cancel: Arc<CarrierCancel>,
}

impl CarrierCancelGuard {
    /// The signal this guard owns, for handing one session's termination to the
    /// producer tasks of a replacement carrier binding.
    pub(crate) fn signal(&self) -> Arc<CarrierCancel> {
        Arc::clone(&self.cancel)
    }
}

impl Drop for CarrierCancelGuard {
    fn drop(&mut self) {
        self.cancel.fire();
    }
}

/// The engine-side authority one bound carrier needs to *physically start* the
/// engine-prepared business records the driver hands it.
///
/// The node's producers mint typed identities and cached envelopes, and the
/// carrier is where those bytes actually leave the process, so the accounting
/// boundary has to reach the carrier. This value is that boundary and nothing
/// more: it cannot mint an identity, charge, refund, or expose the shared
/// budget, permits or staging internals. The only operations it offers are the
/// two the frozen contract gives a carrier — start ONE already-prepared instance
/// through a carrier-owned [`AuditedSink`], and freeze already-signed POST bytes
/// into the whole-batch charge point — both of which run the core's own sender
/// gate, close check, fresh clock and cache/provenance checks.
///
/// The WS/SSE/POST carriers of both shipped transports take one of these; a
/// test double that carries no engine traffic can ignore it.
///
/// It also carries the session's inbound ledger (R08 E2 repair), because the
/// earliest producers — the socket pump, the POST response reader and the SSE
/// reader — must charge an envelope *before* they queue it. The value is an
/// opaque owned handle: it can take a charge and read the residency, but it
/// exposes no raw permit, semaphore or mutable state.
#[derive(Clone)]
pub struct CarrierAccounting {
    handle: SessionHandle,
    ingress: InboundBudget,
    /// This session's carrier termination signal (R10 E2-d). Private and
    /// control-only: it cannot mint, charge, refund or expose anything, and a
    /// clone shares the one signal of the session the carriers belong to.
    cancel: Arc<CarrierCancel>,
}

impl core::fmt::Debug for CarrierAccounting {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CarrierAccounting").finish_non_exhaustive()
    }
}

impl CarrierAccounting {
    /// Wraps the session whose business records this carrier physically starts.
    pub fn new(handle: SessionHandle) -> Self {
        CarrierAccounting {
            handle,
            ingress: InboundBudget::session_default(),
            cancel: Arc::new(CarrierCancel::default()),
        }
    }

    /// The same value, bound to the session's own inbound ledger.
    ///
    /// The session creates the ledger before its first `bind` and hands the same
    /// handle back on every re-bind, so a replacement carrier is charged against
    /// the session it joins rather than against a fresh, unobserved budget.
    pub fn with_ingress(mut self, ingress: InboundBudget) -> Self {
        self.ingress = ingress;
        self
    }

    /// The same accounting, bound to an existing session termination signal (R10
    /// E2-d).
    ///
    /// A replacement carrier of one session joins the *session's own* signal, so
    /// the terminal close of that session ends every one of its generations'
    /// producer tasks rather than only the first binding's. The signal is
    /// control-only; binding it grants nothing.
    pub(crate) fn with_cancel(mut self, cancel: Arc<CarrierCancel>) -> Self {
        self.cancel = cancel;
        self
    }

    /// The termination signal a carrier's own producer task waits on (R10 E2-d).
    pub(crate) fn cancel_signal(&self) -> &Arc<CarrierCancel> {
        &self.cancel
    }

    /// The guard an owner keeps for as long as this carrier binding is installed
    /// (R10 E2-d). Dropping it fires the binding's signal.
    pub(crate) fn cancel_guard(&self) -> CarrierCancelGuard {
        CarrierCancelGuard {
            cancel: Arc::clone(&self.cancel),
        }
    }

    /// The session's bounded inbound ledger, for a producer that must charge.
    pub fn ingress(&self) -> &InboundBudget {
        &self.ingress
    }

    /// Subscribe to the session engine's stream-retirement edge (R18O).
    ///
    /// The value is a monotone retirement count, not a stream state: a carrier that
    /// still owns business bytes for a stream uses it to wake a wait and then re-read
    /// the live set itself. The wake grants, refunds and acknowledges nothing.
    pub(crate) fn subscribe_stream_retirement(&self) -> tokio::sync::watch::Receiver<u64> {
        self.handle.subscribe_stream_retirement()
    }

    /// Whether the engine can prove the peer no longer wants this stream's uplink bytes
    /// (R18O repair, read-only).
    ///
    /// This is the only question a carrier may ask before discarding sealed outbound
    /// bytes it still owns, because the receiver of those bytes is the peer, not this
    /// engine: `close_stream` merely means the local state is gone. `true` therefore
    /// requires a forgotten stream **and** a peer-visible terminal — the peer reset it,
    /// or this side's own accepted `Reset` will be delivered to it. A live stream, a
    /// stream retired by a plain local teardown, and a stream with no retirement record
    /// all report `false`, and the caller keeps its bytes (R18O repair: never truncate).
    pub(crate) fn stream_uplink_receiver_gone(&self, stream_id: u64) -> bool {
        self.handle
            .stream_retirement_evidence(stream_id)
            .is_some_and(wsnet_session::StreamRetirement::is_peer_terminal)
    }

    /// The session engine's queue residency, for the R18O unit test that proves the
    /// retirement release returns the parked body's queue permit.
    ///
    /// Observation only, and test-only: a carrier capability must not need it.
    #[cfg(test)]
    pub(crate) fn queue_residency(&self) -> wsnet_session::QueueResidency {
        self.handle.queue_residency()
    }

    /// Starts one engine-prepared instance through a carrier-owned audited sink.
    ///
    /// The sender gate is held across the synchronous raw start by the core, so a
    /// completed close can never be followed by a start, and the pre-reserved
    /// debit is re-anchored and re-classified at the fresh gate-held instant.
    pub fn start<S: AuditedSink + ?Sized>(
        &self,
        instance: PreparedInstance,
        sink: &mut S,
    ) -> StartReceipt {
        self.handle.submission().start(instance, sink)
    }

    /// Freezes already-signed POST bytes into the batch whose FIRST DATA handoff
    /// charges the whole surviving batch exactly once.
    pub fn freeze_post_batch(
        &self,
        bytes: Bytes,
        records: Vec<BusinessRecord>,
    ) -> Result<FrozenPostBatch, SubmissionError> {
        self.handle.submission().freeze_post_batch(bytes, records)
    }

    /// The per-direction submission authority, for a carrier that has to read a
    /// rejection classification.
    pub fn submission(&self) -> &SubmissionCore {
        self.handle.submission()
    }
}

/// One Hub's carrier plumbing.
///
/// Every method is bounded by the caller: the node applies the handshake and
/// open deadlines from `wsnet-limits` rather than trusting a transport to give
/// up on its own.
pub trait HubTransport: Send + Sync + 'static {
    /// Sends the `Auth` bootstrap and returns the `AuthOk` bootstrap body.
    ///
    /// The bytes are the canonical metadata of `Auth` and `AuthOk`; the node —
    /// not the transport — computes and verifies the MACs, so a transport can
    /// never be the place a PSK leaks into.
    fn authenticate(&self, auth: Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, NodeError>>;

    /// Binds the carriers of an authenticated session.
    ///
    /// At least one returned carrier must be able to carry uplink data and at
    /// least one must be able to carry downlink data, which is the section 5.3
    /// requirement that a session has "至少一个可双向收发的组合".
    ///
    /// `accounting` is the session's physical-start authority: a carrier that
    /// carries engine-prepared business records starts them through it instead
    /// of writing raw bytes, which is what makes the physical attempt accounted.
    fn bind(
        &self,
        session: BoundSession,
        accounting: CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<crate::CarrierIo>, NodeError>>;

    /// Replaces carriers within the same authenticated session and accounting domain.
    ///
    /// Transports with pooled connections may override this to avoid a restricted
    /// old connection. The driver still owns the recovery trigger and deadline.
    fn rebind(
        &self,
        session: BoundSession,
        accounting: CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<crate::CarrierIo>, NodeError>> {
        self.bind(session, accounting)
    }

    /// Runs one bounded liveness round trip on an authenticated session.
    ///
    /// DESIGN.md section 5.5 requires a health check that proves the *proxy*
    /// works ("不把静态网页 HTTP 200 当代理可用"), so this must be an
    /// authenticated exchange and not a plain page fetch.
    ///
    /// Returns every sealed record the exchange carried back. That is not
    /// optional politeness: an authenticated POST is also the response-only
    /// downlink, so the Hub hands queued records to whichever request arrives
    /// first and removes them from the session queue. A probe that read only the
    /// status code would therefore destroy real bytes. A transport with no
    /// downlink to offer returns an empty list.
    fn health(&self, session: BoundSession) -> BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>>;
}

/// Builds the [`HubTransport`] that reaches one Hub.
pub trait TransportFactory: Send + Sync + 'static {
    /// Opens the transport for `endpoint`.
    ///
    /// A transport instance belongs to exactly one Hub session, so it may keep
    /// the connection it authenticated with.
    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>>;

    /// The session's preamble, run **once per establishment**, before any
    /// candidate opens a transport.
    ///
    /// This is where the decoy site's page-load prefix lives (TRAFFIC.md §5).
    /// It must not run inside an `Auth` candidate: the hedge starts a second
    /// candidate after 250 ms, so a preamble owned by a candidate is a preamble
    /// a hedged session performs twice — two parallel page loads 237 ms apart
    /// in the 2026-11-03 capture, a shape no browser produces. Best-effort by
    /// contract: failures are swallowed and never delay authentication beyond
    /// the preamble's own budget.
    fn prime_session(&self, _endpoint: &HubEndpoint) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}
