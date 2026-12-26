//! The browser session driver: the full wsnet session engine, driven by polls.
//!
//! The native node runs the engine behind an async task pump (crates/wsnet-node
//! src/hub.rs). A browser has no tokio runtime and no background threads — but
//! the engine is *synchronous*: every entry point (`feed`, `send_hello`,
//! `open`, `send_data`, `liability_*`) takes its time as a parameter and hands
//! work back through bounded `try_recv` queues (engine.rs §7.5 lanes). So the
//! browser pumps the engine itself, one poll at a time:
//!
//! ```text
//!   WS binary in  ─▶ ws::decode ─▶ feed(envelope) ─▶ poll_event ─▶ JS
//!   JS            ─▶ open/send_data ─▶ poll_outgoing ─▶ ws::encode ─▶ WS binary out
//! ```
//!
//! This module is transport-free and runtime-free on purpose, so the exact same
//! driver is unit-testable on the host and compiled to wasm for the browser
//! ([`crate::wasm_bindings`]).

use wsnet_crypto::SessionKeys;
use wsnet_routing::{Destination, Proto};
use wsnet_session::engine::{
    FeedOutcome, Outbound, OutboundQueue, Session, SessionConfig, SessionError, SessionEvent,
    SessionEvents, SessionHandle, SessionState, Side,
};
use wsnet_session::handshake::fresh_session_id;
use wsnet_session::message::{HelloFields, OpenResultFields, OpenStatus, ServiceRegistration};
use wsnet_session::LiabilityPhase;
use wsnet_transport::ws;

use crate::client::SessionCrypto;
use crate::error::WebError;

/// One direction's pump result for [`SessionDriver::poll_outgoing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// A carrier frame is ready to write to the WebSocket (ws-carrier encoded).
    Frame(Vec<u8>),
    /// Both lanes are empty; nothing to do until the next tick or inbound frame.
    Idle,
}

/// The full client-side session: engine handle plus the two pump queues.
///
/// The engine seals its own envelopes (it owns the session keys and the
/// packet-number allocator), so this driver never calls [`SessionCrypto`]'s
/// seal path — the crypto object is consumed for its keys at construction.
pub struct SessionDriver {
    pub handle: SessionHandle,
    events: SessionEvents,
    outbound: OutboundQueue,
}

impl SessionDriver {
    /// Builds a driver from a verified handshake ([`SessionCrypto`]).
    ///
    /// `crypto` must have finalized successfully; its keys move into the engine
    /// (the engine seals from here on, with its own allocator), so a caller that
    /// kept sealing through the crypto object afterwards would fork the
    /// packet-number sequence — hence the ownership take.
    pub fn from_crypto(crypto: SessionCrypto, node_id: &str) -> Self {
        let config = SessionConfig::new(
            crypto.hub_id().to_string(),
            node_id,
            crypto.session_id(),
            crypto.session_epoch(),
            Side::Node,
        );
        let keys = crypto.into_keys();
        Self::from_parts(config, keys)
    }

    /// Direct constructor from an explicit config and keys (host tests).
    pub fn from_parts(config: SessionConfig, keys: SessionKeys) -> Self {
        let session = Session::new(config, keys);
        let Session {
            handle,
            events,
            outbound,
        } = session;
        SessionDriver {
            handle,
            events,
            outbound,
        }
    }

    // -- lifecycle ---------------------------------------------------------

    /// Queues the `Hello` registration (the engine seals it onto the control
    /// lane; drain it with [`Self::poll_outgoing`]).
    ///
    /// `HelloOk` is the business barrier (DESIGN §5.3): `feed` flips the engine
    /// to [`SessionState::Ready`] when it arrives, and `open_stream` is refused
    /// before that.
    pub fn send_hello(
        &self,
        services: Vec<ServiceRegistration>,
        capabilities: Vec<String>,
    ) -> Result<(), SessionError> {
        let fields = HelloFields {
            request_id: fresh_session_id(),
            services,
            capabilities,
        };
        self.handle.send_hello(&fields)
    }

    /// Whether the `HelloOk` barrier has lifted.
    pub fn is_ready(&self) -> bool {
        self.handle.is_ready()
    }

    // -- inbound streams (this node as an EXIT) ---------------------------

    /// Accepts an inbound `Open` (this node is the exit the peer dialled).
    ///
    /// Answering an `Open` is just an `OpenResult` with `Ok`; the peer then
    /// streams bytes with `Data` and closes with `Fin` (DESIGN §7.2). The
    /// browser exit uses this to serve its published service: the portal reads
    /// the request, makes the real CORS-exempt call through the exit arm, and
    /// writes the response back on the same stream.
    pub fn accept_stream(&self, stream_id: u64, request_id: [u8; 16]) -> Result<(), SessionError> {
        self.handle.send_open_result(&OpenResultFields {
            request_id,
            stream_id,
            status: OpenStatus::Ok,
            detail: String::new(),
        })
    }

    /// Refuses an inbound `Open` with a status the peer can act on.
    pub fn reject_stream(
        &self,
        stream_id: u64,
        request_id: [u8; 16],
        status: OpenStatus,
        detail: &str,
    ) -> Result<(), SessionError> {
        self.handle.send_open_result(&OpenResultFields {
            request_id,
            stream_id,
            status,
            detail: detail.to_string(),
        })
    }

    pub fn state(&self) -> SessionState {
        self.handle.state()
    }

    // -- inbound pump ------------------------------------------------------

    /// Feeds one inbound WebSocket carrier frame (as the browser received it).
    ///
    /// The frame is ws-decoded into its envelope and offered to the engine,
    /// which authenticates it (AEAD + replay window) and emits events. A
    /// [`FeedOutcome::Duplicate`] is normal on a lossy carrier and is not an
    /// error (§4.2); [`FeedOutcome::Backpressure`] means the caller should
    /// drain events and re-feed the SAME frame, because the packet number was
    /// not consumed.
    pub fn feed_frame(&self, ws_frame: &[u8]) -> Result<FeedOutcome, WebError> {
        let envelope =
            ws::decode(ws_frame).map_err(|e| WebError::Carrier(format!("ws decode: {e}")))?;
        Ok(self.handle.feed_outcome(&envelope))
    }

    // -- outbound pump -----------------------------------------------------

    /// Drains one sealed envelope from the engine's lanes, control first
    /// (§7.5), and wraps it in the ws carrier framing the Hub expects on a
    /// Binary frame. Returns [`Outgoing::Idle`] when both lanes are empty.
    pub fn poll_outgoing(&mut self) -> Result<Outgoing, WebError> {
        match self.outbound.try_recv() {
            Ok(outbound) => Ok(Outgoing::Frame(Self::frame_outbound(outbound)?)),
            Err(_empty) => Ok(Outgoing::Idle),
        }
    }

    /// Drains every currently queued envelope at once (convenience for a pump
    /// tick that wants to write a batch).
    pub fn poll_outgoing_all(&mut self) -> Result<Vec<Vec<u8>>, WebError> {
        let mut frames = Vec::new();
        while let Outgoing::Frame(frame) = self.poll_outgoing()? {
            frames.push(frame);
        }
        Ok(frames)
    }

    fn frame_outbound(outbound: Outbound) -> Result<Vec<u8>, WebError> {
        // Copy the sealed bytes and THEN drop the outbound: every ordinary
        // control envelope carries a staged-slot lease (`LiabilityStagedRelease`),
        // so `into_vec` is forbidden here — the Hub's own downlink uses the same
        // `as_bytes().to_vec()` take (wsnet-hub/src/server.rs).
        let envelope = outbound.as_bytes().to_vec();
        drop(outbound);
        ws::encode(&envelope).map_err(|e| WebError::Carrier(format!("ws encode: {e}")))
    }

    // -- events ------------------------------------------------------------

    /// Polls one engine event; `None` when the queue is empty.
    pub fn poll_event(&mut self) -> Option<SessionEvent> {
        let event = self.events.try_recv().ok()?;
        // R2: inbound business edges reset this endpoint's idle window. The
        // shared classifier excludes Ping/Pong/Progress/liability records, so
        // a keepalive cannot re-arm the 1 Hz proof cadence.
        if event.is_business_activity() {
            self.handle.liability_note_business_activity();
        }
        Some(event)
    }

    // -- business ----------------------------------------------------------

    /// Opens a stream to an address target (SOCKS-style exit; DESIGN §7.6).
    ///
    /// Refused with [`SessionError::NotReady`] before `HelloOk`. The answer
    /// arrives as [`SessionEvent::OpenResult`] (+ [`SessionEvent::Ready`]) on
    /// the event queue.
    pub fn open_address(
        &self,
        host: &str,
        port: u16,
        proto: Proto,
        request_id: [u8; 16],
    ) -> Result<u64, SessionError> {
        // R2: a locally initiated Open is observable business activity.
        self.handle.liability_note_business_activity();
        self.handle
            .open(
                Destination::address(host, port),
                Vec::new(),
                proto,
                request_id,
            )
            .map(|(stream_id, _)| stream_id)
    }

    /// Opens a stream to a node-published service (reverse access).
    pub fn open_service(
        &self,
        node: &str,
        name: &str,
        proto: Proto,
        request_id: [u8; 16],
    ) -> Result<u64, SessionError> {
        let destination = Destination::service(node, name);
        // R2: a locally initiated Open is observable business activity.
        self.handle.liability_note_business_activity();
        self.handle
            .open(destination, Vec::new(), proto, request_id)
            .map(|(stream_id, _)| stream_id)
    }

    /// Sends ordered business bytes on a stream. Returns how much was queued;
    /// a short queue is backpressure, not loss (retry after a `Progress`).
    pub fn send_stream_data(&self, stream_id: u64, payload: &[u8]) -> Result<usize, SessionError> {
        // R2: outbound business bytes are observable business activity.
        self.handle.liability_note_business_activity();
        self.handle.send_data(stream_id, payload)
    }

    /// Half-closes the caller's side of a stream.
    pub fn close_stream(&self, stream_id: u64) -> Result<u64, SessionError> {
        // R2: a stream edge is observable business activity.
        self.handle.liability_note_business_activity();
        self.handle.send_fin(stream_id)
    }

    // -- proof pump --------------------------------------------------------

    /// One liability pump round (the caller's `now_ms` is ignored: the engine
    /// keeps its own monotonic clock, and mixing epochs would corrupt the
    /// 2 s/12 s bounds).
    ///
    /// Mirrors the native driver (crates/wsnet-node/src/hub.rs `liability_tick`):
    /// advance the clocks, then — while liability is active and the proof has
    /// not expired — issue the next round or retry the outstanding one. The
    /// clocks MUST be advanced here: `liability_tick` is what promotes a round
    /// past its due point to `degraded` and, past the grace, to `proof_expired`,
    /// which the Hub enforces independently on its own timer. A browser that
    /// only issued rounds would look healthy locally while the Hub closes the
    /// session 12 s after the last complete proof.
    pub fn tick(&self, _now_ms: u64) {
        let now = self.handle.liability_now_ms();
        let tick = self.handle.liability_tick(now);
        // R2: the browser exit is a third challenger. It applies the same Idle
        // gate as the native Node and the Hub in the same batch; a wasm build
        // that kept issuing rounds would leave the 1 Hz cadence alive on the
        // browser-exit leg even after the other two endpoints went quiet.
        if !self.handle.liability_active()
            || tick.proof_expired
            || self.handle.liability_phase() != LiabilityPhase::Active
        {
            return;
        }
        let sent = match tick.current_round {
            None => self
                .handle
                .liability_issue_round(now, wsnet_session::liability::IssueKind::Prompt)
                .is_ok(),
            Some(_) => self.handle.liability_retry_round(now).is_ok(),
        };
        let _ = sent; // an unsent round is retried on the next tick, as native does
    }
}
