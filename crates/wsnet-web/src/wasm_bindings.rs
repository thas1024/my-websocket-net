//! `wasm-bindgen` surface for the portal / Node driver.
//!
//! The JS side owns the socket (browser `WebSocket` or Node's global) and the
//! exit arm; the wasm core owns the handshake and the crypto. The exchange
//! format is the Hub's own WS bootstrap: one hex-encoded `Auth` **record** Text
//! frame out, one hex-encoded `AuthOk` record back (see `wsnet-hub/src/server.rs`
//! `bootstrap_auth`) — so the driver never parses protocol structures itself.

use wasm_bindgen::prelude::*;

use crate::client::{ClientHandshake, SessionCrypto};
use crate::clock::StdClock;
use crate::session::{Outgoing, SessionDriver};
use wsnet_crypto::Psk;
use wsnet_protocol::{MessageKind, Record};
use wsnet_routing::{Destination, Proto};
use wsnet_session::engine::SessionEvent;
use wsnet_session::message::{OpenStatus, ServiceRegistration};
use wsnet_session::LiabilityPhase;

fn err<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn parse_psk(psk_hex: &str) -> Result<Psk, JsValue> {
    let bytes = hex::decode(psk_hex.trim()).map_err(err)?;
    Psk::try_from_slice(&bytes).map_err(err)
}

/// One browser-side wsnet client. Construct one per Hub session.
#[wasm_bindgen]
pub struct BrowserClient {
    psk: Psk,
    hub_id: String,
    key_id: String,
    node_id: String,
    capabilities: Vec<String>,
    /// The capability list the Hub *accepted* in `AuthOk`. The strict liability
    /// gate needs it (phase one of two), so it is kept until `session_start`.
    authok_capabilities: Vec<String>,
    handshake: Option<ClientHandshake>,
    session: Option<SessionCrypto>,
    driver: Option<SessionDriver>,
}

#[wasm_bindgen]
impl BrowserClient {
    /// Starts a handshake against `hub_id`.
    ///
    /// `capabilities` is comma-separated (e.g. `"flow.credit,carrier.ws"`).
    /// `flow.credit` is REQUIRED by the Hub's capability negotiation — an Auth
    /// without it is refused before AuthOk.
    #[wasm_bindgen(constructor)]
    pub fn new(
        psk_hex: &str,
        hub_id: &str,
        key_id: &str,
        node_id: &str,
        capabilities: &str,
    ) -> Result<BrowserClient, JsValue> {
        let capabilities = capabilities
            .split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        Ok(BrowserClient {
            psk: parse_psk(psk_hex)?,
            hub_id: hub_id.to_string(),
            key_id: key_id.to_string(),
            node_id: node_id.to_string(),
            capabilities,
            authok_capabilities: Vec::new(),
            handshake: None,
            session: None,
            driver: None,
        })
    }

    /// Builds and signs the `Auth` bootstrap, returning it hex-encoded — base64
    /// it and send it as the envelope of the first `{"t":"auth","d":"…"}` text
    /// frame on `GET /ws`.
    ///
    /// `now_secs` is the wall-clock seconds the driver reads from its host
    /// (`Date.now() / 1000`), so the clock source stays in JS.
    pub fn begin_auth(&mut self, now_secs: i64) -> Result<String, JsValue> {
        let handshake = ClientHandshake::new(
            self.psk.clone(),
            &self.hub_id,
            &self.key_id,
            &self.node_id,
            &FixedClock(now_secs),
            self.capabilities.clone(),
        );
        let (canonical, _) = handshake.wire_auth();
        let record = Record::new(MessageKind::Auth, canonical)
            .encode()
            .map_err(err)?;
        self.handshake = Some(handshake);
        Ok(hex::encode(record))
    }

    /// Verifies the Hub's hex-encoded `AuthOk` record and derives the session
    /// keys. On success returns a JSON string:
    /// `{ "session_id": "...", "session_epoch": "...", "hub_id": "..." }`.
    pub fn finalize_authok(&mut self, authok_hex: &str) -> Result<String, JsValue> {
        let bytes = hex::decode(authok_hex.trim()).map_err(err)?;
        let record = Record::decode(&bytes).map_err(err)?;
        if record.kind != MessageKind::AuthOk {
            return Err(err(format!("expected AuthOk, got {}", record.kind.name())));
        }
        let handshake = self
            .handshake
            .take()
            .ok_or_else(|| err("begin_auth first"))?;
        let session = handshake.finalize(&record.metadata).map_err(err)?;
        // Phase one of the strict liability gate: the *accepted* AuthOk list is
        // installed before Hello goes out (native parity: wsnet-node/src/hub.rs
        // `liability_activate(authok.capabilities, Vec::new())`). Without it the
        // engine never activates the proof receiver, every inbound challenge is
        // refused with `liability_inactive`, and the Hub closes the session on
        // its own 12 s expiry even though both sides look healthy.
        self.authok_capabilities =
            wsnet_session::message::AuthOkFields::from_canonical(&record.metadata)
                .map(|(fields, _digest)| fields.capabilities)
                .unwrap_or_default();

        let payload = format!(
            r#"{{"session_id":"{}","session_epoch":"{}","hub_id":"{}"}}"#,
            hex::encode(session.session_id()),
            // The epoch lives inside the envelope context; re-derive it from the
            // handshake transcript is unnecessary for the driver, so surface the
            // hub id and session id (the routing labels §4.4 allows) only.
            "",
            session.hub_id(),
        );
        self.session = Some(session);
        Ok(payload)
    }

    /// Seals one client→Hub record; returns the full AEAD envelope.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.session
            .as_mut()
            .ok_or_else(|| err("finalize_authok first"))?
            .seal_record(plaintext)
            .map_err(err)
    }

    /// Seals a record and wraps it in the WebSocket carrier frame (carrier=ws).
    pub fn seal_ws(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.session
            .as_mut()
            .ok_or_else(|| err("finalize_authok first"))?
            .seal_ws_frame(plaintext)
            .map_err(err)
    }

    /// Opens one Hub→client envelope back into its record plaintext.
    pub fn open(&self, envelope: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.session
            .as_ref()
            .ok_or_else(|| err("finalize_authok first"))?
            .open_record(envelope)
            .map_err(err)
    }

    /// The negotiated hub id, once the session exists.
    pub fn hub_id(&self) -> Option<String> {
        self.session.as_ref().map(|s| s.hub_id().to_string())
    }

    /// The session id (hex) — a routing label, never a bearer credential (§4.4).
    pub fn session_id_hex(&self) -> Option<String> {
        self.session.as_ref().map(|s| hex::encode(s.session_id()))
    }
}

/// A clock pinned to one instant — the driver passes `Date.now()/1000`, so the
/// wasm side needs no host clock coupling.
struct FixedClock(i64);

/// JSON string escape for detail/reason fields (local diagnostics only).
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[wasm_bindgen]
impl BrowserClient {
    // ---- full session engine (proxy traffic) ------------------------------

    /// Builds the full session engine from the verified handshake.
    ///
    /// Consumes the handshake crypto: from here the ENGINE seals every
    /// envelope (it owns the packet-number allocator), and the JS side talks
    /// only through `session_*` methods plus the raw WebSocket.
    pub fn session_start(&mut self) -> Result<(), JsValue> {
        let crypto = self
            .session
            .take()
            .ok_or_else(|| err("finalize_authok first"))?;
        let driver = SessionDriver::from_crypto(crypto, &self.node_id);
        // Phase one of the strict liability gate (see `finalize_authok`). The
        // engine completes it from the accepted `HelloOk` list, so `Ready` still
        // means "both accepted lists carry both mandatory capabilities".
        driver
            .handle
            .liability_activate(self.authok_capabilities.clone(), Vec::new());
        self.driver = Some(driver);
        Ok(())
    }

    /// Queues the `Hello` registration (no services — the browser publishes
    /// none). `HelloOk` is the business barrier: `session_open_*` and
    /// `session_send_data` work only after it.
    pub fn session_hello(&mut self) -> Result<(), JsValue> {
        let capabilities = self.capabilities.clone();
        self.driver_mut()?
            .send_hello(Vec::new(), capabilities)
            .map_err(err)
    }

    /// Queues `Hello` **publishing one exit service** (browser as an exit node,
    /// §10.2). Kept for drivers that only publish that one role; it is exactly
    /// `session_hello_services(["exit\t<name>"])`.
    ///
    /// Peers then reach this browser with
    /// `Open(Service { node: <our node_id>, name: <service> })`; every inbound
    /// `Open` surfaces as a `{"type":"open",...}` event from `session_feed`,
    /// which the host answers with `session_accept` / `session_reject`.
    pub fn session_hello_exit(&mut self, service_name: &str) -> Result<(), JsValue> {
        self.session_hello_services(vec![format!("exit\t{service_name}")])
    }

    /// Queues `Hello` publishing **a list of services** — the browser's whole
    /// catalogue in one registration.
    ///
    /// Each spec is `"<kind>\t<name>"`:
    ///
    /// * `kind = "exit"` — the browser replays a *caller-chosen* URL through the
    ///   exit arm (§10.2). The peer decides the target.
    /// * `kind = "map"`  — the browser terminates HTTP/WS itself and dials a
    ///   *publisher-chosen* target (the portal's own `http://127.0.0.1:8080`).
    ///   The peer only sends ordinary request bytes.
    ///
    /// Both are `proto = tcp` on the wire: that is the transport the Hub opens a
    /// stream over, not a promise that the browser can speak raw TCP. The
    /// registered `target` is a **label**, never the publisher's local URL — the
    /// browser cannot dial it, and a Hub-side registry entry must not leak where
    /// a publisher's own service lives. It still has to be a syntactically valid
    /// `host:port` for the Hub's registry (`wsnet_registry::parse_target`
    /// rejects port 0), hence the placeholder port.
    ///
    /// An empty list is the same as `session_hello` (publish nothing).
    pub fn session_hello_services(&mut self, specs: Vec<String>) -> Result<(), JsValue> {
        let mut services = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut parts = spec.splitn(2, '\t');
            let kind = parts.next().unwrap_or("").trim();
            let name = parts.next().unwrap_or("").trim();
            if name.is_empty() {
                return Err(JsValue::from_str(&format!(
                    "service spec {spec:?} has no name (want \"<kind>\\t<name>\")"
                )));
            }
            let target = match kind {
                "exit" => "browser-exit:1",
                "map" => "browser-map:1",
                other => {
                    return Err(JsValue::from_str(&format!(
                        "service spec {spec:?} has unknown kind {other:?} (want exit or map)"
                    )))
                }
            };
            services.push(ServiceRegistration {
                name: name.to_string(),
                proto: Proto::Tcp,
                target: target.to_string(),
            });
        }
        let capabilities = self.capabilities.clone();
        self.driver_mut()?
            .send_hello(services, capabilities)
            .map_err(err)
    }

    /// Whether the `HelloOk` barrier has lifted.
    pub fn session_is_ready(&self) -> bool {
        self.driver.as_ref().map(|d| d.is_ready()).unwrap_or(false)
    }

    /// A-5 / R2: whether this session's liability clock is in `Active`.
    ///
    /// The portal's periodic `GET /api/peers` is management-plane traffic that
    /// used to run completely outside the liability phase gate: a fixed 5 s
    /// `setInterval` kept producing a C>S request even while the browser leg had
    /// nothing to say. The portal now asks this getter before each poll tick and
    /// skips the tick while the clock is `Idle`. A bool keeps the JS side to one
    /// comparison — the enum has exactly two variants today.
    ///
    /// `true` is also the answer before `session_start` has built a driver.
    /// That is a fail-open default for a *live client* whose phase is not yet
    /// knowable; the portal separately decides what "no client at all" means,
    /// because a page with no session has no liability clock to consult and
    /// must not keep emitting periodic uplink either.
    pub fn session_is_liability_active(&self) -> bool {
        self.driver
            .as_ref()
            .map(|d| matches!(d.handle.liability_phase(), LiabilityPhase::Active))
            .unwrap_or(true)
    }

    /// Feeds one inbound WebSocket **Binary** frame into the engine.
    ///
    /// Returns a JSON string `{"outcome":"Fresh|Duplicate|...","events":[...]}`
    /// with every event the frame produced (hello_ok / open_result / ready /
    /// data / fin / reset / ping / pong / bye / state / dropped). Legacy
    /// keepalive `Ping` records are answered automatically (Pong queued on the
    /// control lane; drain it with `session_poll_outgoing`).
    pub fn session_feed(&mut self, frame: &[u8]) -> Result<String, JsValue> {
        let driver = self.driver_mut()?;
        let outcome = driver.feed_frame(frame).map_err(err)?;
        let mut events = Vec::new();
        while let Some(event) = driver.poll_event() {
            // Two events need engine calls, not just a report: the legacy
            // keepalive Ping is answered on the control lane, and the liability
            // challenge is answered by the attestor. The Hub enforces the proof
            // on its own timer (2 s due, 12 s expiry), so a browser that only
            // *reports* a challenge is closed 12 s after the last complete proof.
            match &event {
                SessionEvent::Ping => {
                    let _ = driver.handle.send_pong();
                    events.push(Self::event_json(event));
                }
                SessionEvent::LiabilityPing(fields) => {
                    let now = driver.handle.liability_now_ms();
                    let verdict = match driver.handle.liability_service_attestor(now, fields) {
                        Ok(()) => r#"{"type":"liability_ping","attested":true}"#.to_string(),
                        Err(reason) => format!(
                            r#"{{"type":"liability_ping","attested":false,"reason":{}}}"#,
                            json_str(reason)
                        ),
                    };
                    events.push(verdict);
                }
                _ => events.push(Self::event_json(event)),
            }
        }
        Ok(format!(
            r#"{{"outcome":"{:?}","events":[{}]}}"#,
            outcome,
            events.join(",")
        ))
    }

    /// Drains one sealed, ws-carrier-encoded frame from the engine's lanes
    /// (control first, §7.5). Send the returned bytes as one WebSocket
    /// Binary frame; `null` when both lanes are empty.
    pub fn session_poll_outgoing(&mut self) -> Result<Option<Vec<u8>>, JsValue> {
        match self.driver_mut()?.poll_outgoing().map_err(err)? {
            Outgoing::Frame(frame) => Ok(Some(frame)),
            Outgoing::Idle => Ok(None),
        }
    }

    /// Opens a stream to `host:port` (Hub exit, tcp for now). Returns the
    /// stream id (BigInt in JS). `request_id_hex` is 32 hex chars; a fresh one
    /// per logical operation makes the open idempotent (§5.2).
    pub fn session_open_address(
        &mut self,
        host: &str,
        port: u16,
        request_id_hex: &str,
    ) -> Result<u64, JsValue> {
        let request_id = self.parse_request_id(request_id_hex)?;
        self.driver_mut()?
            .open_address(host, port, wsnet_routing::Proto::Tcp, request_id)
            .map_err(err)
    }

    /// Opens a stream to a **published service** on `node` (this is how a
    /// client reaches a browser exit node: `node = "browser-1"`,
    /// `name = "web-exit"`). Returns the stream id (BigInt in JS).
    pub fn session_open_service(
        &mut self,
        node: &str,
        name: &str,
        request_id_hex: &str,
    ) -> Result<u64, JsValue> {
        let request_id = self.parse_request_id(request_id_hex)?;
        self.driver_mut()?
            .open_service(node, name, Proto::Tcp, request_id)
            .map_err(err)
    }

    /// Accepts an inbound `Open` (this browser is the exit). `request_id_hex`
    /// is the `request_id` carried by the `open` event.
    pub fn session_accept(&mut self, stream_id: u64, request_id_hex: &str) -> Result<(), JsValue> {
        let request_id = self.parse_request_id(request_id_hex)?;
        self.driver_mut()?
            .accept_stream(stream_id, request_id)
            .map_err(err)
    }

    /// Refuses an inbound `Open` (`status` is a wire name: refused / denied /
    /// offline / unreachable / timeout).
    pub fn session_reject(
        &mut self,
        stream_id: u64,
        request_id_hex: &str,
        status: &str,
        detail: &str,
    ) -> Result<(), JsValue> {
        let request_id = self.parse_request_id(request_id_hex)?;
        let status = match status {
            "refused" => OpenStatus::Refused,
            "denied" => OpenStatus::Denied,
            "offline" => OpenStatus::Offline,
            "unreachable" => OpenStatus::Unreachable,
            "timeout" => OpenStatus::Timeout,
            other => return Err(err(format!("unknown open status {other}"))),
        };
        self.driver_mut()?
            .reject_stream(stream_id, request_id, status, detail)
            .map_err(err)
    }

    /// Sends ordered bytes on a stream. Returns how much was queued
    /// (backpressure is a short count, not an error).
    pub fn session_send_data(&mut self, stream_id: u64, payload: &[u8]) -> Result<usize, JsValue> {
        self.driver_mut()?
            .send_stream_data(stream_id, payload)
            .map_err(err)
    }

    /// Half-closes the caller's side of a stream.
    pub fn session_fin(&mut self, stream_id: u64) -> Result<(), JsValue> {
        self.driver_mut()?
            .close_stream(stream_id)
            .map(|_| ())
            .map_err(err)
    }

    /// One liability pump round at `now_ms` (call on an interval, like the
    /// native driver does; `Date.now()` in JS).
    pub fn session_tick(&mut self, now_ms: f64) {
        if let Some(driver) = self.driver.as_ref() {
            driver.tick(now_ms as u64);
        }
    }

    fn driver_mut(&mut self) -> Result<&mut SessionDriver, JsValue> {
        self.driver
            .as_mut()
            .ok_or_else(|| err("session_start first"))
    }

    fn parse_request_id(&self, request_id_hex: &str) -> Result<[u8; 16], JsValue> {
        let bytes = hex::decode(request_id_hex.trim()).map_err(err)?;
        bytes
            .try_into()
            .map_err(|_| err("request_id must be 32 hex chars (16 bytes)"))
    }

    fn event_json(event: SessionEvent) -> String {
        match event {
            SessionEvent::HelloOk(_) => r#"{"type":"hello_ok"}"#.into(),
            SessionEvent::Open(f) => {
                let destination = match &f.destination {
                    Destination::Address { host, port } => format!(
                        r#"{{"type":"address","host":{},"port":{}}}"#,
                        json_str(host),
                        port
                    ),
                    Destination::Service { node, name, .. } => format!(
                        r#"{{"type":"service","node":{},"name":{}}}"#,
                        json_str(node),
                        json_str(name)
                    ),
                    Destination::NodeAddress { node, host, port } => format!(
                        r#"{{"type":"node_address","node":{},"host":{},"port":{}}}"#,
                        json_str(node),
                        json_str(host),
                        port
                    ),
                };
                format!(
                    r#"{{"type":"open","stream_id":{},"request_id":"{}","destination":{}}}"#,
                    f.stream_id,
                    hex::encode(f.request_id),
                    destination
                )
            }
            SessionEvent::OpenResult(f) => format!(
                r#"{{"type":"open_result","stream_id":{},"status":"{:?}","detail":{}}}"#,
                f.stream_id,
                f.status,
                json_str(&f.detail)
            ),
            SessionEvent::QueryResult(f) => format!(
                r#"{{"type":"query_result","stream_id":{},"status":"{:?}"}}"#,
                f.stream_id, f.status
            ),
            SessionEvent::Ready(f) => {
                format!(r#"{{"type":"ready","stream_id":{}}}"#, f.stream_id)
            }
            SessionEvent::Data {
                stream_id,
                offset,
                payload,
            } => format!(
                r#"{{"type":"data","stream_id":{},"offset":{},"payload_hex":"{}"}}"#,
                stream_id,
                offset,
                hex::encode(payload)
            ),
            SessionEvent::Fin(f) => format!(
                r#"{{"type":"fin","stream_id":{},"final_offset":{}}}"#,
                f.stream_id, f.final_offset
            ),
            SessionEvent::Reset(f) => format!(
                r#"{{"type":"reset","stream_id":{},"reason":"{:?}"}}"#,
                f.stream_id, f.reason
            ),
            SessionEvent::Ping => r#"{"type":"ping"}"#.into(),
            SessionEvent::LiabilityPing(_) => r#"{"type":"liability_ping"}"#.into(),
            SessionEvent::Pong => r#"{"type":"pong"}"#.into(),
            SessionEvent::LiabilityProofApplied { round, cut } => format!(
                r#"{{"type":"liability_applied","round":{},"cut":{}}}"#,
                round, cut
            ),
            SessionEvent::LiabilityProofIncomplete { missing } => {
                format!(r#"{{"type":"liability_incomplete","missing":{}}}"#, missing)
            }
            SessionEvent::LiabilityProofUnavailable => r#"{"type":"liability_unavailable"}"#.into(),
            SessionEvent::Bye(f) => {
                format!(r#"{{"type":"bye","reason":{}}}"#, json_str(&f.reason))
            }
            SessionEvent::StateChanged(s) => {
                format!(r#"{{"type":"state","state":"{:?}"}}"#, s)
            }
            SessionEvent::Dropped { packet_no } => {
                format!(r#"{{"type":"dropped","packet_no":{}}}"#, packet_no)
            }
            _ => r#"{"type":"other"}"#.into(),
        }
    }
}

impl crate::clock::Clock for FixedClock {
    fn now_unix_secs(&self) -> i64 {
        self.0
    }
    fn now_ms(&self) -> u64 {
        (self.0.max(0) as u64) * 1000
    }
}

// `StdClock` is referenced by the host tests; keep the import honest on wasm.
#[allow(dead_code)]
const _: fn() = || {
    let _ = StdClock;
};
