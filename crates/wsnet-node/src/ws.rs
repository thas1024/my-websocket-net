//! The WebSocket carrier set of DESIGN.md section 6.1: one socket, both ways.
//!
//! Section 6.1 allows client-to-server data over a WebSocket or over HTTPS
//! `POST`, and section 6.2 allows server-to-client data over a WebSocket, SSE, or
//! a bounded `POST` response. The Hub serves the WebSocket form at `GET /ws`, so a
//! deployment that switches `POST /m` off still has a carrier pair that satisfies
//! section 5.3's "at least one combination that can send and receive" — and it
//! satisfies it with a *single* carrier, because a WebSocket is uplink- and
//! downlink-capable at once.
//!
//! Two upgrade forms exist on the Hub side and both are used here:
//!
//! * the bootstrap form, which presents no `BindProof` because no session exists
//!   yet, and exchanges one hex-encoded `Auth` for one hex-encoded `AuthOk` in
//!   Text frames inside `WS_AUTH_DEADLINE_SECS`;
//! * the bound form, which presents the section 4.4 `BindProof` for `GET /ws` and
//!   then carries exactly one sealed envelope per Binary frame.
//!
//! A Text frame after a bound upgrade is a protocol violation, and so is a Binary
//! frame that the shared `wsnet-transport` codec refuses; both end the carrier
//! rather than being skipped, because section 4.3 makes the Binary record the
//! only thing a WebSocket carrier may move.
//!
//! The bootstrap socket is deliberately *retained* rather than dropped once
//! `AuthOk` arrives. The Hub's `GET /ws` handler continues the same socket into
//! the bound loop, so that socket owns the session's lifetime: closing it would
//! tear down the lease before `bind` could present a proof for it. It is held for
//! as long as this transport lives, which is exactly as long as its session.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::sink::Sink;
use futures_util::{SinkExt, Stream, StreamExt};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, warn};
use wreq::header::{HeaderMap, HeaderValue, SEC_WEBSOCKET_PROTOCOL, USER_AGENT};

use wsnet_config::ClientCarrier;
use wsnet_limits::{
    BIND_PROOF_TTL_SECS, HANDSHAKE_TIMEOUT_MS, MAX_POST_BATCH_BYTES, WS_AUTH_DEADLINE_SECS,
};
use wsnet_session::{
    binding_mac, body_hash, AuditedSink, BindProof, BindTarget, Outbound, OutboundPayload,
    PreparedInstance, RawStart, StartOutcome, SubmissionError,
};

use crate::carrier::{CarrierIo, CarrierKind, IngressSender, IngressTryError, StagedRecord};
use crate::endpoint::{
    BoundSession, CarrierAccounting, HubEndpoint, HubTransport, TransportFactory,
};
use crate::gate::{gate_bearer, GateKeys};
use crate::http::HttpTransportFactory;
use crate::node::NodeError;
use crate::{lock, BoxFuture};

/// One upgraded WebSocket, however it was negotiated.
type Socket = WebSocketStream<wreq::Upgraded>;

/// Where a bound carrier accepts a liveness probe.
type ProbeSender = mpsc::UnboundedSender<Probe>;

/// Selects the carrier family a configuration asked for.
///
/// DESIGN.md section 6.1 makes the choice a deployment decision rather than a
/// capability the node may guess, so the mapping is total and explicit: `Auto`
/// and `Post` keep the shipped `POST /m` plus `GET /api/stream` pair, and only an explicit
/// `Ws` moves the node onto `GET /ws`. That is what keeps an existing deployment's
/// behaviour unchanged across an upgrade.
pub fn factory_for(carrier: ClientCarrier) -> Arc<dyn TransportFactory> {
    match carrier {
        ClientCarrier::Auto | ClientCarrier::Post => Arc::new(HttpTransportFactory::default()),
        ClientCarrier::Ws => Arc::new(WsTransportFactory::new()),
    }
}

/// Builds the WebSocket carrier for every Hub.
///
/// HTTP and WSS share the explicit compiled DER roots plus configured extras,
/// constructed by `browser_tls`; WSS uses an HTTP/1-only ALPN profile and hands
/// the verified Upgrade to the existing tungstenite carrier codec.
pub struct WsTransportFactory {
    pub(crate) hub_trust: crate::tls::HubTrust,
    request_timeout: Duration,
    /// Additional trusted roots, in PEM, in configuration order.
    roots: Vec<Vec<u8>>,
    /// The stable application identifier sent on every upgrade.
    user_agent: Option<HeaderValue>,
    /// The gate key of every Hub this node may talk to (§9.3). Empty means every
    /// Hub is ungated, which is the case that must stay byte-identical to what this
    /// carrier sent before the gate existed.
    gates: GateKeys,
}

impl Default for WsTransportFactory {
    fn default() -> Self {
        WsTransportFactory {
            hub_trust: Default::default(),
            request_timeout: Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            roots: Vec::new(),
            user_agent: None,
            gates: GateKeys::new(),
        }
    }
}

impl WsTransportFactory {
    /// Builds a factory with the design's handshake deadline for every upgrade.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the deadline applied to each upgrade and liveness round trip.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Trusts one additional root certificate, in PEM form.
    ///
    /// This is the WebSocket-side counterpart of
    /// [`crate::HttpTransportFactory::with_root_certificate`], so one configured CA
    /// reaches both carriers. DESIGN.md section 11 keeps the outer TLS in front of
    /// the deployment and requires verification and forward secrecy to stay on: this
    /// widens the trusted *roots* and nothing else. The hostname, the expiry and the
    /// chain are still verified by BoringSSL against the request URL's server name, and
    /// there is no argument anywhere in this API that disables a check.
    pub fn with_root_certificate(mut self, pem: &[u8]) -> Result<Self, NodeError> {
        // Parse now rather than at the first handshake: a CA file that cannot be
        // read is an error the operator must see, not a deferred handshake failure.
        crate::browser_tls::extra_roots(pem)?;
        self.roots.push(pem.to_vec());
        Ok(self)
    }

    /// Sends one stable application identifier on every upgrade (DESIGN.md section
    /// 6.6). `None` keeps this build's default, which is the same value.
    pub fn with_user_agent(mut self, user_agent: HeaderValue) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Sets the gate keys this carrier presents, one per Hub (§9.3).
    ///
    /// The key is looked up by `hub_id` when a transport is opened, so a node with
    /// several Hubs sends each one its own deployment's key and none to a Hub that
    /// never asked for one.
    pub fn with_gates(mut self, gates: GateKeys) -> Self {
        self.gates = gates;
        self
    }

    /// Legacy rustls TLS-only configuration retained for existing diagnostics.
    ///
    /// The production WSS carrier now uses wreq/BoringSSL. This compatibility
    /// method cannot establish production WSS trust or fingerprint acceptance;
    /// use the actual factory and a real TLS/Upgrade/authentication chain.
    pub fn client_config(&self) -> Result<Arc<rustls::ClientConfig>, NodeError> {
        crate::tls::client_config(extra_der(&self.roots)?)
    }
}

impl TransportFactory for WsTransportFactory {
    /// Opens the transport for one Hub.
    ///
    /// The wreq client is built from the explicit shared root set before a
    /// transport is returned. Invalid roots fail construction, never fall back.
    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>> {
        let base = endpoint.url.trim_end_matches('/').to_string();
        let request_timeout = self.request_timeout;
        let user_agent = self.user_agent.clone();
        let roots = self.hub_trust.select(&endpoint.hub_id, || {
            crate::browser_tls::cert_store(&extra_der(&self.roots)?)
        });
        // §9.3: this Hub's derived gate token, or nothing when this Hub is ungated.
        // Resolved here because `open` is the one place that knows *which* Hub the
        // transport will talk to; a factory-wide key would send hub-a's secret to
        // hub-b. One token per transport — one session establishment.
        let gate = self.gates.for_hub(&endpoint.hub_id).and_then(gate_bearer);
        Box::pin(async move {
            let connector = connector_from_store(roots?)?;
            let transport = WsTransport {
                base,
                request_timeout,
                connector,
                user_agent,
                gate,
                bootstrap: Arc::new(Mutex::new(None)),
                probe: Arc::new(Mutex::new(None)),
            };
            Ok(Arc::new(transport) as Arc<dyn HubTransport>)
        })
    }
}

/// Parses the configured root certificates, in PEM order, into DER.
///
/// A PEM entry that cannot be read is an error the operator sees, never a dropped
/// anchor.
fn extra_der(roots: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, NodeError> {
    let mut extra = Vec::new();
    for pem in roots {
        extra.extend(crate::tls::certificates_from_pem(pem).map_err(|detail| {
            NodeError::Transport(format!("unusable root certificate: {detail}"))
        })?);
    }
    Ok(extra)
}

/// Builds WSS from the same explicit BoringSSL trust construction as HTTPS.
fn connector_from_store(roots: wreq::tls::CertStore) -> Result<wreq::Client, NodeError> {
    crate::browser_tls::client_builder(roots, true)
        .build()
        .map_err(|error| NodeError::Transport(format!("cannot build WSS client: {error}")))
}

/// One Hub's WebSocket carriers.
///
/// The value is created by [`WsTransportFactory::open`] and belongs to exactly one
/// Hub session, which is why it may own the socket the bootstrap was negotiated
/// on: the Hub ties that socket's lifetime to the session it created.
pub struct WsTransport {
    base: String,
    request_timeout: Duration,
    /// The explicit wreq client every upgrade uses.
    ///
    /// Built once by [`WsTransportFactory::open`] from the production trust
    /// configuration and cloned per upgrade because a transport may open more than
    /// one socket (the bootstrap, then a bound upgrade after a re-bind).
    connector: wreq::Client,
    /// The stable application identifier sent on every upgrade.
    user_agent: Option<HeaderValue>,
    /// This Hub's gate key, if it has one (§9.3). Sent on the bootstrap and on every
    /// bound upgrade: the Hub checks it before it reads a protocol byte, so a
    /// missing key on *either* would be answered as a path that does not exist.
    gate: Option<HeaderValue>,
    /// The socket the section 4.4 bootstrap was answered on.
    ///
    /// The Hub keeps using it as the session's carrier after authentication, so it
    /// has to stay open for the whole session rather than only for `authenticate`.
    bootstrap: Arc<Mutex<Option<Socket>>>,
    /// Set once [`HubTransport::bind`] has a live socket, so `health` can probe
    /// the carrier the session actually uses instead of opening a second one.
    probe: Arc<Mutex<Option<ProbeSender>>>,
}

impl WsTransport {
    /// The `GET /ws` endpoint, derived by upgrading the configured base URL's
    /// scheme rather than by rewriting it, so a deployment's `http(s)` spelling
    /// survives.
    fn carrier_url(&self) -> String {
        let base = match self.base.split_once("://") {
            Some(("http", rest)) => format!("ws://{rest}"),
            Some(("https", rest)) => format!("wss://{rest}"),
            // The schema refuses a base that is not absolute `http(s)`, so this is
            // reached only by a caller that bypassed validation; letting the
            // upgrade fail is better than inventing a scheme.
            _ => self.base.clone(),
        };
        format!("{base}/ws")
    }

    /// A bootstrap upgrade request, which carries no proof because section 4.4
    /// reserves an unauthenticated `GET /ws` for exactly this exchange.
    fn bootstrap_request(&self) -> Result<Request, NodeError> {
        let url = self.carrier_url();
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|error| NodeError::Transport(error.to_string()))?;
        self.add_common_headers(&mut request);
        Ok(request)
    }

    /// A bound upgrade request, carrying the section 4.4 proof for `GET /ws`.
    fn bound_request(&self, session: &BoundSession) -> Result<Request, NodeError> {
        let url = self.carrier_url();
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|error| NodeError::Transport(error.to_string()))?;
        request
            .headers_mut()
            .extend(Self::bind_headers(session, "GET", "/ws", &[]));
        self.add_common_headers(&mut request);
        Ok(request)
    }

    /// Adds the headers every upgrade carries: the stable application identifier
    /// (DESIGN.md section 6.6) and, when this Hub has one, the gate key (§9.3).
    ///
    /// Never a per-request browser header: the same values go on every upgrade of
    /// this transport, which is what the deployment configured. The gate key belongs
    /// here rather than on one request in particular because the Hub checks it before
    /// it reads a protocol byte — a bootstrap without it is answered as a path that
    /// does not exist, so there would be nothing to authenticate afterwards.
    fn add_common_headers(&self, request: &mut Request) {
        let value = self.user_agent.clone().unwrap_or_else(|| {
            crate::transport_policy::user_agent_value(None).expect("a static value")
        });
        let headers = request.headers_mut();
        headers.insert(USER_AGENT, value);
        // TRAFFIC.md section 6 item 6: the subprotocol is negotiated in the clear,
        // so it is one of the few strings an observer reads without breaking
        // anything. A socket that offers nothing at all is less ordinary than one
        // that offers `chat`, and the Hub echoes it back.
        headers.insert(
            SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(wsnet_transport::ws::CARRIER_SUBPROTOCOL),
        );
        if let Some(gate) = &self.gate {
            headers.insert(wreq::header::AUTHORIZATION, gate.clone());
        }
    }

    /// Builds the `BindProof` header for one request.
    ///
    /// Section 4.4 makes the proof cover the method, the canonical path, the
    /// session identity, the channel, the *body hash*, and an expiry, and makes
    /// the nonce single-use. A proof is therefore built once per request rather
    /// than once per session, which is why this cannot be a cached header map:
    /// a proof for an empty-body `GET /ws` must not be replayable onto a `POST /m`
    /// carrying a batch.
    fn bind_headers(session: &BoundSession, method: &str, path: &str, body: &[u8]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let now = unix_seconds();
        let proof = BindProof {
            session_id: session.session_id,
            channel_id: fresh_channel_id(),
            bind_nonce: fresh_bind_nonce(),
            // Section 4.4 caps the lifetime at 30 seconds and at the session
            // expiry, including the final 30 seconds of an existing session.
            expires_at: (now + BIND_PROOF_TTL_SECS as i64).min(session.expires_at),
            mac: [0u8; 32],
        };
        let target = BindTarget {
            method,
            path,
            hub_id: &session.hub_id,
            session_id: session.session_id,
            session_epoch: session.session_epoch,
            channel_id: proof.channel_id,
            bind_nonce: proof.bind_nonce,
            body_hash: body_hash(body),
            expires_at: proof.expires_at,
        };
        let mac = binding_mac(&session.bind_key, &target);
        let proof = BindProof { mac, ..proof };
        // The proof travels as the `Cookie: session=...` pair, not as a custom
        // header: see `wsnet_session::bind` for why.
        if let Ok(value) = HeaderValue::from_str(&proof.encode()) {
            headers.insert(wreq::header::COOKIE, value);
        }
        headers
    }

    /// Upgrades one request into a WebSocket inside the handshake deadline.
    ///
    /// A refusal arrives as an HTTP response rather than as an upgrade, so the
    /// library's error is split out only to say which side refused; the caller
    /// treats both as a failed carrier.
    async fn connect(
        request: Request,
        timeout: Duration,
        connector: wreq::Client,
    ) -> Result<Socket, NodeError> {
        // R08 repair-3: state the frame/message admission explicitly rather than
        // inheriting tokio-tungstenite's 64 MiB message / 16 MiB frame defaults, which
        // would make the decoder's pre-decode holding unbounded from this account's
        // point of view. `MAX_POST_BATCH_BYTES` admits every existing legal carrier
        // body (the shipped const asserts the batch cap is at least
        // `MAX_CARRIER_RECORD`), so nothing legal is refused and no protocol size
        // changes.
        let config = WebSocketConfig {
            max_message_size: Some(MAX_POST_BATCH_BYTES),
            max_frame_size: Some(MAX_POST_BATCH_BYTES),
            ..WebSocketConfig::default()
        };
        match tokio::time::timeout(timeout, upgrade_socket(request, connector, config)).await {
            Ok(result) => result,
            Err(_) => Err(NodeError::Transport(
                "the websocket upgrade did not complete inside the handshake deadline".to_string(),
            )),
        }
    }
}

/// Negotiate using the same fingerprint/trust implementation as HTTPS, then
/// retain the existing tungstenite codec and bounded audited carrier pump.
async fn upgrade_socket(
    request: Request,
    client: wreq::Client,
    config: WebSocketConfig,
) -> Result<Socket, NodeError> {
    let refuse =
        |message: &str| NodeError::Transport(format!("websocket upgrade refused: {message}"));
    let (parts, _) = request.into_parts();
    let key = parts
        .headers
        .get("sec-websocket-key")
        .ok_or_else(|| refuse("missing request key"))?;
    let expected = derive_accept_key(key.as_bytes());
    let uri = parts.uri.to_string();
    let url = if let Some(rest) = uri.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = uri.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        return Err(refuse("invalid WebSocket URL"));
    };
    let response = client
        .get(url)
        .version(wreq::Version::HTTP_11)
        .headers(parts.headers.clone())
        .send()
        .await
        .map_err(|error| refuse(&error.to_string()))?;
    if response.status() != wreq::StatusCode::SWITCHING_PROTOCOLS
        || response.version() != wreq::Version::HTTP_11
    {
        return Err(refuse("expected HTTP/1.1 101"));
    }
    verify_upgrade_headers(response.headers(), &expected, &parts.headers)?;
    let stream = response
        .upgrade()
        .await
        .map_err(|error| refuse(&error.to_string()))?;
    Ok(WebSocketStream::from_raw_socket(stream, Role::Client, Some(config)).await)
}

fn verify_upgrade_headers(
    headers: &HeaderMap,
    accept: &str,
    offered: &HeaderMap,
) -> Result<(), NodeError> {
    let invalid = || NodeError::Transport("invalid WebSocket upgrade headers".into());
    let one = |name: &'static str| -> Result<&str, NodeError> {
        let mut values = headers.get_all(name).iter();
        let value = values.next().ok_or_else(invalid)?;
        if values.next().is_some() {
            return Err(invalid());
        }
        value.to_str().map_err(|_| invalid())
    };
    if !one("upgrade")?.eq_ignore_ascii_case("websocket")
        || !headers.get_all("connection").iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
        || one("sec-websocket-accept")? != accept
        || headers.contains_key("sec-websocket-extensions")
    {
        return Err(invalid());
    }
    match offered.get(SEC_WEBSOCKET_PROTOCOL) {
        Some(protocols) => {
            let selected = one("sec-websocket-protocol")?;
            if !protocols
                .to_str()
                .map_err(|_| invalid())?
                .split(',')
                .any(|protocol| protocol.trim() == selected)
            {
                return Err(invalid());
            }
        }
        None if headers.contains_key(SEC_WEBSOCKET_PROTOCOL) => return Err(invalid()),
        None => {}
    }
    Ok(())
}

impl HubTransport for WsTransport {
    fn authenticate(&self, auth: Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, NodeError>> {
        let request = self.bootstrap_request();
        let timeout = self.request_timeout;
        let connector = self.connector.clone();
        let bootstrap = Arc::clone(&self.bootstrap);
        Box::pin(async move {
            let request = request?;
            let mut socket = WsTransport::connect(request, timeout, connector).await?;
            // Section 4.4 transports the unsealed `Auth` in a Text frame, because a
            // Text frame has to stay valid UTF-8 while the record is arbitrary
            // bytes. TRAFFIC.md section 6 item 6 gives it the same shape every later
            // record uses — `{"t":"auth","d":"<base64>"}` — instead of a bare hex
            // string, which is the one thing no JSON socket ever sends. The record
            // itself stays unsealed: no session key exists yet, which is what makes
            // this the bootstrap.
            let auth_frame =
                wsnet_transport::ws::encode_text(wsnet_transport::ws::TEXT_KIND_AUTH, &auth)
                    .map_err(|error| NodeError::Transport(error.to_string()))?;
            socket
                .send(Message::Text(auth_frame))
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            // The Hub gives the peer `WS_AUTH_DEADLINE_SECS` to produce the `Auth`
            // and answers inside that window; waiting exactly that long means the
            // node neither abandons a session the Hub is about to accept nor hangs
            // past the Hub's own refusal.
            let deadline = Duration::from_secs(WS_AUTH_DEADLINE_SECS);
            let frame = tokio::time::timeout(deadline, socket.next())
                .await
                .map_err(|_| {
                    NodeError::Transport(
                        "the hub did not answer the Auth bootstrap inside its own deadline"
                            .to_string(),
                    )
                })?;
            let text = match frame {
                Some(Ok(Message::Text(text))) => text,
                Some(Ok(_)) => {
                    return Err(NodeError::Transport(
                        "the hub answered the Auth bootstrap with something other than text"
                            .to_string(),
                    ))
                }
                Some(Err(error)) => return Err(NodeError::Transport(error.to_string())),
                None => {
                    return Err(NodeError::Transport(
                        "the hub closed the socket instead of answering the Auth bootstrap"
                            .to_string(),
                    ))
                }
            };
            let (kind, bytes) = wsnet_transport::ws::decode_text(&text)
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            if kind != wsnet_transport::ws::TEXT_KIND_AUTH {
                return Err(NodeError::Transport(format!(
                    "the hub answered the Auth bootstrap with kind `{kind}`"
                )));
            }
            // The Hub's `GET /ws` handler carries this same socket on into the bound
            // loop, so the socket *is* the session's lifetime. Handing it to the
            // transport is what keeps the session alive until `bind` presents its
            // proof, and what lets the session end the moment the carrier does.
            *lock(&bootstrap) = Some(socket);
            Ok(bytes)
        })
    }

    fn bind(
        &self,
        session: BoundSession,
        accounting: CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
        let request = self.bound_request(&session);
        let timeout = self.request_timeout;
        let connector = self.connector.clone();
        let probe_slot = Arc::clone(&self.probe);
        Box::pin(async move {
            let socket = WsTransport::connect(request?, timeout, connector).await?;
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let ingress = IngressSender::new(inbound_tx, accounting.ingress().clone());
            let (outbound_tx, outbound_rx) = wsnet_session::outbound_lanes();
            let (probe_tx, probe_rx) = mpsc::unbounded_channel();
            *lock(&probe_slot) = Some(probe_tx);
            // One socket carries both directions, so there is exactly one carrier
            // here rather than the HTTP pair; section 5.3 is satisfied by the
            // carrier's kind, not by its count.
            //
            // The whole socket is handed over UNSPLIT: the pump wraps it in the
            // concrete audited adapter and starts each engine-prepared business
            // record through the session's own physical-start authority, then
            // drives the transport's own flush before it starts anything else.
            //
            // The same value carries the session's inbound ledger, so this pump —
            // the earliest producer on this carrier — charges every sealed envelope
            // before it may queue it (R08 E2).
            tokio::spawn(pump_socket(
                socket,
                ingress,
                outbound_rx,
                probe_rx,
                accounting,
            ));
            Ok(vec![CarrierIo::new(
                CarrierKind::Ws,
                inbound_rx,
                outbound_tx,
            )])
        })
    }

    fn health(&self, session: BoundSession) -> BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
        let live = lock(&self.probe).as_ref().cloned();
        let request = self.bound_request(&session);
        let timeout = self.request_timeout;
        let connector = self.connector.clone();
        Box::pin(async move {
            // Section 5.5 wants an *authenticated* exchange, and a fresh bound
            // upgrade is exactly that: the Hub verifies a `BindProof` covering this
            // session, so a success proves the Hub still holds the session and that
            // the binding key still works. It is non-destructive because only the
            // socket that authenticated the session owns it
            // (crates/wsnet-hub/src/server.rs), so the probe can come and go.
            //
            // The probe's socket is a *new* upgrade, so it owns no session queue
            // and has no downlink to return: unlike the POST probe it cannot
            // consume records that were waiting for the bound carrier.
            let probe_error = match request {
                Ok(request) => match upgrade_probe(request, timeout, connector).await {
                    Ok(()) => return Ok(Vec::new()),
                    Err(error) => Some(error),
                },
                Err(error) => Some(error),
            };

            // The probe can fail for a reason that has nothing to do with this
            // session — a Hub that is briefly out of descriptors refuses the new
            // socket while serving the existing one perfectly well. Failing the
            // session over that would drop a working carrier, so the live carrier
            // gets the last word: a control-frame round trip on the socket the data
            // actually uses. It is the weaker question, which is why it is only
            // asked after the authenticated one has already failed.
            if let Some(probe) = live {
                let payload = fresh_channel_id().to_vec();
                let (reply_tx, reply_rx) = oneshot::channel();
                if probe
                    .send(Probe {
                        payload,
                        reply: reply_tx,
                    })
                    .is_ok()
                {
                    match tokio::time::timeout(timeout, reply_rx).await {
                        Ok(Ok(Ok(()))) => return Ok(Vec::new()),
                        Ok(Ok(Err(error))) => return Err(error),
                        Ok(Err(_)) => {
                            return Err(NodeError::Transport(
                                "the bound websocket ended during the health check".to_string(),
                            ))
                        }
                        Err(_) => {
                            return Err(NodeError::Transport(
                                "the hub did not answer a ping on the bound websocket".to_string(),
                            ))
                        }
                    }
                }
            }
            Err(probe_error.unwrap_or_else(|| {
                NodeError::Transport("the websocket health check could not run".to_string())
            }))
        })
    }
}

/// Forwards both directions of one bound socket and ends the carrier when it does.
///
/// The two channels are the carrier's ends: dropping them is how the session
/// driver observes the carrier closing, so every exit from this task — a closed
/// socket, a refused record, a protocol violation — must leave both dropped.
/// One frame the synchronous write pass has queued for the unsplit socket.
enum Writable {
    /// One engine-prepared business record. It is started through the session's
    /// own physical-start authority, so it is never re-sealed, re-charged or
    /// refunded, and a charged-but-unflushed frame is finished before any further
    /// business is started.
    Accounted(PreparedInstance),
    /// Explicitly unaccounted legacy output with the engine's real physical owner.
    LegacyPayload(OutboundPayload),
    /// Explicitly unaccounted legacy/control output without a staged lease.
    Legacy(Vec<u8>),
    /// A liveness `Ping`.
    Ping(Vec<u8>),
    /// The answer to the peer's `Ping`.
    Pong(Vec<u8>),
}

impl Writable {
    /// Wraps a control frame the peer asked for back, or the legacy bytes of one
    /// envelope. Returns `None` for a frame the carrier never generates.
    ///
    /// Since TRAFFIC.md section 6 item 6 the record carrier is a JSON text frame,
    /// so a `Text` message round-trips back to its envelope here; the `Binary` arm
    /// stays because a `Message` can still be handed in from outside this module.
    fn from_message(message: Message) -> Option<Self> {
        match message {
            Message::Text(text) => wsnet_transport::ws::decode_text(&text)
                .ok()
                .map(|(_kind, bytes)| Writable::Legacy(bytes)),
            Message::Binary(bytes) => Some(Writable::Legacy(bytes)),
            Message::Ping(payload) => Some(Writable::Ping(payload)),
            Message::Pong(payload) => Some(Writable::Pong(payload)),
            _ => None,
        }
    }
}

/// The outcome of one non-blocking legacy write attempt.
enum LegacyStep {
    /// The frame left the transport's user-space buffer.
    Flushed,
    /// The frame was handed over and is inside the transport buffer; its owed
    /// flush is finished by the wait helper before any further write.
    Buffered,
    /// The transport was not writable; the frame was not handed over at all.
    NotWritable(Message),
    /// A terminal write error.
    Failed,
}

/// Hands one legacy frame to the sink without awaiting, then drives the
/// transport's own flush once.
fn legacy_step<S: Sink<Message, Error = WsError> + Unpin + ?Sized>(
    socket: &mut S,
    waker: &Waker,
    message: Message,
) -> LegacyStep {
    let mut cx = Context::from_waker(waker);
    match Pin::new(&mut *socket).poll_ready(&mut cx) {
        Poll::Pending => return LegacyStep::NotWritable(message),
        Poll::Ready(Err(_)) => return LegacyStep::Failed,
        Poll::Ready(Ok(())) => {}
    }
    if Pin::new(&mut *socket).start_send(message).is_err() {
        return LegacyStep::Failed;
    }
    match Pin::new(&mut *socket).poll_flush(&mut cx) {
        Poll::Ready(Ok(())) => LegacyStep::Flushed,
        Poll::Ready(Err(_)) => LegacyStep::Failed,
        Poll::Pending => LegacyStep::Buffered,
    }
}

/// The concrete audited adapter for one UNSPLIT node WebSocket.
///
/// This is applied before any `split()`: the carrier hands the whole socket to
/// the session's physical-start authority, which holds the sender gate across
/// `start`, takes a fresh final `Instant`, and commits the pre-reserved debit
/// when the backend accepts. The adapter mirrors the accepted Hub contract for
/// the node's own transport — `poll_ready` first so a full buffer is a definite
/// non-acceptance with the owning task registered for write readiness, then
/// `start_send` of exactly the authorized bytes, then the transport's OWN
/// `poll_flush`. `tokio-tungstenite` 0.24 queues inside `start_send` and only
/// writes the buffer on `poll_flush`, so a queued frame is not a delivered one
/// and its flush is owed to the owning task. It is never re-started, so it is
/// never written or charged twice.
struct AccountedWsTarget<'a, S: ?Sized> {
    socket: &'a mut S,
    /// The owning task's waker, so a sink that is not writable registers THIS
    /// task rather than a waker that can never wake it.
    waker: Waker,
    /// The last start was refused because the TRANSPORT was not writable, as
    /// opposed to a definite refusal error. Only the first kind retries on
    /// writability; the second waits for a genuine change.
    pending_transport: bool,
    /// The last accepted frame is charged and still inside the transport buffer.
    flush_owed: bool,
}

impl<S: ?Sized> AccountedWsTarget<'_, S> {
    /// Whether the last start was refused because the transport was not writable.
    #[cfg(test)]
    fn saw_pending_transport(&self) -> bool {
        self.pending_transport
    }

    /// Whether the last accepted frame still owes its native flush.
    #[cfg(test)]
    fn owes_flush(&self) -> bool {
        self.flush_owed
    }
}

impl<S: Sink<Message, Error = WsError> + Unpin + ?Sized> AuditedSink for AccountedWsTarget<'_, S> {
    fn start(&mut self, envelope: &[u8]) -> RawStart {
        self.pending_transport = false;
        self.flush_owed = false;
        // Section 4.3's bound is enforced before anything is written, so an
        // envelope the shared codec would refuse is a definite non-start.
        //
        // TRAFFIC.md section 6 item 6: the record is framed as
        // `{"t":"msg","d":"<base64>"}` — the shape a real socket app sends. The
        // framing check is part of `encode_text`, so a refused envelope never
        // reaches the sink.
        let frame = match wsnet_transport::ws::encode_text(
            wsnet_transport::ws::TEXT_KIND_MESSAGE,
            envelope,
        ) {
            Ok(frame) => frame,
            Err(_) => return RawStart::NotStarted,
        };
        let waker = self.waker.clone();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut *self.socket).poll_ready(&mut cx) {
            Poll::Pending => {
                self.pending_transport = true;
                return RawStart::NotStarted;
            }
            // A sink that refuses readiness has been handed NOTHING, so this is a
            // definite non-acceptance: free and retryable, never charged.
            Poll::Ready(Err(_)) => return RawStart::NotStarted,
            Poll::Ready(Ok(())) => {}
        }
        let waker = self.waker.clone();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut *self.socket).start_send(Message::Text(frame)) {
            Ok(()) => match Pin::new(&mut *self.socket).poll_flush(&mut cx) {
                Poll::Ready(Ok(())) => RawStart::Accepted,
                // The handoff already succeeded, so this is not a refusal: the
                // frame may have left. It is charged as uncertain and never
                // retried, because retrying would write a second copy.
                Poll::Ready(Err(error)) => {
                    warn!(
                        %error,
                        "an accounted websocket frame failed to flush after its handoff"
                    );
                    RawStart::Uncertain
                }
                // Accepted and charged: the frame is inside the transport buffer
                // and this task owes the flush. Returning `NotStarted` would
                // re-send and double-charge the SAME start.
                Poll::Pending => {
                    self.flush_owed = true;
                    RawStart::Accepted
                }
            },
            Err(error) => classify_ws_error(&error),
        }
    }
}

/// Classifies one `tungstenite` error into the core's raw outcome.
///
/// A definite refusal is a refusal only when the locked 0.24 error enum says the
/// bytes never left the process. An unclassifiable error after the handoff
/// attempt is `Uncertain`: it is charged and never refunded.
fn classify_ws_error(error: &WsError) -> RawStart {
    match error {
        WsError::ConnectionClosed | WsError::AlreadyClosed => RawStart::NotStarted,
        WsError::Protocol(ProtocolError::SendAfterClosing) => RawStart::NotStarted,
        WsError::WriteBufferFull(_) => RawStart::NotStarted,
        _ => RawStart::Uncertain,
    }
}

/// Classifies one engine envelope for the write pass.
///
/// A business envelope keeps the engine's owned cached instance — that is what
/// the physical-start authority authorizes — while true control and explicitly
/// legacy byte output keep their own bytes on the independent unaccounted path.
/// Nothing here can mint an identity or turn bare bytes into one.
///
/// `None` is reachable only if a business provenance somehow arrived without its
/// owned instance, which the engine never produces; the caller reports that
/// loudly rather than silently dropping a business record.
fn into_writable(envelope: Outbound) -> Option<Writable> {
    if envelope.record().is_some() {
        envelope
            .into_prepared()
            .map(|prepared| Writable::Accounted(prepared.into_instance()))
    } else {
        Some(Writable::LegacyPayload(envelope.into_payload()))
    }
}

/// One wake source for the unsplit owner task.
enum WsIo {
    /// A frame (or the end of the socket) arrived from the peer.
    Incoming(Option<Result<Message, WsError>>),
    /// The sink is writable again.
    Writable,
    /// A charged frame's owed native flush left the transport buffer.
    Flushed,
    /// The sink reported a terminal write error.
    WriteFailed,
}

/// Waits until the socket has an inbound frame, or — when asked — until the
/// transport is writable again or a charged frame's owed flush completes.
///
/// The flush is polled FIRST: `start_send` leaves `poll_ready` answering `Ready`
/// even while the write buffer is still blocked, so the readiness shortcut must
/// not be used to finish an owed flush. Reading and writing alternate inside one
/// owner task instead of borrowing two split halves at once, which is what lets
/// the socket stay unsplit for the accounting boundary.
///
/// `reading` is false while one envelope is parked on the ingress ledger: the read
/// half is then not polled at all, so a spent ledger stops the peer at the
/// transport rather than somewhere downstream. The write side is never gated by
/// that: a control frame or an owed flush still completes while reading is paused.
async fn wait_ws_io<S>(socket: &mut S, await_write: bool, flush_owed: bool, reading: bool) -> WsIo
where
    S: Sink<Message, Error = WsError> + Stream<Item = Result<Message, WsError>> + Unpin + ?Sized,
{
    futures_util::future::poll_fn(|cx| {
        if flush_owed {
            match Pin::new(&mut *socket).poll_flush(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(WsIo::Flushed),
                Poll::Ready(Err(_)) => return Poll::Ready(WsIo::WriteFailed),
                Poll::Pending => {}
            }
        }
        if reading {
            if let Poll::Ready(incoming) = socket.poll_next_unpin(cx) {
                return Poll::Ready(WsIo::Incoming(incoming));
            }
        }
        if await_write {
            match Pin::new(&mut *socket).poll_ready(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(WsIo::Writable),
                Poll::Ready(Err(_)) => return Poll::Ready(WsIo::WriteFailed),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// Which genuine change the unsplit owner task waits for after a synchronous
/// write pass ended without progress.
///
/// The three kinds are deliberately different waits: a transport that reported
/// itself not writable registers THIS task for its own write readiness, a shared
/// allowance refusal resumes on the budget's own change or finite next-expiry
/// deadline, and a definite sender-gate refusal (revocation, a closed gate, a
/// codec refusal) resumes on a revocation or terminal change. Waiting for
/// writability after a definite refusal would spin, because the sink stays
/// willing while the core is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// The transport itself refused for now: wait for real write readiness.
    TransportBlocked,
    /// The shared recovery allowance refused this start: the cached identity
    /// stays retryable and the wait is the budget's own change or expiry.
    Budget,
    /// A definite core refusal that only a revocation/terminal change alters.
    Definite,
}

/// The finite self-change instant of the shared submission budget, or a forever
/// pending wait when no self-driven change is scheduled.
///
/// Shared with the HTTP outlet: a start or a freeze refused by the shared
/// allowance is a Pending wait, not a carrier failure. The deadline is a wake
/// hint only. It never refills the allowance, resets the lifetime supplement or
/// extends a recovery selection, and the retry behind it re-runs the fresh
/// authoritative sender gate. `None` means the budget cannot change on its own,
/// so the waiter must stay parked on real events instead of a fabricated refill.
pub(crate) async fn wait_budget_deadline(at: Option<std::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => futures_util::future::pending::<()>().await,
    }
}

/// What one refused accounted start leaves the owner task to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RefusedStart {
    /// The genuine change this refusal waits for.
    wait: Refusal,
    /// The sender gate is closed for good, so no later start is authorized.
    terminal: bool,
}

/// Retains one refused accounted start and classifies what to wait for.
///
/// A refusal wrote nothing and charged nothing, so the cached identity is never
/// dropped: it goes back to the FRONT of the write queue unchanged, keeping its
/// packet number and business identity for the next attempt. Wait selection
/// follows the refusal kind, never the sink's willingness, because a sink that
/// answers "ready" while the core refuses would otherwise spin the owner task.
fn retain_refused_start(
    writable: &mut VecDeque<Writable>,
    receipt: wsnet_session::StartReceipt,
    transport_blocked: bool,
) -> RefusedStart {
    let budget_refused = receipt
        .error
        .as_ref()
        .is_some_and(|error| matches!(error, SubmissionError::Budget(_)));
    let terminal = receipt
        .error
        .as_ref()
        .is_some_and(|error| matches!(error, SubmissionError::Closed));
    if !transport_blocked && !budget_refused {
        debug!(
            reason = ?receipt.error,
            "an accounted websocket start wrote nothing"
        );
    }
    if let Some(instance) = receipt.retryable {
        writable.push_front(Writable::Accounted(instance));
    }
    let wait = if transport_blocked {
        // Free and still retryable: wait for real write readiness on the waker
        // this start registered.
        Refusal::TransportBlocked
    } else if budget_refused {
        Refusal::Budget
    } else {
        Refusal::Definite
    };
    RefusedStart { wait, terminal }
}

/// Forwards both directions of one bound socket and ends the carrier when it does.
///
/// The two channels are the carrier's ends: dropping them is how the session
/// driver observes the carrier closing, so every exit from this task — a closed
/// socket, a refused record, a protocol violation — must leave both dropped.
///
/// R10 E2-d adds one more end, and it is the one this task could not otherwise
/// reach: the session's own terminal close (a deliberate `Command::Close`, §5.3's
/// grace expiring, or the driver otherwise leaving its loop) releases the carrier
/// binding, which fires the [`CarrierAccounting`] termination signal this task
/// waits on. Without it a socket that a middlebox keeps open forever leaves this
/// task as the session's last real owner, holding its `Inner`, its bounded event
/// FIFO and the sealed records still parked on its outbound lane.
///
/// The socket is NEVER split: each engine-prepared business record is started
/// through the session's own authority against the whole sink, and the
/// transport's own flush is finished before any further business. Legacy and
/// true-control records keep their independent unaccounted path.
async fn pump_socket<S>(
    mut socket: S,
    ingress: IngressSender,
    mut outbound: wsnet_session::OutboundQueue,
    mut probes: mpsc::UnboundedReceiver<Probe>,
    accounting: CarrierAccounting,
) where
    S: Sink<Message, Error = WsError> + Stream<Item = Result<Message, WsError>> + Unpin,
{
    {
        let mut pending: VecDeque<Probe> = VecDeque::new();
        // Frames this task must write, in order. A frame the transport could not
        // accept stays here unchanged, so nothing is re-sealed or duplicated.
        let mut writable: VecDeque<Writable> = VecDeque::new();
        // A charged frame whose native flush is still owed. While set, no further
        // business is started.
        let mut flush_owed = false;
        // Owner leases for legacy buffers accepted into tungstenite but not yet
        // physically flushed. They are released together only after poll_flush.
        let mut pending_payloads: Vec<OutboundPayload> = Vec::new();
        let mut probes_open = true;
        // One envelope read off the socket whose ingress charge did not fit yet.
        //
        // This is the producer's parking spot, and it is deliberately at most ONE
        // record: while it is occupied the read half of the socket is not polled at
        // all, so the bound reaches the transport instead of being absorbed by a
        // staging queue. The one record not yet charged is the honest residual,
        // protocol-bounded by `MAX_CARRIER_RECORD`; everything queued beyond it
        // holds a charge. Waiting here never blocks the write pass, the flush or a
        // control frame: the ledger's own wakeup is a separate `select!` arm.
        let mut pending_ingress: Option<Vec<u8>> = None;
        // R08 E1: the accounting guard for that one parked record, so the fixed
        // staging residence is visible from the session ledger instead of being an
        // unobserved byte count in this task. The bound is structural — it is at
        // most one envelope of `MAX_CARRIER_RECORD` bytes — and the guard returns
        // the moment the record is charged or the pump ends.
        let mut parked_staged: Option<StagedRecord> = None;
        // Subscribed BEFORE the first write pass, so a revocation or a budget
        // change that makes a refused item runnable again is observed rather than
        // missed. Neither subscription carries a verdict and neither grants
        // anything: a woken waiter re-runs the fresh sender gate, which stays the
        // only admission authority.
        let mut budget_change = accounting.submission().subscribe_budget_change();
        let mut revocation = accounting.submission().subscribe_revocation();
        'pump: loop {
            // First, try to release the parked ingress record. This runs BEFORE the
            // write pass, so a freed charge is used as early as possible while a
            // still-parked record keeps the read half gated below. It cannot await:
            // a producer that blocked its own owner loop on ingress capacity would
            // stop answering control and stop flushing, which is the exact failure
            // R08 E2 forbids.
            if let Some(envelope) = pending_ingress.take() {
                let staged = parked_staged.take();
                match ingress.try_send(envelope) {
                    // The record now holds a real ledger charge; the staging guard
                    // has nothing left to cover.
                    Ok(()) => drop(staged),
                    Err(IngressTryError::Parked(envelope)) => {
                        pending_ingress = Some(envelope);
                        parked_staged = staged;
                    }
                    Err(IngressTryError::Refused(refused)) => {
                        warn!(
                            ?refused,
                            "a websocket record is larger than the inbound ledger; ending the carrier"
                        );
                        break 'pump;
                    }
                    Err(IngressTryError::Closed) => break 'pump,
                }
            }
            // One synchronous write pass. Nothing here awaits a suspension point,
            // nothing re-enters the core, and an accepted frame is never started a
            // second time.
            let mut refusal: Option<Refusal> = None;
            while !flush_owed {
                let Some(frame) = writable.pop_front() else {
                    break;
                };
                let waker =
                    futures_util::future::poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
                match frame {
                    Writable::Accounted(instance) => {
                        let mut target = AccountedWsTarget {
                            socket: &mut socket,
                            waker,
                            pending_transport: false,
                            flush_owed: false,
                        };
                        let receipt = accounting.start(instance, &mut target);
                        let blocked = target.pending_transport;
                        if target.flush_owed {
                            flush_owed = true;
                        }
                        if let StartOutcome::NotStarted = receipt.outcome {
                            // A refusal wrote nothing and charged nothing, so the
                            // engine's cached identity is NEVER dropped here: the
                            // SAME instance goes back to the front of this queue
                            // and waits for a genuine change.
                            let refused = retain_refused_start(&mut writable, receipt, blocked);
                            if refused.terminal {
                                // The sender gate is closed for good, so no later
                                // start is authorized: the carrier ends here
                                // instead of holding a record nothing can send.
                                debug!("the sender gate closed under an accounted frame");
                                break 'pump;
                            }
                            refusal = Some(refused.wait);
                            break;
                        }
                    }
                    other => {
                        let mut owner = None;
                        let message = match other {
                            Writable::Legacy(bytes) => {
                                let Ok(frame) = wsnet_transport::ws::encode_text(
                                    wsnet_transport::ws::TEXT_KIND_MESSAGE,
                                    &bytes,
                                ) else {
                                    continue;
                                };
                                Message::Text(frame)
                            }
                            Writable::LegacyPayload(payload) => {
                                let bytes = payload.as_bytes().to_vec();
                                let Ok(frame) = wsnet_transport::ws::encode_text(
                                    wsnet_transport::ws::TEXT_KIND_MESSAGE,
                                    &bytes,
                                ) else {
                                    drop(payload);
                                    continue;
                                };
                                owner = Some(payload);
                                Message::Text(frame)
                            }
                            Writable::Ping(payload) => Message::Ping(payload),
                            Writable::Pong(payload) => Message::Pong(payload),
                            Writable::Accounted(_) => unreachable!("handled above"),
                        };
                        match legacy_step(&mut socket, &waker, message) {
                            LegacyStep::Flushed => drop(owner),
                            LegacyStep::Buffered => {
                                if let Some(owner) = owner {
                                    pending_payloads.push(owner);
                                }
                                flush_owed = true;
                            }
                            LegacyStep::NotWritable(message) => {
                                if let Some(owner) = owner {
                                    // Put the same envelope back in front, still
                                    // framed the way the peer expects.
                                    if let Message::Text(text) = &message {
                                        if let Ok((_, bytes)) =
                                            wsnet_transport::ws::decode_text(text)
                                        {
                                            writable.push_front(Writable::LegacyPayload(
                                                OutboundPayload::encoded(bytes, vec![owner]),
                                            ));
                                        }
                                    }
                                } else if let Some(frame) = Writable::from_message(message) {
                                    writable.push_front(frame);
                                }
                                refusal = Some(Refusal::TransportBlocked);
                                break;
                            }
                            LegacyStep::Failed => break,
                        }
                    }
                }
            }
            // Only the refusal kind decides the wait, and it is re-derived every
            // round: a transport that reported itself not writable resumes on its
            // own write readiness (the start registered this task's waker), a
            // budget refusal resumes on the budget's own change or finite expiry
            // deadline, and a definite core refusal resumes on a
            // revocation/terminal change. An idle carrier waits for an inbound
            // frame, a liveness probe or new business. No busy poll and no
            // dependency on unrelated traffic.
            let (await_write, await_change, budget_armed) = match refusal {
                None => (false, false, false),
                Some(Refusal::TransportBlocked) => (true, false, false),
                Some(Refusal::Budget) => (false, true, true),
                Some(Refusal::Definite) => (false, true, false),
            };
            // A refused start returns its own reservation, which publishes a real
            // budget change. Mark the current version seen BEFORE waiting, so that
            // self-publication cannot hot-reenter the same refusal: only a change
            // published after this point (another allocation's prepare, commit or
            // rollback) or the budget's own finite next-expiry deadline wakes the
            // retry. Reading either grants nothing, because the retry re-runs the
            // fresh authoritative gate.
            if budget_armed {
                budget_change.borrow_and_update();
            }
            let budget_deadline = if budget_armed {
                accounting.submission().next_budget_change()
            } else {
                None
            };
            let waiting = !await_write && !flush_owed;
            // While one envelope is parked on the ledger the socket is not read:
            // the bound has to reach the transport, and the record already in hand
            // is the only uncharged one this task may hold.
            let reading = pending_ingress.is_none();
            tokio::select! {
                biased;
                io = wait_ws_io(&mut socket, await_write, flush_owed, reading) => match io {
                    WsIo::Writable => {}
                    WsIo::Flushed => {
                        flush_owed = false;
                        pending_payloads.clear();
                    }
                    WsIo::WriteFailed => break,
                    WsIo::Incoming(incoming) => match incoming {
                        Some(Ok(Message::Text(text))) => {
                            // TRAFFIC.md section 6 item 6: the record arrives as
                            // `{"t":"msg","d":"<base64>"}`, so the text frame is
                            // decoded first and the envelope bound is checked on the
                            // decoded bytes.
                            match wsnet_transport::ws::decode_text(&text) {
                                Ok((kind, envelope))
                                    if kind == wsnet_transport::ws::TEXT_KIND_MESSAGE =>
                                {
                                    // The envelope is in hand, so this is the first
                                    // moment it can be charged — and it must be
                                    // charged before it may be queued anywhere.
                                    match ingress.try_send(envelope) {
                                        Ok(()) => {}
                                        // The ledger is spent, so this record waits
                                        // here and the read half stops until a
                                        // charge comes back. Nothing is dropped.
                                        Err(IngressTryError::Parked(envelope)) => {
                                            parked_staged =
                                                Some(ingress.budget().stage(envelope.len()));
                                            pending_ingress = Some(envelope);
                                        }
                                        Err(IngressTryError::Refused(refused)) => {
                                            warn!(
                                                ?refused,
                                                "a websocket record is larger than the inbound \
                                                 ledger; ending the carrier"
                                            );
                                            break;
                                        }
                                        Err(IngressTryError::Closed) => break,
                                    }
                                }
                                // Section 4.3 lets a peer frame nothing but one
                                // sealed envelope per text frame, so a frame the
                                // codec refuses is a protocol violation rather than
                                // a message to skip.
                                Ok((kind, _)) => {
                                    debug!(%kind, "the hub sent an unexpected websocket frame kind");
                                    break;
                                }
                                Err(error) => {
                                    debug!(%error, "the hub sent a websocket record the codec refuses");
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Binary(_))) => {
                            // A binary record is the version-1 shape; a peer that
                            // speaks it is not this build's protocol.
                            debug!("the hub sent a binary websocket record; the carrier speaks text");
                            break;
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            writable.push_back(Writable::Pong(payload));
                        }
                        Some(Ok(Message::Pong(payload))) => {
                            if let Some(index) = pending.iter().position(|probe| probe.payload == payload) {
                                if let Some(probe) = pending.remove(index) {
                                    let _ = probe.reply.send(Ok(()));
                                }
                            }
                        }
                        // The library's raw-frame variant is never handed to a
                        // caller; ignoring it keeps the record channel text-only.
                        Some(Ok(Message::Frame(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    },
                },
                change = revocation.changed(), if await_change => {
                    // A dropped sender means the session is gone; waiting again
                    // would spin on the same error.
                    if change.is_err() {
                        break;
                    }
                }
                change = budget_change.changed(), if budget_armed => {
                    if change.is_err() {
                        break;
                    }
                }
                () = wait_budget_deadline(budget_deadline), if budget_deadline.is_some() => {}
                // A parked ingress record waits for a returned charge and nothing
                // else. This arm is what makes the parking non-blocking: the owner
                // loop keeps servicing writes, flushes, probes and new business
                // while the read half is gated, and it is woken by the ledger
                // itself rather than by a timer or by unrelated traffic.
                () = ingress.capacity_returned(), if pending_ingress.is_some() => {}
                probe = probes.recv(), if probes_open && waiting => {
                    let Some(probe) = probe else {
                        probes_open = false;
                        continue;
                    };
                    // A Ping is a control frame, never a record, so a liveness
                    // check can never be mistaken for an envelope.
                    writable.push_back(Writable::Ping(probe.payload.clone()));
                    pending.push_back(probe);
                }
                outgoing = outbound.recv(), if waiting => {
                    let Some(envelope) = outgoing else { break };
                    // Section 7.5's queue budget travels with the value until the
                    // physical start: the typed path keeps the engine's cached
                    // instance and hands exactly that to the authority, and the
                    // legacy/control path keeps its bytes.
                    match into_writable(envelope) {
                        Some(frame) => writable.push_back(frame),
                        None => warn!(
                            "a business envelope arrived without its engine-cached instance and \
                             was not written"
                        ),
                    }
                }
                // R10 E2-d: the session that owns this carrier binding reached its
                // terminal state, so this producer task ends with it instead of
                // staying parked on a socket that will never report an end. It is
                // deliberately the LAST arm of a `biased` select: a record the close
                // path already handed over is still served — and its flush still
                // owed and completed — before the termination is observed. Nothing
                // here drains, clears, refunds or re-seals anything: the frames in
                // hand are dropped by the same exit path every other end uses.
                () = accounting.cancel_signal().cancelled() => break 'pump,
            }
        }
        // A probe that never got its answer must learn the carrier is gone rather
        // than wait for a reply the socket can no longer deliver.
        for probe in pending {
            let _ = probe.reply.send(Err(NodeError::Transport(
                "the bound websocket ended".to_string(),
            )));
        }
    }
}

/// Opens a bound upgrade, requires the Hub to answer, and then lets it go.
///
/// This proves only that the Hub accepted a section 4.4 proof for this session and
/// kept the socket open long enough to answer a control frame; it says nothing
/// about whether business data can flow. It is also destructive — the Hub ends the
/// session when a bound socket ends — which is why the carrier itself is probed
/// whenever one is bound.
async fn upgrade_probe(
    request: Request,
    timeout: Duration,
    connector: wreq::Client,
) -> Result<(), NodeError> {
    let mut socket = WsTransport::connect(request, timeout, connector).await?;
    let payload = fresh_channel_id().to_vec();
    socket
        .send(Message::Ping(payload.clone()))
        .await
        .map_err(|error| NodeError::Transport(error.to_string()))?;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(NodeError::Transport(
                "the hub did not answer a ping on the bound websocket".to_string(),
            ));
        }
        let incoming = tokio::time::timeout(remaining, socket.next()).await;
        match incoming {
            Ok(Some(Ok(Message::Pong(reply)))) if reply == payload => return Ok(()),
            Ok(Some(Ok(Message::Ping(reply)))) => {
                if socket.send(Message::Pong(reply)).await.is_err() {
                    return Err(NodeError::Transport(
                        "the hub closed the bound websocket health probe".to_string(),
                    ));
                }
            }
            // A record frame is not the probe's answer, and a bound socket may
            // legitimately receive one before the Pong: the probe only cares that
            // the socket is alive and the Hub answered its control frame.
            Ok(Some(Ok(Message::Pong(_))))
            | Ok(Some(Ok(Message::Text(_))))
            | Ok(Some(Ok(Message::Binary(_)))) => continue,
            Ok(Some(Ok(Message::Frame(_)))) => continue,
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
                return Err(NodeError::Transport(
                    "the hub closed the bound websocket health probe".to_string(),
                ))
            }
            Ok(Some(Err(error))) => return Err(NodeError::Transport(error.to_string())),
            Err(_) => {
                return Err(NodeError::Transport(
                    "the hub did not answer a ping on the bound websocket".to_string(),
                ))
            }
        }
    }
}

/// One in-flight liveness probe and where its answer belongs.
struct Probe {
    /// Payload that identifies this probe's Pong, since a Pong carries it back.
    payload: Vec<u8>,
    /// Completed when the matching Pong arrives, or with an error if it cannot.
    reply: oneshot::Sender<Result<(), NodeError>>,
}

/// A fresh 16-byte carrier channel id.
fn fresh_channel_id() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    bytes
}

/// A fresh 16-byte single-use binding nonce.
fn fresh_bind_nonce() -> [u8; 16] {
    fresh_channel_id()
}

/// UTC Unix seconds, matching the Hub's window arithmetic.
fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upgrade_rejects_bad_accept_protocol_extensions_and_duplicate_proofs() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for fault in ["accept", "protocol", "extension", "duplicate"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 16384);
                    head.push(socket.read_u8().await.unwrap());
                }
                let text = String::from_utf8(head).unwrap();
                let key = text
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                    .unwrap()
                    .1
                    .trim();
                let accept = derive_accept_key(key.as_bytes());
                let proof = if fault == "accept" { "wrong" } else { &accept };
                let protocol = if fault == "protocol" {
                    "unrequested"
                } else {
                    wsnet_transport::ws::CARRIER_SUBPROTOCOL
                };
                let extra = match fault {
                    "extension" => "Sec-WebSocket-Extensions: permessage-deflate\r\n".to_string(),
                    "duplicate" => format!("Sec-WebSocket-Accept: {accept}\r\n"),
                    _ => String::new(),
                };
                socket.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {proof}\r\nSec-WebSocket-Protocol: {protocol}\r\n{extra}\r\n").as_bytes()).await.unwrap();
            });
            let transport = WsTransport {
                base: format!("http://{address}"),
                ..transport()
            };
            let result = WsTransport::connect(
                transport.bootstrap_request().unwrap(),
                Duration::from_secs(3),
                transport.connector,
            )
            .await;
            assert!(result.is_err(), "accepted malformed upgrade: {fault}");
            peer.await.unwrap();
        }
    }
    use wsnet_session::verify_binding_mac;

    fn session() -> BoundSession {
        BoundSession {
            hub_id: "hub-a".to_string(),
            node_id: "node-a".to_string(),
            session_id: [1u8; 16],
            session_epoch: [2u8; 16],
            expires_at: unix_seconds() + 600,
            bind_key: [3u8; 32],
        }
    }

    fn transport() -> WsTransport {
        WsTransport {
            base: "http://hub.example:8443".to_string(),
            request_timeout: Duration::from_secs(1),
            // No configured extra CA: this fixture exercises the production default
            // path with the compiled public roots
            // with nothing added on top.
            connector: connector_from_store(crate::browser_tls::cert_store(&[]).unwrap())
                .expect("the production connector"),
            user_agent: None,
            gate: None,
            bootstrap: Arc::new(Mutex::new(None)),
            probe: Arc::new(Mutex::new(None)),
        }
    }

    /// Section 4.4: the configured base is upgraded in scheme, not rewritten.
    #[test]
    fn the_carrier_url_keeps_the_configured_scheme_and_gains_the_path() {
        assert_eq!(transport().carrier_url(), "ws://hub.example:8443/ws");

        let secure = WsTransport {
            base: "https://hub.example".to_string(),
            ..transport()
        };
        assert_eq!(secure.carrier_url(), "wss://hub.example/ws");
    }

    /// Section 4.4: the WS proof is capped by the authenticated session lifetime.
    #[test]
    fn bind_proof_cannot_outlive_authenticated_session() {
        let mut session = session();
        session.expires_at = unix_seconds() + 5;
        let headers = WsTransport::bind_headers(&session, "GET", "/ws", &[]);
        let proof =
            BindProof::parse(headers.get(wreq::header::COOKIE).unwrap().to_str().unwrap()).unwrap();
        assert_eq!(proof.expires_at, session.expires_at);
        let target = BindTarget {
            method: "GET",
            path: "/ws",
            hub_id: &session.hub_id,
            session_id: session.session_id,
            session_epoch: session.session_epoch,
            channel_id: proof.channel_id,
            bind_nonce: proof.bind_nonce,
            body_hash: body_hash(b""),
            expires_at: proof.expires_at,
        };
        assert!(verify_binding_mac(&session.bind_key, &target, &proof.mac));
    }

    /// A proof over GET /ws with an empty body cannot authenticate POST /m.
    #[test]
    fn the_bound_upgrade_proof_covers_get_slash_ws_and_an_empty_body() {
        let session = session();
        let headers = WsTransport::bind_headers(&session, "GET", "/ws", &[]);
        let value = headers
            .get(wreq::header::COOKIE)
            .expect("the proof cookie must be present")
            .to_str()
            .expect("a header value is ASCII");
        let proof = BindProof::parse(value).expect("the cookie must be a v1 proof");
        assert_eq!(proof.session_id, session.session_id);

        let target = BindTarget {
            method: "GET",
            path: "/ws",
            hub_id: &session.hub_id,
            session_id: proof.session_id,
            session_epoch: session.session_epoch,
            channel_id: proof.channel_id,
            bind_nonce: proof.bind_nonce,
            body_hash: body_hash(b""),
            expires_at: proof.expires_at,
        };
        assert!(verify_binding_mac(&session.bind_key, &target, &proof.mac));
        // The same proof on the uplink path must not verify.
        let other = BindTarget {
            path: "/m",
            ..target
        };
        assert!(!verify_binding_mac(&session.bind_key, &other, &proof.mac));
    }

    /// The nonce is single-use, so two requests must never share one.
    #[test]
    fn every_bound_request_gets_its_own_nonce_and_channel() {
        let session = session();
        let first = WsTransport::bind_headers(&session, "GET", "/ws", &[]);
        let second = WsTransport::bind_headers(&session, "GET", "/ws", &[]);
        let read = |headers: &HeaderMap| {
            BindProof::parse(
                headers
                    .get(wreq::header::COOKIE)
                    .expect("proof cookie")
                    .to_str()
                    .expect("ascii"),
            )
            .expect("v1 proof")
        };
        let first = read(&first);
        let second = read(&second);
        assert_ne!(first.bind_nonce, second.bind_nonce);
        assert_ne!(first.channel_id, second.channel_id);
    }

    /// §9.3: the gate key rides on the bootstrap *and* on every bound upgrade.
    ///
    /// Both, because the Hub checks it before it reads a protocol byte: a key on
    /// only one of the two would leave the other answered as a path that does not
    /// exist, which is a connection that fails halfway through its own handshake.
    #[test]
    fn the_gate_token_rides_on_every_upgrade() {
        // The deployment key never rides the wire; what a transport carries is
        // the per-session derived token (`wsnet_crypto::gate_token`) that the
        // factory minted for this Hub.
        let token = wsnet_crypto::gate_token_mint("0123456789abcdef", 1_000, 3_600, [9u8; 16]);
        let gated = WsTransport {
            gate: Some(HeaderValue::from_str(&token).expect("a legal header value")),
            ..transport()
        };
        let bootstrap = gated.bootstrap_request().expect("a bootstrap request");
        assert_eq!(
            bootstrap
                .headers()
                .get(wreq::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(token.as_str()),
            "the bootstrap must carry the gate token"
        );
        let bound = gated.bound_request(&session()).expect("a bound request");
        assert_eq!(
            bound
                .headers()
                .get(wreq::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some(token.as_str()),
            "a bound upgrade must carry the gate token too"
        );

        // An ungated deployment sends no such header at all: the request must stay
        // byte-identical to what this carrier sent before the gate existed.
        let open = transport();
        assert!(open
            .bootstrap_request()
            .expect("a bootstrap request")
            .headers()
            .get(wreq::header::AUTHORIZATION)
            .is_none());
        assert!(open
            .bound_request(&session())
            .expect("a bound request")
            .headers()
            .get(wreq::header::AUTHORIZATION)
            .is_none());
    }

    /// Every upgrade offers the carrier subprotocol (TRAFFIC.md section 6 item 6).
    ///
    /// Both forms, gated or not: the subprotocol is negotiated in the clear, so an
    /// upgrade that offers nothing at all is one of the few avoidable oddities
    /// left on this carrier.
    #[test]
    fn every_upgrade_offers_the_carrier_subprotocol() {
        for gated in [false, true] {
            let transport = WsTransport {
                gate: gated.then(|| HeaderValue::from_static("0123456789abcdef")),
                ..transport()
            };
            for (label, request) in [
                ("bootstrap", transport.bootstrap_request()),
                ("bound", transport.bound_request(&session())),
            ] {
                let request = request.expect("an upgrade request");
                assert_eq!(
                    request
                        .headers()
                        .get(SEC_WEBSOCKET_PROTOCOL)
                        .and_then(|value| value.to_str().ok()),
                    Some(wsnet_transport::ws::CARRIER_SUBPROTOCOL),
                    "the {label} upgrade (gated: {gated}) must offer the carrier subprotocol"
                );
            }
        }
    }

    /// Every configured carrier must produce a usable factory without connecting.
    #[tokio::test]
    async fn every_carrier_choice_opens_a_transport() {
        let endpoint = HubEndpoint {
            hub_id: "hub-a".to_string(),
            url: "http://127.0.0.1:8443".to_string(),
            key_id: "node-a-1".to_string(),
            priority: 1,
        };
        for carrier in [ClientCarrier::Auto, ClientCarrier::Post, ClientCarrier::Ws] {
            assert!(
                factory_for(carrier).open(&endpoint).await.is_ok(),
                "{carrier:?} must open a transport"
            );
        }
    }

    // --- D: the NATIVE accounted WebSocket write path ------------------------
    //
    // The accounting boundary is the point of this slice, so the decisive checks
    // are about what a real start does to a real session authority: exact bytes,
    // one attempt per accepted frame, a definite refusal that is free and
    // retryable, an uncertain outcome that is charged and never repeated, and a
    // charged-but-unflushed frame that is finished before later business.

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context as TaskContext, Poll as TaskPoll};

    use futures_util::Sink;
    use wsnet_crypto::{Psk, SessionKeys};
    use wsnet_session::{
        BudgetAdmissionError, BusinessLane, Session, SessionConfig, SessionHandle, SessionState,
        Side, StartOutcome, SubmissionCore, SubmissionError, SubmissionLimits,
    };

    /// How a fake transport answers the readiness question.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FakeReady {
        Ready,
        Pending,
        Failed,
    }

    /// How a fake transport answers the flush question.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FakeFlush {
        /// Every flush completes immediately.
        Ready,
        /// The first `usize` flushes complete, then the transport stays blocked
        /// until the test opens its gate. This is what a real transport under
        /// write backpressure does: a charged frame genuinely owes its flush
        /// across rounds, and the owning task must finish it for real readiness.
        PendingAfter(usize),
        /// The flush fails.
        Failed,
    }

    /// A transport-shaped fake: it records exactly which frames it was handed.
    struct FakeSink {
        written: Arc<Mutex<Vec<Message>>>,
        ready: FakeReady,
        flush: FakeFlush,
        flush_polls: usize,
        /// Open means the transport has drained; closed means a blocked flush
        /// stays `Pending` and the owning task is registered for readiness.
        flush_gate: Arc<AtomicBool>,
        /// Set when a blocked flush held the write, so a test can wake the task.
        waker: Arc<Mutex<Option<Waker>>>,
    }

    impl FakeSink {
        fn new(ready: FakeReady, flush: FakeFlush) -> Self {
            FakeSink {
                written: Arc::new(Mutex::new(Vec::new())),
                ready,
                flush,
                flush_polls: 0,
                flush_gate: Arc::new(AtomicBool::new(matches!(flush, FakeFlush::Ready))),
                waker: Arc::new(Mutex::new(None)),
            }
        }
    }

    fn ws_io_error() -> WsError {
        WsError::Io(std::io::Error::other("fake transport failure"))
    }

    impl Sink<Message> for FakeSink {
        type Error = WsError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Result<(), WsError>> {
            match self.ready {
                FakeReady::Ready => TaskPoll::Ready(Ok(())),
                FakeReady::Pending => TaskPoll::Pending,
                FakeReady::Failed => TaskPoll::Ready(Err(ws_io_error())),
            }
        }

        fn start_send(self: std::pin::Pin<&mut Self>, item: Message) -> Result<(), WsError> {
            lock(&self.get_mut().written).push(item);
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Result<(), WsError>> {
            let this = self.get_mut();
            this.flush_polls += 1;
            match this.flush {
                FakeFlush::Ready => TaskPoll::Ready(Ok(())),
                FakeFlush::Failed => TaskPoll::Ready(Err(ws_io_error())),
                FakeFlush::PendingAfter(free) => {
                    if this.flush_polls <= free || this.flush_gate.load(Ordering::SeqCst) {
                        TaskPoll::Ready(Ok(()))
                    } else {
                        *lock(&this.waker) = Some(cx.waker().clone());
                        TaskPoll::Pending
                    }
                }
            }
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Result<(), WsError>> {
            TaskPoll::Ready(Ok(()))
        }
    }

    /// A session whose business authority is the real engine's.
    fn node_session() -> Session {
        let keys = SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok");
        Session::new(
            SessionConfig::new("hub-a", "node-a", [1u8; 16], [2u8; 16], Side::Node),
            keys,
        )
    }

    /// A standalone authority for the adapter-level checks.
    fn test_core() -> Arc<SubmissionCore> {
        use wsnet_crypto::{Direction, EnvelopeContext};
        let sample = std::mem::size_of::<wsnet_session::RecoveryBudgetSnapshot>();
        let bytes = (sample * 64 + (1 << 16)) as u64;
        Arc::new(SubmissionCore::with_limits(
            EnvelopeContext::new("hub-a", [1u8; 16], [2u8; 16]),
            SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok"),
            Direction::ClientToServer,
            SubmissionLimits {
                session_bytes: bytes as usize,
                queue_bytes: bytes as usize,
                control_reserve: 0,
                business_enabled: true,
                batch_capacity: 64,
            },
        ))
    }

    fn prepare(core: &SubmissionCore, payload: &[u8]) -> wsnet_session::PreparedInstance {
        let record = core.new_business_record(payload.len() as u64);
        core.prepare(&record, BusinessLane::Data, payload)
            .expect("a business instance")
    }

    fn target(sink: &mut FakeSink) -> AccountedWsTarget<'_, FakeSink> {
        AccountedWsTarget {
            socket: sink,
            waker: futures_util::task::noop_waker(),
            pending_transport: false,
            flush_owed: false,
        }
    }

    /// A transport that is not writable is a DEFINITE non-acceptance: the
    /// instance stays free and retryable and no byte is handed over.
    #[test]
    fn an_unwritable_transport_refuses_without_writing_or_charging() {
        let core = test_core();
        let instance = prepare(&core, b"payload");
        let packet_no = instance.packet_no();
        let mut sink = FakeSink::new(FakeReady::Pending, FakeFlush::Ready);
        let mut target = target(&mut sink);
        let receipt = core.start(instance, &mut target);
        assert!(target.saw_pending_transport());
        assert!(!target.owes_flush());
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(lock(&sink.written).is_empty());
        assert_eq!(core.attempts(), 0);
        assert_eq!(core.snapshot().original_payload, 0);
        let retryable = receipt.retryable.expect("a refusal keeps the identity");
        assert_eq!(retryable.packet_no(), packet_no);
    }

    /// An accepted frame is written exactly once, with exactly the bytes the
    /// engine sealed, and is charged once.
    #[test]
    fn an_accepted_frame_is_written_once_with_its_exact_bytes() {
        let core = test_core();
        let payload = b"payload";
        let instance = prepare(&core, payload);
        let expected = instance.bytes().clone();
        let mut sink = FakeSink::new(FakeReady::Ready, FakeFlush::Ready);
        let mut target = target(&mut sink);
        let receipt = core.start(instance, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert!(!target.owes_flush());
        assert_eq!(lock(&sink.written).len(), 1, "one start is one frame");
        match &lock(&sink.written)[0] {
            // TRAFFIC.md section 6 item 6: the frame is a JSON text frame carrying
            // exactly the engine's envelope, base64-encoded.
            Message::Text(text) => {
                let (kind, bytes) = wsnet_transport::ws::decode_text(text)
                    .expect("an accounted frame is a legal text frame");
                assert_eq!(kind, wsnet_transport::ws::TEXT_KIND_MESSAGE);
                assert_eq!(&bytes[..], &expected[..]);
            }
            other => panic!("expected a text frame, got {other:?}"),
        }
        assert_eq!(core.attempts(), 1);
        assert_eq!(
            core.snapshot().original_payload,
            payload.len() as u64,
            "the original is declared once, at its plaintext length"
        );
    }

    /// `start_send` leaves the frame inside the transport buffer, so a `Pending`
    /// flush is an ACCEPTED, CHARGED frame whose flush this task owes. It must
    /// never be reported as a refusal, because a retry would write a second copy.
    #[test]
    fn a_pending_flush_leaves_the_frame_charged_and_owed() {
        let core = test_core();
        let instance = prepare(&core, b"payload");
        let mut sink = FakeSink::new(FakeReady::Ready, FakeFlush::PendingAfter(0));
        let mut target = target(&mut sink);
        let receipt = core.start(instance, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert!(target.owes_flush());
        assert_eq!(lock(&sink.written).len(), 1);
        assert_eq!(core.attempts(), 1);
    }

    /// A flush error AFTER the handoff may have delivered the frame, so it is
    /// `Uncertain`: charged, never refunded and never retried.
    #[test]
    fn a_flush_error_after_the_handoff_is_uncertain_and_never_retried() {
        let core = test_core();
        let instance = prepare(&core, b"payload");
        let mut sink = FakeSink::new(FakeReady::Ready, FakeFlush::Failed);
        let mut target = target(&mut sink);
        let receipt = core.start(instance, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Uncertain);
        assert!(
            receipt.retryable.is_none(),
            "a charged attempt is not retryable"
        );
        assert_eq!(lock(&sink.written).len(), 1);
        assert_eq!(core.attempts(), 1);
    }

    /// A definite transport failure BEFORE any handoff is a refusal, not a
    /// charge.
    #[test]
    fn a_failed_readiness_is_a_free_refusal() {
        let core = test_core();
        let instance = prepare(&core, b"payload");
        let mut sink = FakeSink::new(FakeReady::Failed, FakeFlush::Ready);
        let mut target = target(&mut sink);
        let receipt = core.start(instance, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(lock(&sink.written).is_empty());
        assert_eq!(core.attempts(), 0);
        assert!(receipt.retryable.is_some());
    }

    /// A cancelled generation cannot be revived by starting the held instance.
    #[test]
    fn a_cancelled_generation_writes_nothing() {
        let core = test_core();
        let instance = prepare(&core, b"payload");
        let generation = instance.generation();
        assert!(core.cancel_generation(generation));
        let mut sink = FakeSink::new(FakeReady::Ready, FakeFlush::Ready);
        let mut target = target(&mut sink);
        let receipt = core.start(instance, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(matches!(receipt.error, Some(SubmissionError::Revoked)));
        assert!(lock(&sink.written).is_empty());
        assert_eq!(core.attempts(), 0);
    }

    /// A closed sender gate refuses the start with zero charge and zero write.
    #[test]
    fn a_closed_gate_writes_nothing() {
        let session = node_session();
        let handle = session.handle.clone();
        let instance = prepare(handle.submission(), b"payload");
        handle.set_state(SessionState::Closed);
        let mut sink = FakeSink::new(FakeReady::Ready, FakeFlush::Ready);
        let mut target = target(&mut sink);
        let receipt = handle.submission().start(instance, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(matches!(receipt.error, Some(SubmissionError::Closed)));
        assert!(lock(&sink.written).is_empty());
        assert_eq!(handle.submission().attempts(), 0);
    }

    /// A refused accounted start is NEVER dropped: the cached identity goes back
    /// to the front of the write queue unchanged, and the wait is chosen by the
    /// refusal kind rather than by the sink's willingness.
    #[test]
    fn a_refused_start_keeps_its_cached_identity_and_picks_the_genuine_wait() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Case {
            Transport,
            Budget,
            Revoked,
            Closed,
        }
        for case in [Case::Transport, Case::Budget, Case::Revoked, Case::Closed] {
            let core = test_core();
            let instance = prepare(&core, b"payload");
            let packet_no = instance.packet_no();
            let (error, blocked, expected) = match case {
                Case::Transport => (None, true, Refusal::TransportBlocked),
                Case::Budget => (
                    Some(SubmissionError::Budget(
                        BudgetAdmissionError::AllowanceExhausted { recheck_at: None },
                    )),
                    false,
                    Refusal::Budget,
                ),
                Case::Revoked => (Some(SubmissionError::Revoked), false, Refusal::Definite),
                Case::Closed => (Some(SubmissionError::Closed), false, Refusal::Definite),
            };
            let receipt = wsnet_session::StartReceipt {
                outcome: StartOutcome::NotStarted,
                charge: Default::default(),
                attempt: None,
                retryable: Some(instance),
                error,
            };
            let mut writable: VecDeque<Writable> = VecDeque::new();
            let refused = retain_refused_start(&mut writable, receipt, blocked);
            assert_eq!(
                refused.wait, expected,
                "{case:?} must wait for its own change"
            );
            assert_eq!(
                refused.terminal,
                case == Case::Closed,
                "{case:?} terminal classification"
            );
            assert_eq!(
                writable.len(),
                1,
                "{case:?} must keep exactly one cached identity"
            );
            match writable.pop_front().expect("a retained frame") {
                Writable::Accounted(retained) => assert_eq!(
                    retained.packet_no(),
                    packet_no,
                    "{case:?} must keep the SAME identity, so a retry never re-seals"
                ),
                Writable::Legacy(_)
                | Writable::LegacyPayload(_)
                | Writable::Ping(_)
                | Writable::Pong(_) => {
                    panic!("{case:?} retained something other than the accounted instance")
                }
            }
            // A refused start wrote nothing and charged nothing.
            assert_eq!(core.attempts(), 0, "{case:?} must be a free refusal");
            assert_eq!(
                core.snapshot().original_payload,
                0,
                "{case:?} must charge nothing"
            );
        }
    }

    // --- the pump over one unsplit socket ------------------------------------
    /// The socket side of the pump: a real `Sink`/`Stream` pair over channels.
    struct FakeSocket {
        sink: FakeSink,
        inbound: mpsc::UnboundedReceiver<Result<Message, WsError>>,
    }

    impl Sink<Message> for FakeSocket {
        type Error = WsError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Result<(), WsError>> {
            std::pin::Pin::new(&mut self.get_mut().sink).poll_ready(cx)
        }

        fn start_send(self: std::pin::Pin<&mut Self>, item: Message) -> Result<(), WsError> {
            std::pin::Pin::new(&mut self.get_mut().sink).start_send(item)
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Result<(), WsError>> {
            std::pin::Pin::new(&mut self.get_mut().sink).poll_flush(cx)
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Result<(), WsError>> {
            std::pin::Pin::new(&mut self.get_mut().sink).poll_close(cx)
        }
    }

    impl Stream for FakeSocket {
        type Item = Result<Message, WsError>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> TaskPoll<Option<Self::Item>> {
            self.get_mut().inbound.poll_recv(cx)
        }
    }

    /// The kinds of the frames a fake socket was handed, decrypted with the
    /// session's own keys and decoded through the record layer.
    ///
    /// Nothing is inspected in the clear: an accounted frame is exactly the
    /// engine's sealed envelope, so the test opens it the way the peer would.
    fn written_kinds(written: &Arc<Mutex<Vec<Message>>>) -> Vec<wsnet_protocol::MessageKind> {
        use wsnet_crypto::{Direction, EnvelopeContext};
        let keys = SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok");
        let ctx = EnvelopeContext::new("hub-a", [1u8; 16], [2u8; 16]);
        let key = keys.message_key(Direction::ClientToServer);
        lock(written)
            .iter()
            .map(|message| match message {
                Message::Text(text) => {
                    let (_kind, envelope) = wsnet_transport::ws::decode_text(text)
                        .expect("an accounted frame is a legal carrier record");
                    let opened =
                        wsnet_crypto::open(key, &ctx, Direction::ClientToServer, &envelope)
                            .expect("the frame is sealed under this session's key");
                    wsnet_protocol::Record::decode(&opened.plaintext)
                        .expect("a legal record")
                        .kind
                }
                other => panic!("expected a text frame, got {other:?}"),
            })
            .collect()
    }

    /// Waits until the fake socket has been handed `count` frames.
    async fn wait_for_frames(written: &Arc<Mutex<Vec<Message>>>, count: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if lock(written).len() >= count {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the pump did not write {count} frames in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// One pump run over a fake transport: a REAL session, its REAL physical-start
    /// authority, and the node's own pump task.
    struct PumpRun {
        written: Arc<Mutex<Vec<Message>>>,
        flush_gate: Arc<AtomicBool>,
        flush_waker: Arc<Mutex<Option<Waker>>>,
        handle: SessionHandle,
        socket_inbound: mpsc::UnboundedSender<Result<Message, WsError>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl PumpRun {
        fn new(flush: FakeFlush) -> Self {
            let session = node_session();
            let handle = session.handle.clone();
            let sink = FakeSink::new(FakeReady::Ready, flush);
            let written = Arc::clone(&sink.written);
            let flush_gate = Arc::clone(&sink.flush_gate);
            let flush_waker = Arc::clone(&sink.waker);
            let (socket_in, socket_out) = mpsc::unbounded_channel();
            let (probe_tx, probe_rx) = mpsc::unbounded_channel();
            drop(probe_tx);
            let accounting = CarrierAccounting::new(handle.clone());
            let (session_in, _session_in_rx) = mpsc::unbounded_channel();
            let ingress = IngressSender::new(session_in, accounting.ingress().clone());
            let task = tokio::spawn(pump_socket(
                FakeSocket {
                    sink,
                    inbound: socket_out,
                },
                ingress,
                session.outbound,
                probe_rx,
                accounting,
            ));
            PumpRun {
                written,
                flush_gate,
                flush_waker,
                handle,
                socket_inbound: socket_in,
                task,
            }
        }

        /// Opens one stream and queues `payload` then `Fin` as typed business.
        fn queue_data_then_fin(&self, payload: &[u8]) -> u64 {
            let (stream_id, _) = self
                .handle
                .open(
                    wsnet_routing::Destination::Address {
                        host: "127.0.0.1".to_string(),
                        port: 9,
                    },
                    Vec::new(),
                    wsnet_routing::Proto::Tcp,
                    [0x11; 16],
                )
                .expect("a stream");
            // `Open` is true control: it is queued on the control lane and is not
            // part of the accounted business sequence under test.
            self.handle
                .send_data_business(stream_id, payload)
                .expect("typed data");
            self.handle.send_fin_business(stream_id).expect("typed fin");
            stream_id
        }

        /// Waits for the transport to register that it owes a flush.
        async fn wait_for_owed_flush(&self) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while lock(&self.flush_waker).is_none() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the pump never parked on its owed flush"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// Lets the fake transport drain, as real write readiness would.
        fn drain_transport(&self) {
            self.flush_gate.store(true, Ordering::SeqCst);
            if let Some(waker) = lock(&self.flush_waker).take() {
                waker.wake();
            }
        }

        /// Ends the socket side and waits for the pump to exit.
        async fn finish(self) {
            drop(self.socket_inbound);
            tokio::time::timeout(Duration::from_secs(5), self.task)
                .await
                .expect("the pump must end with its socket")
                .expect("the pump task must not panic");
        }
    }

    /// The decisive longitudinal check for the WS half: a real session's typed
    /// business records reach the transport as their exact cached bytes, in
    /// business FIFO order (Data before Fin), each started exactly once.
    #[tokio::test]
    async fn the_pump_starts_each_business_record_once_in_fifo_order() {
        let run = PumpRun::new(FakeFlush::Ready);
        let payload = b"native ws outlet";
        run.queue_data_then_fin(payload);
        // Open + Data + Fin.
        wait_for_frames(&run.written, 3).await;
        // Give the pump a moment to prove it does not write a fourth frame.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            written_kinds(&run.written),
            vec![
                wsnet_protocol::MessageKind::Open,
                wsnet_protocol::MessageKind::Data,
                wsnet_protocol::MessageKind::Fin,
            ],
            "business FIFO: the Data must precede the Fin it closes"
        );
        // Exactly the two business records were started and charged.
        assert_eq!(run.handle.submission().attempts(), 2);
        // The engine declared the record-encoded plaintext size of the one data
        // record; nothing is double-charged and the Fin carries no payload.
        assert!(run.handle.submission().snapshot().original_payload >= payload.len() as u64);
        run.finish().await;
    }

    /// A charged frame whose flush is still owed is finished for real write
    /// readiness BEFORE the next business record is started, and it is never
    /// re-started or re-charged.
    #[tokio::test]
    async fn a_charged_frame_is_flushed_before_the_next_business_start() {
        let run = PumpRun::new(FakeFlush::PendingAfter(1));
        let payload = b"owes a flush";
        run.queue_data_then_fin(payload);
        // Open plus the first accepted business frame.
        wait_for_frames(&run.written, 2).await;
        // The first accepted business frame's flush is `Pending`, so the pump
        // owes it. No further business may be started until it is finished.
        run.wait_for_owed_flush().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            lock(&run.written).len(),
            2,
            "Open plus the first accepted business frame only"
        );
        assert_eq!(
            run.handle.submission().attempts(),
            1,
            "a charged-but-unflushed frame must not be followed by another start"
        );
        run.drain_transport();
        wait_for_frames(&run.written, 3).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            run.handle.submission().attempts(),
            2,
            "each accepted frame is charged exactly once"
        );
        assert_eq!(lock(&run.written).len(), 3, "no frame is written twice");
        run.finish().await;
    }

    /// R10 E2-d: a carrier binding's producer task ends when its binding is
    /// released, even though its socket stays open and silent and both the probe
    /// and outbound channels are still connected. That is the end a socket cannot
    /// provide, and without it the cut middle hop's detached WS pump was the last
    /// real owner of its session's `Inner`, its bounded event FIFO and the sealed
    /// records parked on its outbound lane.
    #[tokio::test]
    async fn the_pump_ends_when_its_carrier_binding_is_released() {
        let session = node_session();
        let handle = session.handle.clone();
        let sink = FakeSink::new(FakeReady::Ready, FakeFlush::Ready);
        // The socket's inbound side is HELD OPEN below, so this pump can only end
        // by the binding's release and never by its socket reporting an end.
        let (socket_in, socket_out) = mpsc::unbounded_channel();
        let (probe_tx, probe_rx) = mpsc::unbounded_channel();
        let accounting = CarrierAccounting::new(handle);
        let binding = accounting.cancel_guard();
        let (session_in, _session_in_rx) = mpsc::unbounded_channel();
        let ingress = IngressSender::new(session_in, accounting.ingress().clone());
        let mut task = tokio::spawn(pump_socket(
            FakeSocket {
                sink,
                inbound: socket_out,
            },
            ingress,
            session.outbound,
            probe_rx,
            accounting,
        ));
        // NEGATIVE CONTROL: while the binding is installed the pump is really
        // parked on its live socket rather than exiting on its own.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut task)
                .await
                .is_err(),
            "the pump must stay parked while its carrier binding is installed"
        );
        // The session's own terminal close releases the binding.
        drop(binding);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the pump must end when its carrier binding is released")
            .expect("the pump task must not panic");
        drop(socket_in);
        drop(probe_tx);
    }

    /// Releasing one carrier binding must not end another: a replacement carrier
    /// of the same session keeps its own binding while an older binding is
    /// released, which is what keeps a rebind from killing the new generation.
    #[tokio::test]
    async fn releasing_one_carrier_binding_does_not_end_another() {
        let first = node_session();
        let first_handle = first.handle.clone();
        let second = node_session();
        let second_handle = second.handle.clone();
        let (first_in, first_out) = mpsc::unbounded_channel();
        let (second_in, second_out) = mpsc::unbounded_channel();
        let (_first_probe_tx, first_probe_rx) = mpsc::unbounded_channel();
        let (_second_probe_tx, second_probe_rx) = mpsc::unbounded_channel();
        let first_accounting = CarrierAccounting::new(first_handle);
        let first_binding = first_accounting.cancel_guard();
        let second_accounting = CarrierAccounting::new(second_handle);
        let second_binding = second_accounting.cancel_guard();
        let (first_session_in, _first_session_rx) = mpsc::unbounded_channel();
        let (second_session_in, _second_session_rx) = mpsc::unbounded_channel();
        let mut first_task = tokio::spawn(pump_socket(
            FakeSocket {
                sink: FakeSink::new(FakeReady::Ready, FakeFlush::Ready),
                inbound: first_out,
            },
            IngressSender::new(first_session_in, first_accounting.ingress().clone()),
            first.outbound,
            first_probe_rx,
            first_accounting,
        ));
        let mut second_task = tokio::spawn(pump_socket(
            FakeSocket {
                sink: FakeSink::new(FakeReady::Ready, FakeFlush::Ready),
                inbound: second_out,
            },
            IngressSender::new(second_session_in, second_accounting.ingress().clone()),
            second.outbound,
            second_probe_rx,
            second_accounting,
        ));
        drop(first_binding);
        tokio::time::timeout(Duration::from_secs(5), &mut first_task)
            .await
            .expect("the released binding's pump must end")
            .expect("the released binding's pump must not panic");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut second_task)
                .await
                .is_err(),
            "releasing one carrier binding must not end another"
        );
        drop(second_binding);
        tokio::time::timeout(Duration::from_secs(5), second_task)
            .await
            .expect("the second binding's pump must end once it is released")
            .expect("the second binding's pump must not panic");
        drop(first_in);
        drop(second_in);
    }
}
