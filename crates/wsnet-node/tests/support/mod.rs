//! A stub Hub that speaks the real wsnet protocol over a loopback TCP listener.
//!
//! The stub exists so the node can be tested end to end in one process without a
//! live Hub deployment. It is deliberately built from the same crates the real
//! Hub would use  `verify_auth`, `authok_mac`, `session_keys`, and a real
//! `SessionHandle` on `Side::Hub`  so a test that passes proves agreement on the
//! wire format, not agreement with a mock.
//!
//! Framing on the loopback link is `length:u32be | body`, where the body is the
//! canonical metadata of `Auth`/`AuthOk` during the bootstrap and a sealed
//! envelope afterwards. That framing is a property of this test transport only;
//! the records inside it are the production ones.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use wsnet_crypto::Psk;
use wsnet_limits::MAX_CARRIER_RECORD;
use wsnet_node::{
    BoundSession, BoxFuture, CarrierIo, CarrierKind, HubEndpoint, HubTransport, IngressSender,
    NodeError, TransportFactory,
};
use wsnet_protocol::{Canonical, MessageKind, Record};
use wsnet_session::{
    auth_mac, authok_mac, fresh_epoch, fresh_nonce, fresh_session_id, session_keys, verify_auth,
    AuthOkFields, HelloFields, HelloOkFields, OpenFields, OpenResultFields, OpenStatus,
    OutboundPayload, Session, SessionConfig, SessionEvent, Side,
};

/// Everything about the stub Hub's behaviour that a test may want to vary.
#[derive(Clone)]
pub struct StubConfig {
    /// Hub identity the stub authenticates as.
    pub hub_id: String,
    /// Node identity the stub expects.
    pub node_id: String,
    /// Pre-shared key the stub verifies against.
    pub psk: Psk,
    /// Whether the stub answers `Hello` with `HelloOk`.
    pub hello_ok: bool,
    /// Whether the `AuthOk` MAC is computed correctly.
    pub authok_ok: bool,
    /// Authenticated lifetime offered to the Node, independently of carrier EOF.
    pub auth_ttl_secs: i64,
    /// Whether the stub sends a `PeerList` at all.
    pub peer_list: bool,
    /// The `(node, service)` pairs the stub advertises in its `PeerList`.
    pub services: Vec<(String, String)>,
    /// Whether the stub echoes every `Data` record back.
    pub echo: bool,
    /// Whether the stub withholds `OpenResult` until the node asks for it.
    ///
    /// DESIGN.md §5.2's recovery path starts with a lost `OpenResult`, so the
    /// stub has to be able to lose one on purpose: it records the `Open`, says
    /// nothing, and answers only when the node's `QueryResult` arrives.
    pub hold_open: bool,
    /// Whether the stub answers a `QueryResult` at all.
    ///
    /// `hold_open` alone models a *lost* answer, which is recoverable. Setting this to
    /// false as well models an answer that never comes, which is what makes the node
    /// reach the end of §5.2's sequence and report an unknown outcome. The two are
    /// separate because they are different failures: "the record was dropped" must
    /// recover, "the peer is gone" must fail closed.
    pub answer_queries: bool,
    /// Optional live TCP target to connect when an `Open` arrives. This lets an
    /// unknown-outcome test prove the Hub-side open could have reached a real target.
    pub open_tcp_target: Option<SocketAddr>,
    /// How many `QueryResult` records the stub received.
    pub queries: Arc<AtomicUsize>,
    /// Per-arrival Auth response delays, used to make candidate arbitration deterministic.
    pub candidate_auth_delays_ms: Vec<u64>,
}

impl Default for StubConfig {
    fn default() -> Self {
        StubConfig {
            hub_id: "hub-a".to_string(),
            node_id: "client-a".to_string(),
            psk: Psk::from_bytes([0x42; 32]),
            hello_ok: true,
            authok_ok: true,
            auth_ttl_secs: 600,
            peer_list: false,
            services: Vec::new(),
            echo: true,
            hold_open: false,
            answer_queries: true,
            open_tcp_target: None,
            queries: Arc::new(AtomicUsize::new(0)),
            candidate_auth_delays_ms: Vec::new(),
        }
    }
}

impl StubConfig {
    /// A stub that loses every `OpenResult` until the node queries it.
    pub fn losing_open_results() -> Self {
        StubConfig {
            hold_open: true,
            ..StubConfig::default()
        }
    }

    /// A stub that never answers an `Open` at all, not even when asked.
    ///
    /// This is the black-holed peer of §5.2: the node's `Open` is registered, the answer
    /// never arrives, and the follow-up `QueryResult` is ignored. The node must end up
    /// reporting an unknown outcome rather than a success it cannot back.
    pub fn never_answers_an_open() -> Self {
        StubConfig {
            hold_open: true,
            answer_queries: false,
            ..StubConfig::default()
        }
    }
    /// A stub that advertises exactly the named services.
    pub fn advertising(services: &[(&str, &str)]) -> Self {
        StubConfig {
            peer_list: true,
            services: services
                .iter()
                .map(|(node, name)| ((*node).to_string(), (*name).to_string()))
                .collect(),
            ..StubConfig::default()
        }
    }

    /// A stub that withholds `HelloOk`, so the business barrier never lifts.
    pub fn silent_after_auth() -> Self {
        StubConfig {
            hello_ok: false,
            ..StubConfig::default()
        }
    }

    /// A stub that answers with a valid but wrongly signed `AuthOk`.
    pub fn bad_authok() -> Self {
        StubConfig {
            authok_ok: false,
            ..StubConfig::default()
        }
    }
}

/// One authenticated candidate as the stub observed it: group id, attempt id
/// and nonce.
pub type CandidateAuth = ([u8; 16], [u8; 16], [u8; 32]);

/// What the stub Hub observed, for assertions.
#[derive(Default)]
pub struct Observed {
    /// Every `Open` the stub authenticated, in arrival order.
    pub opens: Mutex<Vec<OpenFields>>,
    /// `(candidate_group_id, attempt_id, nonce)` for every authenticated candidate.
    pub candidate_auths: Mutex<Vec<CandidateAuth>>,
    /// Candidate attempts that authenticated `Hello` and won arbitration.
    pub hello_attempts: Mutex<Vec<[u8; 16]>>,
    /// Wire-level sibling cancellation records observed by the Hub.
    pub candidate_cancellations: Mutex<Vec<wsnet_session::CancelCandidateFields>>,
    /// Delayed AuthOk responses that fail because the candidate transport was dropped.
    pub candidate_reply_write_failures: Mutex<Vec<[u8; 16]>>,
    /// Every `Hello` the stub authenticated.
    pub hellos: Mutex<Vec<HelloFields>>,
    /// How many `AuthOk` bootstraps were answered.
    pub auth_ok_sent: AtomicUsize,
    /// How many `Fin` records arrived.
    pub fins: AtomicUsize,
}

impl Observed {
    /// The destinations the stub was asked to open.
    pub fn destinations(&self) -> Vec<wsnet_routing::Destination> {
        self.opens
            .lock()
            .unwrap()
            .iter()
            .map(|fields| fields.destination.clone())
            .collect()
    }
}

/// A running stub Hub.
pub struct StubHub {
    /// The loopback address the stub listens on.
    pub addr: SocketAddr,
    /// What the stub saw.
    pub observed: Arc<Observed>,
}

impl StubHub {
    /// Binds a stub Hub and starts accepting connections.
    pub async fn start(config: StubConfig) -> StubHub {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub hub");
        let addr = listener.local_addr().expect("stub hub address");
        let observed = Arc::new(Observed::default());
        let observed_for_task = Arc::clone(&observed);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let config = config.clone();
                let observed = Arc::clone(&observed_for_task);
                tokio::spawn(async move {
                    // One connection is one carrier; a failure ends that carrier
                    // only, exactly as a real Hub would treat it.
                    let _ = serve_connection(stream, config, observed).await;
                });
            }
        });
        StubHub { addr, observed }
    }

    /// A transport for this stub, built the way the node builds it.
    pub async fn transport(&self) -> Arc<dyn HubTransport> {
        let transport: Arc<dyn HubTransport> = Arc::new(StubCarrier {
            connection: Arc::new(StubConnection {
                addr: self.addr,
                stream: Mutex::new(None),
            }),
        });
        transport
    }

    /// The `[[servers]]` entry that would reach this stub.
    pub fn endpoint(&self, hub_id: &str) -> HubEndpoint {
        HubEndpoint {
            hub_id: hub_id.to_string(),
            url: self.url(),
            key_id: "key-1".to_string(),
            priority: 1,
        }
    }

    /// The `[[servers]]` URL for this stub.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// A transport factory that routes each Hub id to its own stub.
pub struct StubNetwork {
    routes: std::collections::HashMap<String, SocketAddr>,
}

impl StubNetwork {
    /// Routes `(hub_id, stub)` pairs.
    pub fn new(routes: &[(&str, &StubHub)]) -> Self {
        StubNetwork {
            routes: routes
                .iter()
                .map(|(hub_id, hub)| ((*hub_id).to_string(), hub.addr))
                .collect(),
        }
    }
}

impl TransportFactory for StubNetwork {
    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>> {
        let hub_id = endpoint.hub_id.clone();
        let addr = self.routes.get(&endpoint.hub_id).copied();
        Box::pin(async move {
            let addr = addr.ok_or(NodeError::UnknownHub { hub_id })?;
            let transport: Arc<dyn HubTransport> = Arc::new(StubCarrier {
                connection: Arc::new(StubConnection {
                    addr,
                    stream: Mutex::new(None),
                }),
            });
            Ok(transport)
        })
    }
}

async fn serve_connection(
    stream: TcpStream,
    config: StubConfig,
    observed: Arc<Observed>,
) -> std::io::Result<()> {
    let (mut reader, mut writer) = stream.into_split();

    // --- bootstrap ---------------------------------------------------------
    let auth_bytes = read_frame(&mut reader).await?;
    // The node sends the bootstrap as an `Auth` record, which is the same shape
    // the real Hub decodes. The stub mirrors that exactly so the two framings
    // cannot drift apart unnoticed.
    let auth_record = Record::decode(&auth_bytes).map_err(|error| invalid(error.to_string()))?;
    if auth_record.kind != MessageKind::Auth {
        return Err(invalid(format!(
            "stub hub expected Auth, got {}",
            auth_record.kind
        )));
    }
    let auth = verify_auth(&config.psk, &auth_record.metadata)
        .map_err(|error| invalid(format!("stub hub refused Auth: {error}")))?;
    // The Hub is configured per node identity, so an unexpected one is refused
    // before any session key is derived.
    if auth.node_id != config.node_id {
        return Err(invalid(format!(
            "stub hub expected node `{}`, got `{}`",
            config.node_id, auth.node_id
        )));
    }
    if auth.hub_id != config.hub_id {
        return Err(invalid(format!(
            "stub hub `{}` was addressed as `{}`",
            config.hub_id, auth.hub_id
        )));
    }
    let arrival = {
        let mut candidates = observed.candidate_auths.lock().unwrap();
        let arrival = candidates.len();
        candidates.push((auth.candidate_group_id, auth.attempt_id, auth.nonce));
        arrival
    };
    if let Some(delay_ms) = config.candidate_auth_delays_ms.get(arrival) {
        tokio::time::sleep(Duration::from_millis(*delay_ms)).await;
    }
    let auth_mac = auth_mac(&config.psk, &auth);
    let authok = AuthOkFields {
        session_id: fresh_session_id(),
        session_epoch: fresh_epoch(),
        attempt_id: auth.attempt_id,
        server_nonce: fresh_nonce(),
        expires_at: auth.ts + config.auth_ttl_secs,
        capabilities: auth.capabilities.clone(),
    };
    let mut ok_mac = authok_mac(&config.psk, &auth_mac, &authok);
    if !config.authok_ok {
        ok_mac[0] ^= 0xff;
    }
    let authok_record = Record::new(MessageKind::AuthOk, authok.to_canonical(&ok_mac))
        .encode()
        .map_err(|error| invalid(error.to_string()))?;
    if let Err(error) = write_frame(&mut writer, &authok_record).await {
        observed
            .candidate_reply_write_failures
            .lock()
            .unwrap()
            .push(auth.attempt_id);
        return Err(error);
    }
    observed.auth_ok_sent.fetch_add(1, Ordering::SeqCst);

    let keys = session_keys(&config.psk, &auth, &authok);
    // The Hub id is bound into the envelope's associated data, so the stub must
    // answer as the identity the node addressed it by.
    let session = Session::new(
        SessionConfig::new(
            auth.hub_id.clone(),
            auth.node_id.clone(),
            authok.session_id,
            authok.session_epoch,
            Side::Hub,
        ),
        keys,
    );
    let handle = session.handle.clone();
    // Same strict liability gate the shipped node installs: the accepted Auth list
    // first, completed by the accepted HelloOk list below. The stub is a Hub, so
    // it is also the attestor of its own responsibility pool.
    handle.liability_activate(auth.capabilities.clone(), Vec::new());
    let mut events = session.events;
    let mut outbound = session.outbound;

    // --- carriers ----------------------------------------------------------
    // The frozen session API refuses `into_vec()` for a liability-bearing record:
    // a naked `Vec` would sever the staged-slot lease from its physical owner.
    // The production carriers take `into_payload()` and keep it alive until the
    // bytes have actually been written, so this stub does the same: the payload
    // rides with its copied body, and the writer task drops it only after the
    // `write_frame` that put those bytes on the socket returned.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(OutboundPayload, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((payload, body)) = out_rx.recv().await {
            if write_frame(&mut writer, &body).await.is_err() {
                return;
            }
            // The physical write completed, so this stub's last reference to the
            // record is gone and any staged-liability release may run.
            drop(payload);
        }
    });

    let feed_handle = handle.clone();
    tokio::spawn(async move {
        loop {
            match read_frame(&mut reader).await {
                Ok(body) => {
                    if !feed_handle.feed_lossy(&body) {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });

    let pump = out_tx.clone();
    tokio::spawn(async move {
        while let Some(envelope) = outbound.recv().await {
            // Production parity: the delivered record is taken as a payload so
            // its staged-liability release stays attached to the bytes until the
            // writer above has written them.
            let payload = envelope.into_payload();
            let body = payload.as_bytes().to_vec();
            if pump.send((payload, body)).is_err() {
                return;
            }
        }
    });

    // --- hub-side business logic -------------------------------------------
    let echo_handle = handle.clone();
    let mut open_target_sockets = Vec::new();
    while let Some(event) = events.recv().await {
        match event {
            SessionEvent::Hello(fields) => {
                observed
                    .hello_attempts
                    .lock()
                    .unwrap()
                    .push(auth.attempt_id);
                observed.hellos.lock().unwrap().push(fields);
                if !config.hello_ok {
                    continue;
                }
                let capabilities: Vec<String> = wsnet_session::SUPPORTED_CAPABILITIES
                    .iter()
                    .map(|capability| (*capability).to_string())
                    .collect();
                let _ = handle.send_hello_ok(&HelloOkFields {
                    request_id: [0u8; 16],
                    capabilities: capabilities.clone(),
                });
                let _ = handle.liability_confirm_hello(capabilities);
                if config.peer_list {
                    let _ = handle.send_peer_list(peer_list(&config.services));
                }
            }
            SessionEvent::CancelCandidate(fields) => {
                observed
                    .candidate_cancellations
                    .lock()
                    .unwrap()
                    .push(fields);
            }
            SessionEvent::Open(fields) => {
                observed.opens.lock().unwrap().push(fields.clone());
                if let Some(target) = config.open_tcp_target {
                    if let Ok(socket) = TcpStream::connect(target).await {
                        // Keep the accepted target connection alive while the caller's
                        // OpenResult is deliberately black-holed below. The session task
                        // owns it, so Bye/shutdown releases it deterministically.
                        open_target_sockets.push(socket);
                    }
                }
                if config.hold_open {
                    // The answer is "lost": the stub stays silent until the node
                    // asks what happened, which is §5.2's recovery sequence.
                    continue;
                }
                let _ = handle.send_open_result(&OpenResultFields {
                    request_id: fields.request_id,
                    stream_id: fields.stream_id,
                    status: OpenStatus::Ok,
                    detail: "stub hub accepted the open".to_string(),
                });
            }
            SessionEvent::QueryResult(fields) => {
                config.queries.fetch_add(1, Ordering::SeqCst);
                if !config.answer_queries {
                    // The peer is gone: the query is recorded and deliberately unanswered,
                    // which is what makes the node's §5.2 sequence run out of patience.
                    continue;
                }
                // The answer to a query is an ordinary `OpenResult` for the
                // stream the query named.
                let _ = handle.send_open_result(&OpenResultFields {
                    request_id: fields.request_id,
                    stream_id: fields.stream_id,
                    status: OpenStatus::Ok,
                    detail: "stub hub answered the query".to_string(),
                });
            }
            SessionEvent::Data {
                stream_id, payload, ..
            } => {
                if config.echo {
                    let _ = echo_handle.send_data(stream_id, &payload);
                }
            }
            SessionEvent::Fin(fields) => {
                observed.fins.fetch_add(1, Ordering::SeqCst);
                if config.echo {
                    let _ = echo_handle.send_fin(fields.stream_id);
                }
            }
            SessionEvent::Ping => {
                let _ = handle.send_pong();
            }
            SessionEvent::LiabilityPing(fields) => {
                // The shipped node challenges its peer; a stub that ignored the
                // typed proof request would make the node degrade and close on the
                // 2 s/12 s bound. Answering with the frozen-cut snapshot of this
                // stub's real responsibility pool is the same attestor code the
                // shipped Hub runs.
                let now = handle.liability_now_ms();
                let _ = handle.liability_service_attestor(now, &fields);
            }
            SessionEvent::Bye(_) => return Ok(()),
            _ => {}
        }
    }
    Ok(())
}

/// The `PeerList` metadata shape this node reads (DESIGN.md section 4.1).
///
/// The revision is a decimal string because section 4.1 carries unsigned integers
/// that way; a JSON number here would be silently unreadable as a version.
fn peer_list(services: &[(String, String)]) -> Canonical {
    Canonical::object([
        (
            "services",
            Canonical::Array(
                services
                    .iter()
                    .map(|(node, name)| {
                        Canonical::object([
                            ("name", Canonical::str(name.clone())),
                            ("node", Canonical::str(node.clone())),
                            ("proto", Canonical::str("tcp")),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("version", Canonical::u64_decimal(1)),
    ])
}

/// The connection an authenticated stub carrier keeps until `bind` takes it.
struct StubConnection {
    addr: SocketAddr,
    stream: Mutex<Option<TcpStream>>,
}

/// The stub carrier: one TCP connection, length-prefixed frames both ways.
struct StubCarrier {
    connection: Arc<StubConnection>,
}

impl HubTransport for StubCarrier {
    fn authenticate(&self, auth: Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, NodeError>> {
        // The connection is moved into the shared slot so that `bind`, which
        // gets only `&self`, can take it over.
        let connection = Arc::clone(&self.connection);
        Box::pin(async move {
            let mut stream = TcpStream::connect(connection.addr)
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            write_frame(&mut stream, &auth)
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let body = read_frame(&mut stream)
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            *connection.stream.lock().unwrap() = Some(stream);
            Ok(body)
        })
    }

    fn bind(
        &self,
        _session: BoundSession,
        accounting: wsnet_node::CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
        let connection = Arc::clone(&self.connection);
        Box::pin(async move {
            let stream = connection.stream.lock().unwrap().take().ok_or_else(|| {
                NodeError::Carrier("the stub transport was not authenticated".into())
            })?;
            let (mut reader, mut writer) = stream.into_split();
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            // The stub is a carrier, so it charges the session's inbound ledger
            // exactly as a shipped producer does (R08 E2); it just writes the
            // bytes to a frame.
            let ingress = IngressSender::new(inbound_tx, accounting.ingress().clone());
            // The stub is a carrier, so it holds the budget value across its write
            // exactly as a real one does; it just writes the bytes to a frame.
            let (outbound_tx, mut outbound_rx) = wsnet_session::outbound_lanes();

            tokio::spawn(async move {
                while let Some(body) = outbound_rx.recv().await {
                    if write_frame(&mut writer, body.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                loop {
                    match read_frame(&mut reader).await {
                        Ok(body) => {
                            if ingress.send(body).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });

            Ok(vec![CarrierIo::new(
                CarrierKind::Post,
                inbound_rx,
                outbound_tx,
            )])
        })
    }

    fn health(
        &self,
        _session: BoundSession,
    ) -> BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
        // The stub's liveness is the connection itself, so a health round trip
        // succeeds until the connection is gone; the node's thresholds are
        // covered by the `HealthTracker` unit tests. Its probe owns no session
        // queue, so it never comes back carrying downlink records.
        Box::pin(async move { Ok(Vec::new()) })
    }
}

/// Writes one length-prefixed frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    body: &[u8],
) -> std::io::Result<()> {
    writer.write_all(&(body.len() as u32).to_be_bytes()).await?;
    writer.write_all(body).await?;
    writer.flush().await
}

/// Reads one length-prefixed frame, bounded by the carrier record limit.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > MAX_CARRIER_RECORD {
        return Err(invalid(format!("frame of {len} bytes exceeds the bound")));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(body)
}

fn invalid(reason: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, reason.into())
}

/// Runs a future under a hard deadline, so a broken path fails instead of hanging.
pub async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(10), future).await {
        Ok(value) => value,
        Err(_) => panic!("the test exceeded its 10 s budget"),
    }
}

/// Polls `condition` until it holds, or fails the test.
pub async fn wait_for(mut condition: impl FnMut() -> bool) {
    for _ in 0..400 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the condition never became true");
}

/// A loopback port nothing is listening on any more.
pub fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    listener.local_addr().expect("probe address").port()
}
