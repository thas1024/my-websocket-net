//! End-to-end Hub tests over a real loopback listener.
//!
//! Everything here goes through the HTTP surface DESIGN.md section 11 fixes, so
//! the tests exercise the same bytes nginx would forward: a POST batch, an SSE
//! subscription, and a WebSocket upgrade. Each test body runs inside a deadline so
//! a bug cannot hang the suite.
//!
//! The client is deliberately small and explicit rather than a general HTTP
//! library, for two reasons: the assertions that matter here are about *bytes*
//! (section 9.1 requires a replayed `Auth`, an unknown node, and a bad MAC to be
//! indistinguishable), and a hand-written client leaves no doubt about what was
//! sent.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wsnet_config::{ServerConfig, ServerSection};
use wsnet_crypto::{open, seal, Direction, EnvelopeContext, PacketNoAllocator, Psk, SessionKeys};
use wsnet_hub::{
    binding_mac, body_hash, BindProof, BindTarget, Hub, NodeSecrets, ProfilePaths,
    BIND_PROOF_HEADER,
};
use wsnet_limits::{
    FAILURE_MAX_BODY, MAX_CARRIER_RECORD, MAX_HTTP_BODY, MAX_POST_BATCH_BYTES, MAX_SITE_RESOURCE,
    MAX_SSE_EVENT,
};
use wsnet_protocol::{Canonical, MessageKind, Record};
use wsnet_routing::{AclAction, AclRule, Destination, Proto};
use wsnet_session::{
    auth_mac, session_keys, verify_authok, AuthFields, AuthOkFields, DataFields, DatagramFields,
    HelloFields,
    HelloOkFields, OpenFields, OpenResultFields, OpenStatus, ResumeFields, ServiceRegistration,
};
use wsnet_transport::{post, profile, sse};

const HUB_ID: &str = "hub-a";
const NODE_ID: &str = "client-a";
const KEY_ID: &str = "a-1";
/// A second identity, used where a test has to tell the two ends of a route apart.
const NODE_B: &str = "client-b";
/// §4.1 capability name for route-bound datagram metadata.
const CAPABILITY: &str = "datagram.route";
const KEY_B: &str = "b-1";
const LISTEN: &str = "127.0.0.1:8443";
const PAGE_PATH: &str = "/transport/page";

fn psk() -> Psk {
    Psk::from_bytes([0x42; 32])
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// Runs a test body under a hard deadline.
async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("the test did not finish inside its deadline")
}

// ---------------------------------------------------------------------------
// Hub under test
// ---------------------------------------------------------------------------

struct TestServer {
    hub: Arc<Hub>,
    addr: SocketAddr,
    /// The serving task, kept so a test can end it.
    ///
    /// The task holds its own `Arc<Hub>`, which for a Hub with a durable nonce store
    /// means it holds the one-replica claim on that store's log. A test that has to
    /// release the claim therefore has to end the task, not merely drop its own
    /// handle — see `a_second_hub_cannot_share_a_nonce_log`.
    serve: Option<tokio::task::JoinHandle<()>>,
}

/// Where the Hub under test keeps its §5.1 nonce records.
///
/// The distinction that matters for the shared-registry cases: a log is a *path*
/// lock (one instance at a time), a shared database is meant to be opened by several
/// instances at once.
#[derive(Clone, Default)]
enum NoncePlacement {
    /// In-memory: a restart reopens the replay window, as the design allows for a
    /// single-process deployment.
    #[default]
    Memory,
    /// The durable log, which takes an exclusive lock on the path.
    Log(PathBuf),
    /// The transactional registry several instances authenticate against.
    SharedDb(PathBuf),
    /// The same, reached over the network so two *hosts* can share it.
    Networked(String),
}

async fn start_with(acl: Vec<AclRule>, relay_allow: Vec<&str>) -> TestServer {
    start_hub(acl, relay_allow, None, None).await
}

/// A directory that no other test shares, for a test that needs real files.
fn scratch_dir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "wsnet-hub-{name}-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("cannot create the scratch directory {}: {error}", dir.display()));
    dir
}

async fn start_hub(
    acl: Vec<AclRule>,
    relay_allow: Vec<&str>,
    profiles: Option<ProfilePaths>,
    nonce_store: Option<PathBuf>,
) -> TestServer {
    let placement = match nonce_store {
        Some(path) => NoncePlacement::Log(path),
        None => NoncePlacement::Memory,
    };
    start_hub_at(acl, relay_allow, profiles, placement).await
}

/// Starts a Hub with an explicit choice of §5.1 authority.
async fn start_hub_at(
    acl: Vec<AclRule>,
    relay_allow: Vec<&str>,
    profiles: Option<ProfilePaths>,
    placement: NoncePlacement,
) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (nonce_store, nonce_db, nonce_dsn) = match placement {
        NoncePlacement::Memory => (None, None, None),
        NoncePlacement::Log(path) => (Some(path), None, None),
        NoncePlacement::SharedDb(path) => (None, Some(path), None),
        NoncePlacement::Networked(dsn) => (None, None, Some(dsn)),
    };
    let config = ServerConfig {
        server: ServerSection {
            hub_id: HUB_ID.to_string(),
            listen: LISTEN.to_string(),
            relay_allow: relay_allow
                .into_iter()
                .map(|node| node.to_string())
                .collect(),
            auth_nonce_store: nonce_store,
            auth_nonce_db: nonce_db,
            // The third authority is a connection string rather than a path; the
            // harness keeps it in the same slot so `start_hub_at` stays one function.
            auth_nonce_dsn: nonce_dsn,
            ..ServerSection::default()
        },
        nodes: Vec::new(),
        acl,
    };
    // Two identities, sharing the one PSK this harness uses. A test that has to tell
    // the two *ends* of a route apart needs a second real node: §7.4's route-bound
    // datagrams are negotiated per peer, and a self-named service would make both
    // halves the same session, leaving the check unobservable.
    let secrets = NodeSecrets::new()
        .with(NODE_ID, KEY_ID, psk())
        .with(NODE_B, KEY_B, psk());
    let hub = Arc::new(match profiles {
        Some(profiles) => Hub::with_profiles(config, secrets, profiles).unwrap(),
        None => Hub::new(config, secrets).unwrap(),
    });
    let serving = Arc::clone(&hub);
    let serve = tokio::spawn(async move {
        let _ = serving.serve(listener).await;
    });
    TestServer {
        hub,
        addr,
        serve: Some(serve),
    }
}

fn rule(caller: &str, action: AclAction, node: Option<&str>, service: Option<&str>) -> AclRule {
    AclRule {
        caller: caller.to_string(),
        action,
        allow: true,
        node: node.map(|value| value.to_string()),
        service: service.map(|value| value.to_string()),
        host_cidr: None,
        ports: None,
        proto: None,
    }
}

// ---------------------------------------------------------------------------
// A minimal HTTP/1.1 client
// ---------------------------------------------------------------------------

struct RawConn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl RawConn {
    async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect to the hub");
        RawConn {
            stream,
            buf: Vec::new(),
        }
    }

    async fn write(&mut self, bytes: &[u8]) {
        self.write_lossy(bytes).await.expect("write request");
    }

    async fn write_lossy(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(bytes).await
    }

    /// Reads once; `false` means the peer closed.
    async fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                true
            }
        }
    }

    fn position(&self, needle: &[u8]) -> Option<usize> {
        find(&self.buf, needle)
    }

    /// Fills until `needle` is present, returning everything up to and including
    /// it and leaving the rest buffered.
    async fn read_until(&mut self, needle: &[u8]) -> Option<Vec<u8>> {
        loop {
            if let Some(at) = self.position(needle) {
                let end = at + needle.len();
                let taken = self.buf[..end].to_vec();
                self.buf.drain(..end);
                return Some(taken);
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Reads exactly `len` bytes, refilling as needed.
    async fn read_exactly(&mut self, len: usize) -> Option<Vec<u8>> {
        while self.buf.len() < len {
            if !self.fill().await {
                return None;
            }
        }
        let taken = self.buf[..len].to_vec();
        self.buf.drain(..len);
        Some(taken)
    }

    async fn read_to_eof(&mut self) -> Vec<u8> {
        while self.fill().await {}
        std::mem::take(&mut self.buf)
    }

    /// Fills until `needle` is present or `budget` elapses.
    async fn wait_for(&mut self, needle: &[u8], budget: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            if self.position(needle).is_some() {
                return true;
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            match tokio::time::timeout(left, self.fill()).await {
                Ok(true) => {}
                _ => return self.position(needle).is_some(),
            }
        }
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The response with the `date` header removed, for "byte identical" assertions.
    ///
    /// §9.1's indistinguishability is about what identifies the *failure* — status,
    /// headers, body — not about the wall clock the answer happened to be generated at.
    /// Comparing raw bytes including `date` makes the assertion fail whenever the two
    /// responses straddle a second boundary, which is a real failure of this test rather
    /// than of the server: it was observed failing with two bodies that differed in
    /// exactly those four digits (`16:33:32` against `16:33:33`) and nothing else.
    fn raw_without_date(&self) -> Vec<u8> {
        let text = String::from_utf8_lossy(&self.raw);
        let mut kept = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            if line
                .split_once(':')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("date"))
            {
                continue;
            }
            kept.push_str(line);
        }
        kept.into_bytes()
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Drains every complete SSE event sitting in a subscription's buffer.
///
/// The Hub's downlink is not only stream data: a `Progress` or a `PeerList` can be
/// interleaved with it, so a test about stream recovery has to skip those rather
/// than assume the event it waited for is the next one. An incomplete event is left
/// in the buffer for the next read.
fn drain_sse_events(conn: &mut RawConn) -> Vec<Vec<u8>> {
    let raw = std::mem::take(&mut conn.buf);
    let mut envelopes = Vec::new();
    let mut consumed = 0usize;
    while let Some(relative) = find(&raw[consumed..], b"data: ") {
        let start = consumed + relative;
        let Some(end) = find(&raw[start..], b"\n\n") else {
            break;
        };
        envelopes.extend(sse::decode(&raw[start..start + end + 2]).expect("the event must decode"));
        consumed = start + end + 2;
    }
    conn.buf = raw[consumed..].to_vec();
    envelopes
}

/// Waits for the next downlink `Data` record on `stream_id` and returns its
/// envelope.
///
/// The Hub's downlink is not only stream data: a `Progress` or a `PeerList` can be
/// interleaved with it, so this skips those rather than assuming the event it
/// waited for is the next one. Each round waits for one more frame boundary before
/// draining, which is what makes it a wait rather than a poll.
async fn read_sse_data(conn: &mut RawConn, node: &NodeSession, stream_id: u64) -> Vec<u8> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        for envelope in drain_sse_events(conn) {
            let record = node.open_envelope(&envelope);
            if record.kind != MessageKind::Data {
                continue;
            }
            let fields = DataFields::from_canonical(&record.metadata).expect("Data metadata");
            if fields.stream_id == stream_id {
                return envelope;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no Data record for stream {stream_id} arrived on the downlink"
        );
        conn.wait_for(b"\n\n", Duration::from_secs(10)).await;
    }
}

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(relative) = find(&body[cursor..], b"\r\n") {
        let line_end = cursor + relative;
        let size_text = String::from_utf8_lossy(&body[cursor..line_end]);
        let Ok(size) = usize::from_str_radix(size_text.trim(), 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        if start + size > body.len() {
            out.extend_from_slice(&body[start..]);
            break;
        }
        out.extend_from_slice(&body[start..start + size]);
        cursor = start + size + 2;
    }
    out
}

fn parse_response(raw: Vec<u8>) -> HttpResponse {
    let split = find(&raw, b"\r\n\r\n").expect("response head is terminated");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        })
        .collect();
    let body = &raw[split + 4..];
    let chunked = headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked(body)
    } else {
        body.to_vec()
    };
    HttpResponse {
        status,
        headers,
        body,
        raw,
    }
}

/// Sends one request with `Connection: close` and reads the whole reply.
async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut conn = RawConn::connect(addr).await;
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    conn.write(head.as_bytes()).await;
    if !body.is_empty() {
        conn.write(body).await;
    }
    parse_response(conn.read_to_eof().await)
}

/// The same, but tolerating a peer that refuses the request mid-write.
///
/// A body past the read bound makes the Hub answer (and close) before the client
/// has finished writing, so a write error is itself evidence of the refusal and
/// must not panic the test.
async fn http_request_or_refused(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<HttpResponse> {
    let mut conn = RawConn::connect(addr).await;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    if conn.write_lossy(head.as_bytes()).await.is_err() {
        return None;
    }
    if !body.is_empty() && conn.write_lossy(body).await.is_err() {
        // Fall through: a response may still be readable.
    }
    let raw = conn.read_to_eof().await;
    // A reply that never got a header is not a reply at all.
    find(&raw, b"\r\n\r\n")?;
    Some(parse_response(raw))
}

// ---------------------------------------------------------------------------
// The node side of a session
// ---------------------------------------------------------------------------

/// The `Auth` bootstrap message, as the node would build it.
fn auth_fields(node_id: &str, nonce: [u8; 32]) -> AuthFields {
    auth_fields_with(node_id, KEY_ID, nonce)
}

/// The same, for an identity whose `key_id` is not the first node's.
///
/// The Hub resolves a PSK by `(node_id, key_id)`, so a second identity needs its own
/// key id rather than a borrowed one.
fn auth_fields_with(node_id: &str, key_id: &str, nonce: [u8; 32]) -> AuthFields {
    AuthFields {
        version: 1,
        hub_id: HUB_ID.to_string(),
        key_id: key_id.to_string(),
        node_id: node_id.to_string(),
        attempt_id: [0x11; 16],
        ts: now_secs(),
        nonce,
        capabilities: vec![
            "flow.credit".to_string(),
            "carrier.post".to_string(),
            "carrier.ws".to_string(),
            "carrier.sse".to_string(),
        ],
    }
}

/// A node's local view of the session the Hub just created.
struct NodeSession {
    keys: SessionKeys,
    ctx: EnvelopeContext,
    alloc: PacketNoAllocator,
    session_id: [u8; 16],
    epoch: [u8; 16],
    expires_at: i64,
    /// Allocates one distinct operation id per `Open`, as a real node does.
    next_open: AtomicUsize,
    /// Allocates one distinct bind-proof tag per request, so a test may poll.
    next_proof: AtomicUsize,
}

/// Every carrier path's encoder, mirroring section 4.3 and section 6.4.
fn encode_for_path(path: &str, envelopes: &[Vec<u8>]) -> Vec<u8> {
    match path {
        "/m" => post::encode(envelopes).unwrap(),
        "/transport/script" => profile::TemplateProfile::JS.encode(envelopes).unwrap(),
        "/transport/style" => profile::TemplateProfile::CSS.encode(envelopes).unwrap(),
        "/transport/api" => profile::json::encode(envelopes).unwrap(),
        _ => profile::TemplateProfile::HTML.encode(envelopes).unwrap(),
    }
}

fn node_from_authok(response: &HttpResponse, fields: &AuthFields, mac: &[u8; 32]) -> NodeSession {
    let envelopes = post::decode(&response.body).expect("the reply is a POST batch");
    assert_eq!(envelopes.len(), 1, "AuthOk is answered with one record");
    let record = Record::decode(&envelopes[0]).expect("the reply is a record");
    assert_eq!(record.kind, MessageKind::AuthOk);
    verify_authok(&psk(), &fields.attempt_id, mac, &record.metadata)
        .expect("the node must be able to verify AuthOk");
    let (authok, _) = AuthOkFields::from_canonical(&record.metadata).expect("AuthOk metadata");
    let keys = session_keys(&psk(), fields, &authok);
    NodeSession {
        ctx: EnvelopeContext::new(HUB_ID, authok.session_id, authok.session_epoch),
        keys,
        alloc: PacketNoAllocator::new(),
        session_id: authok.session_id,
        epoch: authok.session_epoch,
        expires_at: authok.expires_at,
        next_open: AtomicUsize::new(0),
        // The low tags are used by the callers that pass an explicit one, so the
        // allocator starts clear of them.
        next_proof: AtomicUsize::new(0x80),
    }
}

async fn authenticate(server: &TestServer) -> NodeSession {
    authenticate_as(server, NODE_ID).await
}

/// Authenticates as an explicit identity, for a test that needs two sessions.
async fn authenticate_as(server: &TestServer, node_id: &str) -> NodeSession {
    authenticate_as_with(server, node_id, KEY_ID).await
}

/// The same, for an identity that has its own key id.
async fn authenticate_as_with(server: &TestServer, node_id: &str, key_id: &str) -> NodeSession {
    let fields = auth_fields_with(node_id, key_id, [0x22; 32]);
    let mac = auth_mac(&psk(), &fields);
    let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
    let body = encode_for_path("/m", &[record.encode().unwrap()]);
    let response = http_request(server.addr, "POST", "/m", &[], &body).await;
    assert_eq!(
        response.status, 200,
        "authentication as `{node_id}` failed: {response:?}"
    );
    node_from_authok(&response, &fields, &mac)
}

impl NodeSession {
    fn seal(&self, kind: MessageKind, metadata: Canonical, payload: Vec<u8>) -> Vec<u8> {
        let record = if payload.is_empty() && !kind.carries_payload() {
            Record::new(kind, metadata)
        } else {
            Record::with_payload(kind, metadata, payload)
        };
        let plaintext = record.encode().unwrap();
        let packet_no = self.alloc.allocate().unwrap();
        seal(
            self.keys.message_key(Direction::ClientToServer),
            &self.ctx,
            Direction::ClientToServer,
            packet_no,
            &plaintext,
        )
        .unwrap()
    }

    fn open_envelope(&self, envelope: &[u8]) -> Record {
        let opened = open(
            self.keys.message_key(Direction::ServerToClient),
            &self.ctx,
            Direction::ServerToClient,
            envelope,
        )
        .expect("the hub reply must open with the derived keys");
        Record::decode(&opened.plaintext).expect("the hub reply is a record")
    }

    /// Every record in a `/m` response, opened with the session keys.
    fn reply_records(&self, response: &HttpResponse) -> Vec<Record> {
        post::decode(&response.body)
            .expect("the reply is a POST batch")
            .iter()
            .map(|envelope| self.open_envelope(envelope))
            .collect()
    }

    fn proof_with_expiry(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        tag: u8,
        expires_at: i64,
    ) -> String {
        let target = BindTarget {
            method,
            path,
            hub_id: HUB_ID,
            session_id: self.session_id,
            session_epoch: self.epoch,
            channel_id: [tag; 16],
            bind_nonce: [tag; 16],
            body_hash: body_hash(body),
            expires_at,
        };
        let mac = binding_mac(self.keys.bind_key(), &target);
        BindProof {
            session_id: self.session_id,
            channel_id: [tag; 16],
            bind_nonce: [tag; 16],
            expires_at,
            mac,
        }
        .encode()
    }

    fn proof(&self, method: &str, path: &str, body: &[u8], tag: u8) -> String {
        let expires_at = (now_secs() + 20).min(self.expires_at);
        self.proof_with_expiry(method, path, body, tag, expires_at)
    }

    /// Posts one sealed record on a fresh bind proof.
    ///
    /// A proof is single-use, so a test that polls cannot keep one tag: the Hub
    /// refuses the second request carrying the same proof. The tag is therefore
    /// allocated here rather than passed in, which is what makes repeated polling
    /// possible at all.
    async fn post_one(&self, server: &TestServer, envelope: Vec<u8>) -> HttpResponse {
        let tag = self.next_proof.fetch_add(1, Ordering::SeqCst) as u8;
        self.post_sealed(server, "/m", vec![envelope], tag).await
    }

    /// A bound POST of sealed records, encoded for the path's carrier.
    async fn post_sealed(
        &self,
        server: &TestServer,
        path: &str,
        envelopes: Vec<Vec<u8>>,
        tag: u8,
    ) -> HttpResponse {
        let body = encode_for_path(path, &envelopes);
        let proof = self.proof("POST", path, &body, tag);
        http_request(
            server.addr,
            "POST",
            path,
            &[(BIND_PROOF_HEADER, proof.as_str())],
            &body,
        )
        .await
    }

    async fn hello(
        &self,
        server: &TestServer,
        services: Vec<ServiceRegistration>,
        tag: u8,
    ) -> HttpResponse {
        self.hello_with(server, services, &["flow.credit"], tag).await
    }

    /// The same, with the capabilities this peer offers.
    ///
    /// §4.1 makes capability negotiation the peer's own statement, so a test about a
    /// negotiated capability has to be able to vary it — otherwise every session in
    /// this file offers the same list and the check under test can only be observed
    /// through a path that refuses for some other reason first.
    async fn hello_with(
        &self,
        server: &TestServer,
        services: Vec<ServiceRegistration>,
        capabilities: &[&str],
        tag: u8,
    ) -> HttpResponse {
        let hello = HelloFields {
            request_id: [0x31; 16],
            services,
            capabilities: capabilities
                .iter()
                .map(|capability| (*capability).to_string())
                .collect(),
        };
        let envelope = self.seal(MessageKind::Hello, hello.to_canonical(), Vec::new());
        self.post_sealed(server, "/m", vec![envelope], tag).await
    }

    async fn register(&self, server: &TestServer, services: Vec<ServiceRegistration>, tag: u8) {
        let response = self.hello(server, services, tag).await;
        assert_eq!(response.status, 200);
        let records = self.reply_records(&response);
        let hello_ok = records
            .iter()
            .find(|record| record.kind == MessageKind::HelloOk)
            .expect("Hello must be answered with HelloOk");
        let fields = HelloOkFields::from_canonical(&hello_ok.metadata).unwrap();
        assert_eq!(fields.request_id, [0x31; 16]);
    }

    async fn open(
        &self,
        server: &TestServer,
        destination: Destination,
        via: Vec<&str>,
        tag: u8,
    ) -> OpenResultFields {
        self.open_with_proto(server, destination, via, Proto::Tcp, tag)
            .await
    }

    /// The same, with the protocol the `Open` names.
    async fn open_with_proto(
        &self,
        server: &TestServer,
        destination: Destination,
        via: Vec<&str>,
        proto: Proto,
        tag: u8,
    ) -> OpenResultFields {
        let records = self
            .open_reply_with_proto(server, destination, via, proto, tag)
            .await;
        Self::open_result_of(&records)
    }

    /// The `OpenResult` one `Open` produced, insisting that there is one.
    ///
    /// An `Open` that resolves to a node-terminated leg (§7.6) is *not* answered in the
    /// reply that carried it: the Hub first opens a stream on the publishing node's
    /// session and answers only once that node reports both halves. So "there is an
    /// `OpenResult` here" is exactly the statement "this `Open` was refused", and a test
    /// that wants a refusal has to assert the record's presence rather than tolerate
    /// its absence.
    fn open_result_of(records: &[Record]) -> OpenResultFields {
        let result = records
            .iter()
            .find(|record| record.kind == MessageKind::OpenResult)
            .unwrap_or_else(|| {
                panic!(
                    "a refused Open is answered in this very reply, but the reply carried \
                     {:?}",
                    records
                        .iter()
                        .map(|record| record.kind)
                        .collect::<Vec<_>>()
                )
            });
        OpenResultFields::from_canonical(&result.metadata).unwrap()
    }

    /// The `OpenResult` of one `Open`, with the protocol it names.
    async fn open_result_with_proto(
        &self,
        server: &TestServer,
        destination: Destination,
        proto: Proto,
        tag: u8,
    ) -> OpenResultFields {
        let records = self
            .open_reply_with_proto(server, destination, Vec::new(), proto, tag)
            .await;
        Self::open_result_of(&records)
    }

    /// Every record one bound `Open` produced, whatever they are.
    ///
    /// An `Open` that resolves to a node-terminated leg (section 7.6) is not
    /// answered in this reply: the Hub first opens a stream on the publishing
    /// node's session and answers only once that node reports both halves, so a
    /// bridged `Open` has no `OpenResult` here while every refusal has one.
    async fn open_reply(
        &self,
        server: &TestServer,
        destination: Destination,
        via: Vec<&str>,
        tag: u8,
    ) -> Vec<Record> {
        self.open_reply_with_proto(server, destination, via, Proto::Tcp, tag)
            .await
    }

    /// The same, with the protocol the `Open` names.
    ///
    /// §7.4 makes the protocol a routing input, not a decoration: a datagram leg a
    /// node terminates is planned by the same rule as a byte-stream one but pumped
    /// differently, so a test that needs that path has to say `udp`.
    async fn open_reply_with_proto(
        &self,
        server: &TestServer,
        destination: Destination,
        via: Vec<&str>,
        proto: Proto,
        tag: u8,
    ) -> Vec<Record> {
        // Section 5.2 makes `(request_id, content)` the operation identity, and
        // a real client never reuses one id for different work. A fresh id per
        // call is therefore what these tests have to model; reusing one, as this
        // harness used to, asks the Hub to arbitrate several distinct operations
        // as one and correctly earns a conflict.
        let sequence = self.next_open.fetch_add(1, Ordering::SeqCst);
        let mut request_id = [0x41u8; 16];
        request_id[..8].copy_from_slice(&sequence.to_be_bytes());
        self.open_reply_as(
            server,
            request_id,
            1 + sequence as u64,
            proto,
            destination,
            via,
            tag,
        )
        .await
    }

    /// One bound `Open` with an explicit identity, for a test that has to *retry*.
    ///
    /// §5.2's whole subject is what happens when the same `(request_id, content)`
    /// arrives twice, so a test about it must be able to send the identical record
    /// again — which the automatic id allocation above deliberately prevents.
    #[allow(clippy::too_many_arguments)]
    async fn open_reply_as(
        &self,
        server: &TestServer,
        request_id: [u8; 16],
        stream_id: u64,
        proto: Proto,
        destination: Destination,
        via: Vec<&str>,
        tag: u8,
    ) -> Vec<Record> {
        let open = OpenFields {
            request_id,
            stream_id,
            proto,
            destination,
            via: via.into_iter().map(|hop| hop.to_string()).collect(),
        };
        let envelope = self.seal(MessageKind::Open, open.to_canonical(), Vec::new());
        let response = self.post_sealed(server, "/m", vec![envelope], tag).await;
        assert_eq!(response.status, 200, "a bound Open must be accepted");
        self.reply_records(&response)
    }

    /// One `OpenResult` for `stream_id` in a reply, or `None` if this reply has none.
    ///
    /// Distinct from [`Self::open_result_of`], which asserts the record is there: a
    /// *planned* bridge (§7.6) answers on the downlink instead, so a caller that accepts
    /// either carrier must be able to look without insisting.
    fn open_result_in(records: &[Record]) -> Option<OpenResultFields> {
        records
            .iter()
            .find(|record| record.kind == MessageKind::OpenResult)
            .map(|record| OpenResultFields::from_canonical(&record.metadata).expect("OpenResult"))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The handshake, and that the derived keys really are the session keys.
#[tokio::test]
async fn post_auth_returns_authok_and_the_derived_keys_verify_a_follow_up_record() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;

        let hello = HelloFields {
            request_id: [0x31; 16],
            services: vec![ServiceRegistration {
                name: "web".to_string(),
                proto: Proto::Tcp,
                target: "127.0.0.1:8080".to_string(),
            }],
            capabilities: vec!["flow.credit".to_string()],
        };
        let envelope = node.seal(MessageKind::Hello, hello.to_canonical(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![envelope], 1).await;
        assert_eq!(response.status, 200);
        assert_eq!(
            response.header("cache-control"),
            Some("no-store"),
            "business responses must not be cached (section 11)"
        );

        let records = node.reply_records(&response);
        assert_eq!(
            records.len(),
            2,
            "a registration is answered with HelloOk and the caller's PeerList"
        );
        assert_eq!(records[0].kind, MessageKind::HelloOk);
        assert_eq!(
            records[0].metadata.get_str("request_id").unwrap(),
            "31".repeat(16)
        );
        // Section 8: the barrier and the directory arrive together, so a caller
        // that has seen `HelloOk` may already rely on the snapshot it was given.
        // The snapshot is scoped to this caller, and this node has no ACL rule
        // letting it reach even its own service, so the list is *known* and empty
        // rather than absent.
        assert_eq!(records[1].kind, MessageKind::PeerList);
        assert_eq!(records[1].metadata.get_str("hub").unwrap(), HUB_ID);
        assert!(records[1].metadata.get_str("version").is_ok());
        assert!(records[1]
            .metadata
            .get_array("services")
            .expect("a services array")
            .is_empty());
        assert!(server.hub.is_node_registered(NODE_ID));
        assert_eq!(server.hub.registered_services(NODE_ID), vec!["web"]);
    })
    .await;
}

/// Section 9.1: the appearance of a failed authentication must not depend on which
/// check failed.
#[tokio::test]
async fn a_replay_an_unknown_node_and_a_bad_mac_are_byte_identical() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;

        let fields = auth_fields(NODE_ID, [0x22; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        let body = encode_for_path("/m", &[record.encode().unwrap()]);

        let accepted = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(accepted.status, 200);

        // The same `Auth` again: a replay, whatever carrier it arrives on.
        let replayed = http_request(server.addr, "POST", "/m", &[], &body).await;

        let ghost_fields = auth_fields("ghost-node", [0x23; 32]);
        let ghost_mac = auth_mac(&psk(), &ghost_fields);
        let ghost = Record::new(MessageKind::Auth, ghost_fields.to_canonical(&ghost_mac));
        let ghost_body = encode_for_path("/m", &[ghost.encode().unwrap()]);
        let unknown = http_request(server.addr, "POST", "/m", &[], &ghost_body).await;

        let forged_fields = auth_fields(NODE_ID, [0x24; 32]);
        let forged = Record::new(MessageKind::Auth, forged_fields.to_canonical(&[0u8; 32]));
        let forged_body = encode_for_path("/m", &[forged.encode().unwrap()]);
        let bad_mac = http_request(server.addr, "POST", "/m", &[], &forged_body).await;

        assert_eq!(replayed.status, 404);
        assert_eq!(unknown.status, 404);
        assert_eq!(bad_mac.status, 404);
        // The `date` header is excluded on purpose: it is the one part of a response that
        // legitimately differs between two calls, and including it turns this assertion
        // into a clock test that fails whenever the two answers straddle a second
        // boundary. Everything else — status line, every other header, the whole body —
        // is compared byte for byte.
        assert_eq!(
            replayed.raw_without_date(),
            unknown.raw_without_date(),
            "a replay must be indistinguishable from an unknown node"
        );
        assert_eq!(
            unknown.raw_without_date(),
            bad_mac.raw_without_date(),
            "an unknown node must be indistinguishable from a bad MAC"
        );
        // And the difference really is only the date: pinning that here is what keeps the
        // exemption above from hiding a second difference someone adds later.
        assert_eq!(
            replayed.raw.len(),
            unknown.raw.len(),
            "the two answers must be the same size, so only a same-length header can differ"
        );
        assert_eq!(replayed.header("cache-control"), Some("no-store"));
        assert!(replayed.body.len() <= FAILURE_MAX_BODY);
        // Nothing was registered by any of the three failures.
        assert!(!server.hub.is_node_registered(NODE_ID));
        assert!(!server.hub.is_node_registered("ghost-node"));
    })
    .await;
}

/// The date exemption used by the indistinguishability test is narrow enough to be worth
/// pinning on its own.
///
/// An exemption added to stop a flaky assertion can quietly become "the test no longer
/// compares anything", which is the failure mode this project has already hit twice. So
/// the helper is checked against both directions: two responses differing *only* in
/// `date` compare equal, and a response differing in one body byte does not.
#[test]
fn the_date_exemption_hides_nothing_but_the_date() {
    fn response(headers: &str, body: &str) -> HttpResponse {
        let raw = format!("HTTP/1.1 404 Not Found\r\n{headers}\r\n{body}").into_bytes();
        HttpResponse {
            status: 404,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
            raw,
        }
    }

    let early = response(
        "date: Thu, 01 Oct 2026 16:33:32 GMT\r\ncontent-type: text/html\r\n",
        "<html>Not Found</html>",
    );
    let late = response(
        "date: Thu, 01 Oct 2026 16:33:33 GMT\r\ncontent-type: text/html\r\n",
        "<html>Not Found</html>",
    );
    assert_ne!(
        early.raw, late.raw,
        "the raw answers really do differ, which is the flake being excluded"
    );
    assert_eq!(
        early.raw_without_date(),
        late.raw_without_date(),
        "a one-second difference in the date is not a difference in the failure"
    );

    // The other direction: everything but the date is still compared.
    let different_body = response(
        "date: Thu, 01 Oct 2026 16:33:32 GMT\r\ncontent-type: text/html\r\n",
        "<html>Not Found!!</html>",
    );
    assert_ne!(
        early.raw_without_date(),
        different_body.raw_without_date(),
        "a different body must still be caught"
    );

    let different_header = response(
        "date: Thu, 01 Oct 2026 16:33:32 GMT\r\ncontent-type: application/json\r\n",
        "<html>Not Found</html>",
    );
    assert_ne!(
        early.raw_without_date(),
        different_header.raw_without_date(),
        "a different header must still be caught"
    );

    let different_status = HttpResponse {
        status: 200,
        headers: Vec::new(),
        body: b"<html>Not Found</html>".to_vec(),
        raw: b"HTTP/1.1 200 OK\r\ndate: Thu, 01 Oct 2026 16:33:32 GMT\r\ncontent-type: text/html\r\n\r\n<html>Not Found</html>".to_vec(),
    };
    assert_ne!(
        early.raw_without_date(),
        different_status.raw_without_date(),
        "a different status line must still be caught"
    );
}

/// Ends a test Hub and releases whatever it held.
///
/// Dropping a [`TestServer`] is not enough for a Hub with a durable nonce store:
/// the serving task keeps its own `Arc<Hub>`, and with it section 5.1's one-replica
/// claim on the log. The task is aborted *and awaited*, because `abort` only
/// requests cancellation — without the await the claim can outlive the value that
/// took it, and the next Hub to open the same path is refused.
async fn end_hub(server: TestServer) {
    let mut server = server;
    if let Some(serve) = server.serve.take() {
        serve.abort();
        // Cancellation, so the result is an error; what matters is that the task has
        // stopped and dropped its `Arc`.
        let _ = serve.await;
    }
    let hub = Arc::clone(&server.hub);
    drop(server);
    drop(hub);
}

/// §5.1: when the operator names a nonce store, a restart must not reopen the
/// The §5.1 acceptance for the shared registry, at the level the operator cares
/// about: two *Hubs*, one authority, one authentication.
///
/// The durable log cannot do this — a second instance pointed at the same path
/// fails to start, which `a_second_hub_cannot_share_a_nonce_log` pins. Here both
/// start, both serve, and the nonce one registers is a replay at the other, in
/// whichever order they are tried.
#[tokio::test]
async fn two_hubs_sharing_one_registry_accept_the_same_auth_only_once() {
    within(async {
        let dir = scratch_dir("shared-nonce-db");
        let db = dir.join("auth-nonces.db");

        // Both instances open the same registry. Neither is refused: that is the
        // difference from the log, and it is the point of the backend.
        let first = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::SharedDb(db.clone()),
        )
        .await;
        let second = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::SharedDb(db.clone()),
        )
        .await;
        assert!(db.exists(), "the registry must have been created");

        let fields = auth_fields(NODE_ID, [0x77; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        let body = encode_for_path("/m", &[record.encode().unwrap()]);

        let accepted = http_request(first.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            accepted.status, 200,
            "the first authentication must succeed: {accepted:?}"
        );

        // The same bytes at the other instance: it has never seen this
        // authentication, and it must still refuse it.
        let replayed = http_request(second.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            replayed.status, 404,
            "an authentication the other instance registered is a replay here: {replayed:?}"
        );
        assert!(!second.hub.is_node_registered(NODE_ID));

        // The reverse direction, so this is not an artefact of start order.
        let other_fields = auth_fields(NODE_ID, [0x78; 32]);
        let other_mac = auth_mac(&psk(), &other_fields);
        let other_record = Record::new(MessageKind::Auth, other_fields.to_canonical(&other_mac));
        let other_body = encode_for_path("/m", &[other_record.encode().unwrap()]);
        let at_second = http_request(second.addr, "POST", "/m", &[], &other_body).await;
        assert_eq!(
            at_second.status, 200,
            "the second Hub still serves: {at_second:?}"
        );
        let back_at_first = http_request(first.addr, "POST", "/m", &[], &other_body).await;
        assert_eq!(
            back_at_first.status, 404,
            "and the first Hub refuses what the second registered: {back_at_first:?}"
        );

        end_hub(first).await;
        end_hub(second).await;
    })
    .await;
}

/// §5.1 end to end on the *networked* authority: two real Hubs, two authorities, one of
/// which must refuse the replay.
///
/// This is the same claim as the SQLite case above, and it is the one T04 actually needs:
/// the registry is reached over TCP, so the two Hubs could be on two hosts. It needs a
/// server, so it is gated on `WSNET_TEST_PG_DSN` — and `WSNET_REQUIRE_PG=1` turns a
/// missing DSN into a failure, so a cross-host regression cannot report "passed" for a
/// test that never ran. The nonce is derived from the process and the clock because this
/// registry, unlike a scratch file, is long-lived and shared with every other run.
#[tokio::test]
async fn two_hubs_on_a_networked_authority_accept_the_same_auth_only_once() {
    let Some(dsn) = std::env::var("WSNET_TEST_PG_DSN")
        .ok()
        .filter(|dsn| !dsn.is_empty())
    else {
        assert!(
            std::env::var("WSNET_REQUIRE_PG").as_deref() != Ok("1"),
            "WSNET_REQUIRE_PG=1 but WSNET_TEST_PG_DSN is unset, so the networked \
             authority was not exercised"
        );
        eprintln!(
            "two_hubs_on_a_networked_authority_accept_the_same_auth_only_once: SKIPPED — \
             no WSNET_TEST_PG_DSN"
        );
        return;
    };
    within(async {
        let first = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Networked(dsn.clone()),
        )
        .await;
        let second = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Networked(dsn.clone()),
        )
        .await;

        // A nonce nothing else on this shared registry can have used. The registry is
        // long-lived and shared between every run, so a constant here would collide with
        // an earlier run's record and make the first assertion fail for the wrong reason.
        let mut nonce = [0u8; 32];
        nonce[..4].copy_from_slice(&std::process::id().to_le_bytes());
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_nanos()
            .to_le_bytes();
        nonce[4..20].copy_from_slice(&stamp);

        let fields = auth_fields(NODE_ID, nonce);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        let body = encode_for_path("/m", &[record.encode().unwrap()]);

        let accepted = http_request(first.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            accepted.status, 200,
            "the first authentication must succeed: {accepted:?}"
        );

        // The same bytes at the other Hub: it has never seen this authentication and it
        // must still refuse it, because the authority has.
        let replayed = http_request(second.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            replayed.status, 404,
            "an authentication the other Hub registered is a replay here: {replayed:?}"
        );
        assert!(!second.hub.is_node_registered(NODE_ID));

        // The reverse direction, so this is not an artefact of start order or of which
        // instance happens to hold the connection.
        let mut other_nonce = nonce;
        other_nonce[24] ^= 0xff;
        let other_fields = auth_fields(NODE_ID, other_nonce);
        let other_mac = auth_mac(&psk(), &other_fields);
        let other_record = Record::new(MessageKind::Auth, other_fields.to_canonical(&other_mac));
        let other_body = encode_for_path("/m", &[other_record.encode().unwrap()]);
        let at_second = http_request(second.addr, "POST", "/m", &[], &other_body).await;
        assert_eq!(at_second.status, 200, "the second Hub still serves: {at_second:?}");
        let back_at_first = http_request(first.addr, "POST", "/m", &[], &other_body).await;
        assert_eq!(
            back_at_first.status, 404,
            "and the first Hub refuses what the second registered: {back_at_first:?}"
        );

        end_hub(first).await;
        end_hub(second).await;
    })
    .await;
}

/// A Hub is an async program, and the networked authority must survive being opened
/// from inside its runtime.
///
/// The synchronous `postgres` client creates a Tokio runtime internally and calls
/// `block_on` for every statement, and `block_on` **panics** when it is called from
/// inside another runtime. Connecting from `Hub::new` therefore used to panic rather
/// than return an error — the backend was unusable in exactly the deployment it exists
/// for, and the failure surfaced as a crash rather than as a refusal.
///
/// This test needs no server: an unreachable authority must be a *refusal*, and the
/// panic it used to produce happened before any server could have been reached. That
/// makes it the local half of the acceptance the Linux run found — the gated cases were
/// skipped on Windows, which is how the defect reached the Linux box at all.
#[tokio::test]
async fn a_networked_authority_does_not_panic_inside_the_runtime() {
    within(async {
        let config = ServerConfig {
            server: ServerSection {
                hub_id: HUB_ID.to_string(),
                listen: LISTEN.to_string(),
                // Loopback and a closed port: the failure is "cannot connect", quickly,
                // rather than a long network timeout.
                auth_nonce_dsn: Some("postgresql://wsnet:secret@127.0.0.1:1/nonces".to_string()),
                ..ServerSection::default()
            },
            nodes: Vec::new(),
            acl: Vec::new(),
        };
        let secrets = NodeSecrets::new().with(NODE_ID, KEY_ID, psk());
        let error = Hub::new(config, secrets).expect_err("an unreachable authority must refuse");
        let message = error.to_string();
        assert!(
            message.contains("nonce") || message.contains("storage") || message.contains("1/"),
            "the refusal must name the authority, got: {message}"
        );
        assert!(
            !message.contains("secret"),
            "the connection string's password must not reach the message: {message}"
        );
    })
    .await;
}

/// A shared registry that cannot be opened is a startup failure, not a silent fall
/// back to memory: a Hub that answers authentications from a local view is exactly
/// what the operator asked it not to do.
#[tokio::test]
async fn a_hub_refuses_to_start_when_its_shared_registry_is_unusable() {
    within(async {
        let dir = scratch_dir("broken-nonce-db");
        // A directory where the database should be.
        let db = dir.join("auth-nonces.db");
        std::fs::create_dir_all(&db).expect("a blocking directory");
        let config = ServerConfig {
            server: ServerSection {
                hub_id: HUB_ID.to_string(),
                listen: LISTEN.to_string(),
                auth_nonce_db: Some(db),
                ..ServerSection::default()
            },
            nodes: Vec::new(),
            acl: Vec::new(),
        };
        let secrets = NodeSecrets::new().with(NODE_ID, KEY_ID, psk());
        let error = Hub::new(config, secrets).expect_err("the Hub must not start");
        let message = error.to_string();
        assert!(
            message.contains("nonce"),
            "the reason must name the store, got: {message}"
        );
    })
    .await;
}

/// replay window — an `Auth` accepted before it is still a replay after it.
///
/// Without a store the same bytes are accepted again, which is the behaviour
/// the design tolerates for a single-process deployment; the point of this test
/// is that configuring a store actually changes it.
#[tokio::test]
async fn a_durable_nonce_store_rejects_an_auth_replayed_across_a_restart() {
    within(async {
        let dir = scratch_dir("durable-nonces");
        let path = dir.join("auth-nonces.log");

        let fields = auth_fields(NODE_ID, [0x5a; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        let body = encode_for_path("/m", &[record.encode().unwrap()]);

        let before = start_hub(Vec::new(), Vec::new(), None, Some(path.clone())).await;
        let accepted = http_request(before.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            accepted.status, 200,
            "the first authentication must succeed: {accepted:?}"
        );
        assert!(
            path.exists(),
            "the configured store must have been created at {}",
            path.display()
        );
        // A restart, not a second replica: section 5.1 lets one Hub hold a log at a
        // time, so the old process has to be gone — task included, since the serving
        // task is what keeps the claim alive.
        end_hub(before).await;

        // Same identity, same PSK, a new process: only the log remembers.
        let after = start_hub(Vec::new(), Vec::new(), None, Some(path.clone())).await;
        let replayed = http_request(after.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            replayed.status, 404,
            "a reloaded nonce must stay a replay: {replayed:?}"
        );
        assert!(!after.hub.is_node_registered(NODE_ID));

        // A nonce that was never registered still authenticates.
        let fresh_fields = auth_fields(NODE_ID, [0x5b; 32]);
        let fresh_mac = auth_mac(&psk(), &fresh_fields);
        let fresh = Record::new(MessageKind::Auth, fresh_fields.to_canonical(&fresh_mac));
        let fresh_body = encode_for_path("/m", &[fresh.encode().unwrap()]);
        let ok = http_request(after.addr, "POST", "/m", &[], &fresh_body).await;
        assert_eq!(
            ok.status, 200,
            "a fresh authentication must still be accepted: {ok:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// The §5.1 negatives, against the shared registry specifically: a timestamp from
/// the future, a node that has spent its registration budget, and an `Auth` sealed
/// for a different Hub.
///
/// The first two are the store's own rules, so what this adds is that they are
/// reachable *through the Hub* — a store that refuses correctly is no use if the
/// admission path never asks it. The third is the Hub's own check, and it is the one
/// that keeps one Hub's keys from authenticating at another.
#[tokio::test]
async fn a_shared_registry_refuses_a_future_stamp_a_full_node_and_another_hub() {
    within(async {
        let dir = scratch_dir("shared-negatives");
        let db = dir.join("auth-nonces.db");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let window = 60;
        let config = ServerConfig {
            server: ServerSection {
                hub_id: HUB_ID.to_string(),
                listen: LISTEN.to_string(),
                auth_window_secs: window,
                // Two registrations per node, so the third is the capacity case.
                auth_nonce_max_per_node: 2,
                auth_nonce_db: Some(db.clone()),
                ..ServerSection::default()
            },
            nodes: Vec::new(),
            acl: Vec::new(),
        };
        let secrets = NodeSecrets::new().with(NODE_ID, KEY_ID, psk());
        let hub = Arc::new(Hub::new(config, secrets).unwrap());
        let serving = Arc::clone(&hub);
        let serve = tokio::spawn(async move {
            let _ = serving.serve(listener).await;
        });
        let server = TestServer {
            hub,
            addr,
            serve: Some(serve),
        };

        // Seals one `Auth` and returns its body.
        let attempt = |fields: AuthFields| {
            let mac = auth_mac(&psk(), &fields);
            let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
            encode_for_path("/m", &[record.encode().unwrap()])
        };

        // An `Auth` sealed for another Hub, with the same PSK: the record verifies,
        // and the Hub still refuses it because it is not this Hub's.
        //
        // This comes *before* the budget cases on purpose. Run last, it would be
        // refused by the capacity rule instead — the same 404 for a different reason,
        // which is how the first version of this test passed while the check it meant
        // to exercise was disabled.
        let mut elsewhere = auth_fields(NODE_ID, [0x95; 32]);
        elsewhere.hub_id = "hub-b".to_string();
        let body = attempt(elsewhere);
        let other = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            other.status, 404,
            "an Auth for another Hub must not authenticate here: {other:?}"
        );

        // A timestamp past the whole acceptable interval: the record is well formed
        // and correctly sealed, and it is still refused.
        let mut future = auth_fields(NODE_ID, [0x91; 32]);
        future.ts = now_secs() + window as i64 + 10;
        let body = attempt(future);
        let response = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            response.status, 404,
            "a future timestamp must be refused rather than registered: {response:?}"
        );

        // The budget is two per node: the third distinct nonce is refused. Reaching
        // this with the budget still free is what makes the two refusals above
        // attributable to their own rules.
        for nonce in [[0x92; 32], [0x93; 32]] {
            let body = attempt(auth_fields(NODE_ID, nonce));
            let response = http_request(server.addr, "POST", "/m", &[], &body).await;
            assert_eq!(response.status, 200, "within the budget: {response:?}");
        }
        let body = attempt(auth_fields(NODE_ID, [0x94; 32]));
        let full = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            full.status, 404,
            "a node past its registration budget must be refused: {full:?}"
        );
        // §5.1: a full store does not evict valid records, so the earlier nonce is
        // still a replay rather than having been dropped to make room.
        let body = attempt(auth_fields(NODE_ID, [0x92; 32]));
        let still_replay = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            still_replay.status, 404,
            "the refused registration must not have evicted a valid one"
        );

        // An `Auth` sealed for another Hub, with the same PSK: the record verifies,
        // and the Hub still refuses it because it is not this Hub's.
        let mut elsewhere = auth_fields(NODE_ID, [0x95; 32]);
        elsewhere.hub_id = "hub-b".to_string();
        let body = attempt(elsewhere);
        let other = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            other.status, 404,
            "an Auth for another Hub must not authenticate here: {other:?}"
        );
        // The two accepted registrations are still the store's records: registering
        // them did not register the node (that takes a `Hello`), so what this checks
        // is that the refusals did not disturb what was already there.
        let body = attempt(auth_fields(NODE_ID, [0x93; 32]));
        let still_there = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            still_there.status, 404,
            "an accepted nonce must still be a replay after the refusals"
        );
        assert!(
            !server.hub.is_node_registered(NODE_ID),
            "an Auth alone does not register a node; only its Hello does"
        );
    })
    .await;
}

/// §7.4/§7.6: a datagram route to a **service** is refused to a peer that did not
/// negotiate the route-bound shape, rather than handed a record it cannot read.
///
/// The positive half of this lives in `crates/wsnet-node/tests/reverse_access.rs`
/// (two real nodes, real sockets, a real datagram round trip). What this pins is the
/// refusal, and *which* end it is about.
///
/// The route has two ends — the caller that sends datagrams and the exit that receives
/// them — and each negotiated separately, so both were checked. The discriminating
/// detail is the shape of the answer: a refusal arrives as an `OpenResult` in this very
/// reply, while a *planned* bridge has none here, because the Hub answers only after
/// the publishing node reports both halves (§7.6). That is what makes this test die
/// when the capability check is disabled: the `Open` is no longer refused, so the
/// `OpenResult` this test insists on simply is not there.
#[tokio::test]
async fn a_udp_service_route_is_refused_to_an_end_without_the_route_bound_shape() {
    within(async {
        let server = start_with(
            vec![rule(
                NODE_ID,
                AclAction::ConnectService,
                Some(NODE_B),
                Some("dns"),
            )],
            Vec::new(),
        )
        .await;
        let publisher = authenticate_as_with(&server, NODE_B, KEY_B).await;

        // The exit publishes the datagram service and *does* negotiate the shape.
        let response = publisher
            .hello_with(
                &server,
                vec![ServiceRegistration {
                    name: "dns".to_string(),
                    proto: Proto::Udp,
                    target: "127.0.0.1:5353".to_string(),
                }],
                &["flow.credit", CAPABILITY],
                1,
            )
            .await;
        assert_eq!(response.status, 200);
        assert!(
            publisher
                .reply_records(&response)
                .iter()
                .any(|record| record.kind == MessageKind::HelloOk),
            "the exit must be registered"
        );

        // The caller does not: its `Hello` offers `flow.credit` only.
        //
        // The tag is not 1, because a bind proof is single-use and this registry is
        // shared across sessions in the harness: reusing the publisher's tag is
        // refused as a replay before the `Hello` is ever read, which would make this
        // test fail for a reason that has nothing to do with capabilities.
        let caller = authenticate(&server).await;
        let response = caller
            .hello_with(&server, Vec::new(), &["flow.credit"], 9)
            .await;
        assert_eq!(response.status, 200);
        let records = caller.reply_records(&response);
        let hello_ok = records
            .iter()
            .find(|record| record.kind == MessageKind::HelloOk)
            .expect("Hello must be answered with HelloOk");
        let agreed = HelloOkFields::from_canonical(&hello_ok.metadata).unwrap();
        assert_eq!(
            agreed.capabilities,
            vec!["flow.credit".to_string()],
            "this half of the test is about a peer that did not negotiate `{CAPABILITY}`"
        );

        // A refused Open is answered here; a planned bridge is not. So the presence of
        // an `OpenResult` is itself part of the assertion.
        let result = caller
            .open_result_with_proto(
                &server,
                Destination::service(NODE_B, "dns"),
                Proto::Udp,
                3,
            )
            .await;
        assert_eq!(
            result.status,
            OpenStatus::Denied,
            "the caller's missing capability must refuse the route: {result:?}"
        );
        assert!(
            result.detail.contains("route-bound"),
            "the refusal must name what is missing: {}",
            result.detail
        );

        // The exit's half of the same check is covered where it can be observed
        // honestly: between two real nodes that each control their own `Hello`, in
        // `crates/wsnet-node/tests/reverse_access.rs`. This file has no third identity
        // to authenticate as, and inventing one would need a key the Hub does not hold
        // — so the gap is named here rather than papered over with a session that
        // would really be testing the caller again.

        end_hub(server).await;
    })
    .await;
}

/// §5.1: a damaged store closes authentication for `2W + margin` without
/// taking the Hub down, so an operator can still see the decoy site.
#[tokio::test]
async fn a_damaged_nonce_store_refuses_authentication_without_failing_the_hub() {
    within(async {
        let dir = scratch_dir("damaged-nonces");
        let path = dir.join("auth-nonces.log");
        std::fs::write(&path, b"this is not a nonce log\n").unwrap();

        let server = start_hub(Vec::new(), Vec::new(), None, Some(path.clone())).await;

        let fields = auth_fields(NODE_ID, [0x5c; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        let body = encode_for_path("/m", &[record.encode().unwrap()]);
        let refused = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(refused.status, 404);
        assert!(
            !server.hub.is_node_registered(NODE_ID),
            "no session may be created while the store is suspended"
        );

        // The site is still served, which is what the design asks of a Hub that
        // cannot currently authenticate anyone.
        let page = http_request(server.addr, "GET", "/", &[], &[]).await;
        assert_eq!(page.status, 200, "the decoy site must still answer: {page:?}");

        // The damaged file is kept for the operator to inspect.
        let kept = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains(".corrupt"));
        assert!(kept, "the damaged log must be preserved next to the new one");

        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// Section 5.1: two Hubs may not share one nonce log.
///
/// The section's v1 rule is one replica per `hub_id`, and its reason is exact: two
/// processes on one durable log would each keep its own in-memory set and append
/// without seeing the other's registration, so the same
/// `(hub_id, key_id, node_id, nonce)` could be accepted twice. Neither process can
/// provide the atomic check the section requires, so the second one must be refused
/// rather than left believing it is protected.
///
/// The refusal is a real operating-system claim, so a crashed holder leaves nothing
/// to clean up: this test's second attempt fails while the first `Hub` lives and
/// succeeds once it is dropped.
#[tokio::test]
async fn a_second_hub_cannot_share_a_nonce_log() {
    within(async {
        let dir = scratch_dir("one-replica");
        let path = dir.join("auth-nonces.log");

        let first = start_hub(Vec::new(), Vec::new(), None, Some(path.clone())).await;
        // The first Hub works, so the refusal below is about the claim and not
        // about a broken store.
        let node = authenticate(&first).await;
        node.register(&first, Vec::new(), 1).await;

        // A second Hub on the same log is refused, and the error names the path so
        // an operator can see which configuration is the duplicate.
        let config = ServerConfig {
            server: ServerSection {
                hub_id: HUB_ID.to_string(),
                listen: LISTEN.to_string(),
                auth_nonce_store: Some(path.clone()),
                ..ServerSection::default()
            },
            nodes: Vec::new(),
            acl: Vec::new(),
        };
        let secrets = NodeSecrets::new().with(NODE_ID, KEY_ID, psk());
        match Hub::new(config, secrets) {
            Err(error) => {
                let text = error.to_string();
                assert!(
                    text.contains("already held"),
                    "the refusal must name the duplicate, got {text}"
                );
                assert!(
                    text.contains(&path.display().to_string()),
                    "the refusal must name the log, got {text}"
                );
            }
            Ok(_) => panic!("a second hub on one nonce log must be refused"),
        }

        // Ending the first Hub releases the claim, which is what makes a restart
        // work — and is the property a sentinel file would not have.
        end_hub(first).await;
        let reopened = start_hub(Vec::new(), Vec::new(), None, Some(path.clone())).await;

        // The log reopened, which is the whole point of releasing the claim. A
        // *fresh* nonce authenticates, so the store is usable and not merely open:
        // `authenticate` reuses one fixed nonce, and reusing it here would be
        // refused as a replay from the log the previous Hub wrote.
        let fresh = Record::new(
            MessageKind::Auth,
            auth_fields(NODE_ID, [0x7e; 32]).to_canonical(&auth_mac(
                &psk(),
                &auth_fields(NODE_ID, [0x7e; 32]),
            )),
        );
        let body = encode_for_path("/m", &[fresh.encode().unwrap()]);
        let accepted = http_request(reopened.addr, "POST", "/m", &[], &body).await;
        assert_eq!(
            accepted.status, 200,
            "a fresh authentication must be accepted after the claim is released: {accepted:?}"
        );

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// Section 4.4: a `bind_nonce` is single use, a proof expires, and a proof is
/// bound to the path it was made for.
#[tokio::test]
async fn bind_proofs_cannot_be_replayed_expired_or_moved_between_paths() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;
        let empty = post::encode::<Vec<u8>>(&[]).unwrap();

        let proof = node.proof("POST", "/m", &empty, 0x01);
        let first = http_request(
            server.addr,
            "POST",
            "/m",
            &[(BIND_PROOF_HEADER, proof.as_str())],
            &empty,
        )
        .await;
        assert_eq!(first.status, 200, "the first use of a proof is accepted");

        let replayed = http_request(
            server.addr,
            "POST",
            "/m",
            &[(BIND_PROOF_HEADER, proof.as_str())],
            &empty,
        )
        .await;
        assert_eq!(replayed.status, 404, "a bind nonce is single use");

        let expired = node.proof_with_expiry("POST", "/m", &empty, 0x02, now_secs() - 1);
        let expired_response = http_request(
            server.addr,
            "POST",
            "/m",
            &[(BIND_PROOF_HEADER, expired.as_str())],
            &empty,
        )
        .await;
        assert_eq!(expired_response.status, 404);

        let too_long = node.proof_with_expiry("POST", "/m", &empty, 0x03, now_secs() + 600);
        let too_long_response = http_request(
            server.addr,
            "POST",
            "/m",
            &[(BIND_PROOF_HEADER, too_long.as_str())],
            &empty,
        )
        .await;
        assert_eq!(too_long_response.status, 404);

        // A proof made for a profile path cannot be used on `/m`...
        let page_body = encode_for_path(PAGE_PATH, &[]);
        let page_proof = node.proof("POST", PAGE_PATH, &page_body, 0x04);
        let moved = http_request(
            server.addr,
            "POST",
            "/m",
            &[(BIND_PROOF_HEADER, page_proof.as_str())],
            &page_body,
        )
        .await;
        assert_eq!(moved.status, 404);

        // ...but it works on the path it was made for, so the refusal above was
        // the path binding rather than a blanket rejection.
        let page = http_request(
            server.addr,
            "POST",
            PAGE_PATH,
            &[(BIND_PROOF_HEADER, page_proof.as_str())],
            &page_body,
        )
        .await;
        assert_eq!(page.status, 200);
        assert_eq!(
            page.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(page.header("cache-control"), Some("no-store"));
    })
    .await;
}

/// Section 4.4: an unauthenticated `/m` carries exactly one `Auth`.
#[tokio::test]
async fn an_unauthenticated_batch_must_carry_exactly_one_auth() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let fields = auth_fields(NODE_ID, [0x25; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));

        let two = encode_for_path("/m", &[record.encode().unwrap(), record.encode().unwrap()]);
        let response = http_request(server.addr, "POST", "/m", &[], &two).await;
        assert_eq!(response.status, 404);

        // A single non-Auth record is refused as well.
        let ping = Record::new(MessageKind::Ping, Canonical::empty_object());
        let wrong_kind = encode_for_path("/m", &[ping.encode().unwrap()]);
        let response = http_request(server.addr, "POST", "/m", &[], &wrong_kind).await;
        assert_eq!(response.status, 404);
        assert!(!server.hub.is_node_registered(NODE_ID));
    })
    .await;
}

/// Section 5.3: `HelloOk` is the business barrier.
#[tokio::test]
async fn an_open_before_hello_ok_is_refused_and_hello_ok_lifts_the_barrier() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;

        let open = OpenFields {
            request_id: [0x41; 16],
            stream_id: 1,
            proto: Proto::Tcp,
            destination: Destination::address("example.com", 443),
            via: Vec::new(),
        };
        let envelope = node.seal(MessageKind::Open, open.to_canonical(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![envelope], 1).await;
        let records = node.reply_records(&response);
        assert!(
            records
                .iter()
                .any(|record| record.kind == MessageKind::Reset),
            "an early Open must be reset, not answered: {records:?}"
        );
        assert!(!records
            .iter()
            .any(|record| record.kind == MessageKind::OpenResult));
        assert!(!server.hub.is_node_registered(NODE_ID));

        // Registering lifts the barrier, and the same Open is now answered.
        node.register(&server, Vec::new(), 2).await;
        assert!(server.hub.is_node_registered(NODE_ID));
        let result = node
            .open(
                &server,
                Destination::address("example.com", 443),
                Vec::new(),
                3,
            )
            .await;
        assert_eq!(
            result.status,
            OpenStatus::Denied,
            "an empty ACL denies everything (section 9.3)"
        );
        assert!(result.detail.contains("acl"), "{}", result.detail);
    })
    .await;
}

/// Section 7.6: a named service needs a matching ACL rule.
#[tokio::test]
async fn a_service_without_an_acl_rule_is_denied_and_nothing_is_dialled() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;
        node.register(
            &server,
            vec![ServiceRegistration {
                name: "web".to_string(),
                proto: Proto::Tcp,
                target: "127.0.0.1:8080".to_string(),
            }],
            1,
        )
        .await;

        let result = node
            .open(&server, Destination::service(NODE_ID, "web"), Vec::new(), 2)
            .await;
        assert_eq!(result.status, OpenStatus::Denied);
        assert_eq!(result.detail, "no acl rule permits this access");
        // The service is published, which proves the refusal came from the ACL
        // and not from a missing registration.
        assert_eq!(server.hub.registered_services(NODE_ID), vec!["web"]);
    })
    .await;
}

/// Section 7.6: with its own rule a published service resolves to the publishing
/// node's leg, and a service rule still grants no raw address access.
#[tokio::test]
async fn a_service_with_a_rule_resolves_and_a_service_rule_grants_no_raw_access() {
    within(async {
        let server = start_with(
            vec![rule(
                NODE_ID,
                AclAction::ConnectService,
                Some(NODE_ID),
                Some("web"),
            )],
            Vec::new(),
        )
        .await;
        let node = authenticate(&server).await;
        node.register(
            &server,
            vec![ServiceRegistration {
                name: "web".to_string(),
                proto: Proto::Tcp,
                target: "127.0.0.1:8080".to_string(),
            }],
            1,
        )
        .await;

        // The rule resolves the service, so the Hub bridges the leg to the
        // publishing node instead of refusing it: the answer comes only once
        // that node reports both halves, so this reply carries no
        // `OpenResult`. A refusal would have answered here.
        let records = node
            .open_reply(&server, Destination::service(NODE_ID, "web"), Vec::new(), 2)
            .await;
        assert!(
            !records
                .iter()
                .any(|record| record.kind == MessageKind::OpenResult),
            "a bridged Open must not be answered before the publishing node answers"
        );

        // The same rule must not admit a raw address in that node's view.
        let raw = node
            .open(
                &server,
                Destination::node_address(NODE_ID, "127.0.0.1", 22),
                Vec::new(),
                3,
            )
            .await;
        assert_eq!(raw.status, OpenStatus::Denied);
    })
    .await;
}

/// Section 7.6: `NodeAddressTarget` is denied until its own rule allows it.
#[tokio::test]
async fn a_node_address_target_needs_its_own_rule() {
    within(async {
        // Denied with no rule at all.
        let no_rules = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&no_rules).await;
        node.register(&no_rules, Vec::new(), 1).await;
        let denied = node
            .open(
                &no_rules,
                Destination::node_address(NODE_ID, "127.0.0.1", 22),
                Vec::new(),
                2,
            )
            .await;
        assert_eq!(denied.status, OpenStatus::Denied);

        // Admitted with a dedicated `connect_node_address` rule.
        let server = start_with(
            vec![rule(
                NODE_ID,
                AclAction::ConnectNodeAddress,
                Some(NODE_ID),
                None,
            )],
            Vec::new(),
        )
        .await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;
        // Its own rule admits the address, so the leg is bridged to the named
        // node and the answer waits for that node (section 7.6).
        let allowed = node
            .open_reply(
                &server,
                Destination::node_address(NODE_ID, "127.0.0.1", 22),
                Vec::new(),
                2,
            )
            .await;
        assert!(
            !allowed
                .iter()
                .any(|record| record.kind == MessageKind::OpenResult),
            "its own rule must admit the address into a bridge"
        );
    })
    .await;
}

/// Section 7.1: loops, duplicates, and over-long chains are refused, and a valid
/// chain is still validated rather than silently ignored.
#[tokio::test]
async fn via_chains_are_validated_and_never_silently_ignored() {
    within(async {
        let server = start_with(
            vec![
                rule(NODE_ID, AclAction::ConnectAddress, None, None),
                rule(NODE_ID, AclAction::Relay, Some("hop1"), None),
                rule(NODE_ID, AclAction::Relay, Some("hop2"), None),
                rule(NODE_ID, AclAction::Relay, Some("hop3"), None),
                rule(NODE_ID, AclAction::Relay, Some("hop4"), None),
                rule(NODE_ID, AclAction::Relay, Some("hop5"), None),
            ],
            vec!["hop1", "hop2", "hop3", "hop4", "hop5"],
        )
        .await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;

        let looped = node
            .open(
                &server,
                Destination::address("example.com", 443),
                vec![NODE_ID],
                2,
            )
            .await;
        assert_eq!(looped.status, OpenStatus::Denied);
        assert!(looped.detail.contains("loop"), "{}", looped.detail);

        let duplicated = node
            .open(
                &server,
                Destination::address("example.com", 443),
                vec!["hop1", "hop1"],
                3,
            )
            .await;
        assert_eq!(duplicated.status, OpenStatus::Denied);
        assert!(
            duplicated.detail.contains("repeat"),
            "{}",
            duplicated.detail
        );

        let too_long = node
            .open(
                &server,
                Destination::address("example.com", 443),
                vec!["hop1", "hop2", "hop3", "hop4", "hop5"],
                4,
            )
            .await;
        assert_eq!(too_long.status, OpenStatus::Denied);
        assert!(too_long.detail.contains("budget"), "{}", too_long.detail);

        // A valid, fully permitted chain is no longer refused as unimplemented:
        // the Hub resolves the first hop and bridges to it. `hop1` has no live
        // session in this test, so the answer is `Offline` naming that fact, which
        // is the evidence that the chain reached the bridge rather than being
        // rejected up front. A chain with a live hop is exercised end to end by
        // `crates/wsnet-node/tests/multihop.rs`.
        let relayed = node
            .open(
                &server,
                Destination::address("example.com", 443),
                vec!["hop1"],
                5,
            )
            .await;
        assert_eq!(
            relayed.status,
            OpenStatus::Offline,
            "a bridgeable chain must resolve its first hop: {}",
            relayed.detail
        );
        assert!(
            relayed.detail.contains("no live session"),
            "{}",
            relayed.detail
        );
    })
    .await;
}

/// A relay chain needs both gates of section 9.3.
#[tokio::test]
async fn a_chain_needs_relay_allow_and_a_relay_rule() {
    within(async {
        // `relay_allow` permits the hop, but no `relay` ACL rule exists.
        let server = start_with(
            vec![rule(NODE_ID, AclAction::ConnectAddress, None, None)],
            vec!["hop1"],
        )
        .await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;
        let result = node
            .open(
                &server,
                Destination::address("example.com", 443),
                vec!["hop1"],
                2,
            )
            .await;
        assert_eq!(result.status, OpenStatus::Denied);
        assert!(result.detail.contains("relaying"), "{}", result.detail);

        // Without `relay_allow` the same chain is refused earlier still.
        let server = start_with(
            vec![
                rule(NODE_ID, AclAction::ConnectAddress, None, None),
                rule(NODE_ID, AclAction::Relay, Some("hop1"), None),
            ],
            Vec::new(),
        )
        .await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;
        let result = node
            .open(
                &server,
                Destination::address("example.com", 443),
                vec!["hop1"],
                2,
            )
            .await;
        assert_eq!(result.status, OpenStatus::Denied);
        assert!(result.detail.contains("relay_allow"), "{}", result.detail);
    })
    .await;
}

/// Section 6.4: the configured profile paths are carriers in their own right.
#[tokio::test]
async fn profile_paths_accept_their_own_encoding() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;

        for (tag, (path, content_type)) in [
            (PAGE_PATH, "text/html; charset=utf-8"),
            ("/transport/script", "application/javascript"),
            ("/transport/style", "text/css; charset=utf-8"),
            ("/transport/api", "application/json"),
        ]
        .into_iter()
        .enumerate()
        {
            let body = encode_for_path(path, &[]);
            let proof = node.proof("POST", path, &body, 0x40 + tag as u8);
            let response = http_request(
                server.addr,
                "POST",
                path,
                &[(BIND_PROOF_HEADER, proof.as_str())],
                &body,
            )
            .await;
            assert_eq!(response.status, 200, "{path} refused a bound request");
            assert_eq!(
                response.header("content-type"),
                Some(content_type),
                "{path}"
            );
            assert_eq!(response.header("cache-control"), Some("no-store"), "{path}");
        }
    })
    .await;
}

/// Section 9.3: the Hub backend refuses to bind anywhere but loopback.
#[tokio::test]
async fn a_non_loopback_listen_is_refused_at_construction() {
    within(async {
        for listen in ["0.0.0.0:8443", "192.168.10.4:8443", "[::]:8443"] {
            let config = ServerConfig {
                server: ServerSection {
                    listen: listen.to_string(),
                    ..ServerSection::default()
                },
                ..ServerConfig::default()
            };
            let error = Hub::new(config, NodeSecrets::new().with(NODE_ID, KEY_ID, psk()))
                .expect_err("a non-loopback listen must be refused");
            assert!(error.to_string().contains("loopback"), "{listen}: {error}");
        }
    })
    .await;
}

/// Section 4.4: a WebSocket peer authenticates with one Text `Auth`, and only
/// then does the carrier accept Binary records.
#[tokio::test]
async fn a_websocket_bootstrap_authenticates_on_a_text_frame_then_carries_binary_records() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let mut socket = WebSocketClient::connect(server.addr, "/w").await;

        // The bootstrap frame is the unsealed Auth record, hex-encoded so that the
        // Text frame stays valid UTF-8.
        let fields = auth_fields(NODE_ID, [0x33; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        socket
            .send_text(&hex::encode(record.encode().unwrap()))
            .await;

        let (opcode, payload) = socket.read_frame().await.expect("an AuthOk frame");
        assert_eq!(opcode, OPCODE_TEXT);
        let authok_record = Record::decode(&hex::decode(&payload).unwrap()).unwrap();
        assert_eq!(authok_record.kind, MessageKind::AuthOk);
        verify_authok(&psk(), &fields.attempt_id, &mac, &authok_record.metadata).unwrap();
        let (authok, _) = AuthOkFields::from_canonical(&authok_record.metadata).unwrap();
        let node = NodeSession {
            ctx: EnvelopeContext::new(HUB_ID, authok.session_id, authok.session_epoch),
            keys: session_keys(&psk(), &fields, &authok),
            alloc: PacketNoAllocator::new(),
            session_id: authok.session_id,
            epoch: authok.session_epoch,
            expires_at: authok.expires_at,
            next_open: AtomicUsize::new(0),
            next_proof: AtomicUsize::new(0x80),
        };

        // After the bootstrap the carrier is Binary and carries sealed records.
        let hello = HelloFields {
            request_id: [0x31; 16],
            services: Vec::new(),
            capabilities: vec!["flow.credit".to_string()],
        };
        socket
            .send_binary(&node.seal(MessageKind::Hello, hello.to_canonical(), Vec::new()))
            .await;
        let (opcode, payload) = socket.read_frame().await.expect("a HelloOk frame");
        assert_eq!(opcode, OPCODE_BINARY);
        assert_eq!(node.open_envelope(&payload).kind, MessageKind::HelloOk);
        assert!(server.hub.is_node_registered(NODE_ID));

        // Section 5.3: losing the carrier releases the lease, and section 5.5's
        // session/epoch guard is what keeps such a teardown from touching a lease
        // that replaced it.
        socket
            .send_frame(OPCODE_CLOSE, &1000u16.to_be_bytes())
            .await;
        drop(socket);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while server.hub.is_node_registered(NODE_ID) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a closed carrier must release its node lease"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.hub.session_count(), 0);
    })
    .await;
}

/// A pre-authentication WebSocket failure must be a Close, never HTTP bytes.
#[tokio::test]
async fn a_bad_websocket_auth_is_closed_rather_than_answered_with_http() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let mut socket = WebSocketClient::connect(server.addr, "/w").await;
        let fields = auth_fields("ghost-node", [0x34; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        socket
            .send_text(&hex::encode(record.encode().unwrap()))
            .await;
        let (opcode, payload) = socket.read_frame().await.expect("a close frame");
        assert_eq!(opcode, OPCODE_CLOSE, "section 9.1 allows only a Close");
        assert!(
            !payload.starts_with(b"HTTP/") && !payload.starts_with(b"<!doc"),
            "no HTTP bytes may follow an upgrade"
        );
        assert!(!server.hub.is_node_registered("ghost-node"));
    })
    .await;
}

/// Section 4.3: the SSE downlink carries well-formed events.
#[tokio::test]
async fn sse_emits_a_well_formed_event_for_a_downlink_record() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;

        let proof = node.proof("GET", "/e", b"", 0x05);
        let mut conn = RawConn::connect(server.addr).await;
        conn.write(
            format!("GET /e HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        let head = conn
            .read_until(b"\r\n\r\n")
            .await
            .expect("the SSE head must arrive immediately");
        let head = String::from_utf8_lossy(&head).to_string();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: text/event-stream"),
            "{head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{head}"
        );
        assert!(
            conn.wait_for(b": connected\n\n", Duration::from_secs(5))
                .await,
            "the subscription must flush an opening event"
        );

        // A sealed Ping produces a sealed Pong on the downlink.
        let ping = node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![ping], 0x06).await;
        assert_eq!(response.status, 200);

        assert!(
            conn.wait_for(b"data: ", Duration::from_secs(5)).await,
            "the downlink must produce an SSE event"
        );
        let raw = std::mem::take(&mut conn.buf);
        let start = find(&raw, b"data: ").expect("an event payload");
        let end = find(&raw[start..], b"\n\n").expect("the event terminator");
        let event = &raw[start..start + end + 2];
        assert!(event.len() <= MAX_SSE_EVENT);

        let envelopes = sse::decode(event).expect("the event must decode as an SSE carrier");
        assert_eq!(envelopes.len(), 1);
        assert_eq!(node.open_envelope(&envelopes[0]).kind, MessageKind::Pong);
    })
    .await;
}

/// Section 6.2/6.7: a downlink record produced while no carrier is subscribed must
/// be retained for the next authenticated POST, not dropped with the fan-out.
///
/// This is the response-only fallback: with SSE unavailable there is nobody
/// subscribed between POST requests, and a broadcast `send` with no receivers used
/// to discard the record outright.
#[tokio::test]
async fn a_downlink_record_produced_with_no_carrier_is_retained_for_the_next_post() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;

        // No POST request is in flight and no SSE is subscribed, so this snapshot
        // is asynchronous downlink with no receiver.
        server.hub.broadcast_peer_lists();

        // A later bound POST must carry it, oldest first, rather than answering
        // with an empty batch.
        let ping = node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![ping], 0x07).await;
        assert_eq!(response.status, 200);
        let records = node.reply_records(&response);
        assert!(
            records.iter().any(|record| record.kind == MessageKind::PeerList),
            "the retained record must be delivered: {records:?}"
        );

        // It is delivered once: the next request has nothing retained left.
        let ping = node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![ping], 0x08).await;
        let records = node.reply_records(&response);
        assert!(
            !records.iter().any(|record| record.kind == MessageKind::PeerList),
            "a retained record must not be delivered twice: {records:?}"
        );
    })
    .await;
}

/// Section 7.3: a node that lost a downlink record asks for it back, and the Hub
/// re-sends it as a *new* record with the same stream, offset and payload.
///
/// The point of the new record is that the transport layer drops a repeated
/// envelope as a replay, so a retransmit that reused its envelope would never
/// arrive. That is observable here without trusting anything internal: the
/// cleartext header of a sealed envelope carries the `packet_no`, so a re-send
/// must differ there and match everywhere else.
#[tokio::test]
async fn a_resume_makes_the_hub_resend_the_missing_block_as_a_new_record() {
    within(async {
        // The Hub dials loopback for this leg, which section 9.3 only allows with
        // an explicit address rule.
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let server = start_with(vec![acl], Vec::new()).await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;

        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
        let echo_addr = echo.local_addr().expect("bound");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let stream_id = 1u64;
        let destination = Destination::address("127.0.0.1", echo_addr.port());

        // The downlink subscription is installed before the open, so every record the
        // Hub produces for this stream has a carrier waiting for it. A Hub exit
        // answers from its own task rather than inside the POST that asked for it, so
        // the reply is read off the subscription instead of racing a drain.
        let proof = node.proof("GET", "/e", b"", 0x21);
        let mut conn = RawConn::connect(server.addr).await;
        conn.write(
            format!("GET /e HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        let head = conn
            .read_until(b"\r\n\r\n")
            .await
            .expect("the SSE head must arrive");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));

        let sequence = node.next_open.fetch_add(1, Ordering::SeqCst);
        let mut request_id = [0x41u8; 16];
        request_id[..8].copy_from_slice(&sequence.to_be_bytes());
        let open = OpenFields {
            request_id,
            stream_id,
            proto: Proto::Tcp,
            destination,
            via: Vec::new(),
        };
        let response = node
            .post_one(
                &server,
                node.seal(MessageKind::Open, open.to_canonical(), Vec::new()),
            )
            .await;
        assert_eq!(response.status, 200);

        assert!(
            conn.wait_for(b"data: ", Duration::from_secs(10)).await,
            "a Hub exit answers on the downlink"
        );
        let answered = drain_sse_events(&mut conn)
            .into_iter()
            .map(|envelope| node.open_envelope(&envelope))
            .find(|record| record.kind == MessageKind::OpenResult)
            .expect("the open must be answered");
        let result = OpenResultFields::from_canonical(&answered.metadata).expect("OpenResult");
        assert_eq!(result.status, OpenStatus::Ok, "{result:?}");

        // Send one payload and read the record the target echoed back.
        let data = DataFields {
            stream_id,
            offset: 0,
        };
        let response = node
            .post_one(
                &server,
                node.seal(MessageKind::Data, data.to_canonical(), b"recover me".to_vec()),
            )
            .await;
        assert_eq!(response.status, 200);

        let original = read_sse_data(&mut conn, &node, stream_id).await;
        let packet_no_of = |envelope: &[u8]| u64::from_be_bytes(envelope[17..25].try_into().unwrap());
        let opened = node.open_envelope(&original);
        let echoed = DataFields::from_canonical(&opened.metadata).expect("Data metadata");
        assert_eq!(echoed.stream_id, stream_id);
        assert_eq!(
            opened.payload.as_slice(),
            b"recover me".as_slice(),
            "the target echoed what was sent"
        );
        let first_packet_no = packet_no_of(&original);

        // The node never received that record, so it asks for everything from the
        // offset it does hold contiguously.
        let resume = ResumeFields {
            stream_id,
            received_offset: echoed.offset,
        };
        let response = node
            .post_one(
                &server,
                node.seal(MessageKind::Resume, resume.to_canonical(), Vec::new()),
            )
            .await;
        assert_eq!(response.status, 200);

        let resent = read_sse_data(&mut conn, &node, stream_id).await;
        let opened = node.open_envelope(&resent);
        assert_eq!(opened.kind, MessageKind::Data);
        let again = DataFields::from_canonical(&opened.metadata).expect("Data metadata");
        assert_eq!(
            (again.stream_id, again.offset),
            (stream_id, echoed.offset),
            "a re-send keeps the stream and offset"
        );
        assert_eq!(
            opened.payload.as_slice(),
            b"recover me".as_slice(),
            "a re-send keeps the payload"
        );
        assert_ne!(
            packet_no_of(&resent),
            first_packet_no,
            "a re-send must be a new record, not the envelope the transport already saw"
        );
    })
    .await;
}

/// Section 7.3: a `Resume` for a stream this session no longer owns is ignored.
///
/// A stale request for a finished stream is a race, not a protocol violation, so
/// answering it with a `Reset` would turn a harmless late record into a killed
/// stream — the same reasoning that keeps a `Reset` from being answered with a
/// `Reset`.
#[tokio::test]
async fn a_resume_for_an_unknown_stream_is_ignored_rather_than_reset() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;

        let resume = ResumeFields {
            stream_id: 9_999,
            received_offset: 0,
        };
        let response = node
            .post_sealed(
                &server,
                "/m",
                vec![node.seal(MessageKind::Resume, resume.to_canonical(), Vec::new())],
                0x31,
            )
            .await;
        assert_eq!(response.status, 200);
        assert!(
            node.reply_records(&response).is_empty(),
            "an unknown stream has nothing to answer with, and must not be reset"
        );

        // The session is still usable, which a Reset would have ended.
        let ping = node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![ping], 0x32).await;
        assert_eq!(response.status, 200);
        assert!(node
            .reply_records(&response)
            .iter()
            .any(|record| record.kind == MessageKind::Pong));
    })
    .await;
}

/// Section 9.1: an unbound SSE subscription is refused before any headers.
#[tokio::test]
async fn an_unbound_sse_subscription_is_refused_with_the_site_failure() {    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let response = http_request(server.addr, "GET", "/e", &[], b"").await;
        assert_eq!(response.status, 404);
        assert_eq!(
            response.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert!(response.header("content-type").is_some());
        assert!(!response
            .header("content-type")
            .unwrap_or_default()
            .contains("event-stream"));
    })
    .await;
}

/// Section 6.5: unknown paths get the site's real 404, and reserved paths are
/// never served by it.
#[tokio::test]
async fn unknown_paths_use_the_site_404_and_reserved_paths_are_not_served_by_it() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;

        let home = http_request(server.addr, "GET", "/", &[], b"").await;
        assert_eq!(home.status, 200);
        assert_eq!(
            home.header("content-type"),
            Some("text/html; charset=utf-8")
        );

        let missing = http_request(server.addr, "GET", "/no/such/page", &[], b"").await;
        assert_eq!(missing.status, 404);
        assert!(missing.body.len() <= MAX_SITE_RESOURCE);
        assert!(String::from_utf8_lossy(&missing.body).contains("404"));

        let robots = http_request(server.addr, "GET", "/robots.txt", &[], b"").await;
        assert_eq!(robots.status, 200);
        assert!(robots.header("cache-control").unwrap().contains("max-age"));

        // Reserved paths are the proxy's, never the site's.
        for path in [
            "/m",
            "/e",
            "/w",
            "/transport/page",
            "/transport/script",
            "/transport/style",
            "/transport/api",
        ] {
            assert!(
                server.hub.site().route(path).is_none(),
                "{path} must be reserved"
            );
        }
        assert_eq!(server.hub.site().route("/nope").unwrap().status, 404);

        // `GET /m` is not a carrier request at all.
        let wrong_method = http_request(server.addr, "GET", "/m", &[], b"").await;
        assert_eq!(wrong_method.status, 405);
    })
    .await;
}

/// Section 9.2 and section 4.3: bodies are bounded before they are decoded, and
/// every response stays inside its budget.
#[tokio::test]
async fn oversized_bodies_and_failures_stay_inside_their_limits() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;

        // Past the POST batch byte cap.
        let oversized_batch = vec![0u8; MAX_POST_BATCH_BYTES + 1];
        let response = http_request(server.addr, "POST", "/m", &[], &oversized_batch).await;
        assert_eq!(response.status, 404);
        assert!(response.body.len() <= FAILURE_MAX_BODY);

        // A single envelope past the per-record cap, inside a legal batch size.
        let mut body = Vec::new();
        let declared = (MAX_CARRIER_RECORD + 1) as u32;
        body.extend_from_slice(&declared.to_be_bytes());
        body.extend_from_slice(&vec![0u8; MAX_CARRIER_RECORD + 1]);
        let response = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(response.status, 404);
        assert!(response.body.len() <= FAILURE_MAX_BODY);

        // A body past the HTTP read bound is refused too; the exchange may end at
        // the socket instead of with a response, which is equally a refusal.
        let too_long = vec![0u8; MAX_HTTP_BODY + 4096];
        let attempt = tokio::time::timeout(
            Duration::from_secs(10),
            http_request_or_refused(server.addr, "POST", "/m", &too_long),
        )
        .await;
        match attempt {
            Ok(Some(response)) => {
                assert_ne!(response.status, 200);
                assert!(response.body.len() <= FAILURE_MAX_BODY);
            }
            Ok(None) => {}
            Err(_) => panic!("the hub hung on an oversized body"),
        }

        // An ordinary batch response is inside the batch budget.
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;
        let response = node.hello(&server, Vec::new(), 2).await;
        assert!(response.body.len() <= MAX_POST_BATCH_BYTES);
    })
    .await;
}

// ---------------------------------------------------------------------------
// A minimal RFC 6455 client
// ---------------------------------------------------------------------------

const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;

struct WebSocketClient {
    conn: RawConn,
}

impl WebSocketClient {
    async fn connect(addr: SocketAddr, path: &str) -> Self {
        Self::connect_with(addr, path, None).await
    }

    /// A **bound** upgrade: the same session, on a second carrier (section 6.2).
    ///
    /// `GET /w` accepts either the `Auth` bootstrap or a bind proof, and the proof
    /// form never owns the session — so a test can add a carrier to an existing
    /// session and drop it again without tearing anything down.
    async fn connect_bound(addr: SocketAddr, path: &str, proof: &str) -> Self {
        Self::connect_with(addr, path, Some(proof)).await
    }

    async fn connect_with(addr: SocketAddr, path: &str, proof: Option<&str>) -> Self {
        let mut conn = RawConn::connect(addr).await;
        // The RFC 6455 example nonce decodes to exactly 16 bytes.
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let proof = match proof {
            Some(proof) => format!("{BIND_PROOF_HEADER}: {proof}\r\n"),
            None => String::new(),
        };
        conn.write(
            format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{proof}\r\n"
            )
            .as_bytes(),
        )
        .await;
        let head = conn
            .read_until(b"\r\n\r\n")
            .await
            .expect("an upgrade response");
        let head_text = String::from_utf8_lossy(&head).to_string();
        assert!(
            head_text.starts_with("HTTP/1.1 101"),
            "the upgrade must succeed: {head_text}"
        );
        WebSocketClient { conn }
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) {
        // A client frame must be masked.
        let mask = [0x37u8, 0x11, 0x5A, 0x9C];
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[index % 4]);
        }
        self.conn.write(&frame).await;
    }

    async fn send_text(&mut self, text: &str) {
        self.send_frame(OPCODE_TEXT, text.as_bytes()).await;
    }

    async fn send_binary(&mut self, payload: &[u8]) {
        self.send_frame(OPCODE_BINARY, payload).await;
    }

    /// Waits for one `OpenResult` on `stream_id` among the records this carrier carries.
    ///
    /// A bound WebSocket is a *downlink*, not a request/response carrier: everything the
    /// session produces arrives as a Binary frame here, so a test that reads an answer
    /// off this socket is using it the way the design intends rather than polling a
    /// reply. Non-record frames (`Ping`, `Pong`, `Close`) and other message kinds are
    /// skipped rather than treated as failure — a `Progress` or `PeerList` may be
    /// interleaved with the answer.
    async fn read_open_result(&mut self, node: &NodeSession, stream_id: u64) -> OpenResultFields {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "no OpenResult arrived for stream {stream_id}");
            let Some((opcode, payload)) =
                tokio::time::timeout(left, self.read_frame()).await.unwrap_or(None)
            else {
                panic!("the carrier closed before answering stream {stream_id}");
            };
            if opcode != OPCODE_BINARY {
                continue;
            }
            let record = node.open_envelope(&payload);
            if record.kind != MessageKind::OpenResult {
                continue;
            }
            let fields =
                OpenResultFields::from_canonical(&record.metadata).expect("OpenResult metadata");
            if fields.stream_id == stream_id {
                return fields;
            }
        }
    }

    async fn read_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let head = self.conn.read_exactly(2).await?;
        let opcode = head[0] & 0x0F;
        let masked = head[1] & 0x80 != 0;
        let mut len = u64::from(head[1] & 0x7F);
        if len == 126 {
            let bytes = self.conn.read_exactly(2).await?;
            len = u64::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        } else if len == 127 {
            let bytes = self.conn.read_exactly(8).await?;
            let mut array = [0u8; 8];
            array.copy_from_slice(&bytes);
            len = u64::from_be_bytes(array);
        }
        let mask = if masked {
            Some(self.conn.read_exactly(4).await?)
        } else {
            None
        };
        let mut payload = self.conn.read_exactly(len as usize).await?;
        if let Some(mask) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        Some((opcode, payload))
    }
}

// ---------------------------------------------------------------------------
// Section 9.3 end to end
// ---------------------------------------------------------------------------

/// Opens one address destination through a fresh Hub and returns the connection,
/// the node, and the `OpenResult` the Hub produced for it.
///
/// A Hub exit answers from its own task rather than inside the POST that asked for
/// it, so the answer is read off an SSE downlink installed *before* the `Open`:
/// otherwise the record would be produced with no carrier waiting for it.
async fn open_address_through_hub(
    acl: Vec<AclRule>,
    destination: Destination,
    tag: u8,
) -> (TestServer, NodeSession, RawConn, OpenResultFields) {
    let server = start_with(acl, Vec::new()).await;
    let node = authenticate(&server).await;
    node.register(&server, Vec::new(), tag).await;

    // A bind proof is single-use, so the proof gets its own nonce: reusing the
    // registration's tag would be refused as a replay before any `Open` is read.
    let proof = node.proof("GET", "/e", b"", tag.wrapping_add(0x40));
    let mut conn = RawConn::connect(server.addr).await;
    conn.write(
        format!("GET /e HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let head = conn
        .read_until(b"\r\n\r\n")
        .await
        .expect("the SSE head must arrive");
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));

    let sequence = node.next_open.fetch_add(1, Ordering::SeqCst);
    let mut request_id = [0x41u8; 16];
    request_id[..8].copy_from_slice(&sequence.to_be_bytes());
    let open = OpenFields {
        request_id,
        stream_id: 1,
        proto: Proto::Tcp,
        destination,
        via: Vec::new(),
    };
    let response = node
        .post_one(
            &server,
            node.seal(MessageKind::Open, open.to_canonical(), Vec::new()),
        )
        .await;
    assert_eq!(response.status, 200);

    // The answer can arrive either way and both are correct: a refusal is quick
    // enough that the reply's own drain picks the record up, while a finished dial
    // answers from the exit task after the reply has gone out. Accepting both is not
    // laxness — the test is about *what* the answer says, and both carriers are the
    // same session.
    if let Some(fields) = NodeSession::open_result_in(&node.reply_records(&response)) {
        return (server, node, conn, fields);
    }

    // A *refused* `Open` can be answered by the exit task after the reply has already
    // gone out, so the answer may arrive on the SSE downlink instead of in the POST
    // that asked for it. Reading it off the subscription is not a workaround: it is
    // how section 6.2 delivers anything an asynchronous task produces.
    //
    // The loop must *read the socket* between drains. Waiting on `b"\n\n"` does not
    // work here and the reason is worth keeping: the SSE body's first item is the
    // `: connected` comment, so the frame boundary this test would wait for is already
    // in the buffer from the moment the subscription starts. `RawConn::wait_for`
    // returns immediately, the drain sees nothing new, and the loop spins — which in a
    // test would have shown up as nothing more informative than "no answer", because
    // the answer was sitting unread on the socket the whole time.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        tokio::time::timeout(Duration::from_millis(200), conn.fill())
            .await
            .unwrap_or(false);
        for envelope in drain_sse_events(&mut conn) {
            let record = node.open_envelope(&envelope);
            if record.kind == MessageKind::OpenResult {
                let fields =
                    OpenResultFields::from_canonical(&record.metadata).expect("OpenResult");
                return (server, node, conn, fields);
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the Hub never answered the Open, in the reply or on the downlink"
        );
    }
}

/// Section 9.3 at the two places a rebind would have to get through, end to end.
///
/// The first gate sees a *name*, which cannot be checked: `AclQuery::ip` is `None`
/// while the destination is still `localhost`. The second gate sees each resolved
/// candidate and classifies it. This test drives both with the same name and the
/// same address, and the only difference between the two halves is whether the
/// operator wrote the range down.
///
/// * A rule that names the host but no CIDR plans the route and is then refused at
///   the resolved candidate, with the class named in the detail. That refusal is the
///   point: a name resolving into loopback space is exactly how a rebind into a local
///   service would look, and an allowlist entry that named the host must not be
///   enough to reach it.
/// * Adding a rule that writes `127.0.0.1/32` down admits the same name, and bytes
///   actually flow. Without this half the first assertion would also pass for a Hub
///   that simply could not dial at all, which is why both halves are here.
#[tokio::test]
async fn a_name_resolving_into_special_space_needs_the_range_written_down() {
    within(async {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
        let port = echo.local_addr().expect("bound").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        // (1) The host is named; no range is written down.
        let mut by_name = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        by_name.ports = Some(vec![port]);
        let (server, _node, _conn, refused) =
            open_address_through_hub(vec![by_name.clone()], Destination::address("localhost", port), 1)
                .await;
        assert_eq!(
            refused.status,
            OpenStatus::Denied,
            "a name that resolves into loopback space must not be dialled on a \
             host-only rule: {refused:?}"
        );
        assert!(
            refused.detail.contains("egress refused") && refused.detail.contains("loopback"),
            "the refusal must name the address class it refused: {}",
            refused.detail
        );
        end_hub(server).await;

        // (2) The same name, plus a rule that writes the range down.
        let mut range = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        range.host_cidr = Some("127.0.0.1/32".to_string());
        range.ports = Some(vec![port]);
        let (server, node, mut conn, admitted) = open_address_through_hub(
            vec![by_name, range],
            Destination::address("localhost", port),
            2,
        )
        .await;
        assert_eq!(
            admitted.status,
            OpenStatus::Ok,
            "with the range written down the same name must be admitted: {admitted:?}"
        );

        // And the leg really carries bytes, so `Ok` is not just an answer shape.
        let data = DataFields {
            stream_id: 1,
            offset: 0,
        };
        let response = node
            .post_one(
                &server,
                node.seal(
                    MessageKind::Data,
                    data.to_canonical(),
                    b"rebind shape".to_vec(),
                ),
            )
            .await;
        assert_eq!(response.status, 200);
        let echoed = read_sse_data(&mut conn, &node, 1).await;
        let opened = node.open_envelope(&echoed);
        assert_eq!(
            opened.payload.as_slice(),
            b"rebind shape".as_slice(),
            "the target echoed what was sent"
        );

        end_hub(server).await;
    })
    .await;
}

/// §5.2 across two carriers: the retry finds the operation on the same session.
///
/// The identity §5.2 makes at-most-once is `(request_id, content)`, scoped to one Hub
/// and epoch — a *session*, not a carrier. A node whose `OpenResult` was lost may ask
/// again, and section 6.2 lets that second attempt arrive on a different carrier of the
/// same session. So the retry has to be answered from the session's operation table and
/// the target must not be dialled again.
///
/// What that answer *is* matters, and it is not the original success. §7.1 gives a
/// stream to one leg, so replaying a cached success onto the retry's new stream id would
/// put two callers on one socket; the Hub reports a conflict instead, which is the
/// at-most-once guarantee §5.2 actually makes. The two halves of the test therefore pin
/// two different things: the same id with the same content is answered from the table
/// with *that* conflict, and the same id with different content is answered with the
/// "id not available" conflict — while in both cases the dial count stays at one. A Hub
/// that ignored the table would dial again and answer `Ok`, which is exactly the shape
/// this test exists to rule out.
#[tokio::test]
async fn a_retried_open_on_a_second_carrier_is_answered_from_the_session_table() {
    within(async {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
        let port = echo.local_addr().expect("bound").port();
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        acl.ports = Some(vec![port]);
        let server = start_with(vec![acl], Vec::new()).await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;

        let destination = Destination::address("127.0.0.1", port);
        let request_id = [0x5Au8; 16];
        let stream_id = 9u64;

        // The first attempt travels on a WebSocket carrier bound to the session.
        let proof = node.proof("GET", "/w", b"", 0x30);
        let mut socket = WebSocketClient::connect_bound(server.addr, "/w", &proof).await;
        let open = OpenFields {
            request_id,
            stream_id,
            proto: Proto::Tcp,
            destination: destination.clone(),
            via: Vec::new(),
        };
        socket
            .send_binary(&node.seal(MessageKind::Open, open.to_canonical(), Vec::new()))
            .await;

        // A Hub exit answers from its own task, so the answer arrives on the downlink
        // rather than in a reply to the record that asked.
        let answered = socket.read_open_result(&node, stream_id).await;
        assert_eq!(answered.status, OpenStatus::Ok, "{answered:?}");
        assert_eq!(answered.request_id, request_id);
        assert_eq!(dials.load(Ordering::SeqCst), 1, "the first Open dials once");

        // The retry travels on the POST carrier: same session, same operation, and a
        // *new* stream id — which is what a retry really looks like, because the client
        // that lost the answer never got a stream to keep. That id is also what makes the
        // dial count below the real discriminator: a Hub that ignored the table would
        // claim this fresh id successfully and dial the target again.
        let records = node
            .open_reply_as(
                &server,
                request_id,
                stream_id + 1,
                Proto::Tcp,
                destination.clone(),
                Vec::new(),
                0x31,
            )
            .await;
        // The dial count is asserted before the answer is parsed, and after a short
        // settle. Both halves of that matter: a "the target was not dialled again"
        // assertion that runs before the second dial could have happened passes by luck
        // rather than by property, and asserting it *after* the answer would mean a
        // regressed Hub fails on the missing answer instead of on the extra connection —
        // the wrong diagnosis for the same bug. 300 ms is far longer than the loopback
        // dial this would catch.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "the retry dialled the target a second time"
        );
        let cached = NodeSession::open_result_of(&records);
        assert_eq!(
            cached.status,
            OpenStatus::Conflict,
            "a retry on another carrier must be answered from the table, and a cached \
             success is not replayed as one: {cached:?}"
        );
        assert!(
            cached.detail.contains("already completed"),
            "the answer must be the cached-outcome conflict, not a fresh dial: {}",
            cached.detail
        );
        assert_eq!(cached.request_id, request_id);

        // Same id, different content: §5.2's other refusal, and nothing dials either.
        let other = Destination::address("127.0.0.1", port.wrapping_add(1));
        let records = node
            .open_reply_as(
                &server,
                request_id,
                stream_id + 3,
                Proto::Tcp,
                other,
                Vec::new(),
                0x32,
            )
            .await;
        let conflict = NodeSession::open_result_of(&records);
        assert_eq!(
            conflict.status,
            OpenStatus::Conflict,
            "a reused id with different content must be refused: {conflict:?}"
        );
        assert!(
            conflict.detail.contains("not available"),
            "a content mismatch is a different refusal from a retry: {}",
            conflict.detail
        );
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "a conflicting retry must not dial anything"
        );

        drop(socket);
        end_hub(server).await;
    })
    .await;
}

/// §7.4's duplicate suppression at a **Hub exit**, which is where the rule was missing.
///
/// The node exit has suppressed repeated `datagram_id`s since the deduction work; the
/// Hub exit did not, and the asymmetry is worth spelling out because "the caller must
/// already dedupe" is the wrong answer in a way that is easy to miss. Nothing upstream
/// *can*: the session layer drops a replayed **envelope** by `packet_no` (§4.2), but a
/// datagram that arrives with an id already used is a fresh, valid record — its id is
/// the only thing that says "you have seen this datagram", and §7.4 puts that meaning
/// on the id rather than on the envelope. So the check belongs wherever a datagram
/// becomes an effect, and a Hub exit is exactly that.
///
/// What makes the test decisive is the third datagram. Two records with the same id are
/// only evidence of suppression if a *different* id still gets through: a route that
/// delivered nothing at all would satisfy "the target saw it once" by accident. The
/// `recv_from` count is therefore taken before and after, and the target echoes, so the
/// datagram is known to have arrived rather than merely been sent.
#[tokio::test]
async fn a_hub_exit_delivers_a_repeated_datagram_id_once() {
    within(async {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind the udp echo");
        let port = echo.local_addr().expect("echo addr").port();
        let received = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&received);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 2048];
            while let Ok((len, from)) = echo.recv_from(&mut buffer).await {
                counted.fetch_add(1, Ordering::SeqCst);
                if echo.send_to(&buffer[..len], from).await.is_err() {
                    break;
                }
            }
        });

        // The Hub is the exit here (`via` is empty), so the Hub dials the target and
        // its own egress rules are the ones that must permit it.
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        acl.ports = Some(vec![port]);
        acl.proto = Some(Proto::Udp);
        let server = start_with(vec![acl], Vec::new()).await;
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;

        let stream_id = 7u64;
        let proof = node.proof("GET", "/w", b"", 0x40);
        let mut socket = WebSocketClient::connect_bound(server.addr, "/w", &proof).await;
        let open = OpenFields {
            request_id: [0x77u8; 16],
            stream_id,
            proto: Proto::Udp,
            destination: Destination::address("127.0.0.1", port),
            via: Vec::new(),
        };
        socket
            .send_binary(&node.seal(MessageKind::Open, open.to_canonical(), Vec::new()))
            .await;
        let answered = socket.read_open_result(&node, stream_id).await;
        assert_eq!(answered.status, OpenStatus::Ok, "the route must open: {answered:?}");

        // Each record is sealed separately, so the session layer sees two *different*
        // envelopes and cannot be what refuses the second one.
        let datagram = |datagram_id: u64, payload: &[u8]| {
            let fields = DatagramFields {
                stream_id,
                association_id: 0x21,
                datagram_id,
                host: "127.0.0.1".to_string(),
                port,
                remaining_ttl_ms: 5_000,
            };
            node.seal(MessageKind::Datagram, fields.to_canonical(), payload.to_vec())
        };

        let wait_for = |wanted: usize| {
            let received = Arc::clone(&received);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while received.load(Ordering::SeqCst) < wanted {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "the exit never delivered datagram {wanted} of the route"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };

        socket.send_binary(&datagram(1, b"one")).await;
        wait_for(1).await;

        // The same id again. §7.4's unit is the id, so this must not reach the target.
        socket.send_binary(&datagram(1, b"one")).await;
        // A different id, which must reach it — otherwise "the target saw it once" would
        // also be satisfied by a route that delivers nothing.
        socket.send_binary(&datagram(2, b"two")).await;
        wait_for(2).await;
        // Give a second delivery of id 1 time to arrive before concluding it did not.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            received.load(Ordering::SeqCst),
            2,
            "the duplicate id must be suppressed: two ids, two datagrams at the target"
        );

        drop(socket);
        end_hub(server).await;
    })
    .await;
}