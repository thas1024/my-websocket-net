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
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wsnet_auth_store::STORAGE_RECOVERY_MARGIN_SECS;

use wsnet_config::{ServerConfig, ServerSection};
use wsnet_crypto::{open, seal, Direction, EnvelopeContext, PacketNoAllocator, Psk, SessionKeys};
use wsnet_hub::{
    binding_mac, body_hash, BindProof, BindTarget, EntryLimits, Hub, HubTaskCounts, NodeSecrets,
    ProfilePaths, BIND_PROOF_HEADER, CONTROL_SUBSCRIBER_SLOTS, DATA_POST_SUBSCRIBER_SLOTS,
    DOWNLINK_SUBSCRIBER_CAPACITY,
};
use wsnet_limits::{
    AUTH_NONCE_ENTRY_COST, AUTH_NONCE_MEMORY_BUDGET, AUTH_NONCE_PER_NODE_MAX, AUTH_WINDOW_MAX_SECS,
    AUTH_WINDOW_MIN_SECS, CARRIER_GRACE_SECS, FAILURE_MAX_BODY, MAX_CARRIER_RECORD, MAX_HTTP_BODY,
    MAX_POST_BATCH_BYTES, MAX_SITE_RESOURCE, MAX_SSE_EVENT,
};
use wsnet_protocol::{Canonical, MessageKind, Record};
use wsnet_routing::{AclAction, AclRule, Destination, Proto};
use wsnet_session::{
    auth_mac, session_keys, verify_authok, AuthFields, AuthOkFields, ByeFields, DataFields,
    DatagramFields, FinFields, HelloFields, HelloOkFields, OpenFields, OpenResultFields,
    OpenStatus, ReadyFields, ResumeFields, ServiceRegistration,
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
const PAGE_PATH: &str = "/static/app.html";
const SCRIPT_PATH: &str = "/static/app.js";
const STYLE_PATH: &str = "/static/app.css";
const JSON_PATH: &str = "/api/events";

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
    /// The same, reached over the network so two *hosts* can share it. Hubs on the
    /// same test host share the explicit local witness path.
    Networked(String, PathBuf),
}

async fn start_with(acl: Vec<AclRule>, relay_allow: Vec<&str>) -> TestServer {
    start_hub(acl, relay_allow, None, None).await
}

/// A directory that no other test shares, for a test that needs real files.
fn scratch_dir(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let unique = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("wsnet-hub-{name}-{}-{unique}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
        panic!(
            "cannot create the scratch directory {}: {error}",
            dir.display()
        )
    });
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
    start_hub_with_entry_limits(acl, relay_allow, profiles, placement, None).await
}

/// The same, with an explicit R13 entry-resource policy.
///
/// `None` uses the production default, which is one process-wide boundary shared
/// by every default Hub in the test binary. `Some(limits)` deliberately builds an
/// isolated boundary so a small capacity can be driven deterministically without
/// starving the other tests in the same process.
async fn start_hub_with_entry_limits(
    acl: Vec<AclRule>,
    relay_allow: Vec<&str>,
    profiles: Option<ProfilePaths>,
    placement: NoncePlacement,
    limits: Option<EntryLimits>,
) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (nonce_store, nonce_db, nonce_dsn, nonce_witness) = match placement {
        NoncePlacement::Memory => (None, None, None, None),
        NoncePlacement::Log(path) => (Some(path), None, None, None),
        NoncePlacement::SharedDb(path) => (None, Some(path), None, None),
        NoncePlacement::Networked(dsn, witness) => (None, None, Some(dsn), Some(witness)),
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
            auth_nonce_witness: nonce_witness,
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
    let hub = Arc::new(match (profiles, limits) {
        (Some(profiles), _) => Hub::with_profiles(config, secrets, profiles).unwrap(),
        (None, Some(limits)) => Hub::with_entry_limits(config, secrets, limits).unwrap(),
        (None, None) => Hub::new(config, secrets).unwrap(),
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

    /// One bounded read: the bytes that arrived inside `budget`, or empty when
    /// nothing arrived (timeout, clean close or error all read as "nothing").
    ///
    /// This is deliberately *not* "did the socket close": it answers "how many
    /// response bytes did the peer write", which is exactly what a pre-HTTP
    /// refusal must answer with zero.
    async fn read_within(&mut self, budget: Duration) -> Vec<u8> {
        let mut chunk = [0u8; 8192];
        match tokio::time::timeout(budget, self.stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => Vec::new(),
            Ok(Ok(n)) => chunk[..n].to_vec(),
        }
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

/// Every raw envelope carried by one `/m` response body, in delivery order.
///
/// Section 6.2 routes accounted business through the session's ONE nominated
/// carrier, and an authenticated POST response is that carrier whenever it has
/// items to deliver. Those bytes are real delivery, not a copy to be discarded.
fn response_envelopes(response: &HttpResponse) -> Vec<Vec<u8>> {
    post::decode(&response.body).expect("the reply is a POST batch")
}

/// Whether one raw envelope is a `Data` record for `stream_id`.
fn is_data_for(node: &NodeSession, envelope: &[u8], stream_id: u64) -> bool {
    let record = node.open_envelope(envelope);
    if record.kind != MessageKind::Data {
        return false;
    }
    DataFields::from_canonical(&record.metadata).is_ok_and(|fields| fields.stream_id == stream_id)
}

/// The first record in a POST response's body that `want` accepts.
fn response_record(
    response: &HttpResponse,
    node: &NodeSession,
    want: impl Fn(&Record) -> bool,
) -> Option<Record> {
    response_envelopes(response)
        .into_iter()
        .map(|envelope| node.open_envelope(&envelope))
        .find(|record| want(record))
}

/// Waits for the next downlink record on `conn` that `want` accepts.
async fn read_sse_record(
    conn: &mut RawConn,
    node: &NodeSession,
    want: impl Fn(&Record) -> bool,
) -> Record {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        for envelope in drain_sse_events(conn) {
            let record = node.open_envelope(&envelope);
            if want(&record) {
                return record;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the expected record never arrived on the downlink"
        );
        conn.wait_for(b"\n\n", Duration::from_secs(10)).await;
    }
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
        attempt_id: nonce[..16].try_into().expect("16-byte attempt id"),
        candidate_group_id: [0x12; 16],
        ts: now_secs(),
        nonce,
        capabilities: vec![
            "flow.credit".to_string(),
            "carrier.post".to_string(),
            "carrier.ws".to_string(),
            "carrier.sse".to_string(),
            wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
            wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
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
        SCRIPT_PATH => profile::TemplateProfile::JS.encode(envelopes).unwrap(),
        STYLE_PATH => profile::TemplateProfile::CSS.encode(envelopes).unwrap(),
        JSON_PATH => profile::json::encode(envelopes).unwrap(),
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
        self.hello_with(
            server,
            services,
            &[
                "flow.credit",
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0],
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1],
            ],
            tag,
        )
        .await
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
                let resets: Vec<_> = records
                    .iter()
                    .filter(|record| record.kind == MessageKind::Reset)
                    .map(|record| {
                        wsnet_session::ResetFields::from_canonical(&record.metadata)
                            .expect("Reset metadata")
                    })
                    .collect();
                panic!(
                    "a refused Open is answered in this very reply, but the reply carried \
                     {:?}; decoded resets={resets:?}",
                    records.iter().map(|record| record.kind).collect::<Vec<_>>()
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
            1 + 2 * sequence as u64,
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
            capabilities: vec![
                "flow.credit".to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
            ],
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

/// A previously accepted Auth cannot be revived by deleting and recreating the SQLite
/// authority. A genuinely fresh Auth is held too until the recorded recovery interval
/// expires; this exercises the Hub admission path, not only the store API.
#[tokio::test]
async fn a_rebuilt_sqlite_authority_holds_old_and_new_auth() {
    within(async {
        let dir = scratch_dir("sqlite-rebuilt-auth");
        let db = dir.join("auth-nonces.db");

        let mut old_fields = auth_fields(NODE_ID, [0x7a; 32]);
        old_fields.attempt_id = [0x31; 16];
        let old_mac = auth_mac(&psk(), &old_fields);
        let old_record = Record::new(MessageKind::Auth, old_fields.to_canonical(&old_mac));
        let old_body = encode_for_path("/m", &[old_record.encode().unwrap()]);

        let before = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::SharedDb(db.clone()),
        )
        .await;
        let accepted = http_request(before.addr, "POST", "/m", &[], &old_body).await;
        assert_eq!(
            accepted.status, 200,
            "the original Auth must succeed: {accepted:?}"
        );
        end_hub(before).await;

        // The sidecar recovery witness is intentionally preserved while the authority
        // database is removed. Reopening an empty database must not look like first run.
        std::fs::remove_file(&db).expect("remove the used SQLite authority");
        let after = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::SharedDb(db.clone()),
        )
        .await;
        let replayed = http_request(after.addr, "POST", "/m", &[], &old_body).await;
        assert_ne!(
            replayed.status, 200,
            "old Auth must remain refused: {replayed:?}"
        );

        let mut fresh_fields = auth_fields(NODE_ID, [0x7b; 32]);
        fresh_fields.attempt_id = [0x32; 16];
        let fresh_mac = auth_mac(&psk(), &fresh_fields);
        let fresh_record = Record::new(MessageKind::Auth, fresh_fields.to_canonical(&fresh_mac));
        let fresh_body = encode_for_path("/m", &[fresh_record.encode().unwrap()]);
        let held = http_request(after.addr, "POST", "/m", &[], &fresh_body).await;
        assert_ne!(
            held.status, 200,
            "fresh Auth must be quarantined too: {held:?}"
        );
        assert!(!after.hub.is_node_registered(NODE_ID));

        end_hub(after).await;
        std::fs::remove_dir_all(&dir).expect("remove the isolated SQLite test directory");
    })
    .await;
}

/// §5.1 end to end on the *networked* authority: two real Hubs, two authorities, one of
/// which must refuse the replay.
///
/// This is the same claim as the SQLite case above, and it is the one T04 actually needs:
/// the registry is reached over TCP, so the two Hubs could be on two hosts. It needs an
/// isolated test database and a durable local witness path shared across test binaries and
/// reruns. `WSNET_REQUIRE_PG=1` makes either missing setting a failure, so a cross-host
/// regression cannot report "passed" for a test that never ran. The nonce is derived from
/// the process and the clock because this registry, unlike a scratch file, is long-lived.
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
    let Some(witness) = std::env::var_os("WSNET_TEST_PG_WITNESS")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
    else {
        assert!(
            std::env::var("WSNET_REQUIRE_PG").as_deref() != Ok("1"),
            "WSNET_REQUIRE_PG=1 but WSNET_TEST_PG_WITNESS is unset, so PostgreSQL \\
             recovery cannot be verified"
        );
        eprintln!(
            "two_hubs_on_a_networked_authority_accept_the_same_auth_only_once: SKIPPED — \\
             no WSNET_TEST_PG_WITNESS"
        );
        return;
    };
    within(async {
        let first = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Networked(dsn.clone(), witness.clone()),
        )
        .await;
        let second = start_hub_at(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Networked(dsn.clone(), witness.clone()),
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
                auth_nonce_witness: Some(std::env::temp_dir().join("wsnet-networked-witness-test")),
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
                &[
                    "flow.credit",
                    wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0],
                    wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1],
                    CAPABILITY,
                ],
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

        // The caller negotiates the mandatory liability capabilities, but deliberately
        // omits the route-bound UDP capability being tested.
        //
        // The tag is not 1, because a bind proof is single-use and this registry is
        // shared across sessions in the harness: reusing the publisher's tag is
        // refused as a replay before the `Hello` is ever read, which would make this
        // test fail for a reason that has nothing to do with capabilities.
        let caller = authenticate(&server).await;
        let response = caller
            .hello_with(
                &server,
                Vec::new(),
                &[
                    "flow.credit",
                    wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0],
                    wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1],
                ],
                9,
            )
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
            vec![
                "flow.credit".to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
            ],
            "this half of the test is about a peer that did not negotiate `{CAPABILITY}`"
        );

        // A refused Open is answered here; a planned bridge is not. So the presence of
        // an `OpenResult` is itself part of the assertion.
        let result = caller
            .open_result_with_proto(&server, Destination::service(NODE_B, "dns"), Proto::Udp, 3)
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
        assert_eq!(
            page.status, 200,
            "the decoy site must still answer: {page:?}"
        );

        // The damaged file is kept for the operator to inspect.
        let kept = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains(".corrupt"));
        assert!(
            kept,
            "the damaged log must be preserved next to the new one"
        );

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
            auth_fields(NODE_ID, [0x7e; 32])
                .to_canonical(&auth_mac(&psk(), &auth_fields(NODE_ID, [0x7e; 32]))),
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
        // A document that is served as a page caches like a page.
        assert_eq!(page.header("cache-control"), Some("no-cache"));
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

        for (tag, (path, content_type, cache)) in [
            (PAGE_PATH, "text/html; charset=utf-8", "no-cache"),
            (SCRIPT_PATH, "text/javascript; charset=utf-8", "no-cache"),
            (STYLE_PATH, "text/css; charset=utf-8", "no-cache"),
            (JSON_PATH, "application/json", "no-store"),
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
            assert_eq!(response.header("cache-control"), Some(cache), "{path}");
            // The body is a document of the declared type, not a marker with a
            // blob in it — and it never names this software, because a captured
            // body is searchable without a key.
            let text = String::from_utf8(response.body.clone()).expect("a text document");
            assert!(
                !text.to_ascii_lowercase().contains("wsnet"),
                "{path} names the software"
            );
        }
    })
    .await;
}

/// A profile path is a *resource*, so a real site serves it with `GET`.
///
/// The Hub answers both methods on the same path, and the `GET` returns the same
/// encoding. A stylesheet that only answers `POST` is precisely the anomaly the
/// profile mechanism exists to avoid, so this is asserted rather than assumed.
#[tokio::test]
async fn profile_paths_answer_a_get_with_their_own_encoding() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;

        for (tag, (path, content_type, cache)) in [
            (PAGE_PATH, "text/html; charset=utf-8", "no-cache"),
            (SCRIPT_PATH, "text/javascript; charset=utf-8", "no-cache"),
            (STYLE_PATH, "text/css; charset=utf-8", "no-cache"),
            (JSON_PATH, "application/json", "no-store"),
        ]
        .into_iter()
        .enumerate()
        {
            // A `GET` has no body, so its proof covers the empty body's hash. The
            // method is inside the MAC, so this proof cannot be replayed as an
            // uplink proof — and the `POST` proof above cannot be replayed here.
            let proof = node.proof("GET", path, b"", 0x50 + tag as u8);
            let response = http_request(
                server.addr,
                "GET",
                path,
                &[(BIND_PROOF_HEADER, proof.as_str())],
                b"",
            )
            .await;
            assert_eq!(response.status, 200, "{path} refused a bound GET");
            assert_eq!(response.header("content-type"), Some(content_type), "{path}");
            assert_eq!(response.header("cache-control"), Some(cache), "{path}");
            let text = String::from_utf8(response.body.clone()).expect("a text document");
            assert!(!text.is_empty(), "{path} answered a GET with no document");
            assert!(
                !text.to_ascii_lowercase().contains("wsnet"),
                "{path} names the software"
            );
            // An empty downlink is still a document of the declared type: that is
            // what "the shell is real" means. A `text/css` body with no rule in it
            // would be the giveaway the shell exists to remove.
            match path {
                SCRIPT_PATH => assert!(text.starts_with("\"use strict\";"), "{text}"),
                STYLE_PATH => assert!(text.contains(":root{"), "{text}"),
                PAGE_PATH => assert!(text.starts_with("<!doctype html>"), "{text}"),
                _ => assert!(text.starts_with("{\"events\":["), "{text}"),
            }
        }
    })
    .await;
}

/// The same path, two methods, two proofs that cannot be swapped.
#[tokio::test]
async fn a_get_proof_is_not_an_uplink_proof() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let node = authenticate(&server).await;

        let get_proof = node.proof("GET", PAGE_PATH, b"", 0x60);
        let posted = http_request(
            server.addr,
            "POST",
            PAGE_PATH,
            &[(BIND_PROOF_HEADER, get_proof.as_str())],
            b"",
        )
        .await;
        assert_eq!(
            posted.status, 404,
            "a GET proof must not authorize an uplink"
        );

        let body = encode_for_path(PAGE_PATH, &[]);
        let post_proof = node.proof("POST", PAGE_PATH, &body, 0x61);
        let fetched = http_request(
            server.addr,
            "GET",
            PAGE_PATH,
            &[(BIND_PROOF_HEADER, post_proof.as_str())],
            b"",
        )
        .await;
        assert_eq!(
            fetched.status, 404,
            "a POST proof must not authorize a downlink fetch"
        );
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

// R06 preparation-close compatibility: real idle carriers observe terminal EOF.
// These assertions do not cover blocked writes or Node's recovery/grace manager.
async fn assert_idle_carrier_ends_on_supersession(websocket: bool) {
    let server = start_with(Vec::new(), Vec::new()).await;
    let old = authenticate(&server).await;
    old.register(&server, Vec::new(), 0x31).await;
    let mut socket = if websocket {
        let proof = old.proof("GET", "/ws", b"", 0x51);
        Some(WebSocketClient::connect_bound(server.addr, "/ws", &proof).await)
    } else {
        None
    };
    let mut events = if websocket {
        None
    } else {
        let proof = old.proof("GET", "/api/stream", b"", 0x52);
        let mut conn = RawConn::connect(server.addr).await;
        conn.write(
            format!("GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        let head = conn.read_until(b"\r\n\r\n").await.expect("SSE head");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        assert!(
            conn.wait_for(b": connected\n\n", Duration::from_secs(1))
                .await
        );
        Some(conn)
    };

    // A distinct valid nonce/session replaces the live old owner.
    let mut fields = auth_fields(NODE_ID, [0x23; 32]);
    fields.candidate_group_id = [0x23; 16];
    let mac = auth_mac(&psk(), &fields);
    let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
    let body = encode_for_path("/m", &[record.encode().unwrap()]);
    let response = http_request(server.addr, "POST", "/m", &[], &body).await;
    assert_eq!(response.status, 200);
    let new = node_from_authok(&response, &fields, &mac);
    assert_ne!(old.session_id, new.session_id);
    new.register(&server, Vec::new(), 0x32).await;
    assert!(server.hub.is_node_registered(NODE_ID));

    if let Some(socket) = socket.as_mut() {
        let ended = tokio::time::timeout(Duration::from_secs(1), socket.read_frame())
            .await
            .expect("superseded idle WS must terminate without a new uplink or keepalive");
        assert!(
            ended.is_none() || ended.is_some_and(|(opcode, _)| opcode == OPCODE_CLOSE),
            "terminal carrier must not deliver a new data record"
        );
    }
    if let Some(events) = events.as_mut() {
        assert!(
            events.wait_for(b"0\r\n\r\n", Duration::from_secs(1)).await,
            "superseded idle SSE must end its chunked body without waiting for keepalive"
        );
    }
    // Assert before any fresh Hello: re-registration must not repair/mask a
    // cleanup bug that removed the replacement's directory lease.
    assert!(
        server.hub.is_node_registered(NODE_ID),
        "replacement lease survived old carrier termination"
    );
    new.register(&server, Vec::new(), 0x33).await;
    assert!(server.hub.is_node_registered(NODE_ID));
}

#[tokio::test]
async fn idle_websocket_ends_when_the_session_is_superseded() {
    within(assert_idle_carrier_ends_on_supersession(true)).await;
}

#[tokio::test]
async fn idle_sse_ends_when_the_session_is_superseded() {
    within(assert_idle_carrier_ends_on_supersession(false)).await;
}

/// Authenticates as `client-a` with a caller-chosen nonce, so one test may hold
/// several live generations of the same node id without replaying an `Auth`.
async fn authenticate_generation(
    server: &TestServer,
    nonce: [u8; 32],
    group: [u8; 16],
) -> NodeSession {
    let mut fields = auth_fields(NODE_ID, nonce);
    fields.candidate_group_id = group;
    let mac = auth_mac(&psk(), &fields);
    let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
    let body = encode_for_path("/m", &[record.encode().unwrap()]);
    let response = http_request(server.addr, "POST", "/m", &[], &body).await;
    assert_eq!(response.status, 200, "auth failed: {response:?}");
    node_from_authok(&response, &fields, &mac)
}

fn web_registration(target: &str) -> ServiceRegistration {
    ServiceRegistration {
        name: "web".to_string(),
        proto: Proto::Tcp,
        target: target.to_string(),
    }
}

/// R11 E2: three real generations of one node id, with the predecessor's
/// teardown landing through the production `close_session` → `Registry::unregister`
/// path on every handover, and each superseded generation refused a late
/// re-registration.
///
/// Every step is the production path: real `Auth` (which is where a new
/// candidate claims active ownership and the Hub tears the predecessor down),
/// real `Hello` through the HTTP surface, the Hub's own `is_active_session`
/// guard, and its own session teardown. The observable is the registry's scalar
/// mutation history plus the lease and service that must survive.
///
/// The numeric refusal of a *late* `unregister`/`publish`/`withdraw` after a
/// newer lease exists is covered by
/// `wsnet_registry::tests::three_generations_isolate_stale_callbacks_and_keep_the_new_lease`,
/// which drives the same production methods with old `(session_id, epoch)`
/// values. Here the native ordering is what is proved: each handover really does
/// tear the predecessor's lease down before the newcomer registers, so a stale
/// callback cannot survive to delete the new lease, and the newest generation's
/// service is the one left in the directory.
#[tokio::test]
async fn three_real_generations_keep_the_newest_lease_and_refuse_stale_hellos() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let baseline = server.hub.registry_snapshot();
        assert_eq!(baseline.register_ready, 0);
        assert_eq!(baseline.revision, 0);

        // Generation 1 registers and publishes.
        let gen1 = authenticate_generation(&server, [0x41; 32], [0x41; 16]).await;
        gen1.register(&server, vec![web_registration("127.0.0.1:18081")], 0x31)
            .await;
        let after1 = server.hub.registry_snapshot();
        assert_eq!(after1.register_ready, 1);
        assert_eq!(after1.unregister_applied, 0);
        assert_eq!(after1.publish_applied, 1);
        assert_eq!(after1.revision, 2, "register and publish each bump it once");

        // Generation 2 authenticates, replacing generation 1 and publishing its
        // own first service.
        let gen2 = authenticate_generation(&server, [0x42; 32], [0x42; 16]).await;
        gen2.register(&server, vec![web_registration("127.0.0.1:18082")], 0x32)
            .await;
        let after2 = server.hub.registry_snapshot();
        assert_eq!(after2.register_ready, 2);
        assert_eq!(
            after2.unregister_applied, 1,
            "the handover really did release the predecessor's lease"
        );
        assert_eq!(after2.publish_applied, 2);

        // Generation 3 replaces generation 2.
        let gen3 = authenticate_generation(&server, [0x43; 32], [0x43; 16]).await;
        gen3.register(&server, vec![web_registration("127.0.0.1:18083")], 0x33)
            .await;

        let after3 = server.hub.registry_snapshot();
        assert_eq!(after3.register_ready, 3, "three real registrations");
        assert_eq!(after3.publish_applied, 3, "each generation published web");
        assert_eq!(
            after3.unregister_applied, 2,
            "each handover tore down exactly its predecessor"
        );
        assert_eq!(
            after3.register_replaced, 0,
            "each newcomer found the slot free"
        );
        assert!(after3.revision > after1.revision, "revision is monotonic");
        // The surviving directory entry is the newest generation's, so the
        // superseded teardowns did not delete a newer lease.
        assert!(server.hub.is_node_registered(NODE_ID));
        assert_eq!(server.hub.registered_services(NODE_ID), vec!["web"]);

        // Both superseded generations hold dead sessions; a late `Hello` from
        // either is refused rather than answered, and the registry is unchanged.
        for generation in [&gen1, &gen2] {
            let response = generation
                .hello(&server, vec![web_registration("127.0.0.1:18080")], 0x34)
                .await;
            if response.status == 200 {
                let records = generation.reply_records(&response);
                assert!(
                    records
                        .iter()
                        .all(|record| record.kind != MessageKind::HelloOk),
                    "a superseded generation must not be answered HelloOk"
                );
            }
            assert_ne!(
                response.status, 500,
                "a superseded Hello must not be a server failure"
            );
        }

        let after_late = server.hub.registry_snapshot();
        assert_eq!(
            after_late, after3,
            "late re-registration attempts must change no counter at all"
        );
        assert!(server.hub.is_node_registered(NODE_ID));
        assert_eq!(server.hub.registered_services(NODE_ID), vec!["web"]);
        drop(gen3);
    })
    .await;
}

/// Section 4.4: a WebSocket peer authenticates with one Text `Auth`, and only
/// then does the carrier accept Binary records.
#[tokio::test]
async fn a_websocket_bootstrap_authenticates_on_a_text_frame_then_carries_binary_records() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let mut socket = WebSocketClient::connect(server.addr, "/ws").await;

        // The bootstrap frame is the unsealed Auth record, hex-encoded so that the
        // Text frame stays valid UTF-8.
        let fields = auth_fields(NODE_ID, [0x33; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        socket
            .send_text(&auth_text_frame(&record.encode().unwrap()))
            .await;

        let (opcode, payload) = socket.read_frame().await.expect("an AuthOk frame");
        assert_eq!(opcode, OPCODE_TEXT);
        let authok_record = Record::decode(&auth_payload(&payload)).unwrap();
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
            capabilities: vec![
                "flow.credit".to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
            ],
        };
        socket
            .send_record(&node.seal(MessageKind::Hello, hello.to_canonical(), Vec::new()))
            .await;
        let (opcode, payload) = socket.read_frame().await.expect("a HelloOk frame");
        assert_eq!(opcode, OPCODE_TEXT);
        let payload = record_payload(opcode, &payload).expect("a record frame");
        assert_eq!(node.open_envelope(&payload).kind, MessageKind::HelloOk);
        assert!(server.hub.is_node_registered(NODE_ID));
        assert_eq!(
            server.hub.task_counts(),
            HubTaskCounts {
                stream_tasks: 0,
                recovery_supervisors: 1,
                carrier_grace_timers: 0,
            },
            "serve owns one recovery task, with no stream or grace tasks"
        );

        // Section 5.3: losing the carrier starts the shared grace; the ownerless
        // session remains available for fallback until the grace expires, then the
        // session/epoch guard keeps teardown from touching a replacement lease.
        socket
            .send_frame(OPCODE_CLOSE, &1000u16.to_be_bytes())
            .await;
        drop(socket);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            server.hub.task_counts().carrier_grace_timers,
            1,
            "dropping the last carrier owns one grace timer"
        );
        assert!(
            server.hub.is_node_registered(NODE_ID),
            "the session must survive long enough for carrier recovery"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(CARRIER_GRACE_SECS + 5);
        while server.hub.is_node_registered(NODE_ID) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "an ownerless session must close after carrier grace"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.hub.session_count(), 0);
        assert_eq!(
            server.hub.task_counts(),
            HubTaskCounts {
                stream_tasks: 0,
                recovery_supervisors: 1,
                carrier_grace_timers: 0,
            },
            "expired grace timer retires while the serve supervisor remains live"
        );
    })
    .await;
}

/// A pre-authentication WebSocket failure must be a Close, never HTTP bytes.
#[tokio::test]
async fn a_bad_websocket_auth_is_closed_rather_than_answered_with_http() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let mut socket = WebSocketClient::connect(server.addr, "/ws").await;
        let fields = auth_fields("ghost-node", [0x34; 32]);
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        socket
            .send_text(&auth_text_frame(&record.encode().unwrap()))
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

        let proof = node.proof("GET", "/api/stream", b"", 0x05);
        let mut conn = RawConn::connect(server.addr).await;
        conn.write(
            format!("GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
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
            records
                .iter()
                .any(|record| record.kind == MessageKind::PeerList),
            "the retained record must be delivered: {records:?}"
        );

        // It is delivered once: the next request has nothing retained left.
        let ping = node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new());
        let response = node.post_sealed(&server, "/m", vec![ping], 0x08).await;
        let records = node.reply_records(&response);
        assert!(
            !records
                .iter()
                .any(|record| record.kind == MessageKind::PeerList),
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

        let echo = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("echo listener");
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
        let proof = node.proof("GET", "/api/stream", b"", 0x21);
        let mut conn = RawConn::connect(server.addr).await;
        conn.write(
            format!("GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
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

        // Section 6.2: the answer arrives on the session's ONE ready route. A live
        // SSE subscription is that route, but a POST that still owns it when the
        // exit answers carries the record in its own response body instead. Both
        // are real delivery; the record is never discarded and then called missing.
        let answered = match response_record(&response, &node, |record| {
            record.kind == MessageKind::OpenResult
        }) {
            Some(record) => record,
            None => {
                assert!(
                    conn.wait_for(b"data: ", Duration::from_secs(10)).await,
                    "a Hub exit answers on the downlink"
                );
                read_sse_record(&mut conn, &node, |record| {
                    record.kind == MessageKind::OpenResult
                })
                .await
            }
        };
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
                node.seal(
                    MessageKind::Data,
                    data.to_canonical(),
                    b"recover me".to_vec(),
                ),
            )
            .await;
        assert_eq!(response.status, 200);

        // The echoed record is delivered by whichever carrier owned the route: this
        // very POST response, or the SSE subscription once the POST released it.
        let original = match response_envelopes(&response)
            .into_iter()
            .find(|envelope| is_data_for(&node, envelope, stream_id))
        {
            Some(envelope) => envelope,
            None => read_sse_data(&mut conn, &node, stream_id).await,
        };
        let packet_no_of =
            |envelope: &[u8]| u64::from_be_bytes(envelope[17..25].try_into().unwrap());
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

        let resent = match response_envelopes(&response)
            .into_iter()
            .find(|envelope| is_data_for(&node, envelope, stream_id))
        {
            Some(envelope) => envelope,
            None => read_sse_data(&mut conn, &node, stream_id).await,
        };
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
async fn an_unbound_sse_subscription_is_refused_with_the_site_failure() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let response = http_request(server.addr, "GET", "/api/stream", &[], b"").await;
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
            "/api/stream",
            "/ws",
            "/static/app.html",
            "/static/app.js",
            "/static/app.css",
            "/api/events",
        ] {
            assert!(
                server.hub.site().route(path).is_none(),
                "{path} must be reserved"
            );
        }
        assert_eq!(server.hub.site().route("/nope").unwrap().status, 404);

        // `GET /m` is a carrier request now — the empty poll — and an unbound one
        // gets the same answer as a path that does not exist. The `405` this test
        // used to expect was itself the leak: `405` plus an `Allow` header says
        // "this path exists and takes POST".
        let unbound_get = http_request(server.addr, "GET", "/m", &[], b"").await;
        assert_eq!(unbound_get.status, 404);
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
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// The envelope inside one record frame, or `None` for a frame that is not one.
///
/// Since TRAFFIC.md section 6 item 6 a record is a JSON text frame carrying the
/// envelope base64-encoded. A Ping/Pong/Close is not a record, and neither is a
/// text frame that is not `{"t":"msg","d":"…"}`.
fn record_payload(opcode: u8, payload: &[u8]) -> Option<Vec<u8>> {
    if opcode != OPCODE_TEXT {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    let (kind, envelope) = wsnet_transport::ws::decode_text(text).ok()?;
    (kind == wsnet_transport::ws::TEXT_KIND_MESSAGE).then_some(envelope)
}

/// The bootstrap `Auth` frame: `{"t":"auth","d":"<base64>"}`.
fn auth_text_frame(record: &[u8]) -> String {
    wsnet_transport::ws::encode_text(wsnet_transport::ws::TEXT_KIND_AUTH, record)
        .expect("a legal Auth record")
}

/// The `AuthOk` record inside the Hub's bootstrap reply.
fn auth_payload(frame: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(frame).expect("the bootstrap reply is UTF-8 text");
    let (kind, record) =
        wsnet_transport::ws::decode_text(text).expect("the bootstrap reply is a text frame");
    assert_eq!(kind, wsnet_transport::ws::TEXT_KIND_AUTH);
    record
}

struct WebSocketClient {
    conn: RawConn,
}

/// One masked client frame, exactly as RFC 6455 requires of a client.
fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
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
    frame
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
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n{proof}\r\n"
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
        let frame = client_frame(opcode, payload);
        self.conn.write(&frame).await;
    }

    /// The same, reporting whether the carrier accepted the write.
    ///
    /// A frame written after the session's gate closed may find the carrier
    /// already gone; the test that exercises that must be able to observe the
    /// refusal instead of panicking on it.
    async fn try_send_frame(&mut self, opcode: u8, payload: &[u8]) -> bool {
        let frame = client_frame(opcode, payload);
        self.conn.write_lossy(&frame).await.is_ok()
    }

    async fn send_text(&mut self, text: &str) {
        self.send_frame(OPCODE_TEXT, text.as_bytes()).await;
    }

    /// Sends one sealed envelope in the carrier's current framing.
    ///
    /// TRAFFIC.md section 6 item 6: a record is a JSON text frame carrying the
    /// envelope base64-encoded — `{"t":"msg","d":"…"}` — not a binary frame.
    async fn send_record(&mut self, envelope: &[u8]) {
        let text =
            wsnet_transport::ws::encode_text(wsnet_transport::ws::TEXT_KIND_MESSAGE, envelope)
                .expect("a legal envelope");
        self.send_text(&text).await;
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
            assert!(
                !left.is_zero(),
                "no OpenResult arrived for stream {stream_id}"
            );
            let Some((opcode, payload)) = tokio::time::timeout(left, self.read_frame())
                .await
                .unwrap_or(None)
            else {
                panic!("the carrier closed before answering stream {stream_id}");
            };
            let Some(payload) = record_payload(opcode, &payload) else {
                continue;
            };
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

    /// Reads the next sealed record this carrier delivers, skipping control frames.
    ///
    /// A deadline expiry or a closed carrier is a failure rather than a missing
    /// record: a test that waits for one specific kind must fail loudly instead of
    /// concluding that the Hub never produced it.
    async fn read_record(&mut self, node: &NodeSession, deadline: tokio::time::Instant) -> Record {
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !left.is_zero(),
                "the carrier delivered no further record inside its deadline"
            );
            let frame = tokio::time::timeout(left, self.read_frame())
                .await
                .expect("the carrier stopped before delivering the expected record");
            let Some((opcode, payload)) = frame else {
                panic!("the carrier closed before delivering the expected record");
            };
            let Some(payload) = record_payload(opcode, &payload) else {
                continue;
            };
            return node.open_envelope(&payload);
        }
    }

    /// Reads records until one of `kind` arrives, skipping control frames and
    /// other message kinds.
    ///
    /// The barrier tests use this to wait for an observable the Hub can only
    /// produce AFTER it processed a specific frame (for example the `HelloOk` of a
    /// bound socket's own `Hello`), so the scenario is ordered rather than timed.
    async fn read_kind(
        &mut self,
        node: &NodeSession,
        kind: MessageKind,
        deadline: tokio::time::Instant,
    ) -> Record {
        loop {
            let record = self.read_record(node, deadline).await;
            if record.kind == kind {
                return record;
            }
        }
    }

    /// Reads decoded records for `budget`, returning the first one of `kind`.
    ///
    /// `None` means the carrier produced no such record inside the budget (`None`
    /// from the socket, a control frame, or a different message kind are all
    /// "not this record"), which is how a route test asserts that a record was
    /// delivered to a *different* carrier rather than to this one.
    async fn try_read_kind(
        &mut self,
        node: &NodeSession,
        kind: MessageKind,
        budget: Duration,
    ) -> Option<Record> {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            let Ok(Some((opcode, payload))) = tokio::time::timeout(left, self.read_frame()).await
            else {
                return None;
            };
            let Some(payload) = record_payload(opcode, &payload) else {
                continue;
            };
            let record = node.open_envelope(&payload);
            if record.kind == kind {
                return Some(record);
            }
        }
    }

    /// Waits for a control frame of `opcode`, skipping everything else.
    ///
    /// A Hub reply is the ordering primitive these carrier tests use instead of a
    /// timer: replies on one socket are produced in the order its frames arrive.
    async fn read_opcode(&mut self, opcode: u8, budget: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            match tokio::time::timeout(left, self.read_frame()).await {
                Ok(Some((found, _))) if found == opcode => return true,
                Ok(Some(_)) => continue,
                _ => return false,
            }
        }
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
    let proof = node.proof("GET", "/api/stream", b"", tag.wrapping_add(0x40));
    let mut conn = RawConn::connect(server.addr).await;
    conn.write(
        format!("GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n{BIND_PROOF_HEADER}: {proof}\r\n\r\n")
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

/// Production credit and retention both default to 256 KiB, so this real TCP
/// test proves retained-tail lifetime and lossless pause/resume, NOT independent
/// retention-cap discrimination. A 4 MiB initial Progress would be invalid:
/// limit must not exceed consumed + the fixed 256 KiB flow window. No transport
/// config wiring or recovery-budget scope is added to bypass that limitation.
#[tokio::test]
async fn a_real_tcp_retained_tail_recovers_and_unblocks_the_exact_pending_suffix() {
    within(async {
        const PREFIX: usize = 256 * 1024;
        const TOTAL: usize = 320 * 1024;
        const WINDOW: u64 = 256 * 1024;
        let expected: Vec<u8> = (0..TOTAL)
            .map(|index| ((index * 31 + index / 251) % 256) as u8).collect();
        let offered = expected.clone();
        let (written_tx, written_rx) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepts);
        let (closed_tx, mut closed_rx) = tokio::sync::oneshot::channel();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut trigger = [0u8; 8];
            socket.read_exact(&mut trigger).await.unwrap();
            assert_eq!(&trigger, b"send-now");
            socket.write_all(&offered).await.unwrap();
            written_tx.send(offered.len()).unwrap();
            // Do not half-close: retaining a live target socket is part of the
            // pause/recovery acceptance, not a consequence of target EOF.
            let mut remainder = Vec::new();
            socket.read_to_end(&mut remainder).await.unwrap();
            closed_tx.send(remainder).unwrap();
            if tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await.is_ok()
            {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl], Destination::address("127.0.0.1", address.port()), 0x71,
        ).await;
        assert_eq!(result.status, OpenStatus::Ok);
        let progress = |offset: u64| node.seal(
            MessageKind::Progress,
            wsnet_session::ProgressFields {
                stream_id: 1,
                received_offset: offset,
                consumed_offset: offset,
                limit_offset: offset + WINDOW,
            }.to_canonical(),
            Vec::new(),
        );
        let response = node.post_one(&server, progress(0)).await;
        assert_eq!(response.status, 200);
        assert!(node.reply_records(&response).iter().all(|record|
            !matches!(record.kind, MessageKind::Reset | MessageKind::Fin | MessageKind::Data)));

        struct Observation {
            originals: Vec<u8>,
            packets: Vec<u64>,
            last_original: Option<(u64, u64, Vec<u8>)>,
            tail: Option<(u64, u64, Vec<u8>)>,
            replay_packet: Option<u64>,
            replay_payload: Option<Vec<u8>>,
        }
        let mut observed = Observation {
            originals: Vec::new(), packets: Vec::new(), last_original: None,
            tail: None, replay_packet: None, replay_payload: None,
        };
        let observe = |envelopes: Vec<Vec<u8>>, state: &mut Observation| {
            for envelope in envelopes {
                let record = node.open_envelope(&envelope);
                assert!(!matches!(record.kind, MessageKind::Reset | MessageKind::Fin),
                    "retention pause/recovery prematurely ended the real TCP stream");
                if record.kind != MessageKind::Data {
                    continue;
                }
                let fields = DataFields::from_canonical(&record.metadata).unwrap();
                assert_eq!(fields.stream_id, 1);
                assert!(!record.payload.is_empty() && record.payload.len() <= 16 * 1024);
                let packet = u64::from_be_bytes(envelope[17..25].try_into().unwrap());
                // A single sealed record can fan out through both POST and SSE.
                if state.packets.contains(&packet) {
                    continue;
                }
                state.packets.push(packet);
                if fields.offset < state.originals.len() as u64 {
                    let (tail_offset, original_packet, tail_payload) = state.tail.as_ref()
                        .expect("an original DATA block was repeated before Resume");
                    assert_eq!(fields.offset, *tail_offset, "Resume resent more than the selected tail");
                    assert_eq!(record.payload, *tail_payload);
                    assert_ne!(packet, *original_packet, "recovery reused a sealed packet number");
                    assert!(state.replay_packet.replace(packet).is_none(),
                        "one Resume produced more than one newly sealed tail replay");
                    state.replay_payload = Some(record.payload);
                } else {
                    assert_eq!(fields.offset, state.originals.len() as u64,
                        "original delivery has a gap or an out-of-order block");
                    let end = state.originals.len() + record.payload.len();
                    assert!(end <= TOTAL, "target delivered more than its exact offered bytes");
                    assert_eq!(record.payload, expected[state.originals.len()..end]);
                    state.last_original = Some((fields.offset, packet, record.payload.clone()));
                    state.originals.extend_from_slice(&record.payload);
                }
            }
        };
        let response = node.post_one(&server, node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 0 }.to_canonical(),
            b"send-now".to_vec(),
        )).await;
        assert_eq!(response.status, 200);
        observe(post::decode(&response.body).unwrap(), &mut observed);
        let prefix_deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            observe(drain_sse_events(&mut conn), &mut observed);
            assert!(observed.originals.len() <= PREFIX, "DATA exceeded the unacknowledged production credit");
            if observed.originals.len() == PREFIX {
                break;
            }
            assert!(std::time::Instant::now() < prefix_deadline, "the exact 256 KiB prefix never arrived");
            if let Ok(open) = tokio::time::timeout(Duration::from_millis(200), conn.fill()).await {
                assert!(open, "SSE closed during original delivery");
            }
        }
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), written_rx)
            .await.expect("the producer did not finish writing its full offer")
            .expect("target lost its write-completion observation"), TOTAL);
        let quiet_started = std::time::Instant::now();
        let quiet_deadline = quiet_started + Duration::from_millis(300);
        loop {
            observe(drain_sse_events(&mut conn), &mut observed);
            assert_eq!(observed.originals.len(), PREFIX,
                "the unacknowledged stream did not pause at its legal 256 KiB credit");
            let left = quiet_deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() { break; }
            // AsyncReadExt::read is cancellation-safe; fill appends completed
            // reads without another await and the parser preserves partial events.
            if let Ok(open) = tokio::time::timeout(left, conn.fill()).await {
                assert!(open, "SSE closed during the bounded quiet interval");
            }
        }
        let quiet_elapsed = quiet_started.elapsed();
        assert!(matches!(closed_rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
            "target socket closed instead of remaining paused");
        let counts = server.hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
        let assert_live = || {
            assert_eq!(server.hub.auth_open_counts(), counts);
            assert_eq!(server.hub.session_count(), 1);
            assert!(server.hub.is_node_registered(NODE_ID));
            assert_eq!(server.hub.active_stream_task_count(), 1);
            assert_eq!(server.hub.task_counts().stream_tasks, 1);
            assert_eq!(server.hub.carrier_owner_counts().sse, 1);
            assert_eq!(server.hub.carrier_owner_counts().websocket, 0);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);
        };
        assert_live();
        let tail = observed.last_original.clone().unwrap();
        assert_eq!(tail.0 as usize + tail.2.len(), PREFIX);
        assert!(tail.2.len() <= 16 * 1024);
        // Fault injection: capture the original tail only for diagnostics, but
        // deliberately do not deliver it to the simulated application. Its hole
        // must be filled by the newly sealed replay, never the saved original.
        let mut application_bytes = observed.originals[..tail.0 as usize].to_vec();
        assert!(application_bytes.len() < PREFIX);
        observed.tail = Some(tail.clone());
        let recovery_started = std::time::Instant::now();
        let response = node.post_one(&server, node.seal(
            MessageKind::Resume,
            ResumeFields { stream_id: 1, received_offset: tail.0 }.to_canonical(),
            Vec::new(),
        )).await;
        assert_eq!(response.status, 200);
        observe(post::decode(&response.body).unwrap(), &mut observed);
        while observed.replay_packet.is_none() {
            observe(drain_sse_events(&mut conn), &mut observed);
            if observed.replay_packet.is_some() { break; }
            assert!(recovery_started.elapsed() < Duration::from_secs(2), "retained tail never replayed");
            if let Ok(open) = tokio::time::timeout(Duration::from_millis(100), conn.fill()).await {
                assert!(open, "SSE closed during tail recovery");
            }
        }
        assert_live();
        // Resume acknowledges the earlier prefix but need not wake the TCP
        // driver's pending buffer. Explicit legal Progress does; if Resume itself
        // wakes originals, observe classifies those by offset without duplication.
        let response = node.post_one(&server, progress(PREFIX as u64)).await;
        assert_eq!(response.status, 200);
        observe(post::decode(&response.body).unwrap(), &mut observed);
        loop {
            observe(drain_sse_events(&mut conn), &mut observed);
            if observed.originals.len() == TOTAL { break; }
            assert!(recovery_started.elapsed() < Duration::from_secs(5), "pending 64 KiB suffix never arrived");
            if let Ok(open) = tokio::time::timeout(Duration::from_millis(100), conn.fill()).await {
                assert!(open, "SSE closed before pending suffix completed");
            }
        }
        assert_eq!(observed.originals, expected, "reconstructed 320 KiB differs from the target offer");
        application_bytes.extend_from_slice(observed.replay_payload.as_ref().expect("lost tail was not recovered"));
        application_bytes.extend_from_slice(&observed.originals[PREFIX..]);
        assert_eq!(application_bytes, expected, "application lost-tail recovery is not byte-exact");
        assert!(recovery_started.elapsed() < Duration::from_secs(10), "recovery outlived its episode");
        assert_live();
        let response = node.post_one(&server, progress(TOTAL as u64)).await;
        assert_eq!(response.status, 200);
        observe(post::decode(&response.body).unwrap(), &mut observed);
        let response = node.post_one(&server, node.seal(
            MessageKind::Reset,
            wsnet_session::ResetFields { stream_id: 1, reason: wsnet_session::ResetReason::Timeout }
                .to_canonical(),
            Vec::new(),
        )).await;
        assert_eq!(response.status, 200);
        assert!(tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await.expect("Reset never closed the target socket").unwrap().is_empty(),
            "extra uplink application bytes reached the target");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.hub.active_stream_task_count() != 0 || server.hub.task_counts().stream_tasks != 0 {
            assert!(std::time::Instant::now() < deadline, "retention recovery leaked a stream task");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        target.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "retention recovery redialled the target");
        assert_eq!(server.hub.auth_open_counts(), counts);
        assert_eq!(server.hub.session_count(), 1);
        eprintln!("R06 real TCP retained lifetime: producer_write_complete=327680, prefix=262144, quiet={quiet_elapsed:?}, tail_offset={}, tail_bytes={}, original_packet={}, replay_packet={}, recovery={:?}, exact_originals=327680, suffix=65536, target_EOF=true, target_remainder=0, target_accepts=1, Auth/Open=1/1, session=1, stream_slots/tasks=0/0; independent retention cap remains CREDIT-MASKED", tail.0, tail.2.len(), tail.1, observed.replay_packet.unwrap(), recovery_started.elapsed());
        server.serve.take().unwrap().abort();
    }).await;
}

/// Losing the sole SSE carrier must eventually close a real target socket via
/// the production grace timer, without a Reset, fallback carrier, or Hub teardown.
#[tokio::test]
async fn a_real_tcp_target_is_retired_when_the_last_carrier_grace_expires() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepts);
        let (closed_tx, mut closed_rx) = tokio::sync::oneshot::channel();
        let (proof_checked_tx, proof_checked_rx) = tokio::sync::oneshot::channel();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut baseline = [0u8; 8];
            socket.read_exact(&mut baseline).await.unwrap();
            assert_eq!(&baseline, b"baseline");
            socket.write_all(&baseline).await.unwrap();
            let mut remainder = Vec::new();
            socket.read_to_end(&mut remainder).await.unwrap();
            closed_tx.send((std::time::Instant::now(), remainder)).unwrap();
            proof_checked_rx.await.unwrap();
            // Preserve the listener through the fresh old-session proof and after EOF: a queued recovery redial remains
            // observable instead of being refused by convenient target teardown.
            if tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await.is_ok()
            {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl], Destination::address("127.0.0.1", address.port()), 0x71,
        ).await;
        assert_eq!(result.status, OpenStatus::Ok);
        let response = node.post_one(&server, node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 0 }.to_canonical(),
            b"baseline".to_vec(),
        )).await;
        assert_eq!(response.status, 200);
        let baseline = node.open_envelope(&read_sse_data(&mut conn, &node, 1).await);
        let fields = DataFields::from_canonical(&baseline.metadata).unwrap();
        assert_eq!((fields.stream_id, fields.offset), (1, 0));
        assert_eq!(baseline.payload, b"baseline");
        let counts = server.hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
        assert!(server.hub.is_node_registered(NODE_ID));
        assert_eq!(server.hub.session_count(), 1);
        assert_eq!(server.hub.active_stream_task_count(), 1);
        assert_eq!(server.hub.task_counts().stream_tasks, 1);
        assert_eq!(server.hub.task_counts().recovery_supervisors, 1);
        assert_eq!(server.hub.carrier_owner_counts().sse, 1);
        assert_eq!(server.hub.carrier_owner_counts().websocket, 0);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let baseline_grace_timers = server.hub.task_counts().carrier_grace_timers;
        assert_eq!(baseline_grace_timers, 1,
            "authenticated POST activity already owns one close timer");
        // Keep both the SSE and target healthy long enough to distinguish the
        // existing POST timer's wake from the latest carrier-loss deadline.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(matches!(closed_rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
            "the target closed while its SSE carrier was still healthy");
        assert_eq!(server.hub.carrier_owner_counts().sse, 1);
        assert_eq!(server.hub.active_stream_task_count(), 1);
        assert_eq!(server.hub.task_counts().stream_tasks, 1);
        assert_eq!(server.hub.task_counts().carrier_grace_timers, 1,
            "the existing POST timer must still cover the later owner-release deadline");

        // start_with leaves carrier timing at production defaults. The compiled
        // CARRIER_GRACE_SECS is 10; no test clock or shorter grace stands in for it.
        let grace = Duration::from_secs(CARRIER_GRACE_SECS);
        let dropped_at = std::time::Instant::now();
        drop(conn);
        let owner_deadline = dropped_at + Duration::from_secs(2);
        loop {
            let owners = server.hub.carrier_owner_counts();
            let tasks = server.hub.task_counts();
            if owners.sse == 0 && tasks.carrier_grace_timers == 1 {
                break;
            }
            assert!(std::time::Instant::now() < owner_deadline,
                "dropping the SSE socket did not release its owner and arm one grace timer");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let owners_released_at = dropped_at.elapsed();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(dropped_at.elapsed() < grace, "early survival observation missed the grace");
        assert!(matches!(closed_rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
            "the real target reached EOF before the grace elapsed");
        assert!(server.hub.is_node_registered(NODE_ID));
        assert_eq!(server.hub.session_count(), 1);
        assert_eq!(server.hub.active_stream_task_count(), 1);
        assert_eq!(server.hub.task_counts(), HubTaskCounts {
            stream_tasks: 1,
            recovery_supervisors: 1,
            carrier_grace_timers: 1,
        });
        assert_eq!(server.hub.carrier_owner_counts().sse, 0);
        assert_eq!(server.hub.carrier_owner_counts().websocket, 0);
        assert_eq!(server.hub.auth_open_counts(), counts);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        eprintln!("R06 real TCP carrier grace early: configured={grace:?}, baseline_grace_timers={baseline_grace_timers}, healthy_hold=300ms, owners_released={owners_released_at:?}, elapsed={:?}, target_EOF=false, session=1, stream_slots/tasks=1/1, grace_timer=1", dropped_at.elapsed());
        // Do not send a POST, Reset, or open another carrier while waiting: each
        // would change the ownership/deadline whose cleanup this test establishes.
        let deadline = dropped_at + grace + Duration::from_secs(5);
        let (eof_at, remainder) = tokio::time::timeout(
            deadline.saturating_duration_since(std::time::Instant::now()),
            &mut closed_rx,
        ).await.unwrap_or_else(|_| panic!(
            "production carrier grace did not close the target socket: elapsed={:?}, configured={grace:?}, owners={:?}, session_count={}, tasks={:?}",
            dropped_at.elapsed(), server.hub.carrier_owner_counts(),
            server.hub.session_count(), server.hub.task_counts(),
        )).expect("target task lost its EOF observation");
        let eof_elapsed = eof_at.duration_since(dropped_at);
        assert!(eof_elapsed >= grace, "target EOF preceded the configured grace");
        assert!(eof_elapsed < grace + Duration::from_secs(5), "target EOF exceeded the grace budget");
        assert!(remainder.is_empty(), "grace cleanup delivered extra application bytes");
        loop {
            let tasks = server.hub.task_counts();
            if server.hub.session_count() == 0
                && server.hub.active_stream_task_count() == 0
                && tasks.stream_tasks == 0
                && tasks.carrier_grace_timers == 0
            {
                break;
            }
            assert!(std::time::Instant::now() < deadline,
                "grace expiry left a session, stream slot/task, or timer alive");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!server.hub.is_node_registered(NODE_ID));
        assert_eq!(server.hub.task_counts(), HubTaskCounts {
            stream_tasks: 0,
            recovery_supervisors: 1,
            carrier_grace_timers: 0,
        });
        assert_eq!(server.hub.carrier_owner_counts().sse, 0);
        assert_eq!(server.hub.carrier_owner_counts().websocket, 0);
        assert_eq!(server.hub.auth_open_counts(), counts);
        // Only after all grace-expiry evidence, try a newly signed proof for the
        // old session. The registry must refuse it, not revive the expired session.
        let response = node.post_one(&server, node.seal(
            MessageKind::Ping, Canonical::empty_object(), Vec::new(),
        )).await;
        assert_eq!(response.status, 404, "the retired session accepted a fresh binding");
        proof_checked_tx.send(()).unwrap();
        target.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "carrier loss or a stale proof redialled the target");
        assert_eq!(server.hub.session_count(), 0);
        assert_eq!(server.hub.auth_open_counts(), counts);
        eprintln!("R06 real TCP carrier grace: configured={grace:?}, baseline_grace_timers={baseline_grace_timers}, healthy_hold=300ms, owners_released={owners_released_at:?}, target_EOF={eof_elapsed:?}, early_session/socket_survived=true, target_remainder=0, target_accepts=1, Auth/Open=1/1, registered=false, session_count=0, stream_slots/tasks=0/0, grace_timers=0, recovery_supervisors=1, fresh_old_session_POST=404");
        server.serve.take().unwrap().abort();
    }).await;
}

/// A real TCP block gets three in-session resends, not three Resume requests.
/// The peer deliberately sends no Progress for the downlink block and no Ping
/// that could alter the default 500 ms recovery pacing seed.
#[tokio::test]
async fn a_real_tcp_block_is_resent_only_three_times_before_the_recovery_deadline() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepts);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut baseline = [0u8; 8];
            socket.read_exact(&mut baseline).await.unwrap();
            assert_eq!(&baseline, b"baseline");
            socket.write_all(&baseline).await.unwrap();
            let mut remainder = Vec::new();
            socket.read_to_end(&mut remainder).await.unwrap();
            closed_tx.send(remainder).unwrap();
            // A recovery redial would queue here even though the target has no
            // reason to create another socket or send another application block.
            if tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await.is_ok()
            {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl], Destination::address("127.0.0.1", address.port()), 0x51,
        ).await;
        assert_eq!(result.status, OpenStatus::Ok);
        let response = node.post_one(&server, node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 0 }.to_canonical(),
            b"baseline".to_vec(),
        )).await;
        assert_eq!(response.status, 200);
        let original = read_sse_data(&mut conn, &node, 1).await;
        let started = std::time::Instant::now();
        let mut observed = Vec::<(u64, Duration)>::new();
        let observe = |envelope: &[u8], observed: &mut Vec<(u64, Duration)>| {
            let record = node.open_envelope(envelope);
            assert!(!matches!(record.kind, MessageKind::Reset | MessageKind::Fin),
                "the live stream ended before authenticated cleanup");
            if record.kind != MessageKind::Data {
                return;
            }
            let fields = DataFields::from_canonical(&record.metadata).unwrap();
            assert_eq!((fields.stream_id, fields.offset), (1, 0));
            assert_eq!(record.payload, b"baseline");
            let packet_no = u64::from_be_bytes(envelope[17..25].try_into().unwrap());
            // POST and SSE can fan out the same sealed record. Count actual
            // newly sealed DATA packets, never duplicate carrier copies or requests.
            if !observed.iter().any(|(seen, _)| *seen == packet_no) {
                observed.push((packet_no, started.elapsed()));
            }
        };
        observe(&original, &mut observed);
        for envelope in post::decode(&response.body).unwrap() {
            observe(&envelope, &mut observed);
        }
        assert_eq!(observed.len(), 1, "the target produced one exact application block");
        let counts = server.hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
        assert_eq!(server.hub.session_count(), 1);
        assert_eq!(server.hub.active_stream_task_count(), 1);
        assert_eq!(server.hub.task_counts().stream_tasks, 1);

        let mut successful_at = [started; 3];
        let mut request_times = Vec::new();
        for (round, expected_packets) in [2, 2, 3, 3, 4, 4, 4, 4, 4].into_iter().enumerate() {
            // Successful requests are approximately 0, .65, and 1.8 seconds.
            // Their early neighbors exercise pacing without spending attempts;
            // the later requests are eligible after the third resend's 2s delay.
            let at = match round {
                0 => started,
                1 => successful_at[0] + Duration::from_millis(100),
                2 => successful_at[0] + Duration::from_millis(650),
                3 => successful_at[1] + Duration::from_millis(100),
                4 => successful_at[1] + Duration::from_millis(1150),
                5 => successful_at[2] + Duration::from_millis(100),
                6 => successful_at[2] + Duration::from_millis(2200),
                7 => successful_at[2] + Duration::from_millis(4400),
                8 => successful_at[2] + Duration::from_millis(6600),
                _ => unreachable!(),
            };
            tokio::time::sleep(at.saturating_duration_since(std::time::Instant::now())).await;
            let requested_at = std::time::Instant::now();
            assert!(requested_at.duration_since(started) < Duration::from_secs(10),
                "scheduler delay would let the recovery deadline mask the resend cap");
            if round >= 6 {
                assert!(requested_at.duration_since(successful_at[2]) >= Duration::from_secs(2),
                    "the fourth resend must be pacing-eligible to test the cap");
            }
            request_times.push(requested_at.duration_since(started));
            let response = node.post_one(&server, node.seal(
                MessageKind::Resume,
                ResumeFields { stream_id: 1, received_offset: 0 }.to_canonical(),
                Vec::new(),
            )).await;
            assert_eq!(response.status, 200, "Resume round {round} failed binding");
            for envelope in post::decode(&response.body).unwrap() {
                observe(&envelope, &mut observed);
            }
            // Read the socket even when non-DATA records/comments are buffered.
            // Counting POST alone could miss an asynchronously delivered resend.
            let drain_until = std::time::Instant::now() + Duration::from_millis(60);
            loop {
                for envelope in drain_sse_events(&mut conn) {
                    observe(&envelope, &mut observed);
                }
                let left = drain_until.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let _ = tokio::time::timeout(left, conn.fill()).await;
            }
            assert!(started.elapsed() < Duration::from_secs(10),
                "the cap observation must finish inside the recovery window");
            assert_eq!(observed.len(), expected_packets,
                "round {round}: count newly sealed DATA, not Resume requests; observed={observed:?}");
            match round {
                0 => successful_at[0] = started + observed.last().unwrap().1,
                2 => successful_at[1] = started + observed.last().unwrap().1,
                4 => successful_at[2] = started + observed.last().unwrap().1,
                _ => {}
            }
            assert_eq!(server.hub.auth_open_counts(), counts, "recovery reauthenticated or reopened");
            assert_eq!(server.hub.session_count(), 1);
            assert_eq!(server.hub.active_stream_task_count(), 1);
            assert_eq!(server.hub.task_counts().stream_tasks, 1);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);
        }
        assert_eq!(observed.len(), 4, "original plus exactly three resends");
        eprintln!("R06 real TCP resend cap: Resume times={request_times:?}, unique DATA packets/times={observed:?}, original=1, resends=3, eligible later requests=no DATA, Auth/Open=1/1, target_accepts=1, live_stream_slots/tasks=1/1");

        let response = node.post_one(&server, node.seal(
            MessageKind::Reset,
            wsnet_session::ResetFields {
                stream_id: 1,
                reason: wsnet_session::ResetReason::Timeout,
            }.to_canonical(),
            Vec::new(),
        )).await;
        assert_eq!(response.status, 200, "authenticated Reset must clean up the real socket");
        assert!(tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await.expect("target socket never reached EOF").unwrap().is_empty(),
            "recovery sent extra application bytes to the target");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.hub.active_stream_task_count() != 0
            || server.hub.task_counts().stream_tasks != 0
        {
            assert!(std::time::Instant::now() < deadline, "stream task leaked after Reset");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        target.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "recovery redialled the target");
        assert_eq!(server.hub.auth_open_counts(), counts);
        assert_eq!(server.hub.session_count(), 1);
        eprintln!("R06 real TCP resend cleanup: target_EOF=true, target_remainder=0, target_accepts=1, stream_slots/tasks=0/0, session_count=1");
        server.serve.take().unwrap().abort();
    }).await;
}

/// R06/E: the Hub's own downlink sending direction is a real, charged recovery
/// budget. A peer `Resume` for a downlink block the peer claims it never received
/// makes the production Hub re-seal the SAME original record; the shared
/// submission core must charge that as repeated payload, consume a recovery
/// selection, and spend the non-replenishing 64 KiB supplement instead of
/// minting a second unique original, refunding, or resetting the window.
///
/// The reading comes from the read-only `Hub::submission_snapshot(node_id)` added
/// for E: it resolves the live session through the existing registry-lease and
/// session-table lookup and reads the session's own core with no Hub lock held.
#[tokio::test]
async fn a_real_downlink_resend_charges_the_hub_recovery_budget_as_the_same_original() {
    within(async {
        const LIFETIME_CAP: u64 = 65_536;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepts);
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut baseline = [0u8; 8];
            socket.read_exact(&mut baseline).await.unwrap();
            assert_eq!(&baseline, b"baseline");
            socket.write_all(&baseline).await.unwrap();
            // Hold the real target socket so the Hub keeps the stream, then keep the
            // listener alive briefly: a spurious redial becomes observable.
            let mut remainder = Vec::new();
            let _ = socket.read_to_end(&mut remainder).await;
            if tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await.is_ok()
            {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl], Destination::address("127.0.0.1", address.port()), 0x71,
        ).await;
        assert_eq!(result.status, OpenStatus::Ok);
        let counts = server.hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));

        // One real target block echoed back: the Hub downlink physically starts one
        // accounted Data record, which the peer never acknowledges.
        let response = node.post_one(&server, node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 0 }.to_canonical(),
            b"baseline".to_vec(),
        )).await;
        assert_eq!(response.status, 200);
        let started = std::time::Instant::now();
        let mut observed = Vec::<(u64, Duration)>::new();
        let observe = |envelope: &[u8], observed: &mut Vec<(u64, Duration)>| {
            let record = node.open_envelope(envelope);
            assert!(!matches!(record.kind, MessageKind::Reset | MessageKind::Fin),
                "the live stream ended before authenticated cleanup");
            if record.kind != MessageKind::Data {
                return;
            }
            let fields = DataFields::from_canonical(&record.metadata).unwrap();
            // The resend must be the SAME stream/offset/payload original.
            assert_eq!((fields.stream_id, fields.offset), (1, 0));
            assert_eq!(record.payload, b"baseline");
            let packet_no = u64::from_be_bytes(envelope[17..25].try_into().unwrap());
            if !observed.iter().any(|(seen, _)| *seen == packet_no) {
                observed.push((packet_no, started.elapsed()));
            }
        };
        observe(
            &read_sse_data(&mut conn, &node, 1).await,
            &mut observed,
        );
        assert_eq!(observed.len(), 1, "the target produced one exact application block");

        let before = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("a live registered node session must expose its sending-direction budget");
        assert_eq!(
            before.lifetime_cap, LIFETIME_CAP,
            "the frozen lifetime supplement is 64 KiB"
        );
        assert_eq!(
            before.recovery_spent, 0,
            "a healthy first downlink submission spends no recovery selection"
        );
        assert_eq!(
            before.repeated_payload, 0,
            "a healthy first downlink submission repeats nothing"
        );
        assert!(
            before.original_payload >= 8,
            "the echoed target block must be charged as a unique original"
        );

        // The peer claims it never received the downlink block. The Hub's legal Data
        // recovery re-seals the SAME original with a new packet number; wait for it.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while observed.len() < 2 {
            let response = node.post_one(&server, node.seal(
                MessageKind::Resume,
                ResumeFields { stream_id: 1, received_offset: 0 }.to_canonical(),
                Vec::new(),
            )).await;
            assert_eq!(response.status, 200, "Resume failed binding");
            for envelope in post::decode(&response.body).unwrap() {
                observe(&envelope, &mut observed);
            }
            let drain_until = std::time::Instant::now() + Duration::from_millis(60);
            loop {
                for envelope in drain_sse_events(&mut conn) {
                    observe(&envelope, &mut observed);
                }
                let left = drain_until.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let _ = tokio::time::timeout(left, conn.fill()).await;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the Hub never re-sealed the unacknowledged downlink original"
            );
        }
        assert!(
            observed.len() >= 2,
            "recovery must re-seal at least one downlink DATA, not re-send the request"
        );
        let resent = observed.last().unwrap();
        assert_ne!(resent.0, observed[0].0, "the resend needs a fresh packet number");

        let after = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the same live session must still expose its budget");
        eprintln!(
            "R06 real downlink resend budget: before={{original:{},repeated:{},rolling_used:{},rolling_available:{},initial_remaining:{},recovery_spent:{}}}, after={{original:{},repeated:{},rolling_used:{},rolling_available:{},initial_remaining:{},recovery_spent:{}}}, packets/times={observed:?}",
            before.original_payload,
            before.repeated_payload,
            before.rolling_used,
            before.rolling_available,
            before.initial_remaining,
            before.recovery_spent,
            after.original_payload,
            after.repeated_payload,
            after.rolling_used,
            after.rolling_available,
            after.initial_remaining,
            after.recovery_spent,
        );

        // Identity: the repeat keeps the ORIGINAL identity and never becomes a new one.
        assert_eq!(
            after.original_payload, before.original_payload,
            "a legal Data recovery must not mint a second unique original"
        );
        assert!(
            after.repeated_payload > before.repeated_payload,
            "the re-sealed downlink original must be charged as repeated payload: {} -> {}",
            before.repeated_payload,
            after.repeated_payload
        );
        assert!(
            after.recovery_spent > before.recovery_spent,
            "the resend must consume a recovery selection: {} -> {}",
            before.recovery_spent,
            after.recovery_spent
        );
        assert!(
            after.initial_remaining < before.initial_remaining,
            "the repeat must spend the non-replenishing 64 KiB supplement: {} -> {}",
            before.initial_remaining,
            after.initial_remaining
        );
        // No reset, no refund, no re-auth, no redial.
        assert_eq!(
            server.hub.auth_open_counts(),
            counts,
            "recovery must not re-authenticate or re-open"
        );
        assert_eq!(server.hub.session_count(), 1);
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "recovery redialled the target");

        let response = node.post_one(&server, node.seal(
            MessageKind::Reset,
            wsnet_session::ResetFields {
                stream_id: 1,
                reason: wsnet_session::ResetReason::Timeout,
            }.to_canonical(),
            Vec::new(),
        )).await;
        assert_eq!(response.status, 200, "authenticated Reset must clean up the real socket");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.hub.active_stream_task_count() != 0
            || server.hub.task_counts().stream_tasks != 0
        {
            assert!(std::time::Instant::now() < deadline, "stream task leaked after Reset");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        target.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "recovery redialled the target");
        // Resource retirement on this real path: the stream future and its
        // registered slot are gone, no grace timer was left armed by the recovery,
        // and the session survives with its spent recovery selection retained
        // (cleanup must not refund or reset accounting).
        let tasks = server.hub.task_counts();
        assert_eq!(tasks.stream_tasks, 0, "the recovered stream task must retire");
        assert_eq!(
            server.hub.active_stream_task_count(),
            0,
            "the registered stream slot must retire with its task"
        );
        // A response-only POST is a transient owner, so the session's close timer
        // may legitimately still be armed for the last POST carrier; what matters is
        // that it is bounded to ONE session timer, not one per recovery attempt.
        assert!(
            tasks.carrier_grace_timers <= 1,
            "recovery must not leave a grace timer per attempt: {}",
            tasks.carrier_grace_timers
        );
        assert_eq!(tasks.recovery_supervisors, 1, "the single Hub supervisor survives");
        assert_eq!(server.hub.session_count(), 1, "the session survives the stream close");
        let closed = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the session must still be observable after stream cleanup");
        assert_eq!(
            closed.recovery_spent, after.recovery_spent,
            "stream cleanup must not refund a spent recovery selection"
        );
        assert_eq!(
            closed.initial_remaining, after.initial_remaining,
            "stream cleanup must not replenish the lifetime supplement"
        );
        eprintln!(
            "R06 real downlink resend cleanup/resources: stream_tasks={}, active_stream_slots={}, grace_timers={}, recovery_supervisors={}, sessions={}, recovery_spent_retained={}, lifetime_remaining={}, snapshot_size_bytes={} (Rust layout only, NOT process RSS)",
            tasks.stream_tasks,
            server.hub.active_stream_task_count(),
            tasks.carrier_grace_timers,
            tasks.recovery_supervisors,
            server.hub.session_count(),
            closed.recovery_spent,
            closed.initial_remaining,
            std::mem::size_of::<wsnet_session::RecoveryBudgetSnapshot>(),
        );
        server.serve.take().unwrap().abort();
    }).await;
}

/// R06/E: the read-only Hub observation resolves only the live session that the
/// node's registry lease names. A node with no lease resolves to nothing, and a
/// session that a newer one superseded must never hand back the old session's
/// accounting.
#[tokio::test]
async fn submission_snapshot_never_mixes_a_missing_or_replaced_session() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut baseline = [0u8; 8];
            socket.read_exact(&mut baseline).await.unwrap();
            socket.write_all(&baseline).await.unwrap();
            let mut remainder = Vec::new();
            let _ = socket.read_to_end(&mut remainder).await;
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl], Destination::address("127.0.0.1", address.port()), 0x91,
        ).await;
        assert_eq!(result.status, OpenStatus::Ok);

        assert!(
            server.hub.submission_snapshot("ghost-node").is_none(),
            "a node with no live lease must not resolve to any session"
        );

        let response = node.post_one(&server, node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 0 }.to_canonical(),
            b"baseline".to_vec(),
        )).await;
        assert_eq!(response.status, 200);
        let _ = read_sse_data(&mut conn, &node, 1).await;
        let before = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the registered live session must resolve");
        assert!(
            before.original_payload > 0,
            "the live session has real downlink originals to distinguish it by"
        );

        // A distinct valid nonce authenticates a NEW session for the same node; its
        // Hello takes the lease. The observation must follow the lease.
        let mut fields = auth_fields(NODE_ID, [0x24; 32]);
        fields.candidate_group_id = [0x24; 16];
        let mac = auth_mac(&psk(), &fields);
        let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
        let body = encode_for_path("/m", &[record.encode().unwrap()]);
        let response = http_request(server.addr, "POST", "/m", &[], &body).await;
        assert_eq!(response.status, 200);
        let new = node_from_authok(&response, &fields, &mac);
        assert_ne!(new.session_id, node.session_id, "the replacement is a new session");
        new.register(&server, Vec::new(), 0x92).await;
        assert!(server.hub.is_node_registered(NODE_ID));

        let after = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the replacement session must resolve");
        assert_eq!(
            after.original_payload, 0,
            "the replacement session must expose its OWN fresh budget, never the superseded session's accounting"
        );
        assert_eq!(
            after.recovery_spent, 0,
            "the replacement session has spent no recovery selection"
        );
        assert!(
            new.session_id != node.session_id,
            "identity witness for the replacement"
        );

        target.abort();
        server.serve.take().unwrap().abort();
    }).await;
}

/// A real target socket must be closed when authenticated uplink bytes leave a
/// permanent gap. Real elapsed time drives the production recovery supervisor;
/// no backdated clock or synthetic stream slot stands in for socket cleanup.
#[tokio::test]
async fn an_unrecoverable_tcp_gap_times_out_and_retires_the_target_socket() {
    within(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepts);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut baseline = [0u8; 8];
            socket.read_exact(&mut baseline).await.unwrap();
            assert_eq!(&baseline, b"baseline");
            socket.write_all(&baseline).await.unwrap();
            let mut remainder = Vec::new();
            socket.read_to_end(&mut remainder).await.unwrap();
            closed_tx.send(remainder).unwrap();
            // Keep the listener alive briefly: a spurious recovery redial is
            // observable rather than refused by a conveniently vanished target.
            if tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_ok()
            {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl], Destination::address("127.0.0.1", address.port()), 0x61,
        ).await;
        assert_eq!(result.status, OpenStatus::Ok);
        let response = node.post_sealed(&server, "/m", vec![node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 0 }.to_canonical(),
            b"baseline".to_vec(),
        )], 0x62).await;
        assert_eq!(response.status, 200);
        let baseline = read_sse_data(&mut conn, &node, 1).await;
        assert_eq!(node.open_envelope(&baseline).payload, b"baseline");
        assert_eq!(server.hub.active_stream_task_count(), 1);
        assert_eq!(server.hub.task_counts().stream_tasks, 1);
        let started = std::time::Instant::now();
        let response = node.post_sealed(&server, "/m", vec![node.seal(
            MessageKind::Data,
            DataFields { stream_id: 1, offset: 12 }.to_canonical(),
            b"must-not-reach-target".to_vec(),
        )], 0x63).await;
        assert_eq!(response.status, 200);
        let mut resumes = 0;
        let reset = loop {
            tokio::time::timeout(Duration::from_millis(200), conn.fill())
                .await.unwrap_or(false);
            let mut reset = None;
            for envelope in drain_sse_events(&mut conn) {
                let record = node.open_envelope(&envelope);
                match record.kind {
                    MessageKind::Resume => {
                        let fields = ResumeFields::from_canonical(&record.metadata).unwrap();
                        assert_eq!(fields.stream_id, 1);
                        assert_eq!(fields.received_offset, 8);
                        resumes += 1;
                    }
                    MessageKind::Reset => {
                        reset = Some(wsnet_session::ResetFields::from_canonical(
                            &record.metadata).unwrap());
                    }
                    _ => {}
                }
            }
            if let Some(reset) = reset { break reset; }
            assert!(started.elapsed() < Duration::from_secs(15),
                "permanent gap did not produce a Reset");
        };
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.reason, wsnet_session::ResetReason::Timeout);
        assert!(resumes > 0, "the supervisor must try in-session recovery first");
        assert!(started.elapsed() >= Duration::from_secs(10),
            "a recoverable gap must not be reset prematurely");
        assert!(tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await.expect("target socket never closed").unwrap().is_empty(),
            "bytes beyond the missing range reached the target");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.hub.active_stream_task_count() != 0
            || server.hub.task_counts().stream_tasks != 0
        {
            assert!(std::time::Instant::now() < deadline, "stream task leaked after timeout");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        target.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "recovery redialled the target");
        assert_eq!(server.hub.session_count(), 1, "stream timeout killed the session");
        let response = node.post_sealed(&server, "/m", vec![node.seal(
            MessageKind::Ping, Canonical::empty_object(), Vec::new(),
        )], 0x64).await;
        assert_eq!(response.status, 200, "session is unusable after stream cleanup");
        eprintln!("R06 gap deadline: elapsed={:?}, resume_requests={resumes}, reset=Timeout, target_accepts=1, target_remainder=0, stream_slots=0, stream_tasks=0, session_count=1, fresh_post=200", started.elapsed());
        server.serve.take().unwrap().abort();
    }).await;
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
        let echo = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("echo listener");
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
        let (server, _node, _conn, refused) = open_address_through_hub(
            vec![by_name.clone()],
            Destination::address("localhost", port),
            1,
        )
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
        let echo = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("echo listener");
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
        let proof = node.proof("GET", "/ws", b"", 0x30);
        let mut socket = WebSocketClient::connect_bound(server.addr, "/ws", &proof).await;
        let open = OpenFields {
            request_id,
            stream_id,
            proto: Proto::Tcp,
            destination: destination.clone(),
            via: Vec::new(),
        };
        socket
            .send_record(&node.seal(MessageKind::Open, open.to_canonical(), Vec::new()))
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
        let _ = node
            .open_reply_as(
                &server,
                request_id,
                stream_id + 2,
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
        // The answer is delivered on the route that owns delivery, not in this POST's
        // reply. §7.5's single-primary rule is why: an ordinary response may only take a
        // *free* route, so a healthy WebSocket keeps it, and the refusal is queued for
        // that carrier instead of superseding it. Reading it from the socket is what
        // proves the retry answer actually arrives; asserting it in the POST reply would
        // only prove which carrier happened to answer.
        let cached = socket.read_open_result(&node, stream_id + 2).await;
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
        let _ = node
            .open_reply_as(
                &server,
                request_id,
                stream_id + 4,
                Proto::Tcp,
                other,
                Vec::new(),
                0x32,
            )
            .await;
        let conflict = socket.read_open_result(&node, stream_id + 4).await;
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
        let proof = node.proof("GET", "/ws", b"", 0x40);
        let mut socket = WebSocketClient::connect_bound(server.addr, "/ws", &proof).await;
        let open = OpenFields {
            request_id: [0x77u8; 16],
            stream_id,
            proto: Proto::Udp,
            destination: Destination::address("127.0.0.1", port),
            via: Vec::new(),
        };
        socket
            .send_record(&node.seal(MessageKind::Open, open.to_canonical(), Vec::new()))
            .await;
        let answered = socket.read_open_result(&node, stream_id).await;
        assert_eq!(
            answered.status,
            OpenStatus::Ok,
            "the route must open: {answered:?}"
        );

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
            node.seal(
                MessageKind::Datagram,
                fields.to_canonical(),
                payload.to_vec(),
            )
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

        socket.send_record(&datagram(1, b"one")).await;
        wait_for(1).await;

        // The same id again. §7.4's unit is the id, so this must not reach the target.
        socket.send_record(&datagram(1, b"one")).await;
        // A different id, which must reach it — otherwise "the target saw it once" would
        // also be satisfied by a route that delivers nothing.
        socket.send_record(&datagram(2, b"two")).await;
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

// ---------------------------------------------------------------------------
// R06/C6: live normal-Hub business over a real bootstrap WebSocket
// ---------------------------------------------------------------------------

/// What one live Hub exit actually delivered over its bootstrap WebSocket.
///
/// This is the C6 normal-path receipt: the records below are the sealed bytes a
/// real RFC 6455 carrier received, not a prepared-record injection, and the
/// counters the tests assert on are the Hub's own owner/task ledgers. Every field
/// is read by one of the two live tests that share this helper.
struct LiveWsDelivery {
    server: TestServer,
    node: NodeSession,
    socket: WebSocketClient,
    accepts: Arc<AtomicUsize>,
    target: tokio::task::JoinHandle<()>,
    target_remainder: tokio::sync::oneshot::Receiver<Vec<u8>>,
    /// The four relevant record kinds, in the order this carrier delivered them.
    kinds: Vec<MessageKind>,
    data: Vec<u8>,
    fin: FinFields,
    ready: ReadyFields,
    open_result: OpenResultFields,
    payload: Vec<u8>,
    stream_id: u64,
}

/// Runs one real Hub exit end to end over a **bootstrap** WebSocket.
///
/// The carrier authenticates with one Text `Auth` (so the session's owner counters
/// mean something), registers over Binary, opens a real loopback TCP target,
/// grants it credit and records what the exit itself delivered: `OpenResult`, the
/// `Ready` that §7.1 makes the readiness boundary, the target's exact `Data`, and
/// the `Fin` that the target's half-close produces. The target is only allowed to
/// write AFTER `Ready` was observed on this carrier, so the ordering the tests
/// assert is a property of the Hub rather than of the test's own pacing.
async fn live_bootstrap_ws_exit(payload: Vec<u8>) -> LiveWsDelivery {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the exit target");
    let target_address = listener.local_addr().expect("the target address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    let offered = payload.clone();
    let (write_when, ask_target) = tokio::sync::oneshot::channel::<()>();
    let (closed, closed_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let target = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("the Hub exit must dial");
        counted.fetch_add(1, Ordering::SeqCst);
        ask_target.await.expect("the test must release the target");
        socket.write_all(&offered).await.expect("the target write");
        // §7.2: a target half-close is what produces the `Fin` under test.
        socket.shutdown().await.expect("the target half-close");
        let mut remainder = Vec::new();
        socket
            .read_to_end(&mut remainder)
            .await
            .expect("the target read");
        let _ = closed.send(remainder);
        // A redial would be a second connection on this listener.
        if tokio::time::timeout(Duration::from_millis(500), listener.accept())
            .await
            .is_ok()
        {
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
    acl.host_cidr = Some("127.0.0.1/32".to_string());
    acl.ports = Some(vec![target_address.port()]);
    let server = start_with(vec![acl], Vec::new()).await;

    // §4.4's bootstrap barrier: this socket authenticates and therefore owns the
    // session, which is what makes the WebSocket owner count below a real one.
    let mut socket = WebSocketClient::connect(server.addr, "/ws").await;
    let fields = auth_fields(NODE_ID, [0x62; 32]);
    let mac = auth_mac(&psk(), &fields);
    let auth_record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
    socket
        .send_text(&auth_text_frame(&auth_record.encode().unwrap()))
        .await;
    let (opcode, authok_bytes) = socket.read_frame().await.expect("an AuthOk frame");
    assert_eq!(opcode, OPCODE_TEXT);
    let authok_record = Record::decode(&auth_payload(&authok_bytes)).expect("AuthOk");
    assert_eq!(authok_record.kind, MessageKind::AuthOk);
    verify_authok(&psk(), &fields.attempt_id, &mac, &authok_record.metadata)
        .expect("the bootstrap AuthOk must verify");
    let (authok, _) =
        AuthOkFields::from_canonical(&authok_record.metadata).expect("AuthOk metadata");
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let hello = HelloFields {
        request_id: [0x31; 16],
        services: Vec::new(),
        capabilities: vec![
            "flow.credit".to_string(),
            wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
            wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
        ],
    };
    socket
        .send_record(&node.seal(MessageKind::Hello, hello.to_canonical(), Vec::new()))
        .await;
    assert_eq!(
        socket.read_record(&node, deadline).await.kind,
        MessageKind::HelloOk,
        "registration must complete before business"
    );

    let stream_id = 1u64;
    let open = OpenFields {
        request_id: [0x6Au8; 16],
        stream_id,
        proto: Proto::Tcp,
        destination: Destination::address("127.0.0.1", target_address.port()),
        via: Vec::new(),
    };
    socket
        .send_record(&node.seal(MessageKind::Open, open.to_canonical(), Vec::new()))
        .await;

    let mut kinds = Vec::new();
    let mut data = Vec::new();
    let mut open_result = None;
    let mut ready = None;
    let mut fin = None;
    let mut release_target = Some(write_when);
    while fin.is_none() {
        let record = socket.read_record(&node, deadline).await;
        match record.kind {
            MessageKind::OpenResult => {
                let fields = OpenResultFields::from_canonical(&record.metadata)
                    .expect("OpenResult metadata");
                kinds.push(record.kind);
                open_result = Some(fields);
            }
            MessageKind::Ready => {
                let fields = ReadyFields::from_canonical(&record.metadata).expect("Ready metadata");
                kinds.push(record.kind);
                ready = Some(fields);
                // §7.1's readiness is the genuine boundary: credit is granted and
                // the target is released only after the exit reported both receive
                // halves installed, so later `Data` cannot be mistaken for it.
                let progress = wsnet_session::ProgressFields {
                    stream_id,
                    received_offset: 0,
                    consumed_offset: 0,
                    limit_offset: 256 * 1024,
                };
                socket
                    .send_record(&node.seal(
                        MessageKind::Progress,
                        progress.to_canonical(),
                        Vec::new(),
                    ))
                    .await;
                release_target
                    .take()
                    .expect("Ready must be delivered exactly once")
                    .send(())
                    .expect("the target must still be waiting");
            }
            MessageKind::Data => {
                let fields = DataFields::from_canonical(&record.metadata).expect("Data metadata");
                assert_eq!(fields.stream_id, stream_id);
                assert_eq!(
                    fields.offset,
                    data.len() as u64,
                    "downlink Data must not gap or reorder"
                );
                data.extend_from_slice(&record.payload);
                kinds.push(record.kind);
            }
            MessageKind::Fin => {
                let fields = FinFields::from_canonical(&record.metadata).expect("Fin metadata");
                kinds.push(record.kind);
                fin = Some(fields);
            }
            MessageKind::Reset => panic!("the live Hub exit reset a stream it had opened"),
            _ => {}
        }
    }

    LiveWsDelivery {
        server,
        node,
        socket,
        accepts,
        target,
        target_remainder: closed_rx,
        kinds,
        data,
        fin: fin.expect("Fin"),
        ready: ready.expect("Ready"),
        open_result: open_result.expect("OpenResult"),
        payload,
        stream_id,
    }
}

/// The C6 normal path: one real Hub exit over one real bootstrap WebSocket must
/// deliver `Ready` before the target's exact `Data`, and `Fin` only after it.
///
/// The `Fin` the target's half-close produces is also the production producer of
/// the typed `Fin` business record, so this case exercises live `Ready`/`Data`/
/// `Fin` together rather than preparing records in a unit fixture.
#[tokio::test]
async fn a_live_hub_exit_delivers_ready_then_exact_data_then_fin_over_a_bootstrap_websocket() {
    within(async {
        let payload: Vec<u8> = (0..512u32)
            .map(|index| (index.wrapping_mul(37) % 251) as u8)
            .collect();
        let mut flow = live_bootstrap_ws_exit(payload).await;

        assert_eq!(
            flow.open_result.status,
            OpenStatus::Ok,
            "{:?}",
            flow.open_result
        );
        assert_eq!(flow.open_result.request_id, [0x6Au8; 16]);
        assert_eq!(flow.open_result.stream_id, flow.stream_id);
        assert_eq!(flow.ready.stream_id, flow.stream_id);
        assert_eq!(
            flow.kinds,
            vec![
                MessageKind::OpenResult,
                MessageKind::Ready,
                MessageKind::Data,
                MessageKind::Fin,
            ],
            "one route, one copy each: Ready before the target's Data and Fin after it"
        );
        assert_eq!(
            flow.data, flow.payload,
            "the carrier must deliver the target's exact bytes"
        );
        assert_eq!(flow.fin.stream_id, flow.stream_id);
        assert_eq!(flow.fin.final_offset, flow.payload.len() as u64);

        // Identity: one authentication, one dial, one session, one live exit task
        // and one owner for delivery. All of these are the Hub's own ledger.
        assert_eq!(flow.accepts.load(Ordering::SeqCst), 1);
        let counts = flow.server.hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
        assert_eq!(flow.server.hub.session_count(), 1);
        assert!(flow.server.hub.is_node_registered(NODE_ID));
        assert_eq!(flow.server.hub.active_stream_task_count(), 1);
        assert_eq!(flow.server.hub.task_counts().stream_tasks, 1);
        assert_eq!(flow.server.hub.carrier_owner_counts().websocket, 1);
        assert_eq!(flow.server.hub.carrier_owner_counts().sse, 0);

        // §7.2's other half: the peer's half-close lets the owned exit task retire
        // inside a bound, and the target sees no byte the peer never sent.
        let peer_fin = flow.node.seal(
            MessageKind::Fin,
            FinFields {
                stream_id: flow.stream_id,
                final_offset: 0,
            }
            .to_canonical(),
            Vec::new(),
        );
        flow.socket.send_record(&peer_fin).await;
        let retired = tokio::time::Instant::now() + Duration::from_secs(5);
        while flow.server.hub.active_stream_task_count() != 0
            || flow.server.hub.task_counts().stream_tasks != 0
        {
            assert!(
                tokio::time::Instant::now() < retired,
                "the live exit task did not retire inside its bound"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let remainder = tokio::time::timeout(Duration::from_secs(2), flow.target_remainder)
            .await
            .expect("the Hub never closed its half of the target")
            .expect("the target remainder");
        assert!(
            remainder.is_empty(),
            "the target received bytes the peer never sent"
        );
        flow.target.await.unwrap();
        assert_eq!(
            flow.accepts.load(Ordering::SeqCst),
            1,
            "the live exit redialled the target"
        );
        assert_eq!(flow.server.hub.auth_open_counts(), counts);
        assert_eq!(flow.server.hub.session_count(), 1);
        drop(flow.socket);
        end_hub(flow.server).await;
    })
    .await;
}

/// The C6 bounded-exit receipt: with live business already delivered, both the
/// owned exit task and the carrier's owner loop must retire inside a bound, and
/// the last carrier's exit must own exactly one grace timer.
#[tokio::test]
async fn a_live_accounted_websocket_owner_loop_retires_inside_a_bound() {
    within(async {
        let payload: Vec<u8> = (0..256u32)
            .map(|index| (index.wrapping_mul(17) % 241) as u8)
            .collect();
        let mut flow = live_bootstrap_ws_exit(payload).await;
        assert_eq!(flow.data, flow.payload);
        assert_eq!(flow.fin.final_offset, flow.payload.len() as u64);
        assert_eq!(flow.server.hub.carrier_owner_counts().websocket, 1);

        // The peer's half-close retires the manually spawned, RAII-tracked exit
        // task: `task_counts` is the owned-task ledger, not a subscriber count.
        let peer_fin = flow.node.seal(
            MessageKind::Fin,
            FinFields {
                stream_id: flow.stream_id,
                final_offset: 0,
            }
            .to_canonical(),
            Vec::new(),
        );
        flow.socket.send_record(&peer_fin).await;
        let retired = tokio::time::Instant::now() + Duration::from_secs(5);
        while flow.server.hub.task_counts().stream_tasks != 0 {
            assert!(
                tokio::time::Instant::now() < retired,
                "the owned exit task outlived its bound"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(flow.server.hub.active_stream_task_count(), 0);
        let remainder = tokio::time::timeout(Duration::from_secs(2), flow.target_remainder)
            .await
            .expect("the Hub never closed its half of the target")
            .expect("the target remainder");
        assert!(remainder.is_empty());
        flow.target.await.unwrap();
        assert_eq!(flow.accepts.load(Ordering::SeqCst), 1);

        // Closing the last carrier ends its owner loop: the owner flag clears and
        // exactly one bounded grace timer takes over the ownerless session.
        flow.socket
            .send_frame(OPCODE_CLOSE, &1000u16.to_be_bytes())
            .await;
        drop(flow.socket);
        let closed = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let owners = flow.server.hub.carrier_owner_counts();
            let tasks = flow.server.hub.task_counts();
            if owners.websocket == 0 && tasks.carrier_grace_timers == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < closed,
                "the WebSocket owner loop did not retire inside its bound"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(flow.server.hub.is_node_registered(NODE_ID));
        assert_eq!(flow.server.hub.session_count(), 1);
        end_hub(flow.server).await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// The authenticated carrier barrier (the focused closure review's second issue)
// ---------------------------------------------------------------------------

/// Authenticates a **bootstrap** WebSocket, exactly as section 4.4's first carrier
/// does: one hex `Auth` Text frame in, one hex `AuthOk` Text frame out.
async fn bootstrap_websocket(
    server: &TestServer,
    node_id: &str,
    nonce: [u8; 32],
) -> (WebSocketClient, NodeSession) {
    let mut socket = WebSocketClient::connect(server.addr, "/ws").await;
    let fields = auth_fields(node_id, nonce);
    let mac = auth_mac(&psk(), &fields);
    let auth_record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
    socket
        .send_text(&auth_text_frame(&auth_record.encode().unwrap()))
        .await;
    let (opcode, authok_bytes) = socket.read_frame().await.expect("an AuthOk frame");
    assert_eq!(opcode, OPCODE_TEXT);
    let authok_record = Record::decode(&auth_payload(&authok_bytes)).expect("AuthOk");
    assert_eq!(authok_record.kind, MessageKind::AuthOk);
    verify_authok(&psk(), &fields.attempt_id, &mac, &authok_record.metadata)
        .expect("the bootstrap AuthOk must verify");
    let (authok, _) =
        AuthOkFields::from_canonical(&authok_record.metadata).expect("AuthOk metadata");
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
    let hello = HelloFields {
        request_id: [0x31; 16],
        services: Vec::new(),
        capabilities: vec![
            "flow.credit".to_string(),
            wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
            wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
        ],
    };
    socket
        .send_record(&node.seal(MessageKind::Hello, hello.to_canonical(), Vec::new()))
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    socket
        .read_kind(&node, MessageKind::HelloOk, deadline)
        .await;
    (socket, node)
}

/// Posts one authorised `Open` for a loopback target and returns the stream id.
///
/// A Hub exit answers from its own task rather than inside the POST that asked for
/// it, so the `OpenResult` is *not* in this response: it is published on the
/// session's single delivery route. That is exactly what makes this a producer the
/// route tests can use without any other carrier traffic.
async fn post_exit_open(
    server: &TestServer,
    node: &NodeSession,
    port: u16,
    stream_id: u64,
    request_tag: u8,
) -> u64 {
    let open = OpenFields {
        request_id: [request_tag; 16],
        stream_id,
        proto: Proto::Tcp,
        destination: Destination::address("127.0.0.1", port),
        via: Vec::new(),
    };
    let response = node
        .post_one(
            server,
            node.seal(MessageKind::Open, open.to_canonical(), Vec::new()),
        )
        .await;
    assert_eq!(response.status, 200, "a bound Open must be accepted");
    assert!(
        response_envelopes(&response).is_empty(),
        "the exit answers on the session's route, not in the POST body; records={:?}",
        node.reply_records(&response)
            .iter()
            .map(|record| record.kind)
            .collect::<Vec<_>>()
    );
    stream_id
}

/// Authenticates an independent second identity on the same Hub.
///
/// It needs its own nonce AND its own candidate group: §4.1 arbitrates sibling
/// attempts of one group, so a second `Auth` reusing the first's group is a
/// losing candidate rather than a new session.
async fn authenticate_second_identity(server: &TestServer) -> NodeSession {
    let mut fields = auth_fields_with(NODE_B, KEY_B, [0x24; 32]);
    fields.candidate_group_id = [0x24; 16];
    let mac = auth_mac(&psk(), &fields);
    let record = Record::new(MessageKind::Auth, fields.to_canonical(&mac));
    let body = encode_for_path("/m", &[record.encode().unwrap()]);
    let response = http_request(server.addr, "POST", "/m", &[], &body).await;
    assert_eq!(
        response.status, 200,
        "the second identity must authenticate: {response:?}"
    );
    node_from_authok(&response, &fields, &mac)
}

/// The focused closure review's barrier finding, at runtime: a bound WebSocket —
/// the very `BindProof` form a read-only liveness probe uses — earns the session's
/// single delivery route only by feeding the Hub a sealed record the ENGINE
/// authenticates and accepts for THIS session.
///
/// Arbitrary bytes, the exact envelope the session already consumed (a replay) and
/// another session's envelope are all refused the proof. None of them nominates,
/// none of them closes the session, and the established owner keeps receiving the
/// business it is owed. Only a genuine accepted record moves the route, and the
/// superseded socket then stops receiving business at all.
#[tokio::test]
async fn a_bound_probe_earns_the_route_only_with_an_authenticated_accepted_record() {
    within(async {
        // A real loopback target the Hub is authorised to dial. It accepts and
        // stays quiet, so the exit answer is the only business this session makes.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the exit target");
        let target_address = listener.local_addr().expect("the target address");
        let dials = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&dials);
        let target = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    // Hold the connection open and quiet for the whole test.
                    while matches!(socket.read(&mut buffer).await, Ok(size) if size > 0) {}
                });
            }
        });

        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        acl.ports = Some(vec![target_address.port()]);
        let server = start_with(vec![acl], Vec::new()).await;

        // §4.4: the socket that authenticated the session starts as its route.
        let (mut owner, node) = bootstrap_websocket(&server, NODE_ID, [0x63; 32]).await;
        let hello = HelloFields {
            request_id: [0x31; 16],
            services: Vec::new(),
            capabilities: vec![
                "flow.credit".to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
            ],
        };
        let hello_envelope = node.seal(MessageKind::Hello, hello.to_canonical(), Vec::new());
        owner.send_record(&hello_envelope).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        owner.read_kind(&node, MessageKind::HelloOk, deadline).await;

        // A second, bound carrier of the same session.
        let proof = node.proof("GET", "/ws", b"", 0x51);
        let mut probe = WebSocketClient::connect_bound(server.addr, "/ws", &proof).await;

        // (a) Arbitrary bytes are not a record at all.
        probe.send_record(b"not a sealed record at all").await;
        // (b) The exact envelope this session already consumed: a replay.
        probe.send_record(&hello_envelope).await;
        // (c) A record of a DIFFERENT session, sealed with that session's keys.
        let other = authenticate_second_identity(&server).await;
        let other_hello = HelloFields {
            request_id: [0x32; 16],
            services: Vec::new(),
            capabilities: vec!["flow.credit".to_string()],
        };
        probe
            .send_record(&other.seal(MessageKind::Hello, other_hello.to_canonical(), Vec::new()))
            .await;

        // Order the scenario on a Hub reply rather than on a timer: a Ping is
        // answered in order, so the Pong proves every frame above was processed.
        probe.send_frame(OPCODE_PING, b"order").await;
        assert!(
            probe.read_opcode(OPCODE_PONG, Duration::from_secs(5)).await,
            "the Hub must answer the Ping after processing the frames before it"
        );

        // No junk frame moved the route: real authorised business is still
        // delivered to the authenticating owner.
        let first = post_exit_open(&server, &node, target_address.port(), 1, 0x71).await;
        let result = owner
            .read_kind(&node, MessageKind::OpenResult, deadline)
            .await;
        let fields =
            OpenResultFields::from_canonical(&result.metadata).expect("OpenResult metadata");
        assert_eq!(fields.stream_id, first);
        assert_eq!(fields.status, OpenStatus::Ok, "{fields:?}");
        assert_eq!(fields.request_id, [0x71; 16]);
        assert!(
            probe
                .try_read_kind(&node, MessageKind::OpenResult, Duration::from_millis(250))
                .await
                .is_none(),
            "an unproven probe must not receive the owner's business"
        );
        assert_eq!(
            server.hub.session_count(),
            2,
            "one session for the owner plus the second identity's; junk must not add one"
        );
        assert!(server.hub.is_node_registered(NODE_ID));

        // A genuine, accepted record on the probe is §5.3's carrier barrier, and it
        // moves the route to the socket that proved it is the data carrier. The
        // `HelloOk` it produces is proof the Hub processed and accepted that very
        // frame, which is the step that nominates.
        let accepted_hello = HelloFields {
            request_id: [0x33; 16],
            services: Vec::new(),
            capabilities: vec![
                "flow.credit".to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
                wsnet_session::LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
            ],
        };
        probe
            .send_record(&node.seal(
                MessageKind::Hello,
                accepted_hello.to_canonical(),
                Vec::new(),
            ))
            .await;
        probe.read_kind(&node, MessageKind::HelloOk, deadline).await;

        let second = post_exit_open(&server, &node, target_address.port(), 3, 0x72).await;
        let result = probe
            .read_kind(&node, MessageKind::OpenResult, deadline)
            .await;
        let fields =
            OpenResultFields::from_canonical(&result.metadata).expect("OpenResult metadata");
        assert_eq!(fields.stream_id, second);
        assert_eq!(fields.status, OpenStatus::Ok, "{fields:?}");
        assert_eq!(fields.request_id, [0x72; 16]);
        assert!(
            owner
                .try_read_kind(&node, MessageKind::OpenResult, Duration::from_millis(250))
                .await
                .is_none(),
            "the superseded socket must stop receiving business"
        );

        // Identity: two authentications (the bootstrap and the second identity),
        // two authorised Opens, two dials and no redial.
        assert_eq!(server.hub.auth_open_counts().opens_received, 2);
        assert_eq!(server.hub.auth_open_counts().auth_attempts, 2);
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "the exit redialled a target"
        );
        drop(probe);
        drop(owner);
        target.abort();
        end_hub(server).await;
    })
    .await;
}

/// The closed gate: once the session's gate is closed, a frame on a bound probe
/// cannot nominate it, resurrect a route or start business.
#[tokio::test]
async fn a_closed_session_gate_never_nominates_a_bound_probe() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let (mut owner, node) = bootstrap_websocket(&server, NODE_ID, [0x64; 32]).await;
        assert_eq!(server.hub.session_count(), 1);
        assert_eq!(server.hub.carrier_owner_counts().websocket, 1);

        let proof = node.proof("GET", "/ws", b"", 0x52);
        let mut probe = WebSocketClient::connect_bound(server.addr, "/ws", &proof).await;

        // §5.3: the peer's `Bye` closes this session's gate.
        let bye = node.seal(
            MessageKind::Bye,
            ByeFields {
                reason: "test close".to_string(),
            }
            .to_canonical(),
            Vec::new(),
        );
        owner.send_record(&bye).await;
        let closed = tokio::time::Instant::now() + Duration::from_secs(5);
        while server.hub.session_count() != 0 {
            assert!(
                tokio::time::Instant::now() < closed,
                "the Bye must close the session"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // A frame written after the gate closed is not a proof: the carrier that
        // was waiting on the gate is gone, so the write may even be refused.
        let late_hello = HelloFields {
            request_id: [0x34; 16],
            services: Vec::new(),
            capabilities: vec!["flow.credit".to_string()],
        };
        let _ = probe
            .try_send_frame(
                OPCODE_TEXT,
                wsnet_transport::ws::encode_text(
                    wsnet_transport::ws::TEXT_KIND_MESSAGE,
                    &node.seal(MessageKind::Hello, late_hello.to_canonical(), Vec::new()),
                )
                .expect("a legal envelope")
                .as_bytes(),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            server.hub.session_count(),
            0,
            "a closed gate must not be reopened by a frame"
        );
        assert_eq!(server.hub.carrier_owner_counts().websocket, 0);
        assert_eq!(server.hub.auth_open_counts().opens_received, 0);

        // The probe's carrier ends instead of waiting on a session that no longer
        // exists.
        assert!(
            tokio::time::timeout(Duration::from_secs(2), probe.read_frame())
                .await
                .expect("the probe carrier must end")
                .is_none(),
            "the closed gate must end its waiting carrier"
        );
        end_hub(server).await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// R06 / E remaining proof: D1 real oldest unacknowledged prefix, D3 resources
// ---------------------------------------------------------------------------

/// One DATA block observed on the real downlink, keyed by its sealed packet
/// number so a record fanned out through both POST and SSE is counted once.
#[derive(Debug, Clone)]
struct RetainedBlock {
    packet: u64,
    offset: u64,
    payload: Vec<u8>,
}

/// Collects decoded downlink DATA blocks, counting each real sealed packet once.
///
/// Non-DATA records are skipped; a `Reset`/`Fin` is a hard failure because it
/// would mean the recovery episode ended the live TCP stream.
fn collect_downlink_blocks(
    node: &NodeSession,
    envelopes: Vec<Vec<u8>>,
    blocks: &mut Vec<RetainedBlock>,
) {
    for envelope in envelopes {
        let record = node.open_envelope(&envelope);
        assert!(
            !matches!(record.kind, MessageKind::Reset | MessageKind::Fin),
            "the recovery episode prematurely ended the real TCP stream"
        );
        if record.kind != MessageKind::Data {
            continue;
        }
        let fields = DataFields::from_canonical(&record.metadata).expect("Data metadata");
        assert_eq!(fields.stream_id, 1, "one stream carries the whole episode");
        assert!(!record.payload.is_empty() && record.payload.len() <= 16 * 1024);
        let packet = u64::from_be_bytes(envelope[17..25].try_into().expect("packet number"));
        if blocks.iter().any(|block| block.packet == packet) {
            continue;
        }
        blocks.push(RetainedBlock {
            packet,
            offset: fields.offset,
            payload: record.payload,
        });
    }
}

fn blocks_total(blocks: &[RetainedBlock]) -> usize {
    blocks.iter().map(|block| block.payload.len()).sum()
}

fn budget_json(reading: &wsnet_session::RecoveryBudgetSnapshot) -> String {
    format!(
        "{{\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{},\"history_capacity\":{}}}",
        reading.original_payload,
        reading.repeated_payload,
        reading.rolling_used,
        reading.rolling_available,
        reading.initial_remaining,
        reading.lifetime_cap,
        reading.recovery_spent,
        reading.history_len,
        reading.history_capacity,
    )
}

/// One read-only Hub resource sample for the D3 table.
///
/// Every number is a Rust-side observation (live task/slot/owner counters and
/// the existing read-only budget snapshot). It is never process RSS, and
/// `hub_downlink_budget` is `null` when no live lease resolves.
fn hub_resource_row(hub: &Hub, node_id: &str, label: &str, elapsed_ms: f64) -> String {
    let tasks = hub.task_counts();
    let owners = hub.carrier_owner_counts();
    let budget = hub
        .submission_snapshot(node_id)
        .map(|reading| budget_json(&reading))
        .unwrap_or_else(|| "null".to_string());
    format!(
        "{{\"label\":\"{label}\",\"elapsed_ms\":{elapsed_ms:.3},\"sessions\":{},\"registered\":{},\"stream_slots\":{},\"stream_tasks\":{},\"recovery_supervisors\":{},\"carrier_grace_timers\":{},\"owner_sse\":{},\"owner_ws\":{},\"hub_downlink_budget\":{budget}}}",
        hub.session_count(),
        hub.is_node_registered(node_id),
        hub.active_stream_task_count(),
        tasks.stream_tasks,
        tasks.recovery_supervisors,
        tasks.carrier_grace_timers,
        owners.sse,
        owners.websocket,
    )
}

fn packet_list(blocks: &[RetainedBlock]) -> String {
    blocks
        .iter()
        .map(|block| block.packet.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn offset_list(blocks: &[RetainedBlock]) -> String {
    blocks
        .iter()
        .map(|block| block.offset.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// R06/D1: the **oldest outstanding** retained prefix — not a tail recovered
/// after a cumulative release — is replayed byte-exactly from the requested
/// offset, and only the frozen rolling-then-supplement split pays for it.
///
/// The peer grants exactly the 64 KiB the real target offers and never
/// acknowledges any of it, so offset 0 is still outstanding when it asks
/// `Resume(0)`. The replay must reproduce the exact retained
/// `(offset, payload)` blocks with fresh packet numbers, must not mint a second
/// unique original, must not re-authenticate/re-open/redial, and must spend the
/// non-replenishing supplement with no refund. A later cumulative `Progress`
/// must release the prefix: a second `Resume(0)` then replays nothing and the
/// budget does not move.
#[tokio::test]
async fn a_real_tcp_oldest_unacknowledged_prefix_is_replayed_in_order_before_any_ack() {
    within(async {
        const PREFIX: usize = 64 * 1024;
        const LIFETIME_CAP: u64 = 65_536;
        let expected: Vec<u8> = (0..PREFIX)
            .map(|index| ((index * 17 + index / 97 + 3) % 251) as u8)
            .collect();
        let offered = expected.clone();
        let (written_tx, written_rx) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepts);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut trigger = [0u8; 8];
            socket.read_exact(&mut trigger).await.unwrap();
            assert_eq!(&trigger, b"send-now");
            socket.write_all(&offered).await.unwrap();
            written_tx.send(offered.len()).unwrap();
            // Keep the target socket live: the pause and the recovery are the
            // subject, not a target EOF.
            let mut remainder = Vec::new();
            socket.read_to_end(&mut remainder).await.unwrap();
            closed_tx.send(remainder).unwrap();
            if tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_ok()
            {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut acl = rule(NODE_ID, AclAction::ConnectAddress, None, None);
        acl.host_cidr = Some("127.0.0.1/32".to_string());
        let (mut server, node, mut conn, result) = open_address_through_hub(
            vec![acl],
            Destination::address("127.0.0.1", address.port()),
            0x61,
        )
        .await;
        assert_eq!(result.status, OpenStatus::Ok);

        // Exactly the credit the target will fill, and no acknowledgement of the
        // delivered bytes: offset 0 stays outstanding for the whole phase.
        let progress = |received: u64, limit: u64| {
            node.seal(
                MessageKind::Progress,
                wsnet_session::ProgressFields {
                    stream_id: 1,
                    received_offset: received,
                    consumed_offset: received,
                    limit_offset: limit,
                }
                .to_canonical(),
                Vec::new(),
            )
        };
        let started = std::time::Instant::now();
        let resource_label = |label: &str, started: std::time::Instant| {
            hub_resource_row(
                &server.hub,
                NODE_ID,
                label,
                started.elapsed().as_secs_f64() * 1000.0,
            )
        };
        let mut resources: Vec<String> = Vec::new();
        // D3 steady baseline: the session and its stream exist and the downlink
        // owner is established, but no business byte has been retained or
        // committed yet, so the outstanding/committed aggregates are still zero.
        // This is the "before" row of the normal fixture's ownership table.
        resources.push(resource_label("steady_baseline_open_only", started));

        let response = node.post_one(&server, progress(0, PREFIX as u64)).await;
        assert_eq!(response.status, 200);
        assert!(
            response_envelopes(&response).iter().all(|envelope| {
                let record = node.open_envelope(envelope);
                !matches!(record.kind, MessageKind::Reset | MessageKind::Fin | MessageKind::Data)
            }),
            "granting credit must not itself deliver stream data"
        );

        // Original delivery, all of it unacknowledged.
        let mut originals: Vec<RetainedBlock> = Vec::new();
        let response = node.post_one(
            &server,
            node.seal(
                MessageKind::Data,
                DataFields {
                    stream_id: 1,
                    offset: 0,
                }
                .to_canonical(),
                b"send-now".to_vec(),
            ),
        )
        .await;
        assert_eq!(response.status, 200);
        collect_downlink_blocks(
            &node,
            response_envelopes(&response),
            &mut originals,
        );
        let prefix_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while blocks_total(&originals) < PREFIX {
            collect_downlink_blocks(&node, drain_sse_events(&mut conn), &mut originals);
            assert!(
                std::time::Instant::now() < prefix_deadline,
                "the exact 64 KiB unacknowledged prefix never arrived: {} bytes",
                blocks_total(&originals)
            );
            if let Ok(open) = tokio::time::timeout(Duration::from_millis(200), conn.fill()).await
            {
                assert!(open, "SSE closed during original delivery");
            }
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), written_rx)
                .await
                .expect("the target did not finish writing its offer")
                .expect("the target lost its write observation"),
            PREFIX
        );
        // Contiguity and byte equality of the retained originals.
        let mut cursor = 0usize;
        for block in &originals {
            assert_eq!(
                block.offset as usize, cursor,
                "original delivery has a gap or an out-of-order block"
            );
            let end = cursor + block.payload.len();
            assert!(end <= PREFIX, "the Hub delivered more than the granted credit");
            assert_eq!(
                block.payload,
                expected[cursor..end],
                "original bytes differ from the target offer"
            );
            cursor = end;
        }
        assert_eq!(cursor, PREFIX);
        // Bounded quiet interval: credit is exhausted, so nothing more arrives.
        let quiet_started = std::time::Instant::now();
        while quiet_started.elapsed() < Duration::from_millis(200) {
            collect_downlink_blocks(&node, drain_sse_events(&mut conn), &mut originals);
            assert_eq!(
                blocks_total(&originals),
                PREFIX,
                "the Hub sent more than the granted credit"
            );
            let left = Duration::from_millis(200).saturating_sub(quiet_started.elapsed());
            if left.is_zero() {
                break;
            }
            let _ = tokio::time::timeout(left, conn.fill()).await;
        }
        let counts = server.hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "the baseline redialled the target");

        let before = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the live session must expose its sending-direction budget");
        // The oldest outstanding byte is offset 0 and nothing acknowledged it.
        assert_eq!(
            originals.first().expect("originals arrived").offset,
            0,
            "the oldest outstanding original must still be at offset 0"
        );
        assert!(
            before.original_payload > PREFIX as u64,
            "unique originals are encoded business bytes (payload + canonical Data metadata/framing), so they must exceed the raw payload: {}",
            before.original_payload
        );
        assert!(
            before.original_payload <= PREFIX as u64 + 4 * 1024,
            "the canonical per-record framing overhead must stay bounded: {}",
            before.original_payload
        );
        assert_eq!(before.repeated_payload, 0, "healthy originals are not repeats");
        assert_eq!(
            before.recovery_spent, 0,
            "a healthy first submission spends no recovery selection"
        );
        assert_eq!(
            before.rolling_used, 0,
            "nothing was charged to the ten-second rolling window yet"
        );
        assert_eq!(
            before.rolling_available,
            before.original_payload / 5,
            "the rolling credit is exactly one fifth of the window originals"
        );
        assert_eq!(
            before.initial_remaining, LIFETIME_CAP,
            "no supplement may be spent before a repeat"
        );
        assert!(before.history_len >= 1);
        resources.push(resource_label("peak_retained_prefix_unacked", started));

        // ---- the discriminator: `Resume` at the OLDEST outstanding offset ----
        let replay_started = std::time::Instant::now();
        let response = node.post_one(
            &server,
            node.seal(
                MessageKind::Resume,
                ResumeFields {
                    stream_id: 1,
                    received_offset: 0,
                }
                .to_canonical(),
                Vec::new(),
            ),
        )
        .await;
        assert_eq!(response.status, 200);
        let mut replays: Vec<RetainedBlock> = Vec::new();
        collect_downlink_blocks(&node, response_envelopes(&response), &mut replays);
        while blocks_total(&replays) < PREFIX {
            collect_downlink_blocks(&node, drain_sse_events(&mut conn), &mut replays);
            assert!(
                replay_started.elapsed() < Duration::from_secs(2),
                "the retained oldest prefix was never replayed: {} of {} bytes",
                blocks_total(&replays),
                PREFIX
            );
            if let Ok(open) = tokio::time::timeout(Duration::from_millis(100), conn.fill()).await
            {
                assert!(open, "SSE closed during oldest-prefix recovery");
            }
        }
        assert_eq!(
            replays.first().expect("a replay arrived").offset,
            0,
            "the replay must begin at the oldest outstanding offset"
        );
        assert_eq!(
            replays.len(),
            originals.len(),
            "the replay must re-send exactly the retained blocks"
        );
        for (replay, original) in replays.iter().zip(originals.iter()) {
            assert_eq!(
                replay.offset, original.offset,
                "the replay changed a retained block's offset"
            );
            assert_eq!(
                replay.payload, original.payload,
                "the replay changed a retained block's payload"
            );
            assert_ne!(
                replay.packet, original.packet,
                "a repeat must carry a fresh packet number"
            );
        }
        let mut restored = Vec::with_capacity(PREFIX);
        for replay in &replays {
            restored.extend_from_slice(&replay.payload);
        }
        assert_eq!(
            restored, expected,
            "oldest-prefix recovery must be byte-exact and in order for the application"
        );
        assert!(
            replay_started.elapsed() < Duration::from_secs(2),
            "the recovery outlived its episode"
        );
        let after = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the live session must still expose its budget");
        let repeated = after
            .repeated_payload
            .saturating_sub(before.repeated_payload);
        assert_eq!(
            after.original_payload, before.original_payload,
            "a legal Data recovery must not mint a second unique original"
        );
        assert!(
            repeated >= PREFIX as u64,
            "the whole retained prefix must be charged as repeated payload: {repeated}"
        );
        assert!(
            repeated <= before.rolling_available + before.initial_remaining,
            "the repeat must stay inside the native quota (rolling + one-time supplement): {repeated} > {}+{}",
            before.rolling_available,
            before.initial_remaining
        );
        assert!(
            after.recovery_spent > before.recovery_spent,
            "the recovery must consume at least one selection: {} -> {}",
            before.recovery_spent,
            after.recovery_spent
        );
        assert_eq!(
            after.initial_remaining,
            before.initial_remaining - repeated.saturating_sub(before.rolling_available),
            "the split must be rolling-first, then the non-replenishing supplement, with no refund"
        );
        assert!(
            after.initial_remaining < LIFETIME_CAP,
            "the replay must actually spend the one-time 64 KiB supplement"
        );
        resources.push(resource_label("after_oldest_prefix_replay", started));

        // ---- cumulative acknowledgement releases the retained prefix --------
        let response = node
            .post_one(&server, progress(PREFIX as u64, (PREFIX * 2) as u64))
            .await;
        assert_eq!(response.status, 200);
        assert!(
            response_envelopes(&response).iter().all(|envelope| {
                let record = node.open_envelope(envelope);
                !matches!(record.kind, MessageKind::Data)
            }),
            "an acknowledgement must not deliver new stream data"
        );
        let settle = std::time::Instant::now();
        let mut released_extra: Vec<RetainedBlock> = Vec::new();
        while settle.elapsed() < Duration::from_millis(300) {
            collect_downlink_blocks(&node, drain_sse_events(&mut conn), &mut released_extra);
            let left = Duration::from_millis(300).saturating_sub(settle.elapsed());
            if left.is_zero() {
                break;
            }
            let _ = tokio::time::timeout(left, conn.fill()).await;
        }
        assert!(
            released_extra.is_empty(),
            "an acknowledged prefix must not keep arriving: {} block(s)",
            released_extra.len()
        );
        let ack_started = std::time::Instant::now();
        let response = node
            .post_one(
                &server,
                node.seal(
                    MessageKind::Resume,
                    ResumeFields {
                        stream_id: 1,
                        received_offset: 0,
                    }
                    .to_canonical(),
                    Vec::new(),
                ),
            )
            .await;
        assert_eq!(response.status, 200);
        let mut after_release: Vec<RetainedBlock> = Vec::new();
        collect_downlink_blocks(&node, response_envelopes(&response), &mut after_release);
        let release_deadline = std::time::Instant::now() + Duration::from_millis(400);
        while after_release.is_empty() && std::time::Instant::now() < release_deadline {
            collect_downlink_blocks(&node, drain_sse_events(&mut conn), &mut after_release);
            if !after_release.is_empty() {
                break;
            }
            let left = release_deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let _ = tokio::time::timeout(left.min(Duration::from_millis(50)), conn.fill()).await;
        }
        assert!(
            after_release.is_empty(),
            "an acknowledged prefix must be gone from retention: {} block(s) replayed after the cumulative ACK",
            after_release.len()
        );
        let after_release_reading = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the session must still expose its budget after the release");
        assert_eq!(
            after_release_reading.repeated_payload, after.repeated_payload,
            "a release neither refunds nor charges repeated payload"
        );
        assert_eq!(
            after_release_reading.initial_remaining, after.initial_remaining,
            "a release must not replenish the lifetime supplement"
        );
        assert_eq!(
            after_release_reading.recovery_spent, after.recovery_spent,
            "a release must not refund a spent recovery selection"
        );
        assert!(
            ack_started.elapsed() < Duration::from_secs(2),
            "the release observation outlived its bound"
        );
        resources.push(resource_label("after_cumulative_ack_release", started));

        // ---- close: Reset retires the stream with the spend retained --------
        let response = node
            .post_one(
                &server,
                node.seal(
                    MessageKind::Reset,
                    wsnet_session::ResetFields {
                        stream_id: 1,
                        reason: wsnet_session::ResetReason::Timeout,
                    }
                    .to_canonical(),
                    Vec::new(),
                ),
            )
            .await;
        assert_eq!(response.status, 200);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), closed_rx)
                .await
                .expect("Reset never closed the target socket")
                .expect("the target lost its EOF observation")
                .is_empty(),
            "oldest-prefix recovery delivered extra application bytes"
        );
        let close_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.hub.active_stream_task_count() != 0
            || server.hub.task_counts().stream_tasks != 0
        {
            assert!(
                std::time::Instant::now() < close_deadline,
                "oldest-prefix recovery leaked a stream task"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        target.await.unwrap();
        let closed = server
            .hub
            .submission_snapshot(NODE_ID)
            .expect("the session must still be observable after stream cleanup");
        assert_eq!(
            closed.recovery_spent, after.recovery_spent,
            "stream cleanup must not refund a spent recovery selection"
        );
        assert_eq!(
            closed.initial_remaining, after.initial_remaining,
            "stream cleanup must not replenish the lifetime supplement"
        );
        assert_eq!(closed.repeated_payload, after.repeated_payload);
        assert_eq!(
            server.hub.auth_open_counts(),
            counts,
            "the recovery must not re-authenticate or re-open"
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "recovery redialled the target");
        assert_eq!(server.hub.session_count(), 1, "the session survives the stream close");
        resources.push(resource_label("after_reset_close", started));

        // D3: the budget window's own expiry hint (10 s after the last sample).
        assert!(
            before.next_change_at.is_some(),
            "an active window must expose its own next budget change"
        );
        let json = format!(
            "{{\"fixture\":\"D1_oldest_unacknowledged_prefix_replay\",\
             \"stream_id\":1,\"prefix_bytes\":{PREFIX},\"lifetime_cap\":{LIFETIME_CAP},\
             \"original_blocks\":{},\"replay_blocks\":{},\"original_packets\":[{}],\"replay_packets\":[{}],\
             \"original_offsets\":[{}],\"replay_offsets\":[{}],\
             \"before\":{},\"after_replay\":{},\"after_release\":{},\"after_reset\":{},\
             \"rolling_available_before\":{},\"repeated_charged\":{},\"supplement_spent\":{},\
             \"budget_window_open\":{},\"target_accepts\":{},\"target_remainder_bytes\":0,\
             \"sessions\":{},\"auth_open\":{{\"auth\":{},\"open\":{}}},\
             \"resource_note\":\"live task/slot/owner counters plus the existing read-only budget snapshot; never process RSS\",\
             \"resources\":[{}]}}",
            originals.len(),
            replays.len(),
            packet_list(&originals),
            packet_list(&replays),
            offset_list(&originals),
            offset_list(&replays),
            budget_json(&before),
            budget_json(&after),
            budget_json(&after_release_reading),
            budget_json(&closed),
            before.rolling_available,
            repeated,
            repeated.saturating_sub(before.rolling_available),
            true,
            accepts.load(Ordering::SeqCst),
            server.hub.session_count(),
            counts.auth_attempts,
            counts.opens_received,
            resources.join(","),
        );
        let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.pop();
        path.pop();
        path.push("target");
        let _ = std::fs::create_dir_all(&path);
        std::fs::write(
            path.join("r06-real-proof-completion-hub-prefix.json"),
            json,
        )
        .expect("write the D1 measurement JSON");
        eprintln!(
            "R06 D1 oldest-prefix: prefix={} bytes, original_blocks={}, replay_blocks={}, packets=[{}] -> [{}], before+after budget={} -> {}, repeated_charged={}, supplement_spent={}, released_after_ack=true, target_accepts={}, Auth/Open={}/{}, sessions={}",
            PREFIX,
            originals.len(),
            replays.len(),
            packet_list(&originals),
            packet_list(&replays),
            budget_json(&before),
            budget_json(&after),
            repeated,
            repeated.saturating_sub(before.rolling_available),
            accepts.load(Ordering::SeqCst),
            counts.auth_attempts,
            counts.opens_received,
            server.hub.session_count(),
        );
        server.serve.take().unwrap().abort();
    })
    .await;
}

/// R08 E1/E3: the downlink subscriber admission is enforced on the **real HTTP
/// carrier paths**, its two classes are independent, and a released permit really
/// admits a fresh carrier.
///
/// The unit test in `wsnet_hub::session` proves the arithmetic of the bound; this case
/// proves the shipped `GET /w` path actually takes and returns the permit, which is
/// what makes the number a bound rather than a configured constant:
///
/// * real bound WebSocket upgrades fill every control slot — observed as held permits
///   in `Hub::residency_snapshot`, never assumed from the constant;
/// * the next bound upgrade is closed instead of being given a fan-out receiver, so it
///   can never complete a `Ping`, and the admitted count does not grow;
/// * an authenticated `POST /m` is still served while the control class is saturated
///   (the two classes hold separate budgets), and its own data-class permit is
///   returned when the request ends;
/// * the authenticated owner still gets a real control round trip inside the original
///   100 ms `Ping`→peer-`Pong` deadline with every control slot held;
/// * dropping two real carriers returns exactly their two permits, and a fresh bound
///   upgrade is then admitted and answered.
///
/// Nothing here is a fabricated count: each figure is read from the residence snapshot
/// at that instant, and the deadline is measured on the surviving socket rather than
/// assumed.
#[tokio::test]
async fn r08_control_admission_is_enforced_and_released_on_the_real_http_path() {
    within(async {
        // `mut`: this case ends the serving task itself, the same native cleanup every
        // other Hub case uses, so the `serve` slot has to be taken through `&mut`.
        let mut server = start_with(Vec::new(), Vec::new()).await;
        // The bootstrap socket authenticated the session, so it is already one real
        // admitted control subscriber: the observation, not the constant, starts here.
        let (mut owner, node) = bootstrap_websocket(&server, NODE_ID, [0x74; 32]).await;
        let snapshot = || {
            server
                .hub
                .residency_snapshot(NODE_ID)
                .expect("the session is registered")
        };
        assert_eq!(
            snapshot().session.control_subscribers,
            1,
            "the authenticating WebSocket is one admitted control subscriber"
        );
        let capacity = snapshot().session.downlink_subscriber_capacity;
        assert_eq!(
            capacity, DOWNLINK_SUBSCRIBER_CAPACITY,
            "the snapshot must report the shipped enforced capacity"
        );
        assert_eq!(
            capacity,
            CONTROL_SUBSCRIBER_SLOTS + DATA_POST_SUBSCRIBER_SLOTS,
            "the enforced capacity is the sum of two independent admission classes"
        );

        // Fill the rest of the control class with real bound upgrades (`GET /w`).
        let mut probes = Vec::new();
        for index in 0..(CONTROL_SUBSCRIBER_SLOTS - 1) {
            let proof = node.proof("GET", "/ws", b"", 0x60 + index as u8);
            probes.push(WebSocketClient::connect_bound(server.addr, "/ws", &proof).await);
        }
        // Admission runs in the socket's own task after the 101, so wait for the
        // observation to reach the bound instead of assuming it.
        let full_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let observed = snapshot();
            assert!(
                observed.session.control_subscribers <= CONTROL_SUBSCRIBER_SLOTS,
                "more control subscribers were admitted than the enforced bound: {observed:?}"
            );
            assert!(
                observed.session.downlink_receivers
                    <= observed.session.downlink_subscriber_capacity,
                "the live receiver count left the enforced bound: {observed:?}"
            );
            if observed.session.control_subscribers == CONTROL_SUBSCRIBER_SLOTS {
                break;
            }
            assert!(
                tokio::time::Instant::now() < full_deadline,
                "the bound carriers were never admitted: {observed:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // A `Ping` on the surviving owner is the ordering primitive: the peer's `Pong`
        // requires a live admitted receiver AND a decoded control record, so it proves
        // the control class is still served with every slot held. The original
        // P04/DESIGN deadline is asserted, not relaxed.
        let sent_at = std::time::Instant::now();
        owner.send_frame(OPCODE_PING, b"control class full").await;
        assert!(
            owner.read_opcode(OPCODE_PONG, Duration::from_secs(5)).await,
            "the admitted owner must still be answered while every control slot is held"
        );
        let round_trip = sent_at.elapsed();
        assert!(
            round_trip <= Duration::from_millis(100),
            "the control round trip must stay inside the original deadline: {round_trip:?}"
        );

        // The next bound upgrade is refused on the real path: the socket is closed
        // instead of being given a receiver. The write is allowed to fail (the peer may
        // already have closed) — what matters is that no `Pong` ever comes back.
        let refused_proof = node.proof("GET", "/ws", b"", 0x7F);
        let mut refused = WebSocketClient::connect_bound(server.addr, "/ws", &refused_proof).await;
        let _ = refused.try_send_frame(OPCODE_PING, b"past the bound").await;
        assert!(
            !refused
                .read_opcode(OPCODE_PONG, Duration::from_millis(750))
                .await,
            "a control carrier past the enforced subscriber bound must not be served"
        );
        assert_eq!(
            snapshot().session.control_subscribers,
            CONTROL_SUBSCRIBER_SLOTS,
            "a refused carrier must not become an extra admitted receiver"
        );

        // The two classes are independent: with every control slot held, an
        // authenticated POST is still served, and its own data-class permit is returned
        // when the request ends.
        let response = node
            .post_one(
                &server,
                node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new()),
            )
            .await;
        assert_eq!(
            response.status, 200,
            "the data-POST class must stay serviceable while control is saturated"
        );
        let post_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < post_deadline
            && snapshot().session.data_post_subscribers != 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            snapshot().session.data_post_subscribers,
            0,
            "an ended POST must return its data subscriber slot"
        );

        // Release: dropping two real carriers returns exactly their two permits, and a
        // fresh bound upgrade is then admitted and answered.
        drop(probes.pop());
        drop(probes.pop());
        let release_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < release_deadline
            && snapshot().session.control_subscribers != CONTROL_SUBSCRIBER_SLOTS - 2
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            snapshot().session.control_subscribers,
            CONTROL_SUBSCRIBER_SLOTS - 2,
            "dropping a carrier must return exactly its own permit"
        );
        let fresh_proof = node.proof("GET", "/ws", b"", 0x7E);
        let mut fresh = WebSocketClient::connect_bound(server.addr, "/ws", &fresh_proof).await;
        fresh.send_frame(OPCODE_PING, b"fresh").await;
        assert!(
            fresh.read_opcode(OPCODE_PONG, Duration::from_secs(5)).await,
            "a released control slot must admit a fresh real carrier"
        );
        assert_eq!(
            snapshot().session.control_subscribers,
            CONTROL_SUBSCRIBER_SLOTS - 1,
            "the fresh carrier is admitted into exactly one returned slot"
        );
        eprintln!(
            "R08 hub control admission: capacity={capacity} control={CONTROL_SUBSCRIBER_SLOTS} \
             data={DATA_POST_SUBSCRIBER_SLOTS} owner_round_trip={round_trip:?} \
             refused_probe=closed data_post_while_control_full=200 released_and_readmitted=true"
        );
        server.serve.take().unwrap().abort();
    })
    .await;
}

// ---------------------------------------------------------------------------
// R13: entry-resource budgets over the real HTTP surface
// ---------------------------------------------------------------------------

/// Polls a read-only prediction until it holds or `budget` elapses.
async fn wait_until<F: FnMut() -> bool>(mut predicate: F, budget: Duration, what: &str) -> bool {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if predicate() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            eprintln!("R13 wait_until({what}) expired after {budget:?}");
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// One request whose head and body are written in a single `write_all`.
///
/// A server that refuses *before* reading the body may answer and close while
/// the client is still writing, so a two-write request could fail at the second
/// write for reasons that have nothing to do with what is being tested. One
/// write removes that interleaving.
async fn http_request_one_write(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut conn = RawConn::connect(addr).await;
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    )
    .into_bytes();
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body);
    conn.write(&raw).await;
    parse_response(conn.read_to_eof().await)
}

/// Opens a POST that declares a full body and then sends none of it.
///
/// The handler is left parked inside the body read, which is exactly the window
/// R13's pre-body admission exists for: the charge must already be held.
async fn begin_slow_post(addr: SocketAddr) -> RawConn {
    let mut conn = RawConn::connect(addr).await;
    let head = format!(
        "POST /m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {MAX_HTTP_BODY}\r\n\r\n"
    );
    conn.write(head.as_bytes()).await;
    conn
}

/// One `GET /`, as an owned future a test can spawn without borrowing anything.
async fn get_home(addr: SocketAddr) -> HttpResponse {
    http_request(addr, "GET", "/", &[], b"").await
}

/// Connects to `addr` from an explicit loopback source address, when the
/// platform provides one.
async fn connect_from(source: Ipv4Addr, addr: SocketAddr) -> std::io::Result<RawConn> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(std::net::IpAddr::V4(source), 0))?;
    let stream = socket.connect(addr).await?;
    Ok(RawConn {
        stream,
        buf: Vec::new(),
    })
}

/// A real client that keeps pipelining requests and never reads an answer.
///
/// The deployment's own `GET /` page and failure page are a few hundred bytes each
/// and are written to the socket in a single frame, so a peer that merely refuses to
/// read cannot make the HTTP stack's write pend: a few hundred bytes always fit the
/// kernel's send buffer, and the charge is released with the completed frame. A real
/// slow reader *on this surface* is therefore a client that keeps the connection's
/// send buffer full by pipelining requests it never collects answers for — the wire
/// condition the normal-site and failure response budgets exist for.
///
/// The receive buffer is deliberately small (a controlled test condition, not a
/// product setting) so the peer's advertised window closes early and the server's
/// own send buffer is what fills.
struct SlowPipelinedReader {
    writer: Option<tokio::task::JoinHandle<()>>,
    /// `SO_RCVBUF` as the operating system reports it after the request.
    recv_buffer: u32,
    /// Requests handed to the socket so far: a real client, not a stub.
    written: Arc<AtomicUsize>,
}

impl SlowPipelinedReader {
    async fn start(addr: SocketAddr, request: &str) -> Self {
        let socket = tokio::net::TcpSocket::new_v4().expect("a client socket");
        socket
            .set_recv_buffer_size(2 * 1024)
            .expect("a bounded client receive buffer");
        let recv_buffer = socket
            .recv_buffer_size()
            .expect("the client receive buffer size");
        let mut stream = socket.connect(addr).await.expect("connect to the hub");
        let bytes = request.as_bytes().to_vec();
        let written = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&written);
        let writer = tokio::spawn(async move {
            // A parked write is the point of this fixture, so it is left parked; a
            // closed socket is the only exit.
            while stream.write_all(&bytes).await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        SlowPipelinedReader {
            writer: Some(writer),
            recv_buffer,
            written,
        }
    }

    fn written(&self) -> usize {
        self.written.load(Ordering::SeqCst)
    }

    /// Closes the connection, which is what releases a parked response charge.
    async fn stop(mut self) {
        if let Some(writer) = self.writer.take() {
            writer.abort();
            let _ = writer.await;
        }
    }
}

impl Drop for SlowPipelinedReader {
    /// A failed assertion must not leave a live client behind.
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            writer.abort();
        }
    }
}

/// R13 E1/E2/E3: the pre-auth body charge is taken before the body is read, a
/// refusal is indistinguishable from a low-load failure, a forged `BindProof`
/// and spoofed source headers cannot skip it, and every exit returns it.
#[tokio::test]
async fn r13_pre_auth_body_admission_precedes_the_body_read() {
    within(async {
        let limits = EntryLimits {
            max_body_reads: 1,
            max_body_bytes: MAX_HTTP_BODY,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;

        let at_rest = server.hub.preauth_snapshot();
        assert_eq!(at_rest.limits, limits);
        assert_eq!(at_rest.body_reads_current, 0);

        // The low-load refusal the over-budget refusal must match byte for byte.
        let low_load = http_request_one_write(server.addr, "POST", "/m", &[], b"not a batch").await;
        assert_eq!(low_load.status, 404);
        assert_eq!(
            low_load.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(low_load.header("cache-control"), Some("no-store"));
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().body_reads_current == 0,
                Duration::from_secs(3),
                "the low-load probe returns its body charge",
            )
            .await,
            "the charged body read must be released before the next case"
        );
        let low_load_bytes = low_load.raw_without_date();

        // One declared-and-unfinished body: the charge must already be held.
        let slow = begin_slow_post(server.addr).await;
        let slow_started = tokio::time::Instant::now();
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().body_reads_current == 1,
                Duration::from_secs(3),
                "the slow POST is charged before its body arrives",
            )
            .await,
            "a slow POST must take its body charge before it owns any body"
        );
        let charged = server.hub.preauth_snapshot();
        assert_eq!(charged.body_reads_current, 1);
        assert_eq!(charged.body_reads_peak, 1);
        assert_eq!(charged.body_bytes_current, MAX_HTTP_BODY);
        assert_eq!(charged.body_timeouts, 0);

        // The next POST is refused before its body is read.
        let refused =
            http_request_one_write(server.addr, "POST", "/m", &[], b"also not a batch").await;
        assert_eq!(refused.status, 404);
        assert_eq!(refused.header("cache-control"), Some("no-store"));
        assert!(refused.body.len() <= FAILURE_MAX_BODY);
        assert_eq!(
            refused.raw_without_date(),
            low_load_bytes,
            "an over-budget refusal must not be distinguishable from a low-load one"
        );
        let after_refusal = server.hub.preauth_snapshot();
        assert!(after_refusal.body_refused >= 1);
        assert!(
            after_refusal.body_reads_current == 1
                || slow_started.elapsed() >= Duration::from_secs(5),
            "a refused request must not consume a second slot: {after_refusal:?}"
        );

        // A forged `BindProof` header cannot skip the pre-auth charge.
        let forged = http_request_one_write(
            server.addr,
            "POST",
            "/m",
            &[(BIND_PROOF_HEADER, "00000000")],
            b"forged proof",
        )
        .await;
        assert_eq!(forged.status, 404);
        assert_eq!(
            forged.raw_without_date(),
            low_load_bytes,
            "a forged proof must not change the refusal"
        );

        // Spoofed source headers cannot either.
        let spoofed = http_request_one_write(
            server.addr,
            "POST",
            "/m",
            &[
                ("x-real-ip", "10.9.9.9"),
                ("x-forwarded-for", "10.8.8.8, 10.7.7.7"),
            ],
            b"spoofed source",
        )
        .await;
        assert_eq!(spoofed.status, 404);

        // Body saturation must not take the public site or the failure
        // appearance down, and must not invent a distinct overload status.
        let home = http_request(server.addr, "GET", "/", &[], b"").await;
        assert_eq!(home.status, 200);
        let robots = http_request(server.addr, "GET", "/robots.txt", &[], b"").await;
        assert_eq!(robots.status, 200);
        let missing = http_request(server.addr, "GET", "/no/such/page", &[], b"").await;
        assert_eq!(missing.status, 404);
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.site_responses_current == 0 && snapshot.failure_responses_current == 0
                },
                Duration::from_secs(3),
                "the site and failure response charges return",
            )
            .await
        );
        let saturated = server.hub.preauth_snapshot();
        assert!(
            saturated.body_reads_current == 1 || slow_started.elapsed() >= Duration::from_secs(5),
            "the parked POST must still hold its body charge while the site is served"
        );
        assert_eq!(saturated.site_responses_current, 0);
        assert_eq!(saturated.failure_responses_current, 0);

        // Dropping the peer cancels the read: the whole charge comes back.
        drop(slow);
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().body_reads_current == 0,
                Duration::from_secs(5),
                "the dropped POST returns its charge",
            )
            .await,
            "a cancelled body read must return its charge"
        );
        let released = server.hub.preauth_snapshot();
        assert_eq!(released.body_reads_current, 0);
        assert_eq!(released.body_bytes_current, 0);
        // The charge must come back because the peer went away, not because the
        // existing five-second deadline fired. One timeout is still acceptable if
        // the intervening low-load section genuinely took longer than that
        // deadline — that is the preserved deadline doing its job, not a new one.
        assert!(
            released.body_timeouts == 0 || slow_started.elapsed() >= Duration::from_secs(5),
            "a cancelled read must not be counted as a timeout: {released:?}"
        );

        // Admission is not permanently spent: a real session's bound POST is
        // served once the budget is free.
        let node = authenticate(&server).await;
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().body_reads_current == 0,
                Duration::from_secs(3),
                "the bootstrap POST returns its charge",
            )
            .await
        );
        let bound = node
            .post_one(
                &server,
                node.seal(MessageKind::Ping, Canonical::empty_object(), Vec::new()),
            )
            .await;
        assert_eq!(bound.status, 200, "a bound POST is admitted when free");
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().body_reads_current == 0,
                Duration::from_secs(3),
                "the bound POST returns its charge",
            )
            .await
        );

        eprintln!(
            "R13 E1/E2/E3 body admission: limits={limits:?} charged=1 peak={} bytes={} \
             refused={} low_load_diff=0 forged_proof_refused=true spoofed_headers_refused=true \
             site_home={} robots={} missing={} returned_to_baseline=true bound_post={}",
            charged.body_reads_peak,
            charged.body_bytes_current,
            after_refusal.body_refused,
            home.status,
            robots.status,
            missing.status,
            bound.status
        );
    })
    .await;
}

/// R13 E1/E3: the existing 5 s handshake deadline is counted, not retimed, and
/// it returns the body charge to baseline.
#[tokio::test]
async fn r13_the_existing_handshake_deadline_returns_the_body_charge() {
    within(async {
        let limits = EntryLimits {
            max_body_reads: 1,
            max_body_bytes: MAX_HTTP_BODY,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;

        let slow = begin_slow_post(server.addr).await;
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().body_reads_current == 1,
                Duration::from_secs(3),
                "the slow POST is charged",
            )
            .await
        );

        let started = tokio::time::Instant::now();
        let timed_out = wait_until(
            || {
                let snapshot = server.hub.preauth_snapshot();
                snapshot.body_timeouts >= 1 && snapshot.body_reads_current == 0
            },
            Duration::from_secs(12),
            "the existing handshake deadline ends the read",
        )
        .await;
        let elapsed = started.elapsed();
        let snapshot = server.hub.preauth_snapshot();
        assert!(
            timed_out,
            "the existing handshake deadline must end a stalled body read: {snapshot:?}"
        );
        assert_eq!(snapshot.body_reads_current, 0);
        assert_eq!(snapshot.body_bytes_current, 0);
        assert!(snapshot.body_timeouts >= 1);
        assert!(
            elapsed >= Duration::from_millis(4_000),
            "the deadline must be the existing five-second one, not a shorter invented one: {elapsed:?}"
        );
        drop(slow);
        eprintln!(
            "R13 E1 deadline: elapsed={elapsed:?} body_timeouts={} body_reads_current=0 preserved_five_second_deadline=true",
            snapshot.body_timeouts
        );
    })
    .await;
}

/// R13 E1: the source table is hard-capped; an active holder is never evicted,
/// and a spoofed source header never becomes a source.
#[tokio::test]
async fn r13_source_buckets_are_hard_capped_and_spoofed_headers_do_not_create_sources() {
    within(async {
        let limits = EntryLimits {
            max_source_buckets: 1,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;

        // A parked POST keeps the socket-peer source genuinely active, so the
        // cap cannot be satisfied by reclaiming it.
        let slow = begin_slow_post(server.addr).await;
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().unauthenticated_current == 1,
                Duration::from_secs(3),
                "the parked POST holds the source charge",
            )
            .await
        );
        assert_eq!(server.hub.preauth_snapshot().source_buckets, 1);

        // Adversarial source headers from the same socket source change nothing.
        let spoofed = http_request_one_write(
            server.addr,
            "POST",
            "/m",
            &[
                ("x-real-ip", "10.9.9.9"),
                ("x-forwarded-for", "10.8.8.8, 10.7.7.7"),
                ("forwarded", "for=10.6.6.6;proto=https"),
            ],
            b"spoof",
        )
        .await;
        assert_eq!(spoofed.status, 404);
        let after_spoof = server.hub.preauth_snapshot();
        assert_eq!(
            after_spoof.source_buckets, 1,
            "forwarded headers must never become sources"
        );
        assert_eq!(after_spoof.source_refused, 0);

        // A real second loopback source, where the platform provides one.
        match connect_from(Ipv4Addr::new(127, 0, 0, 2), server.addr).await {
            Ok(mut second) => {
                let request = "POST /m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\nx-real-ip: 127.0.0.9\r\n\r\n";
                second.write(request.as_bytes()).await;
                let raw = second.read_to_eof().await;
                assert!(
                    find(&raw, b"\r\n\r\n").is_some(),
                    "an over-cardinality source must still receive the stage appearance"
                );
                let response = parse_response(raw);
                assert_eq!(response.status, 404);
                let after_second = server.hub.preauth_snapshot();
                assert_eq!(
                    after_second.source_buckets, 1,
                    "the hard cardinality must not grow"
                );
                assert!(
                    after_second.source_refused >= 1,
                    "an active source must be refused, not evicted"
                );
                eprintln!(
                    "R13 E1 source cardinality: second real loopback source 127.0.0.2 refused, \
                     source_refused={} source_buckets={}",
                    after_second.source_refused, after_second.source_buckets
                );
            }
            Err(error) => {
                // No second loopback address on this platform: the deterministic
                // cap/eviction discriminator is the guard unit test
                // (`the_source_table_is_hard_capped_and_never_resets_a_deficit`),
                // and that is stated here instead of pretending a header was a
                // source.
                eprintln!(
                    "R13 E1 source cardinality: this platform cannot bind a second loopback \
                     IPv4 source ({error}); the hard-cap/eviction discriminator is the guard \
                     unit test, and spoofed headers were still proven not to be sources"
                );
            }
        }

        drop(slow);
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.unauthenticated_current == 0 && snapshot.body_reads_current == 0
                },
                Duration::from_secs(5),
                "the parked POST returns both charges",
            )
            .await
        );
    })
    .await;
}

/// R13 E2/E3: a site response that cannot fit its byte ceiling is refused
/// *before* it is built, deterministically, without a distinct overload signal.
///
/// A zero byte ceiling makes the refusal unconditional, which is what turns this
/// into a deterministic native case: every request is refused, the answer is the
/// deployment's ordinary pre-auth appearance byte for byte, the refusal is
/// counted once per request, and the normal-site budget never even takes a slot.
#[tokio::test]
async fn r13_a_site_response_over_its_byte_ceiling_is_refused_stage_correctly() {
    within(async {
        let limits = EntryLimits {
            max_site_responses: 1,
            // No site response can fit, so the byte ceiling alone refuses.
            max_site_bytes: 0,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;

        // The low-load failure appearance every refusal must reproduce byte for
        // byte: same status, headers and body, and no distinct overload signal.
        let reference = http_request_one_write(server.addr, "POST", "/m", &[], b"garbage").await;
        assert_eq!(reference.status, 404);
        assert_eq!(reference.header("cache-control"), Some("no-store"));
        let reference_bytes = reference.raw_without_date();
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.body_reads_current == 0
                        && snapshot.site_responses_current == 0
                        && snapshot.failure_responses_current == 0
                },
                Duration::from_secs(3),
                "the reference request returns its charges",
            )
            .await
        );

        for path in ["/", "/robots.txt", "/sitemap.xml", "/not/a/page"] {
            let response = http_request_one_write(server.addr, "GET", path, &[], b"").await;
            assert_eq!(
                response.status, 404,
                "{path} must take the ordinary pre-auth appearance when the site budget refuses it"
            );
            assert_eq!(
                response.raw_without_date(),
                reference_bytes,
                "{path}: an over-ceiling site response must be byte-identical to a low-load failure"
            );
            assert!(response.body.len() <= FAILURE_MAX_BODY);
        }

        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.site_responses_current == 0
                        && snapshot.failure_responses_current == 0
                        && snapshot.body_reads_current == 0
                },
                Duration::from_secs(3),
                "the refused requests return every charge",
            )
            .await
        );
        let snapshot = server.hub.preauth_snapshot();
        assert_eq!(
            snapshot.site_responses_current, 0,
            "a response refused on bytes must not hold a slot"
        );
        assert_eq!(snapshot.site_responses_peak, 0);
        assert_eq!(snapshot.site_bytes_peak, 0);
        assert_eq!(
            snapshot.site_refused, 4,
            "every refused site response is exactly one counted refusal"
        );
        assert_eq!(
            snapshot.failure_responses_peak, 1,
            "the failure appearance has its own budget and is unaffected by the site ceiling"
        );
        assert_eq!(
            snapshot.failure_refused, 0,
            "the failure budget itself was never exhausted here"
        );
        assert!(snapshot.site_bytes_current <= limits.max_site_bytes);
        assert!(snapshot.failure_bytes_peak <= limits.max_failure_bytes);
        eprintln!(
            "R13 E2 site byte ceiling: limits={limits:?} refused_requests=4 site_refused={} \
             site_peak=0 failure_peak={} failure_bytes_peak={} stage_appearance_identical=true",
            snapshot.site_refused, snapshot.failure_responses_peak, snapshot.failure_bytes_peak
        );
    })
    .await;
}

/// R13 E2/E3: the normal-site response budget is independent of the failure
/// budget, is charged before the per-request site copy, and returns to baseline.
///
/// This case deliberately does **not** claim a refusal. With the deployment's own
/// few-hundred-byte site body the permit's lifetime is one socket write, so whether
/// a burst of fast local requests overlaps is a property of the scheduler; the run
/// recorded here observed `refused = 0`, which makes a lower-bound assertion
/// vacuously true. The refusal *count* is therefore asserted only as an identity
/// (one counted refusal per refused response, zero included), and the real refusal
/// discriminator is
/// `r13_a_slow_reader_holds_a_site_and_failure_response_charge_until_it_is_dropped`
/// (real wire backpressure) plus the guard unit test.
#[tokio::test]
async fn r13_site_and_failure_response_budgets_are_observable_and_stage_correct() {
    within(async {
        let limits = EntryLimits {
            max_site_responses: 1,
            max_site_bytes: MAX_SITE_RESOURCE,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;

        // The low-load failure appearance every refusal must reproduce byte for
        // byte: same status, headers and body, and no distinct overload signal.
        let reference = http_request_one_write(server.addr, "POST", "/m", &[], b"garbage").await;
        assert_eq!(reference.status, 404);
        assert_eq!(reference.header("cache-control"), Some("no-store"));
        let reference_bytes = reference.raw_without_date();
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.body_reads_current == 0
                        && snapshot.site_responses_current == 0
                        && snapshot.failure_responses_current == 0
                },
                Duration::from_secs(3),
                "the reference request returns its charges",
            )
            .await
        );

        let mut pending = Vec::new();
        for _ in 0..32 {
            pending.push(tokio::spawn(get_home(server.addr)));
        }
        let mut served = 0usize;
        let mut refused = 0usize;
        for task in pending {
            let response = task.await.expect("the request task must not panic");
            match response.status {
                200 => {
                    assert_eq!(
                        response.header("content-type"),
                        Some("text/html; charset=utf-8")
                    );
                    served += 1;
                }
                404 => {
                    // The deployment's ordinary pre-auth appearance, byte for
                    // byte, never a distinct 429/425/503 that would identify the
                    // overload.
                    assert_eq!(
                        response.raw_without_date(),
                        reference_bytes,
                        "a site refusal must be byte-identical to a low-load failure"
                    );
                    assert!(response.body.len() <= FAILURE_MAX_BODY);
                    refused += 1;
                }
                other => panic!("a site refusal must use the ordinary appearance, got {other}"),
            }
        }
        assert_eq!(
            served + refused,
            32,
            "every request is either served or refused"
        );
        assert!(
            served >= 1,
            "the site must stay serviceable under saturation"
        );

        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.site_responses_current == 0
                        && snapshot.failure_responses_current == 0
                        && snapshot.body_reads_current == 0
                },
                Duration::from_secs(5),
                "the site, failure and body charges return",
            )
            .await
        );

        let snapshot = server.hub.preauth_snapshot();
        assert_eq!(
            snapshot.site_responses_peak >= 1,
            served >= 1,
            "a served site response must be visible in the peak"
        );
        assert!(snapshot.site_responses_peak <= limits.max_site_responses);
        assert!(snapshot.site_bytes_peak <= limits.max_site_bytes);
        assert_eq!(snapshot.site_responses_current, 0);
        assert_eq!(snapshot.site_bytes_current, 0);
        assert_eq!(
            snapshot.site_refused as usize, refused,
            "every refused site response is exactly one counted refusal"
        );
        assert!(snapshot.failure_responses_peak >= 1);
        assert!(snapshot.failure_bytes_peak <= limits.max_failure_bytes);
        assert_eq!(snapshot.failure_responses_current, 0);
        assert_eq!(snapshot.failure_bytes_current, 0);
        assert_eq!(
            snapshot.body_reads_current, 0,
            "site and failure responses are not body reads"
        );

        eprintln!(
            "R13 E2 site/failure budgets: limits={limits:?} served={served} refused={refused} \
             site_peak={} site_bytes_peak={} site_refused={} failure_peak={} \
             failure_bytes_peak={} distinct_overload_status=false",
            snapshot.site_responses_peak,
            snapshot.site_bytes_peak,
            snapshot.site_refused,
            snapshot.failure_responses_peak,
            snapshot.failure_bytes_peak
        );
    })
    .await;
}

/// R13 E2 (M1): a real slow reader holds a normal-site and a failure-appearance
/// response charge, so a second peer's request is a counted, stage-correct refusal,
/// and dropping the slow reader returns every charge to baseline.
///
/// The production byte policy is used as-is (`MAX_SITE_RESOURCE` and
/// `FAILURE_MAX_BODY`) and only the holder count is pinned to one, so the refusal is
/// deterministic. The wire condition is a real client that pipelines requests and
/// never reads an answer (see [`SlowPipelinedReader`]): no injected token, no
/// test-only delay in the product body, no oversized page, no profile or header
/// change, and no new deadline.
///
/// The failure appearance is reached the way production reaches it while the
/// normal-site budget is saturated: a site request the site budget refuses is
/// answered with the deployment's ordinary failure page, and that is the response
/// this case parks on the failure budget.
#[tokio::test]
async fn r13_a_slow_reader_holds_a_site_and_failure_response_charge_until_it_is_dropped() {
    within(async {
        let limits = EntryLimits {
            max_site_responses: 1,
            max_site_bytes: MAX_SITE_RESOURCE,
            max_failure_responses: 1,
            max_failure_bytes: FAILURE_MAX_BODY,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;
        // The Hub's own recovery supervisor is started by `Hub::serve` and is not a
        // per-request task; wait for it so the final comparison is about *this
        // fixture's* readers, not about task-start order.
        assert!(
            wait_until(
                || server.hub.task_counts().recovery_supervisors == 1,
                Duration::from_secs(2),
                "the Hub's recovery supervisor started",
            )
            .await
        );
        let baseline_tasks = server.hub.task_counts();

        // HTTP/1.1 keep-alive: no `Connection: close`, so the peer can keep
        // sending requests the server answers on this one connection until its
        // send buffer is full.
        let get_home = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

        // The low-load appearance every refusal must reproduce byte for byte.
        let reference = http_request_one_write(server.addr, "POST", "/m", &[], b"garbage").await;
        assert_eq!(reference.status, 404);
        assert_eq!(reference.header("cache-control"), Some("no-store"));
        assert!(reference.body.len() <= FAILURE_MAX_BODY);
        let reference_bytes = reference.raw_without_date();
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.site_responses_current == 0
                        && snapshot.failure_responses_current == 0
                        && snapshot.body_reads_current == 0
                },
                Duration::from_secs(3),
                "the reference request returns its charges",
            )
            .await
        );

        // --- normal-site subpath ------------------------------------------------
        // The fixture runs until the wire is genuinely saturated: the peer's
        // window closes, the server's write path pends, and one response's frame is
        // still owed to that peer. At that point the response budget must still be
        // charged for the bytes the framework holds.
        let site_reader = SlowPipelinedReader::start(server.addr, get_home).await;
        let mut site_hold = false;
        let mut last = server.hub.preauth_snapshot();
        for _ in 0..100 {
            last = server.hub.preauth_snapshot();
            if last.site_responses_current >= 1 {
                site_hold = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let site_requests = site_reader.written();
        let site_recv_buffer = site_reader.recv_buffer;
        assert!(
            site_hold,
            "no real wire backpressure reached the site budget: written={site_requests} \
             recv_buffer={site_recv_buffer} site_current={} site_peak={} site_refused={} \
             site_bytes_peak={} accepted_peak={} body_reads_current={} failure_current={}",
            last.site_responses_current,
            last.site_responses_peak,
            last.site_refused,
            last.site_bytes_peak,
            last.accepted_connections_peak,
            last.body_reads_current,
            last.failure_responses_current,
        );
        // The hold must be durable, not the microsecond the first response needed
        // to be copied into the socket: only a charge that survives can turn the
        // next peer's request into a refusal.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let site_held = server.hub.preauth_snapshot();
        assert_eq!(
            site_held.site_responses_current, 1,
            "the single site slot is held by the parked response"
        );
        assert!(site_held.site_responses_peak >= 1);
        assert!((1..=MAX_SITE_RESOURCE).contains(&site_held.site_bytes_current));

        // A second, distinct connection that does read its answer.
        let site_refusal = http_request_one_write(server.addr, "GET", "/", &[], b"").await;
        assert_eq!(site_refusal.status, 404);
        assert_eq!(
            site_refusal.header("content-type"),
            reference.header("content-type")
        );
        assert_eq!(site_refusal.header("cache-control"), Some("no-store"));
        assert!(site_refusal.body.len() <= FAILURE_MAX_BODY);
        assert_eq!(
            site_refusal.raw_without_date(),
            reference_bytes,
            "a site refusal must be byte-identical to a low-load failure"
        );
        let site_after = server.hub.preauth_snapshot();
        assert_eq!(
            site_after.site_refused,
            site_held.site_refused + 1,
            "the second peer is exactly one counted site refusal"
        );
        assert_eq!(
            site_after.site_responses_current, 1,
            "the parked response still owns the site slot while the peer reads nothing"
        );
        assert_eq!(site_after.site_bytes_current, site_held.site_bytes_current);

        site_reader.stop().await;
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.site_responses_current == 0 && snapshot.site_bytes_current == 0
                },
                Duration::from_secs(5),
                "dropping the slow reader returns the site charge",
            )
            .await
        );

        // --- failure subpath ----------------------------------------------------
        // Keep the normal-site budget exhausted, so every request on the pressure
        // connection is answered with the ordinary failure appearance and the
        // failure budget is the one charged and then parked.
        let site_holder = SlowPipelinedReader::start(server.addr, get_home).await;
        assert!(
            wait_until(
                || server.hub.preauth_snapshot().site_responses_current >= 1,
                Duration::from_secs(10),
                "the site holder is parked",
            )
            .await,
            "the site holder never parked: written={} site_current={}",
            site_holder.written(),
            server.hub.preauth_snapshot().site_responses_current,
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            server.hub.preauth_snapshot().site_responses_current,
            1,
            "the site holder must be parked, not transiently charged"
        );

        let failure_reader = SlowPipelinedReader::start(server.addr, get_home).await;
        let mut failure_hold = false;
        let mut failure_last = server.hub.preauth_snapshot();
        for _ in 0..100 {
            failure_last = server.hub.preauth_snapshot();
            if failure_last.failure_responses_current >= 1 {
                failure_hold = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let failure_requests = failure_reader.written();
        let failure_recv_buffer = failure_reader.recv_buffer;
        assert!(
            failure_hold,
            "no real wire backpressure reached the failure budget: written={failure_requests} \
             recv_buffer={failure_recv_buffer} failure_current={} failure_peak={} \
             failure_refused={} failure_bytes_peak={} site_current={} site_refused={}",
            failure_last.failure_responses_current,
            failure_last.failure_responses_peak,
            failure_last.failure_refused,
            failure_last.failure_bytes_peak,
            failure_last.site_responses_current,
            failure_last.site_refused,
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        let failure_held = server.hub.preauth_snapshot();
        assert_eq!(
            failure_held.failure_responses_current, 1,
            "the single failure slot is held by the parked appearance"
        );
        assert!(failure_held.failure_responses_peak >= 1);
        assert!((1..=FAILURE_MAX_BODY).contains(&failure_held.failure_bytes_current));
        assert_eq!(
            failure_held.site_responses_current, 1,
            "the site holder is still parked, which is what forces the failure path"
        );

        let failure_refusal = http_request_one_write(server.addr, "GET", "/", &[], b"").await;
        assert_eq!(failure_refusal.status, 404);
        assert_eq!(
            failure_refusal.header("content-type"),
            reference.header("content-type")
        );
        assert_eq!(failure_refusal.header("cache-control"), Some("no-store"));
        assert!(failure_refusal.body.len() <= FAILURE_MAX_BODY);
        assert_eq!(
            failure_refusal.raw_without_date(),
            reference_bytes,
            "an exhausted failure budget still answers with the ordinary appearance"
        );
        let failure_after = server.hub.preauth_snapshot();
        assert_eq!(
            failure_after.failure_refused,
            failure_held.failure_refused + 1,
            "the peer that finds the failure budget full is exactly one counted refusal"
        );
        assert_eq!(
            failure_after.failure_responses_current, 1,
            "the parked appearance still owns the failure slot"
        );
        assert_eq!(
            failure_after.failure_bytes_current,
            failure_held.failure_bytes_current
        );

        failure_reader.stop().await;
        site_holder.stop().await;
        assert!(
            wait_until(
                || {
                    let snapshot = server.hub.preauth_snapshot();
                    snapshot.site_responses_current == 0
                        && snapshot.site_bytes_current == 0
                        && snapshot.failure_responses_current == 0
                        && snapshot.failure_bytes_current == 0
                        && snapshot.body_reads_current == 0
                        && snapshot.accepted_connections_current == 0
                },
                Duration::from_secs(5),
                "dropping the slow readers returns every entry charge",
            )
            .await
        );
        let at_rest = server.hub.preauth_snapshot();
        assert_eq!(at_rest.accepted_connections_current, 0);
        assert!(at_rest.accept_reservations_current <= 1);
        assert_eq!(
            server.hub.task_counts(),
            baseline_tasks,
            "the slow readers leave no owned task behind"
        );

        eprintln!(
            "R13 E2 slow reader: site_recv_buffer={site_recv_buffer} site_requests={site_requests} \
             site_hold_current=1 site_bytes_current={} site_peak={} site_refused_delta=1 \
             site_second_status={} site_second_body={} failure_recv_buffer={failure_recv_buffer} \
             failure_requests={failure_requests} failure_hold_current=1 failure_bytes_current={} \
             failure_peak={} failure_refused_delta=1 failure_second_status={} \
             failure_second_body={} baseline_current=0 baseline_bytes=0 accepted_current=0 \
             task_counts_at_baseline=true distinct_overload_status=false",
            site_held.site_bytes_current,
            site_held.site_responses_peak,
            site_refusal.status,
            site_refusal.body.len(),
            failure_held.failure_bytes_current,
            failure_held.failure_responses_peak,
            failure_refusal.status,
            failure_refusal.body.len(),
        );
    })
    .await;
}

/// R13 E3: the production default policy on a real Hub instance, plus the
/// read-only numeric nonce snapshot.
#[tokio::test]
async fn r13_default_entry_policy_and_nonce_snapshot_are_numeric() {
    within(async {
        let server = start_with(Vec::new(), Vec::new()).await;
        let defaults = EntryLimits::default();
        let limits = server.hub.preauth_snapshot().limits;
        assert_eq!(
            limits, defaults,
            "the default Hub must run the approved policy"
        );
        assert_eq!(limits.max_body_reads, 64);
        assert_eq!(limits.max_body_bytes, 64 * MAX_HTTP_BODY);
        assert_eq!(limits.max_accepted_connections, 512);
        assert_eq!(limits.max_source_buckets, 1024);
        assert_eq!(limits.max_site_responses, 64);
        assert_eq!(limits.max_site_bytes, 64 * MAX_SITE_RESOURCE);
        assert_eq!(limits.max_failure_responses, 64);
        assert_eq!(limits.max_failure_bytes, 64 * FAILURE_MAX_BODY);
        assert_eq!(limits.max_body_bytes, 64 * 1024 * 1024);

        // A real request cycle goes through the default boundary and returns.
        let node = authenticate(&server).await;
        node.register(&server, Vec::new(), 1).await;
        let hello = node.hello(&server, Vec::new(), 2).await;
        assert_eq!(hello.status, 200);
        let home = http_request(server.addr, "GET", "/", &[], b"").await;
        assert_eq!(home.status, 200);
        let after = server.hub.preauth_snapshot();
        assert!(
            after.body_reads_peak >= 1,
            "the default path charges body reads too"
        );
        assert!(after.body_reads_current <= limits.max_body_reads);
        assert!(after.site_responses_peak >= 1);

        // R13 §719: the accept loop itself charges the shared boundary before it
        // owns a socket, on the *default* policy. This is the production number,
        // not an injected cap: at least one real accepted connection was counted
        // and peak, and the hard invariant (reservations + owned sockets) is
        // inside 512. `accepted_connections_current` may legitimately be 0 here
        // because the loop may hold only the idle reservation while it waits.
        assert!(
            after.accepted_connections_peak >= 1,
            "a real accepted connection must be counted on the default boundary: {after:?}"
        );
        assert!(
            after.accept_reservations_current + after.accepted_connections_current
                <= limits.max_accepted_connections,
            "reservations plus owned sockets must stay inside the 512 bound: {after:?}"
        );
        assert!(
            after.accepted_connections_current <= limits.max_accepted_connections,
            "owned sockets must stay inside the 512 bound: {after:?}"
        );
        assert!(
            limits.max_accepted_connections == 512,
            "the accept-level bound has no execution point unless it is exactly the approved 512"
        );

        // The §5.1 authority reports numbers only, and reading it changes
        // nothing: no key, no nonce value, no record.
        let before = server.hub.nonce_snapshot();
        let after_read = server.hub.nonce_snapshot();
        assert_eq!(before.len, after_read.len, "the snapshot is read-only");
        assert!(before.len >= 1, "one authentication registered one nonce");
        assert_eq!(before.per_node_max, AUTH_NONCE_PER_NODE_MAX);
        assert_eq!(
            before.global_max,
            AUTH_NONCE_MEMORY_BUDGET / AUTH_NONCE_ENTRY_COST
        );
        assert!(!before.paused);
        assert!(before.window_secs >= AUTH_WINDOW_MIN_SECS);
        assert!(before.window_secs <= AUTH_WINDOW_MAX_SECS);
        assert_eq!(
            before.hold_secs,
            before.window_secs * 2 + STORAGE_RECOVERY_MARGIN_SECS
        );

        eprintln!(
            "R13 E3 default policy: limits={limits:?} body_reads_peak={} \
             site_responses_peak={} accepted_peak={} accepted_current={} reservations={} \
             accepted_refused={} accepted_retired={} accepted_cancelled={} nonce_len={} \
             nonce_per_node_max={} nonce_global_max={} nonce_paused={} nonce_window_secs={} \
             nonce_hold_secs={} read_only=true",
            after.body_reads_peak,
            after.site_responses_peak,
            after.accepted_connections_peak,
            after.accepted_connections_current,
            after.accept_reservations_current,
            after.accepted_refused,
            after.accepted_retired,
            after.accepted_cancelled,
            before.len,
            before.per_node_max,
            before.global_max,
            before.paused,
            before.window_secs,
            before.hold_secs
        );
    })
    .await;
}

// ---------------------------------------------------------------------------
// R13: the accept-level accepted-connection budget (§719)
// ---------------------------------------------------------------------------

/// Connects and then sends **nothing at all**.
///
/// This is the socket §719 is about: accepted, pre-HTTP, one byte of traffic
/// never sent. A handler-level counter cannot see it, and the reservation taken
/// before `accept()` is what puts it inside the bound.
async fn connect_quiet(addr: SocketAddr) -> std::io::Result<RawConn> {
    let stream = TcpStream::connect(addr).await?;
    Ok(RawConn {
        stream,
        buf: Vec::new(),
    })
}

/// R13 §719: the accepted-connection bound is charged **before** `accept()`, so a
/// real silent socket is charged, the process never owns more sockets than the
/// bound, a refused accept writes no HTTP bytes at all (there is no request yet,
/// hence no 404), the peer that waited is served once capacity returns, and
/// closing returns the charge with the task counted as retired.
#[tokio::test]
async fn r13_accepted_connection_bound_is_charged_before_any_header() {
    within(async {
        let limits = EntryLimits {
            max_accepted_connections: 4,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;
        let hub = Arc::clone(&server.hub);

        let at_rest = hub.preauth_snapshot();
        assert_eq!(at_rest.limits, limits);
        assert_eq!(at_rest.accepted_connections_current, 0);
        assert_eq!(at_rest.accepted_connections_peak, 0);
        assert_eq!(at_rest.accepted_refused, 0);
        assert_eq!(at_rest.accepted_retired, 0);
        assert_eq!(at_rest.accepted_cancelled, 0);
        // An idle accept loop may hold the one reservation it will use next: that
        // is capacity, not a socket owner, and it is why the two counts differ.
        assert!(at_rest.accept_reservations_current <= 1);

        // Four sockets that have sent no header at all.
        let mut held = Vec::new();
        for index in 0..4 {
            held.push(
                connect_quiet(server.addr)
                    .await
                    .unwrap_or_else(|error| panic!("silent socket {index} could not connect: {error}")),
            );
        }
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_connections_current == 4,
                Duration::from_secs(5),
                "four header-less sockets are charged",
            )
            .await,
            "a socket that sends no header must still own a charged slot: {:?}",
            hub.preauth_snapshot()
        );
        let full = hub.preauth_snapshot();
        assert_eq!(full.accepted_connections_peak, 4);
        assert_eq!(full.accept_reservations_current, 0);
        assert!(
            full.accept_reservations_current + full.accepted_connections_current
                <= limits.max_accepted_connections,
            "the hard bound is reservations plus owned sockets: {full:?}"
        );

        // The loop has hit the bound, so it takes nothing more.
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_refused >= 1,
                Duration::from_secs(5),
                "the accept loop refuses at the bound",
            )
            .await,
            "reaching the bound must be counted as a refusal: {:?}",
            hub.preauth_snapshot()
        );

        // A fifth peer may complete its TCP handshake in the kernel queue, but the
        // process must not own it: the socket count stays at four.
        let mut pending = connect_quiet(server.addr).await;
        let pending_connected = pending.is_ok();
        if pending_connected {
            // It is not owned, and — because no request exists yet — the refusal
            // writes no HTTP bytes: no 404, no stage response, nothing.
            let bytes = pending
                .as_mut()
                .unwrap()
                .read_within(Duration::from_millis(300))
                .await;
            assert!(
                bytes.is_empty(),
                "a pre-HTTP refusal must not fabricate a request or a response: {:?}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let refused = hub.preauth_snapshot();
        assert_eq!(
            refused.accepted_connections_current, 4,
            "a connection that was not accepted cannot be owned: {refused:?}"
        );
        assert!(refused.accepted_refused >= 1);

        // Freeing one slot lets the loop accept the peer that was waiting.
        let freed = held.pop().expect("one held socket");
        drop(freed);
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_connections_current == 4,
                Duration::from_secs(5),
                "the queued peer is accepted once a slot returns",
            )
            .await,
            "the reservation must be reusable: {:?}",
            hub.preauth_snapshot()
        );

        // And it is a real connection: a full HTTP request is served on it.
        let mut queue_status = None;
        if let Ok(connection) = pending.as_mut() {
            connection
                .write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await;
            let response = parse_response(connection.read_to_eof().await);
            assert_eq!(
                response.status, 200,
                "the peer that waited must be served normally"
            );
            queue_status = Some(response.status);
        }

        // Every charge returns when the sockets close, and the tasks that reached
        // the end of their own IO are counted as retired, not cancelled.
        drop(held);
        drop(pending);
        assert!(
            wait_until(
                || {
                    let snapshot = hub.preauth_snapshot();
                    snapshot.accepted_connections_current == 0 && snapshot.accepted_retired >= 5
                },
                Duration::from_secs(10),
                "closed connections return their charges",
            )
            .await,
            "closing every socket must return the charges: {:?}",
            hub.preauth_snapshot()
        );
        let released = hub.preauth_snapshot();
        assert_eq!(released.accepted_connections_current, 0);
        assert_eq!(released.accepted_cancelled, 0);
        assert!(
            released.accept_reservations_current <= 1,
            "only the idle accept loop's own reservation may remain: {released:?}"
        );
        assert!(
            released.accept_reservations_current + released.accepted_connections_current
                <= limits.max_accepted_connections
        );
        assert_eq!(
            released.accepted_connections_peak, 4,
            "the peak is sticky and socket-only"
        );

        eprintln!(
            "R13 accept bound: limits={limits:?} peak={} refused={} retired={} cancelled={} \
             reservations={} fifth_connected={pending_connected} queued_peer_status={queue_status:?} \
             pre_http_bytes=0 released_to_zero=true",
            released.accepted_connections_peak,
            released.accepted_refused,
            released.accepted_retired,
            released.accepted_cancelled,
            released.accept_reservations_current
        );
    })
    .await;
}

/// R13 §719: the replacement accept loop still serves the real surface — normal
/// site, the pre-auth failure appearance, and a real WebSocket upgrade — the
/// charge follows an upgraded socket to its true end, and cancelling `serve`
/// aborts and releases the connection tasks it owns.
///
/// This is the minimal affected native proof for the change in `Hub::serve`:
/// `serve_connection_with_upgrades` is the upgrade path a WebSocket needs, and a
/// WebSocket stays inside the accepted-connection bound only because the charge
/// is carried by the socket IO that hyper *moves* into `Upgraded` — the HTTP task
/// itself ends at the 101.
#[tokio::test]
async fn r13_serve_owns_connection_tasks_and_keeps_upgrades_and_site_working() {
    within(async {
        let limits = EntryLimits {
            max_accepted_connections: 8,
            ..EntryLimits::default()
        };
        let server = start_hub_with_entry_limits(
            Vec::new(),
            Vec::new(),
            None,
            NoncePlacement::Memory,
            Some(limits),
        )
        .await;
        let hub = Arc::clone(&server.hub);

        // 1) The normal site still works through the new loop.
        let home = get_home(server.addr).await;
        assert_eq!(home.status, 200);
        assert_eq!(
            home.header("content-type"),
            Some("text/html; charset=utf-8")
        );

        // 2) The existing pre-auth failure appearance is unchanged.
        let failed = http_request_one_write(server.addr, "POST", "/m", &[], b"garbage").await;
        assert_eq!(failed.status, 404);
        assert_eq!(failed.header("cache-control"), Some("no-store"));
        assert!(failed.body.len() <= FAILURE_MAX_BODY);

        // 3) A real WebSocket upgrade plus a valid bootstrap authentication: the
        //    upgrade path is what `serve_connection_with_upgrades` exists for.
        let (socket, _node) = bootstrap_websocket(&server, NODE_ID, [0x77; 32]).await;

        // 4) The upgraded socket is still *charged*: hyper hands the IO to the
        //    upgraded protocol, and the charge is inside that IO, so a WebSocket
        //    connection cannot escape the accepted-connection bound by upgrading.
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_connections_current >= 1,
                Duration::from_secs(5),
                "the upgraded socket is still charged",
            )
            .await,
            "an upgraded socket must stay inside the bound: {:?}",
            hub.preauth_snapshot()
        );

        // 5) A silent (pre-HTTP) socket is charged next to the upgraded one.
        let silent = connect_quiet(server.addr)
            .await
            .expect("a silent socket can connect");
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_connections_current >= 2,
                Duration::from_secs(5),
                "the upgraded and silent sockets are owned",
            )
            .await,
            "both real sockets must be charged: {:?}",
            hub.preauth_snapshot()
        );
        let live = hub.preauth_snapshot();
        assert!(live.accepted_connections_peak >= 2);
        assert!(
            live.accept_reservations_current + live.accepted_connections_current
                <= limits.max_accepted_connections,
            "the bound holds with live connections: {live:?}"
        );

        // 6) Closing the silent peer returns exactly its charge, leaving the
        //    upgraded socket's charge held.
        drop(silent);
        assert!(
            wait_until(
                || {
                    let snapshot = hub.preauth_snapshot();
                    snapshot.accepted_connections_current == 1 && snapshot.accepted_retired >= 3
                },
                Duration::from_secs(10),
                "the closed silent socket returns its charge",
            )
            .await,
            "closing a socket must return its charge: {:?}",
            hub.preauth_snapshot()
        );

        // 7) Closing the WebSocket ends the upgraded IO: only then does that
        //    socket's charge come back. This is the proof that the charge tracks
        //    the socket rather than the HTTP task.
        drop(socket);
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_connections_current == 0,
                Duration::from_secs(10),
                "closing the upgraded socket returns its charge",
            )
            .await,
            "the upgraded socket's charge must return when it really closes: {:?}",
            hub.preauth_snapshot()
        );
        let closed_live = hub.preauth_snapshot();
        assert_eq!(closed_live.accepted_connections_current, 0);
        assert!(
            closed_live.accept_reservations_current + closed_live.accepted_connections_current
                <= limits.max_accepted_connections
        );

        // 8) Cancelling `serve` must take the connection tasks with it: they are
        //    owned by the serve future's task set, so an in-flight pre-HTTP
        //    connection is aborted, counted cancelled and released instead of
        //    being left to a detached owner.
        let mut stopped_peer = connect_quiet(server.addr)
            .await
            .expect("a silent socket can connect");
        assert!(
            wait_until(
                || hub.preauth_snapshot().accepted_connections_current >= 1,
                Duration::from_secs(5),
                "the last silent socket is charged",
            )
            .await
        );
        let before_stop = hub.preauth_snapshot();
        end_hub(server).await;
        assert!(
            wait_until(
                || {
                    let snapshot = hub.preauth_snapshot();
                    snapshot.accepted_connections_current == 0
                        && snapshot.accepted_cancelled > before_stop.accepted_cancelled
                },
                Duration::from_secs(10),
                "a stopped serve aborts and releases its connection tasks",
            )
            .await,
            "stopping serve must release every owned connection: {:?}",
            hub.preauth_snapshot()
        );
        let stopped = hub.preauth_snapshot();
        assert_eq!(stopped.accepted_connections_current, 0);
        assert_eq!(stopped.accept_reservations_current, 0);
        assert!(
            stopped.accepted_cancelled >= 1,
            "aborted connection tasks must be counted as cancelled: {stopped:?}"
        );
        assert!(
            stopped.accept_reservations_current + stopped.accepted_connections_current
                <= limits.max_accepted_connections
        );

        // The silent peer never sent a request, so its whole life produced no
        // HTTP bytes — a stopped pre-HTTP connection is not a 404.
        let silent_bytes = stopped_peer.read_within(Duration::from_secs(2)).await;
        assert!(
            silent_bytes.is_empty(),
            "a pre-HTTP connection must never receive a fabricated response: {:?}",
            String::from_utf8_lossy(&silent_bytes)
        );

        eprintln!(
            "R13 accept stop: limits={limits:?} peak={} cancelled={} retired={} reservations=0 \
             home=200 pre_auth_stage=404 ws_upgrade=ok upgraded_socket_charged=true \
             silent_bytes=0",
            stopped.accepted_connections_peak, stopped.accepted_cancelled, stopped.accepted_retired
        );
    })
    .await;
}
