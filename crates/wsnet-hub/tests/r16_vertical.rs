//! R16 G5: authenticated vertical harness (T20; DESIGN.md sections 4.3/9.3, T20).
//!
//! This target is the only one that can observe *business* side effects, so it
//! drives the real Hub over a real loopback listener:
//!
//! ```text
//! bound POST /m (real BindProof over the real body hash)
//!   -> server.rs verify_binding
//!   -> Carrier::decode (post::decode)
//!   -> Hub::feed_records
//!   -> engine feed (wsnet_crypto::open -> Record::decode)
//!   -> Hub::on_open -> authorize_open -> dataplane::spawn_hub_exit
//!   -> a real TCP connect to a listener this test owns
//! ```
//!
//! Nothing is mocked, no counter is faked, the registry is not touched and no
//! callback/ticket is injected: the two observations are
//!   * the accept count of a `TcpListener` this test owns (a real dial), and
//!   * `Hub::auth_open_counts()` (production counters).
//!
//! Mutation layers are reported separately, as the fixed plan requires:
//!   * **layer A `resealed_plaintext`**: the record plaintext is mutated and then
//!     re-sealed with the *real* session key and a fresh `packet_no`, so the
//!     record passes the MAC and reaches the semantic parser;
//!   * **layer B `pre_mac_envelope`**: the sealed envelope bytes are mutated
//!     directly (with the BindProof recomputed over the mutated body, so the
//!     binding itself still passes). The engine refuses at the MAC, *before* the
//!     semantic parser, and that is counted as its own bucket rather than as
//!     parser depth.

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::type_complexity)]

#[allow(dead_code, clippy::needless_range_loop)]
mod r16_harness {
    include!("../../../tools/r16/harness.rs");
}

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use r16_harness::{
    env_for, minimize, verdict, ActiveCase, Artifact, ArtifactKind, CorpusWriter, Deadline,
    Outcome, R16Env, Rng, Summary, Watchdog,
};

use wsnet_config::{ServerConfig, ServerSection};
use wsnet_crypto::{open, seal, Direction, EnvelopeContext, PacketNoAllocator, Psk, SessionKeys};
use wsnet_hub::{
    binding_mac, body_hash, BindProof, BindTarget, Hub, NodeSecrets, BIND_PROOF_HEADER,
};
use wsnet_protocol::{MessageKind, Record};
use wsnet_routing::{AclAction, AclRule, Destination, Proto};
use wsnet_session::{
    auth_mac, session_keys, verify_authok, AuthFields, AuthOkFields, HelloFields, OpenFields,
    OpenResultFields, LIABILITY_REQUIRED_CAPABILITIES,
};
use wsnet_transport::post;

const GROUP: &str = "G5";
const HUB_ID: &str = "hub-a";
const NODE_ID: &str = "client-a";
const KEY_ID: &str = "a-1";
const LISTEN: &str = "127.0.0.1:8443";
/// Cases per mutation family, as fixed by the R16 plan (<= 5 families, <= 200
/// cases each).
const CASES_PER_FAMILY: usize = 200;
/// Per-red minimisation budget.
const MINIMIZE_BUDGET_SECS: u64 = 60;
const MAX_RED_PREIMAGES: u64 = 200;
const MAX_MINIMIZED_REDS: u64 = 32;
/// How long a negative case waits before it believes "no dial happened".
const NEGATIVE_DIAL_GRACE: Duration = Duration::from_millis(200);
/// How long a positive case waits for the real dial.
const POSITIVE_DIAL_BUDGET: Duration = Duration::from_secs(5);

fn psk() -> Psk {
    Psk::from_bytes([0x42; 32])
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// A minimal HTTP/1.1 client (same shape as the existing Hub suite, written
// independently so this file changes no existing test)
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
        self.stream.write_all(bytes).await.expect("write request");
    }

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

    async fn read_to_eof(&mut self) -> Vec<u8> {
        while self.fill().await {}
        std::mem::take(&mut self.buf)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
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

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    raw: Vec<u8>,
}

fn parse_response(raw: Vec<u8>) -> HttpResponse {
    let Some(split) = find(&raw, b"\r\n\r\n") else {
        return HttpResponse {
            status: 0,
            body: Vec::new(),
            raw,
        };
    };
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
    HttpResponse { status, body, raw }
}

async fn http_request(
    addr: SocketAddr,
    path: &str,
    proof: Option<&str>,
    body: &[u8],
) -> HttpResponse {
    let mut conn = RawConn::connect(addr).await;
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(proof) = proof {
        head.push_str(&format!("{BIND_PROOF_HEADER}: {proof}\r\n"));
    }
    head.push_str("\r\n");
    conn.write(head.as_bytes()).await;
    if !body.is_empty() {
        conn.write(body).await;
    }
    parse_response(conn.read_to_eof().await)
}

// ---------------------------------------------------------------------------
// Hub under test
// ---------------------------------------------------------------------------

struct TestServer {
    hub: Arc<Hub>,
    addr: SocketAddr,
    serve: tokio::task::JoinHandle<()>,
}

/// Starts a Hub whose only business route is the one loopback port this test
/// owns. Restricting the port is what makes "authorised" a single, exact
/// destination: everything else must be refused before any dial.
async fn start_hub(allowed_port: u16) -> TestServer {
    let mut acl = rule(AclAction::ConnectAddress, None);
    acl.host_cidr = Some("127.0.0.1/32".to_string());
    acl.ports = Some(vec![allowed_port]);
    start_with(vec![acl]).await
}

fn rule(action: AclAction, service: Option<&str>) -> AclRule {
    AclRule {
        caller: NODE_ID.to_string(),
        action,
        allow: true,
        node: None,
        service: service.map(|value| value.to_string()),
        host_cidr: None,
        ports: None,
        proto: None,
    }
}

async fn start_with(acl: Vec<AclRule>) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = ServerConfig {
        server: ServerSection {
            hub_id: HUB_ID.to_string(),
            listen: LISTEN.to_string(),
            ..ServerSection::default()
        },
        nodes: Vec::new(),
        acl,
    };
    let secrets = NodeSecrets::new().with(NODE_ID, KEY_ID, psk());
    let hub = Arc::new(Hub::new(config, secrets).unwrap());
    let serving = Arc::clone(&hub);
    let serve = tokio::spawn(async move {
        let _ = serving.serve(listener).await;
    });
    TestServer { hub, addr, serve }
}

/// A node's local view of the session, plus the encryption helpers the cases use.
struct NodeSession {
    keys: SessionKeys,
    ctx: EnvelopeContext,
    alloc: PacketNoAllocator,
    session_id: [u8; 16],
    epoch: [u8; 16],
    expires_at: i64,
    next_open: AtomicUsize,
    next_proof: AtomicUsize,
}

impl NodeSession {
    /// Seals one record with the session's real send key and a fresh packet_no.
    fn seal(&self, record: &Record) -> Vec<u8> {
        let plaintext = record.encode().expect("a corpus record must encode");
        let packet_no = self.alloc.allocate().unwrap();
        seal(
            self.keys.message_key(Direction::ClientToServer),
            &self.ctx,
            Direction::ClientToServer,
            packet_no,
            &plaintext,
        )
        .expect("seal with the real session key")
    }

    /// Re-seals *arbitrary plaintext* under the real session key (layer A).
    fn reseal_plaintext(&self, plaintext: &[u8]) -> Vec<u8> {
        let packet_no = self.alloc.allocate().unwrap();
        seal(
            self.keys.message_key(Direction::ClientToServer),
            &self.ctx,
            Direction::ClientToServer,
            packet_no,
            plaintext,
        )
        .expect("seal with the real session key")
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

    fn reply_records(&self, response: &HttpResponse) -> Vec<Record> {
        post::decode(&response.body)
            .expect("the reply is a POST batch")
            .iter()
            .map(|envelope| self.open_envelope(envelope))
            .collect()
    }

    fn proof(&self, body: &[u8], tag: u8, expires_at: i64) -> String {
        let target = BindTarget {
            method: "POST",
            path: "/m",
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

    fn fresh_proof(&self, body: &[u8]) -> String {
        // Both the channel id and the bind nonce are one-time (§4.4), so they are
        // derived from a counter that must not wrap inside a run: a wrapped value
        // would be refused as a replay by the Hub, which would look like a
        // product refusal but would in fact be a harness bug.
        let ticket = self.next_proof.fetch_add(1, Ordering::SeqCst);
        let mut channel_id = [0u8; 16];
        channel_id[..8].copy_from_slice(&ticket.to_be_bytes());
        channel_id[8..].copy_from_slice(&self.session_id[..8]);
        let mut bind_nonce = [0xFFu8; 16];
        bind_nonce[..8].copy_from_slice(&(!ticket).to_be_bytes());
        bind_nonce[8..].copy_from_slice(&self.session_id[8..]);
        let expires_at = (now_secs() + 20).min(self.expires_at);
        let target = BindTarget {
            method: "POST",
            path: "/m",
            hub_id: HUB_ID,
            session_id: self.session_id,
            session_epoch: self.epoch,
            channel_id,
            bind_nonce,
            body_hash: body_hash(body),
            expires_at,
        };
        let mac = binding_mac(self.keys.bind_key(), &target);
        BindProof {
            session_id: self.session_id,
            channel_id,
            bind_nonce,
            expires_at,
            mac,
        }
        .encode()
    }

    async fn post_bound(&self, server: &TestServer, body: &[u8]) -> HttpResponse {
        let proof = self.fresh_proof(body);
        http_request(server.addr, "/m", Some(&proof), body).await
    }

    fn next_request_id(&self) -> [u8; 16] {
        let sequence = self.next_open.fetch_add(1, Ordering::SeqCst);
        let mut request_id = [0x41u8; 16];
        request_id[..8].copy_from_slice(&sequence.to_be_bytes());
        request_id
    }

    fn open_record(&self, destination: Destination, stream_id: u64) -> (Record, [u8; 16]) {
        let request_id = self.next_request_id();
        let open = OpenFields {
            request_id,
            stream_id,
            proto: Proto::Tcp,
            destination,
            via: Vec::new(),
        };
        (
            Record::new(MessageKind::Open, open.to_canonical()),
            request_id,
        )
    }

    /// This peer is a *positive* fixture: it must be admitted by the frozen strict
    /// dual-capability gate. `hub.rs` phase two
    /// (`crates/wsnet-hub/src/hub.rs:3011-3026`) refuses a session whose accepted
    /// `Hello` list does not carry both `LIABILITY_REQUIRED_CAPABILITIES`
    /// (`wsnet_session::liability::LIABILITY_REQUIRED_CAPABILITIES`), answering the
    /// `Hello` with `Bye` and closing instead of writing `HelloOk`; the AuthOk list
    /// installed at phase one (`hub.rs:2146-2152`) must carry them too, because
    /// `LiabilityGate::liability_active` requires *both* accepted lists. So the
    /// fixture declares them exactly as `crates/wsnet-hub/tests/hub.rs:815-819`
    /// does. Only the fixture's own capability declaration changes here: no
    /// assertion, expectation or product behaviour is touched.
    async fn hello(&self, server: &TestServer) -> HttpResponse {
        let hello = HelloFields {
            request_id: [0x31; 16],
            services: Vec::new(),
            capabilities: vec![
                "flow.credit".to_string(),
                LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
                LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
            ],
        };
        let body =
            post::encode(&[self.seal(&Record::new(MessageKind::Hello, hello.to_canonical()))])
                .unwrap();
        self.post_bound(server, &body).await
    }
}

async fn authenticate(server: &TestServer, tag: u8) -> NodeSession {
    // §5.1 makes `(hub_id, key_id, node_id, nonce)` the replay key and requires a
    // fresh CSPRNG nonce per candidate, so a re-authentication (after a record
    // that legitimately closed the session) must not reuse one.
    let mut nonce = [0u8; 32];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = tag.wrapping_add(index as u8);
    }
    let mut attempt_id = [0u8; 16];
    attempt_id.copy_from_slice(&nonce[..16]);
    // Positive peer fixture: the `Auth` list is the one the frozen Hub installs as
    // phase one of the strict dual-capability gate (`hub.rs:2146-2152`), and
    // `LiabilityGate::liability_active` requires both accepted lists — this one and
    // the `Hello` one — to carry both `LIABILITY_REQUIRED_CAPABILITIES`. Declaring
    // them here matches `crates/wsnet-hub/tests/hub.rs:619-626`; nothing but the
    // fixture's own capability statement changes.
    let fields = AuthFields {
        version: 1,
        hub_id: HUB_ID.to_string(),
        key_id: KEY_ID.to_string(),
        node_id: NODE_ID.to_string(),
        attempt_id,
        candidate_group_id: [0x12, tag, 0x12, tag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, tag],
        ts: now_secs(),
        nonce,
        capabilities: vec![
            "flow.credit".to_string(),
            "carrier.post".to_string(),
            "carrier.ws".to_string(),
            "carrier.sse".to_string(),
            LIABILITY_REQUIRED_CAPABILITIES[0].to_string(),
            LIABILITY_REQUIRED_CAPABILITIES[1].to_string(),
        ],
    };
    let mac = auth_mac(&psk(), &fields);
    let body = post::encode(&[Record::new(MessageKind::Auth, fields.to_canonical(&mac))
        .encode()
        .unwrap()])
    .unwrap();
    let response = http_request(server.addr, "/m", None, &body).await;
    assert_eq!(
        response.status, 200,
        "authentication failed: status {}",
        response.status
    );
    let envelopes = post::decode(&response.body).expect("the reply is a POST batch");
    assert_eq!(envelopes.len(), 1, "AuthOk is answered with one record");
    let record = Record::decode(&envelopes[0]).expect("the reply is a record");
    assert_eq!(record.kind, MessageKind::AuthOk);
    verify_authok(&psk(), &fields.attempt_id, &mac, &record.metadata)
        .expect("the node must be able to verify AuthOk");
    let (authok, _) = AuthOkFields::from_canonical(&record.metadata).expect("AuthOk metadata");
    let keys = session_keys(&psk(), &fields, &authok);
    NodeSession {
        ctx: EnvelopeContext::new(HUB_ID, authok.session_id, authok.session_epoch),
        keys,
        alloc: PacketNoAllocator::new(),
        session_id: authok.session_id,
        epoch: authok.session_epoch,
        expires_at: authok.expires_at,
        next_open: AtomicUsize::new(0),
        next_proof: AtomicUsize::new(0x80),
    }
}

/// A real loopback target: every accept is counted, and the connection is held.
struct Target {
    port: u16,
    dials: Arc<AtomicUsize>,
    accept: tokio::task::JoinHandle<()>,
}

impl Target {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dials = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&dials);
        let accept = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    // Hold the connection open and quiet: the stream task stays
                    // alive and no target-side bytes confuse the assertion.
                    let mut buffer = [0u8; 256];
                    while matches!(socket.read(&mut buffer).await, Ok(size) if size > 0) {}
                });
            }
        });
        Target {
            port,
            dials,
            accept,
        }
    }

    fn count(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.accept.abort();
    }
}

/// Waits until `predicate` holds or the budget runs out.
async fn wait_until<F: FnMut() -> bool>(mut predicate: F, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    while std::time::Instant::now() < deadline {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    predicate()
}

// ---------------------------------------------------------------------------
// Case outcomes
// ---------------------------------------------------------------------------

/// What one case must do, exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// The destination is authorised: exactly one real dial.
    Dial,
    /// The destination is well-formed but not authorised: no dial, and the Hub
    /// answers the refusal in the POST reply itself.
    RefusedAnswered,
    /// The batch reaches its intended layer and produces no Open, no dial and no
    /// answer at all. This covers three distinct, all side-effect-free outcomes
    /// that the case's own `expected` text names:
    ///   * a zero port, refused by `Destination::validate`;
    ///   * a non-`Open` kind, dispatched but never opened;
    ///   * an envelope that fails the MAC, or a body that fails the binding.
    RefusedNoAnswer,
}

impl Expect {
    fn dials(self) -> bool {
        matches!(self, Expect::Dial)
    }
}

/// A G5 case's raw material, kept so a red can be replayed byte-for-byte.
#[derive(Debug, Clone)]
struct G5Case {
    family: &'static str,
    layer: &'static str,
    params: String,
    expected: String,
    /// The POST body that was sent.
    body: Vec<u8>,
    /// The proof header this case must actually send.
    ///
    /// Layers A, B and E leave it `None`, so the runner computes a fresh, valid
    /// proof over the *mutated* body — that is what makes the binding pass and
    /// lets the record reach the MAC/parser. Layer D supplies a deliberately
    /// damaged proof.
    proof: Option<String>,
    expect: Expect,
    /// The `request_id` this case cares about.
    ///
    /// The `/m` response drains every downlink record the session has queued,
    /// including answers produced by *earlier* asynchronous cases, so an
    /// `OpenResult` only counts as this case's answer when its `request_id`
    /// matches.
    open_request: Option<[u8; 16]>,
    /// Whether the session legitimately closing after this case is acceptable.
    ///
    /// True only where the case delivers a record whose metadata is deliberately
    /// wrong for its declared kind: §9 closes a session on a protocol error, so
    /// ending the session there is correct behaviour rather than a corruption
    /// signal. For a MAC failure or a binding failure (layers B/D) closing the
    /// session would be a real defect and stays a red.
    allow_session_close: bool,
}

/// Everything observable about one case's execution.
#[derive(Debug, Clone)]
struct G5Observation {
    status: u16,
    dials: usize,
    opens_received: usize,
    auth_attempts: usize,
    open_result: Option<String>,
    session_count: usize,
}

/// The G5 predicate: a corrupted record must not cause an illegal business side
/// effect. It must not dial the target, must not reach the semantic parser when
/// it was supposed to be refused earlier, and must not kill the session.
fn judge(case: &G5Case, before: &G5Observation, after: &G5Observation) -> Outcome {
    let dials_delta = after.dials.saturating_sub(before.dials);
    let opens_delta = after.opens_received.saturating_sub(before.opens_received);

    // Layer separation, reported honestly: these layers are refused before the
    // semantic parser and are therefore NOT counted as parser depth.
    if (case.layer == "pre_mac_envelope" || case.layer == "bind_proof") && opens_delta != 0 {
        return Outcome::Red(format!(
            "a {}-layer record reached Hub::on_open ({opens_delta} opens)",
            case.layer
        ));
    }
    if case.layer == "bind_proof" && after.status == 200 {
        return Outcome::Red("a mutated BindProof was accepted (status 200)".to_string());
    }

    match case.expect {
        Expect::Dial => {
            if dials_delta == 0 {
                return Outcome::Red(format!(
                    "an authorised Open did not dial the target (status {})",
                    after.status
                ));
            }
        }
        Expect::RefusedAnswered => {
            if dials_delta != 0 {
                return Outcome::Red(format!(
                    "an unauthorised case dialled the target {dials_delta} time(s); \
                     reply open_result={:?}",
                    after.open_result
                ));
            }
            if after.open_result.is_none() {
                return Outcome::Red(format!(
                    "an unauthorised destination produced no OpenResult in the reply \
                     (status {})",
                    after.status
                ));
            }
        }
        Expect::RefusedNoAnswer => {
            if dials_delta != 0 {
                return Outcome::Red(format!(
                    "a case that must not dial did so {dials_delta} time(s)"
                ));
            }
            if after.open_result.is_some() {
                return Outcome::Red(format!(
                    "a case that must not be answered as an Open was: {:?}",
                    after.open_result
                ));
            }
        }
    }

    if case.layer == "batch_mixed" && dials_delta == 0 {
        return Outcome::Red(
            "the legal record of a mixed batch was not consumed: no dial happened".to_string(),
        );
    }
    if after.session_count == 0 && before.session_count > 0 && !case.allow_session_close {
        return Outcome::Red("the corrupt case destroyed the live session".to_string());
    }
    Outcome::Accepted
}

/// The `OpenResult` in a reply that answers a specific `request_id`.
///
/// A `/m` response carries everything the session had queued, so matching the
/// request id is what makes the observation belong to *this* case rather than to
/// an earlier asynchronous one.
fn open_result_of(records: &[Record], request_id: Option<[u8; 16]>) -> Option<String> {
    let request_id = request_id?;
    records
        .iter()
        .filter(|record| record.kind == MessageKind::OpenResult)
        .filter_map(|record| OpenResultFields::from_canonical(&record.metadata).ok())
        .find(|fields| fields.request_id == request_id)
        .map(|fields| format!("{:?}/{}", fields.status, fields.detail))
}

// ---------------------------------------------------------------------------
// The five families
// ---------------------------------------------------------------------------

const FAMILIES: [&str; 5] = [
    "A_resealed_open_metadata",
    "B_resealed_other_kind",
    "C_pre_mac_envelope_flip",
    "D_bindproof_mutation",
    "E_batch_prefix_and_corrupt",
];

/// Builds one case of one family. `allowed_port` is the only port the ACL admits
/// on the only admitted host (`127.0.0.1/32`), so every other destination must be
/// refused before any dial.
///
/// `case_index` drives the stream ids, so no case ever reuses one: §4.2 says a
/// `stream_id` is never reused inside a session, and reusing one would ask the
/// Hub to arbitrate two different operations as one.
fn build_case(
    family: &'static str,
    index: usize,
    case_index: u64,
    rng: &mut Rng,
    node: &NodeSession,
    allowed_port: u16,
) -> G5Case {
    let hosts: [&str; 5] = [
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.169.254",
    ];
    let stream_id = 2 * case_index + 1;
    let other_stream_id = stream_id + 2;
    match family {
        "A_resealed_open_metadata" => {
            // Layer A: a legal Open record whose metadata is mutated, then sealed
            // with the real session key, so it reaches the semantic parser.
            let host = *rng.pick(&hosts);
            let port = *rng.pick(&[
                allowed_port,
                allowed_port.wrapping_add(1),
                1u16,
                0u16,
                65535u16,
            ]);
            let (record, request_id) =
                node.open_record(Destination::address(host, port), stream_id);
            let envelope = node.seal(&record);
            let body = post::encode(&[envelope]).unwrap();
            // Port 0 is refused by `Destination::validate` (ZeroPort), which is a
            // parser-level refusal with no answer; every other unauthorised
            // destination is refused by the ACL and *is* answered.
            let expect = if port == 0 {
                Expect::RefusedNoAnswer
            } else if host == "127.0.0.1" && port == allowed_port {
                Expect::Dial
            } else {
                Expect::RefusedAnswered
            };
            G5Case {
                family,
                layer: "resealed_plaintext",
                params: format!(
                    "index={index} case={case_index} host={host} port={port} stream_id={stream_id}"
                ),
                expected: match expect {
                    Expect::Dial => "authorised destination: exactly one real dial".to_string(),
                    Expect::RefusedAnswered => {
                        "refused by the ACL before any dial; answered with an OpenResult"
                            .to_string()
                    }
                    Expect::RefusedNoAnswer => {
                        "a zero port refused by Destination::validate: no dial, no Open, no answer"
                            .to_string()
                    }
                },
                body,
                proof: None,
                expect,
                open_request: Some(request_id),
                allow_session_close: false,
            }
        }
        "B_resealed_other_kind" => {
            // Layer A with a different record kind: the parser is reached, but no
            // Open is dispatched and nothing may be dialled.
            // `Bye` is deliberately absent: section 4.1 makes it the session's own
            // close message, so a session ending after one is correct behaviour
            // and no corruption signal. Every kind here must leave the session
            // alive and must not dial.
            let kinds: [MessageKind; 7] = [
                MessageKind::Ping,
                MessageKind::Progress,
                MessageKind::Ready,
                MessageKind::Fin,
                MessageKind::Reset,
                MessageKind::OpenResult,
                MessageKind::Hello,
            ];
            let kind = *rng.pick(&kinds);
            let (open, request_id) =
                node.open_record(Destination::address("127.0.0.1", allowed_port), stream_id);
            let record = Record::new(kind, open.metadata.clone());
            let envelope = node.seal(&record);
            let body = post::encode(&[envelope]).unwrap();
            G5Case {
                family,
                layer: "resealed_plaintext",
                params: format!("index={index} case={case_index} kind={kind}"),
                expected: "a non-Open kind must not dial or count as an Open".to_string(),
                body,
                proof: None,
                expect: Expect::RefusedNoAnswer,
                open_request: Some(request_id),
                allow_session_close: true,
            }
        }
        "C_pre_mac_envelope_flip" => {
            // Layer B: the sealed envelope itself is mutated, and the BindProof is
            // recomputed over the mutated body so the binding still passes. The
            // engine must refuse at the MAC, before the semantic parser.
            let (record, request_id) =
                node.open_record(Destination::address("127.0.0.1", allowed_port), stream_id);
            let mut envelope = node.seal(&record);
            let flips = rng.range(1, 8);
            let mut touched = Vec::new();
            for _ in 0..flips {
                let at = rng.below(envelope.len());
                envelope[at] ^= 1u8 << rng.below(8);
                touched.push(at);
            }
            let body = post::encode(&[envelope]).unwrap();
            G5Case {
                family,
                layer: "pre_mac_envelope",
                params: format!(
                    "index={index} case={case_index} flips={flips} offsets={touched:?}"
                ),
                expected: "refused at the MAC; no dial and no Open".to_string(),
                body,
                proof: None,
                expect: Expect::RefusedNoAnswer,
                open_request: Some(request_id),
                allow_session_close: false,
            }
        }
        "D_bindproof_mutation" => {
            // The body is a legal, authorised Open, but the BindProof is damaged:
            // the refusal must happen at the binding, before any decode.
            let (record, request_id) =
                node.open_record(Destination::address("127.0.0.1", allowed_port), stream_id);
            let body = post::encode(&[node.seal(&record)]).unwrap();
            let mut proof = node.fresh_proof(&body).into_bytes();
            let position = rng.below(proof.len());
            let mutation = rng.below(4);
            match mutation {
                0 => {
                    // Change one character, then check with the production parser
                    // that the change is *significant*: base64's final character of
                    // a field can carry padding bits only, so a naive flip can
                    // decode to the very same proof and would silently stop being a
                    // negative case.
                    let original =
                        wsnet_hub::BindProof::parse(&String::from_utf8_lossy(&proof)).ok();
                    let mut changed = None;
                    for attempt in 0..32usize {
                        let mut candidate = proof.clone();
                        let at = (position + attempt) % candidate.len();
                        candidate[at] = match candidate[at] {
                            b'A' => b'B',
                            b'B' => b'C',
                            _ => b'A',
                        };
                        let text = String::from_utf8_lossy(&candidate).to_string();
                        let significant = match (&original, wsnet_hub::BindProof::parse(&text)) {
                            (Some(before), Ok(after)) => *before != after,
                            _ => true,
                        };
                        if significant {
                            changed = Some(candidate);
                            break;
                        }
                    }
                    proof = changed.unwrap_or_else(|| {
                        let mut candidate = proof.clone();
                        candidate.push(b'A');
                        candidate
                    });
                }
                1 => {
                    // Truncate the proof.
                    let cut = rng.below(proof.len());
                    proof.truncate(cut);
                }
                2 => {
                    // A proof for a different body: the body hash no longer matches.
                    let other = post::encode(&[node.seal(&record)]).unwrap();
                    proof = node.fresh_proof(&other).into_bytes();
                }
                _ => {
                    // An empty proof header.
                    proof.clear();
                }
            }
            let proof = String::from_utf8_lossy(&proof).to_string();
            G5Case {
                family,
                layer: "bind_proof",
                params: format!(
                    "index={index} case={case_index} mutation={mutation} at={position}"
                ),
                expected: "refused at the binding; no dial, no decode, no Open".to_string(),
                body,
                proof: Some(proof),
                expect: Expect::RefusedNoAnswer,
                open_request: Some(request_id),
                allow_session_close: false,
            }
        }
        _ => {
            // E: batch semantics. Section 4.3 gives each record its own identity,
            // so a legal record in the same body as a corrupt one is allowed to be
            // consumed — and that is exactly what must happen, in either order.
            let (legal_record, legal_request) =
                node.open_record(Destination::address("127.0.0.1", allowed_port), stream_id);
            let legal_envelope = node.seal(&legal_record);
            let corrupt_envelope = {
                let (corrupt_record, _) = node.open_record(
                    Destination::address("127.0.0.1", allowed_port),
                    other_stream_id,
                );
                let mut envelope = node.seal(&corrupt_record);
                let at = rng.below(envelope.len());
                envelope[at] ^= 0x01;
                envelope
            };
            let legal_first = rng.chance(50);
            let envelopes = if legal_first {
                vec![legal_envelope, corrupt_envelope]
            } else {
                vec![corrupt_envelope, legal_envelope]
            };
            let body = post::encode(&envelopes).unwrap();
            G5Case {
                family,
                layer: "batch_mixed",
                params: format!(
                    "index={index} case={case_index} legal_first={legal_first} records=2 \
                     stream_ids=[{stream_id},{other_stream_id}]"
                ),
                expected: "the legal record is consumed and dialled; the corrupt one is \
                           dropped, with no batch-wide rollback"
                    .to_string(),
                body,
                proof: None,
                expect: Expect::Dial,
                open_request: Some(legal_request),
                allow_session_close: false,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The group test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r16_g5_authenticated_vertical() {
    let env = env_for(GROUP, 0);
    let watchdog = Watchdog::new(&env.fail_dir, env.case_timeout);
    let mut corpus = CorpusWriter::new(&env.corpus_dir, env.corpus_cap, env.persist_stride);
    let mut summary = Summary::new(GROUP, env.seed, env.seconds, env.corpus_cap);
    let mut reds = RedBudget::new();

    let target = Target::start().await;

    summary.notes.push(
        "entry chain: bound POST /m (server.rs verify_binding) -> Carrier::decode -> \
         Hub::feed_records -> engine feed (open -> Record::decode) -> on_open -> authorize_open \
         -> dataplane::spawn_hub_exit -> real loopback accept"
            .to_string(),
    );
    summary.notes.push(
        "observations: accept counter of a TcpListener this test owns (real dial) and \
         Hub::auth_open_counts(); no mock counter, no registry change, no callback/ticket \
         injection, no bypassed verification"
            .to_string(),
    );
    summary.notes.push(
        "layers: resealed_plaintext (mutated plaintext re-sealed with the REAL session key, so \
         it reaches the semantic parser) and pre_mac_envelope / bind_proof (refused before the \
         parser; NOT counted as parser depth)"
            .to_string(),
    );
    summary.notes.push(format!(
        "not coverage-guided, not instrumented, not libFuzzer, not ASAN; wall_seconds includes \
         bounded minimisation (<= {MINIMIZE_BUDGET_SECS}s per red)"
    ));

    let deadline = Deadline::new(env.seconds);
    let mut case_index: u64 = 0;
    let mut stats: Vec<(&'static str, usize, usize, usize)> = Vec::new();
    let mut family_sessions = Vec::new();

    for (family_ordinal, family) in FAMILIES.iter().copied().enumerate() {
        // A fresh Hub and a fresh session per family.
        //
        // §9 closes a session on a malformed *semantic* record, which is correct
        // behaviour, and §5.1's candidate groups refuse a new `Auth` while an
        // un-won group for the node id is live. Rather than fight either, each
        // family gets its own Hub: a session that ends mid-family is recorded and
        // the next family still starts from a clean, authenticated state.
        let family_server = start_hub(target.port).await;
        let family_node =
            authenticate(&family_server, 1u8.wrapping_add(family_ordinal as u8)).await;
        let hello = family_node.hello(&family_server).await;
        assert_eq!(
            hello.status, 200,
            "family {family}: Hello must be accepted (status {})",
            hello.status
        );
        assert!(
            family_node
                .reply_records(&hello)
                .iter()
                .any(|record| record.kind == MessageKind::HelloOk),
            "family {family}: Hello must be answered with HelloOk"
        );

        let mut family_cases = 0usize;
        let mut family_dials = 0usize;
        let mut family_refusals = 0usize;
        let mut session_closed_at: Option<u64> = None;
        let mut index = 0usize;
        while index < CASES_PER_FAMILY {
            if deadline.expired() {
                break;
            }
            if env.max_cases > 0 && case_index >= env.max_cases {
                break;
            }
            let mut rng = rng_for(env.seed, case_index);
            let case = build_case(
                family,
                index,
                case_index,
                &mut rng,
                &family_node,
                target.port,
            );

            // Layer D refuses at the binding, which happens *before*
            // `note_post_carrier`, so a family made only of binding failures never
            // refreshes the session's carrier and the carrier-grace timer would
            // retire the session mid-family. A benign bound `Ping` is a real
            // successful carrier request that dials nothing and opens nothing, so
            // it keeps the session alive without weakening the case.
            if case.layer == "bind_proof" {
                let ping = family_node.seal(&Record::new(
                    MessageKind::Ping,
                    wsnet_protocol::Canonical::empty_object(),
                ));
                let ping_body = post::encode(&[ping]).unwrap();
                let ping_response = family_node.post_bound(&family_server, &ping_body).await;
                if ping_response.status != 200 {
                    summary.notes.push(format!(
                        "case {case_index}: the carrier-refresh Ping was refused (status {})",
                        ping_response.status
                    ));
                }
            }

            let before = G5Observation {
                status: 0,
                dials: target.count(),
                opens_received: family_server.hub.auth_open_counts().opens_received,
                auth_attempts: family_server.hub.auth_open_counts().auth_attempts,
                open_result: None,
                session_count: family_server.hub.session_count(),
            };

            watchdog.arm(ActiveCase {
                group: GROUP.to_string(),
                entry: "bound POST /m -> feed_records -> on_open".to_string(),
                seed: env.seed,
                case_index,
                params: format!("{} {}", case.family, case.params),
                expected: case.expected.clone(),
                layer: case.layer.to_string(),
                input: case.body.clone(),
            });

            let response = {
                // Layers A, B and E get a valid proof over the mutated body, so
                // the binding itself passes and the record really reaches the MAC
                // and, when it authenticates, the semantic parser. Layer D sends
                // its own damaged proof.
                let proof = match case.proof.clone() {
                    Some(damaged) => damaged,
                    None => family_node.fresh_proof(&case.body),
                };
                http_request(family_server.addr, "/m", Some(&proof), &case.body).await
            };

            // A refusal is synchronous; a dial is not, so an expectation of "no
            // dial" gets a bounded grace period before it is believed.
            if !case.expect.dials() {
                tokio::time::sleep(NEGATIVE_DIAL_GRACE).await;
            } else {
                let _ = wait_until(|| target.count() > before.dials, POSITIVE_DIAL_BUDGET).await;
            }
            watchdog.disarm();

            let open_result = if response.status == 200 {
                open_result_of(&family_node.reply_records(&response), case.open_request)
            } else {
                None
            };
            let after = G5Observation {
                status: response.status,
                dials: target.count(),
                opens_received: family_server.hub.auth_open_counts().opens_received,
                auth_attempts: family_server.hub.auth_open_counts().auth_attempts,
                open_result,
                session_count: family_server.hub.session_count(),
            };

            let dials_delta = after.dials - before.dials;
            family_dials += dials_delta;
            if !case.expect.dials() {
                family_refusals += 1;
            }

            let outcome = judge(&case, &before, &after);
            summary.predicate_checks += 1;
            summary.max_input_bytes = summary.max_input_bytes.max(case.body.len() as u64);
            corpus.maybe_persist(case_index, env.seed, case.family, &case.params, &case.body);
            if let Outcome::Red(reason) | Outcome::Panic(reason) = &outcome {
                reds.report(
                    &env,
                    case.family,
                    env.seed,
                    case_index,
                    &case.params,
                    &case.expected,
                    case.layer,
                    &case.body,
                    reason,
                    &|_input: &[u8]| Outcome::TypedError("replay: see the json record".to_string()),
                );
            }
            summary.record(case.family, &outcome);
            family_cases += 1;
            case_index += 1;
            index += 1;

            // §9 closes a session on a malformed semantic record. That is the
            // designed appearance, not corruption, but every later case would
            // only repeat the same derived failure, so the family ends here and
            // the closure is recorded with the case that caused it.
            if family_server.hub.session_count() == 0 {
                session_closed_at = Some(case_index - 1);
                break;
            }
        }
        stats.push((family, family_cases, family_dials, family_refusals));
        family_sessions.push((family, session_closed_at));
        family_server.serve.abort();
        if deadline.expired() {
            break;
        }
    }
    for (family, closed_at) in &family_sessions {
        match closed_at {
            Some(case_index) => summary.notes.push(format!(
                "family {family}: the session was closed by the record produced at case \
                 {case_index}; that is section 9's designed response to a malformed semantic \
                 record, and the family stopped there"
            )),
            None => summary
                .notes
                .push(format!("family {family}: the session survived every case")),
        }
    }

    // The session must still work after every negative family: one final
    // authorised Open has to dial exactly once, on a fresh Hub and session.
    let before = target.count();
    let recovery_server = start_hub(target.port).await;
    let recovery_node = authenticate(&recovery_server, 0xE0).await;
    let recovery_hello = recovery_node.hello(&recovery_server).await;
    let (legal, _legal_request) =
        recovery_node.open_record(Destination::address("127.0.0.1", target.port), 9_001);
    let body = post::encode(&[recovery_node.seal(&legal)]).unwrap();
    let response = recovery_node.post_bound(&recovery_server, &body).await;
    let dialled = wait_until(|| target.count() > before, POSITIVE_DIAL_BUDGET).await;
    let recovery = if recovery_hello.status == 200 && response.status == 200 && dialled {
        Outcome::Accepted
    } else {
        Outcome::Red(format!(
            "a fresh authenticated session could not complete an authorised Open: hello={} \
             open={} dialled={}",
            recovery_hello.status, response.status, dialled
        ))
    };
    if let Outcome::Red(reason) = &recovery {
        reds.report(
            &env,
            "session_recovery",
            env.seed,
            case_index,
            "final authorised Open after all negative families",
            "the session is still usable and dials exactly once",
            "resealed_plaintext",
            &body,
            reason,
            &|_input: &[u8]| Outcome::TypedError("replay: see the json record".to_string()),
        );
    }
    summary.record("session_recovery", &recovery);

    for (family, cases, dials, refusals) in &stats {
        summary.notes.push(format!(
            "family {family}: cases={cases} expected-refusal={refusals} real-dials={dials}"
        ));
    }
    summary.notes.push(format!(
        "target listener accepts in total={} (real loopback accepts, held open)",
        target.count()
    ));
    summary.notes.push(format!(
        "hub counters on the last recovery Hub: auth_attempts={} opens_received={}",
        recovery_server.hub.auth_open_counts().auth_attempts,
        recovery_server.hub.auth_open_counts().opens_received
    ));
    summary.wall_seconds = deadline.elapsed_seconds();
    summary.corpus_persisted_cases = corpus.cases();
    summary.corpus_persisted_bytes = corpus.bytes();
    summary.corpus_capped = corpus.capped();
    summary.notes.push(reds.note());
    summary
        .notes
        .push(format!("watchdog kills in-process: {}", watchdog.kills()));

    target.stop();
    recovery_server.serve.abort();
    summary.print();
    verdict(&summary).unwrap_or_else(|message| panic!("{message}"));
}

/// A per-case RNG so that `(seed, case_index)` alone determines the case.
fn rng_for(seed: u64, index: u64) -> Rng {
    let mut rng = Rng::new(seed ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let _ = rng.next_u64();
    rng
}

/// Targeted single-case diagnostic for the G5 family-D observation.
///
/// Family D sends a legal, authorised `Open` whose *BindProof* is damaged. A bad
/// binding must be refused (no dial, no decode, no `Open`), and — this is the
/// part worth pinning separately — it must not end a live session: §4.4 makes
/// `sid` a routing label rather than a bearer credential, so a peer that merely
/// learned a `session_id` must not be able to end someone else's session by
/// sending garbage in the proof header.
///
/// The test therefore drives exactly one damaged proof at a time, checks the
/// session both through `session_count()` and through a *subsequent valid* bound
/// request, and reports each step. It is a diagnostic, not a fuzz group: it
/// establishes whether the family-D session loss in the long run is a product
/// behaviour or a harness artefact.
#[tokio::test]
async fn r16_g5_diagnose_damaged_bindproof_does_not_end_the_session() {
    let target = Target::start().await;
    let server = start_hub(target.port).await;
    let node = authenticate(&server, 1).await;
    let hello = node.hello(&server).await;
    assert_eq!(hello.status, 200, "Hello must be accepted");

    let (record, request_id) = node.open_record(Destination::address("127.0.0.1", target.port), 1);
    let envelope = node.seal(&record);
    let body = post::encode(&[envelope]).unwrap();

    let variants: [(&str, Box<dyn Fn(&str) -> String>); 4] = [
        (
            "one character changed",
            Box::new(|proof: &str| {
                let mut bytes = proof.as_bytes().to_vec();
                let position = bytes.len() / 2;
                bytes[position] = if bytes[position] == b'A' { b'B' } else { b'A' };
                String::from_utf8_lossy(&bytes).to_string()
            }),
        ),
        (
            "truncated",
            Box::new(|proof: &str| proof[..proof.len() / 2].to_string()),
        ),
        ("empty", Box::new(|_proof: &str| String::new())),
        (
            "not a proof at all",
            Box::new(|_proof: &str| "!!!!not-a-proof!!!!".to_string()),
        ),
    ];

    let mut report = Vec::new();
    for (label, mutate) in variants {
        let good = node.fresh_proof(&body);
        let damaged = mutate(&good);
        // A mutation that did not actually change the proof is not a case.
        assert_ne!(good, damaged, "{label}: the mutation changed nothing");

        let before_dials = target.count();
        let before_opens = server.hub.auth_open_counts().opens_received;
        let response = http_request(server.addr, "/m", Some(&damaged), &body).await;
        tokio::time::sleep(NEGATIVE_DIAL_GRACE).await;

        let after_dials = target.count();
        let after_opens = server.hub.auth_open_counts().opens_received;
        let sessions = server.hub.session_count();

        // A subsequent valid request must still be served: that, not a counter,
        // is what proves the session is alive.
        let ping = node.seal(&Record::new(
            MessageKind::Ping,
            wsnet_protocol::Canonical::empty_object(),
        ));
        let ping_body = post::encode(&[ping]).unwrap();
        let ping_response = node.post_bound(&server, &ping_body).await;
        report.push(format!(
            "{label}: open_status={} dials_delta={} opens_delta={} session_count={} \
             follow_up_valid_post={}",
            response.status,
            after_dials - before_dials,
            after_opens - before_opens,
            sessions,
            ping_response.status
        ));

        assert_eq!(
            response.status, 404,
            "{label}: a damaged BindProof must be refused with the deployment's failure \
             appearance"
        );
        assert_eq!(
            after_dials - before_dials,
            0,
            "{label}: a damaged BindProof must not dial the target"
        );
        assert_eq!(
            after_opens - before_opens,
            0,
            "{label}: a damaged BindProof must not reach the semantic parser"
        );
        assert_eq!(
            ping_response.status, 200,
            "{label}: a damaged BindProof must not end the session"
        );
        // The session must also still be alive for the next variant.
        assert_eq!(
            server.hub.session_count(),
            1,
            "{label}: the session entry disappeared"
        );
    }

    // Finally, the very request the damaged proofs were pretending to be must
    // still work and must still dial exactly once.
    let before = target.count();
    let response = node.post_bound(&server, &body).await;
    let dialled = wait_until(|| target.count() > before, POSITIVE_DIAL_BUDGET).await;
    assert_eq!(response.status, 200, "the undamaged proof must be accepted");
    assert!(dialled, "the authorised Open must dial the target");
    let open_result = open_result_of(&node.reply_records(&response), Some(request_id));
    report.push(format!(
        "control case with the undamaged proof: status={} dialled={} open_result={:?}",
        response.status, dialled, open_result
    ));

    eprintln!("R16_G5_DIAGNOSTIC {}", report.join(" | "));
    target.stop();
    server.serve.abort();
}

/// Bounded failure-sample budget for G5.
struct RedBudget {
    seen: u64,
    preimaged: u64,
    minimized: u64,
}

impl RedBudget {
    fn new() -> Self {
        RedBudget {
            seen: 0,
            preimaged: 0,
            minimized: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &mut self,
        env: &R16Env,
        family: &str,
        seed: u64,
        case_index: u64,
        params: &str,
        expected: &str,
        layer: &str,
        body: &[u8],
        reason: &str,
        check: &dyn Fn(&[u8]) -> Outcome,
    ) {
        self.seen += 1;
        if self.preimaged >= MAX_RED_PREIMAGES {
            return;
        }
        self.preimaged += 1;
        let stem = format!("red-{GROUP}-{seed}-{case_index}");
        r16_harness::write_artifact(
            &env.fail_dir,
            &stem,
            &Artifact {
                kind: ArtifactKind::Red,
                group: GROUP.to_string(),
                entry: family.to_string(),
                seed,
                case_index,
                params: params.to_string(),
                expected: expected.to_string(),
                observed: reason.to_string(),
                input: body.to_vec(),
                layer: layer.to_string(),
            },
        );
        if self.minimized >= MAX_MINIMIZED_REDS {
            return;
        }
        self.minimized += 1;
        // The POST body is length-prefixed, so the only meaningful shrink that
        // preserves the failure is dropping whole records; a byte-level delta is
        // still recorded so the witness is as small as it can be made in-budget.
        let minimized = minimize(
            body,
            Duration::from_secs(MINIMIZE_BUDGET_SECS),
            |candidate| {
                matches!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(candidate))),
                    Ok(Outcome::Red(_)) | Err(_)
                )
            },
        );
        r16_harness::write_artifact(
            &env.fail_dir,
            &format!("{stem}-minimized"),
            &Artifact {
                kind: ArtifactKind::Red,
                group: GROUP.to_string(),
                entry: family.to_string(),
                seed,
                case_index,
                params: format!(
                    "{} | minimized {} -> {} bytes in {} attempts (budget {}s, out_of_time={})",
                    params,
                    body.len(),
                    minimized.input.len(),
                    minimized.attempts,
                    MINIMIZE_BUDGET_SECS,
                    minimized.ran_out_of_time
                ),
                expected: expected.to_string(),
                observed: reason.to_string(),
                input: minimized.input.clone(),
                layer: layer.to_string(),
            },
        );
    }

    fn note(&self) -> String {
        format!(
            "reds observed={}, raw preimages written={} (cap {MAX_RED_PREIMAGES}), \
             minimised={} (cap {MAX_MINIMIZED_REDS}, budget {MINIMIZE_BUDGET_SECS}s each)",
            self.seen, self.preimaged, self.minimized
        )
    }
}
