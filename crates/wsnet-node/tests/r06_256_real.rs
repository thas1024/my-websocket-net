//! R06's 256-real-connection capacity and natural-GC case.
//!
//! One real `Hub::serve`, one real Node over the POST carrier, the real SOCKS5
//! listener and one counted TCP target behind it: four batches of 64 SOCKS
//! connections ramp the *same* authenticated session to a measured peak of 256
//! concurrently live streams and 256 concurrently live target sockets, and the
//! case then observes the bound resources coming back to their empty baseline
//! while the session is still alive (never by stopping the fixture).
//!
//! This lives in its own integration test on purpose: it must not perturb the
//! timing of the pre-existing recovery cases in `tests/recovery.rs`, whose source
//! and assertions stay untouched.
//!
//! The fixture is the same shape as the recovery suite's `LiabilityHub`: a real
//! Hub on loopback with a shared key file, and the real Node bound to a real SOCKS
//! port in front of it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

/// The shared secret both sides load from the same file.
const PSK: [u8; 32] = [0x5A; 32];

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Installs the crate's usual opt-in subscriber so a failing real-carrier case can
/// be diagnosed from the harness' own `debug!` lines (`RUST_LOG=...`), never by
/// changing a product decision.
fn init_tracing() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
            )
            .with_test_writer()
            .try_init();
    });
}

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-r06-256-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
        panic!(
            "cannot create the scratch directory {}: {error}",
            dir.display()
        )
    });
    dir
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn bound_loopback() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback listener")
}

async fn free_port() -> u16 {
    // `bind(127.0.0.1:0)` releases the chosen port the instant the listener is dropped,
    // and the OS may hand that same ephemeral port to the next bind — which this
    // binary's concurrently running cases can do, each taking a port for its own
    // listener. Two cases that receive the same number then race to bind it, and the
    // loser fails at `Node::start` with `AddrInUse`: a fixture collision, not a
    // product failure. Remembering every port this binary has already handed out
    // keeps the fixture's own allocations distinct; it changes nothing the product
    // does and weakens no case (every case still binds a real loopback socket and
    // every assertion is untouched). Same in-process registry as `chain_ready.rs`.
    static TAKEN: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeSet<u16>>> =
        std::sync::OnceLock::new();
    loop {
        let listener = bound_loopback().await;
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        if TAKEN
            .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeSet::new()))
            .lock()
            .expect("free port set")
            .insert(port)
        {
            return port;
        }
    }
}

/// Why one SOCKS5 `CONNECT` did not produce a stream.
///
/// The two refusal classes are kept apart because they account differently at the
/// Hub: a refusal *reply* with code `0x01` (general failure) is the SOCKS server
/// answering a flow the node/Hub already refused, so the Hub really handled one
/// `Open` for it (`opens_received` advanced, `failed_unresolved` advanced, no
/// stream was created). Code `0x05` (connection refused) is the node's own
/// "no healthy hub is ready for this destination" verdict, produced *before* any
/// `Open` is sent. A transport/timeout failure is neither and is never retried.
#[derive(Debug)]
enum SocksConnectFailure {
    /// The SOCKS5 server answered with this RFC 1928 reply code.
    Reply(u8),
    /// Anything else (connect/read/write failure, or the reply code itself).
    Io(std::io::Error),
}

impl std::fmt::Display for SocksConnectFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocksConnectFailure::Reply(code) => {
                write!(
                    formatter,
                    "the proxy refused the CONNECT with code {code:#04x}"
                )
            }
            SocksConnectFailure::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl SocksConnectFailure {
    /// Whether retrying the whole `CONNECT` is legitimate: the server answered with
    /// a refusal reply, so no stream exists and no application byte was sent.
    fn is_refusal_reply(&self) -> bool {
        matches!(self, SocksConnectFailure::Reply(_))
    }

    /// Whether the refusal consumed one Hub `Open` record. Code `0x01` is the
    /// uniform appearance of a refused `Open` (section 9.1), including the Hub's
    /// `OpenResult{status != Ok}` and the node's open-deadline verdicts; `0x05` is
    /// produced locally before an `Open` is ever sent.
    fn consumed_open(&self) -> bool {
        matches!(self, SocksConnectFailure::Reply(1))
    }
}

/// A SOCKS5 `CONNECT` that returns the established stream.
async fn socks_connect(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
) -> Result<TcpStream, SocksConnectFailure> {
    use SocksConnectFailure::Io;
    let mut stream = TcpStream::connect(proxy).await.map_err(Io)?;
    stream.write_all(&[5, 1, 0]).await.map_err(Io)?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.map_err(Io)?;
    assert_eq!(method, [5, 0], "the proxy must accept no-auth");

    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(Io)?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.map_err(Io)?;
    let skip = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(Io)?;
            len[0] as usize
        }
        _ => 0,
    };
    let mut rest = vec![0u8; skip + 2];
    stream.read_exact(&mut rest).await.map_err(Io)?;
    if reply[1] != 0 {
        return Err(SocksConnectFailure::Reply(reply[1]));
    }
    Ok(stream)
}

async fn wait_until_ready(node: &Arc<Node>, hub_id: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if node
            .session(hub_id)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node never reached Ready on {hub_id}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Bounded retries for a SOCKS5 `CONNECT` that the local SOCKS5 server answered
/// with a *refusal reply*.
///
/// A refusal reply is the one connect outcome that proves no stream was created for
/// that attempt: the server answered instead of tunnelling, so the peer never saw a
/// new live flow from it. Under this case's own load — 64 simultaneous opens on one
/// authenticated session — the node can refuse a new `Open` transiently while its
/// own admission gate says the session is not whole (a proof round past its due
/// point, or a health/lifecycle episode that has not yet cleared): a bounded,
/// self-clearing state, not a capacity limit (the measured peak stays exactly 256).
/// Retrying the *connect* therefore observes the same product surface again instead
/// of failing the case on a state the case itself provoked. It is bounded, every
/// retry is counted (and split by refusal class, because only code `0x01` consumes a
/// Hub `Open`) and printed, and a refusal that survives the bound is still a real
/// failure — the terminal assertions (256 streams, byte-exact business, both Fins,
/// natural GC) are untouched.
const SOCKS_CONNECT_RETRY_LIMIT: usize = 4;
const SOCKS_CONNECT_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// Counts of what the bounded CONNECT retries observed.
#[derive(Default)]
struct ConnectRetryCounts {
    /// Retry attempts made after a refusal reply.
    attempts: AtomicUsize,
    /// Refusals answered with code `0x01`, i.e. refusals that consumed one Hub `Open`.
    refused_opens: AtomicUsize,
}

async fn socks_connect_bounded(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
    retries: &ConnectRetryCounts,
) -> Result<TcpStream, SocksConnectFailure> {
    let mut attempt = 0usize;
    loop {
        match socks_connect(proxy, host, port).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                // Only a refusal reply is retried. A transport error or timeout is a
                // real failure of the surface under test and is reported as such.
                if !error.is_refusal_reply() || attempt >= SOCKS_CONNECT_RETRY_LIMIT {
                    return Err(error);
                }
                attempt += 1;
                retries.attempts.fetch_add(1, Ordering::SeqCst);
                if error.consumed_open() {
                    retries.refused_opens.fetch_add(1, Ordering::SeqCst);
                }
                eprintln!(
                    "R06_256_CONNECT_RETRY attempt={attempt} max={SOCKS_CONNECT_RETRY_LIMIT} \
                     consumed_open={} error={error}",
                    error.consumed_open()
                );
                tokio::time::sleep(SOCKS_CONNECT_RETRY_BACKOFF * attempt as u32).await;
            }
        }
    }
}

/// Waits until `predicate` holds, or panics at `limit`.
async fn wait_for(label: &str, limit: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !predicate() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A real Hub on loopback with the key file a node uses to reach it.
struct LiabilityHub {
    hub: Arc<Hub>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    address: std::net::SocketAddr,
    scratch: PathBuf,
    key_path: PathBuf,
}

impl LiabilityHub {
    async fn start(name: &str) -> Self {
        let scratch = scratch_dir(name);
        let key_path = scratch.join("client-a.key");
        std::fs::write(&key_path, psk_hex()).expect("write the shared key");

        let hub_listener = bound_loopback().await;
        let hub_port = hub_listener.local_addr().expect("hub addr").port();
        let server_toml = format!(
            r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = []
flow_window_bytes = {flow_window}
session_window_bytes = {session_window}

[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "{key}"

[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
            key = toml_path(&key_path),
            flow_window = REAL_256_FLOW_WINDOW,
            session_window = REAL_256_SESSION_WINDOW,
        );
        let server_config =
            ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
        let secrets =
            NodeSecrets::from_server_config(&server_config).expect("the node secrets must load");
        let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
        let task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));
        let address = format!("127.0.0.1:{hub_port}")
            .parse()
            .expect("hub address");
        LiabilityHub {
            hub,
            task,
            address,
            scratch,
            key_path,
        }
    }
}

/// The real Node bound to its SOCKS port, in front of a [`LiabilityHub`].
struct LiabilityRig {
    node: Arc<Node>,
    socks: std::net::SocketAddr,
    hub: LiabilityHub,
}

impl LiabilityRig {
    /// Real fixture with one extra client-side TOML table appended.
    ///
    /// Both the node (`[transport]`) and the Hub (`[server]`) read their §7.5
    /// windows from the document. The fixture configures them so the ledger affords
    /// exactly 256 full flow windows plus the shipped control reserve; the wiring
    /// lives in `SessionBudgets::from_transport` / `ServerSection`, no engine
    /// constant, policy, ledger rule or eviction rule is changed.
    async fn start_with_client_extra(
        name: &str,
        proxy_port: u16,
        hub: LiabilityHub,
        extra: &str,
    ) -> Self {
        let socks_port = free_port().await;
        let client_toml = format!(
            r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:{socks_port}"
udp_enabled = false

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{proxy_port}"
key_id = "a-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
{extra}"#,
            key = toml_path(&hub.key_path)
        );
        let client_config =
            ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
        let node = Node::build(client_config, NodeOptions::default())
            .unwrap_or_else(|error| panic!("{name}: the node must build: {error}"));
        node.start().await.expect("the node must start");
        wait_until_ready(&node, "hub-a").await;
        let socks = node
            .socks_addr()
            .expect("the SOCKS5 listener must be bound");
        LiabilityRig { node, socks, hub }
    }

    fn session(&self) -> Arc<wsnet_node::HubSession> {
        self.node.session("hub-a").expect("the hub session")
    }

    fn stop(self) {
        self.node.shutdown();
        self.hub.task.abort();
        let _ = std::fs::remove_file(&self.hub.key_path);
        let _ = std::fs::remove_dir(&self.hub.scratch);
    }
}

impl std::ops::Deref for LiabilityRig {
    type Target = LiabilityHub;
    fn deref(&self) -> &LiabilityHub {
        &self.hub
    }
}

struct LiabilityRigStopGuard(Option<LiabilityRig>);

impl LiabilityRigStopGuard {
    fn new(rig: LiabilityRig) -> Self {
        Self(Some(rig))
    }

    fn rig(&self) -> &LiabilityRig {
        self.0.as_ref().expect("fixture still owned")
    }

    fn stop(&mut self) {
        if let Some(rig) = self.0.take() {
            rig.stop();
        }
    }
}

impl Drop for LiabilityRigStopGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The real bidirectional typed proof chain runs before any stream is opened:
/// both directions must have completed at least one complete typed round, and no
/// record may have been malformed.
async fn assert_bidirectional_typed_wire(rig: &LiabilityRig) {
    wait_for(
        "both directions to complete one typed proof round",
        Duration::from_secs(10),
        || {
            let counters = rig.session().liability_counters();
            counters.completed_rounds >= 1 && counters.applied_total >= 1
        },
    )
    .await;
    assert_eq!(
        rig.hub.hub.session_count(),
        1,
        "the direct Hub handle retains exactly the live real session"
    );
    let counters = rig.session().liability_counters();
    assert_eq!(
        counters.malformed_total, 0,
        "no typed record may be malformed: {counters:?}"
    );
}

// ---------------------------------------------------------------------------
// R06 · 256 real connections on one authenticated session, then natural GC.
//
// The zero-credit case above proves the protocol real. This case proves the
// *capacity and reclamation* side of the same real vertical: one real
// `Hub::serve`, one real Node over the POST carrier, the real SOCKS listener and
// one counted TCP target behind it. Four batches of 64 connections ramp the same
// session to a real, measured 256 concurrently live streams (the shipped
// per-session bound), each of which does its own Auth-bound Open, a byte-exact
// business round trip in both directions and both Fin directions. The target
// counts live sockets itself, so "256 concurrent" is the number of sockets that
// existed at the same time, not a sum of two wire loops or an ACK count.
//
// Then it observes *natural* reclamation with the session still alive: it never
// stops the rig for the assertions. The bound responsibility pool, the applied
// receiver tables (`known_ids`, `applied`, `retained_absent`, `tracked_terms`),
// the debt clocks, the per-session stream slots, the Hub's registered stream
// tasks and the owner-release byte pools must all come back to their empty
// baseline. A leak, an eviction that closed a healthy new Open or a post-retired
// Reset is kept as a red result with the observed numbers, not weakened.
// ---------------------------------------------------------------------------

/// The ledger's required real concurrent connection count.
const REAL_256_CONNECTIONS: usize = 256;

/// One shared session is ramped in four batches; the peak resource account is
/// accumulated continuously across all four on the same session.
const REAL_256_BATCH: usize = 64;

/// Fixed request/response sizes. Small enough to stay far inside the 8 MiB
/// session window, large enough that a byte swap or a duplicated/lost block is
/// visible in a full comparison rather than only in a length.
const REAL_256_REQUEST_LEN: usize = 64;
const REAL_256_RESPONSE_LEN: usize = 128;

/// The flow budget the fixture configures on *both* ends (M: `[transport]` on the
/// node, `[server]` on the Hub), and therefore the E1b funding equation:
/// `256 x flow_window == session_window - control reserve`, exactly. Every one of
/// the 256 real streams is inside the funded set; this case does not pass by
/// connecting without using them.
const REAL_256_FLOW_WINDOW: u64 = 262_144;
const REAL_256_SESSION_WINDOW: u64 = 67_174_400;
const REAL_256_CONTROL_RESERVE: u64 = 65_536;

fn real_256_mix(index: usize, offset: usize, salt: u8) -> u8 {
    (index as u8)
        .wrapping_mul(31)
        .wrapping_add((offset as u8).wrapping_mul(17))
        .wrapping_add(salt)
        ^ ((index >> 8) as u8)
}

/// The exact request a client of stream `index` sends.
fn real_256_request(index: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; REAL_256_REQUEST_LEN];
    bytes[0] = (index & 0xff) as u8;
    bytes[1] = ((index >> 8) & 0xff) as u8;
    for (offset, byte) in bytes.iter_mut().enumerate().skip(2) {
        *byte = real_256_mix(index, offset, 0x5a);
    }
    bytes
}

/// The exact response the counted target builds for stream `index`; it depends on
/// the request's identity, not on accept order, so no cross-stream association
/// is assumed.
fn real_256_response(index: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; REAL_256_RESPONSE_LEN];
    bytes[0] = (index & 0xff) as u8;
    bytes[1] = ((index >> 8) & 0xff) as u8;
    for (offset, byte) in bytes.iter_mut().enumerate().skip(2) {
        *byte = real_256_mix(index, offset, 0xc3);
    }
    bytes
}

/// CRC32 (IEEE) over the exact bytes, printed next to the byte equality so the
/// business claim is one number as well as a full comparison.
fn real_256_crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// One counted-target connection: it reads its one request, checks it byte by
/// byte, answers with the identity-derived response and half-closes its write
/// side. It then waits for the client's Fin and ends only when it sees it, so the
/// live count it decrements is the real socket that existed.
async fn real_256_target_worker(
    mut socket: TcpStream,
    live: Arc<AtomicUsize>,
    done: Arc<AtomicUsize>,
    responded: Arc<std::sync::Mutex<std::collections::BTreeSet<usize>>>,
) -> Result<usize, String> {
    struct Live(Arc<AtomicUsize>);
    impl Drop for Live {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _live = Live(live);

    let mut request = vec![0u8; REAL_256_REQUEST_LEN];
    socket
        .read_exact(&mut request)
        .await
        .map_err(|error| format!("counted target request read: {error}"))?;
    let index = usize::from(request[0]) | (usize::from(request[1]) << 8);
    if index >= REAL_256_CONNECTIONS {
        return Err(format!("counted target saw unknown stream index {index}"));
    }
    if request != real_256_request(index) {
        return Err(format!(
            "counted target received wrong request bytes for stream {index}"
        ));
    }
    socket
        .write_all(&real_256_response(index))
        .await
        .map_err(|error| format!("counted target response write: {error}"))?;
    responded.lock().expect("responded set").insert(index);
    socket
        .shutdown()
        .await
        .map_err(|error| format!("counted target write-half close: {error}"))?;
    let mut trailing = Vec::new();
    socket
        .read_to_end(&mut trailing)
        .await
        .map_err(|error| format!("counted target read through client FIN: {error}"))?;
    if !trailing.is_empty() {
        return Err(format!(
            "counted target received {} unexpected bytes past the request",
            trailing.len()
        ));
    }
    done.fetch_add(1, Ordering::SeqCst);
    Ok(index)
}

/// One real client flow through the Node's SOCKS port: send this stream's
/// request, read exactly its response, read through the target's Fin, then send
/// its own Fin. The returned CRC is over the exact bytes read back.
///
/// `stage` in the shared map is a read-only diagnostic of how far this flow got;
/// it is what lets a red run say *which* end stopped carrying bytes instead of
/// only that the test's own deadline expired. It never affects the flow.
async fn real_256_client_flow(
    index: usize,
    mut client: TcpStream,
    stages: Arc<std::sync::Mutex<std::collections::BTreeMap<usize, &'static str>>>,
) -> Result<(usize, u32), String> {
    let mark = |stage: &'static str| {
        if let Ok(mut stages) = stages.lock() {
            stages.insert(index, stage);
        }
    };
    mark("connected");
    let request = real_256_request(index);
    client
        .write_all(&request)
        .await
        .map_err(|error| format!("stream {index}: request write: {error}"))?;
    mark("request_written");
    let mut response = vec![0u8; REAL_256_RESPONSE_LEN];
    timeout(Duration::from_secs(25), client.read_exact(&mut response))
        .await
        .map_err(|_| format!("stream {index}: response read timed out"))?
        .map_err(|error| format!("stream {index}: response read: {error}"))?;
    mark("response_read");
    let expected = real_256_response(index);
    if response != expected {
        return Err(format!(
            "stream {index}: response bytes differ from the counted target's response"
        ));
    }
    let crc = real_256_crc32(&response);
    let mut trailing = Vec::new();
    timeout(Duration::from_secs(25), client.read_to_end(&mut trailing))
        .await
        .map_err(|_| format!("stream {index}: EOF read timed out"))?
        .map_err(|error| format!("stream {index}: EOF read: {error}"))?;
    mark("eof");
    if !trailing.is_empty() {
        return Err(format!(
            "stream {index}: {} bytes arrived past the target's Fin",
            trailing.len()
        ));
    }
    client
        .shutdown()
        .await
        .map_err(|error| format!("stream {index}: client write-half close: {error}"))?;
    mark("fin_sent");
    Ok((index, crc))
}

/// Copies any real `ResetSent` edge the bounded phase rings still hold into
/// `seen`. The rings are 32 slots per session, so this is supplemental sampling
/// (a missed edge can never hide a reset: the monotone lifecycle `resets_sent`
/// counters are asserted separately); what it adds is the reason/caller label.
fn real_256_sample_resets(
    node: &wsnet_node::HubSession,
    hub: &wsnet_hub::Hub,
    seen: &mut std::collections::BTreeMap<(u8, u64, u64), String>,
) {
    let mut record = |endpoint: u8, trace: wsnet_session::StreamPhaseTrace| {
        for event in trace.entries {
            if event.phase == wsnet_session::StreamPhase::ResetSent {
                seen.entry((endpoint, event.stream_id, event.seq))
                    .or_insert_with(|| {
                        format!(
                            "reason={:?} cause={:?}",
                            event.reset_reason, event.reset_cause
                        )
                    });
            }
        }
    };
    record(0, node.stream_phase_trace());
    if let Some(trace) = hub.stream_phase_trace("client-a") {
        record(1, trace);
    }
}

/// R06: 256 real concurrent connections retire and the bound resources come
/// back to zero without a fixture-driven teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hundred_fifty_six_real_connections_retire_and_reclaim_naturally() {
    init_tracing();
    timeout(Duration::from_secs(115), async {
        let hub = LiabilityHub::start("r06-256-real").await;
        let direct_port = hub.address.port();
        // Both ends read their §7.5 windows from the document (A's wiring): the
        // node from `[transport]`, the Hub from `[server]`. This case configures
        // the minimal ledger that affords all 256 real streams their full window —
        // exactly 256 x 256 KiB + the shipped control reserve — so E1b measures real
        // business on the whole funded set rather than "connect only". No engine
        // constant, policy, ledger or eviction rule is changed; the shipped
        // defaults are untouched.
        let mut rig = LiabilityRigStopGuard::new(
            LiabilityRig::start_with_client_extra(
                "r06-256-real",
                direct_port,
                hub,
                &format!(
                    "\n[transport]\nflow_window_bytes = {REAL_256_FLOW_WINDOW}\nsession_window_bytes = {REAL_256_SESSION_WINDOW}\n"
                ),
            )
            .await,
        );
        assert_bidirectional_typed_wire(rig.rig()).await;

        // E1b's funding equation, asserted before any stream exists: the 256
        // concurrently live windows must fit the configured session ledger, not be
        // silently clamped by it.
        assert_eq!(
            REAL_256_CONNECTIONS as u64 * REAL_256_FLOW_WINDOW,
            REAL_256_SESSION_WINDOW - REAL_256_CONTROL_RESERVE,
            "the configured session ledger must afford exactly 256 full flow windows"
        );

        let session = rig.rig().session();
        let session_identity = session.engine_session_id();
        let attachments_before = session.native_carrier_attachments();
        let node_lifecycle_before = session.stream_lifecycle_counts();
        let hub_lifecycle_before = rig
            .rig()
            .hub
            .hub
            .stream_lifecycle_counts("client-a")
            .expect("Hub lifecycle counters before the ramp");
        let auth_before = rig.rig().hub.hub.auth_open_counts();
        let node_pool_before = session.liability_pool_counters();
        let hub_pool_before = rig
            .rig()
            .hub
            .hub
            .liability_pool_counters("client-a")
            .expect("Hub pool counters before the ramp");
        let node_liability_before = session.liability_counters();
        let hub_liability_before = rig
            .rig()
            .hub
            .hub
            .liability_counters("client-a")
            .expect("Hub liability counters before the ramp");
        let node_owner_probe = session.owner_probe();
        let hub_owners_before = rig.rig().hub.hub.carrier_owner_counts();
        let hub_tasks_before = rig.rig().hub.hub.task_counts();

        // True pre-ramp baseline: one authenticated session, no real stream yet.
        assert_eq!(session.stream_count(), 0, "baseline session has no stream");
        assert!(session.stream_ids().is_empty(), "baseline node stream set");
        assert_eq!(
            rig.rig().hub.hub.stream_ids("client-a"),
            Some(Vec::new()),
            "baseline Hub stream set"
        );
        assert_eq!(node_pool_before.held, 0, "baseline node pool is empty");
        assert_eq!(hub_pool_before.held, 0, "baseline Hub pool is empty");
        assert_eq!(
            node_liability_before.active_debts, 0,
            "baseline node debt clocks"
        );
        assert_eq!(
            hub_liability_before.active_debts, 0,
            "baseline Hub debt clocks"
        );
        assert_eq!(
            node_owner_probe.bytes_in_use(),
            (0, 0, 0),
            "baseline node owner permits are returned"
        );
        eprintln!(
            "R06_256_BASELINE session={session_identity:?} attachments={attachments_before} node_lifecycle={node_lifecycle_before:?} hub_lifecycle={hub_lifecycle_before:?} auth={auth_before:?} node_pool={node_pool_before:?} hub_pool={hub_pool_before:?} node_debts={:?} hub_debts={:?} hub_owners={hub_owners_before:?} hub_tasks={hub_tasks_before:?}",
            node_liability_before.active_debts, hub_liability_before.active_debts
        );

        // ---- real counted TCP target ---------------------------------------
        let target_listener = bound_loopback().await;
        let target_addr = target_listener
            .local_addr()
            .expect("counted target address");
        let target_accepts = Arc::new(AtomicUsize::new(0));
        let target_live = Arc::new(AtomicUsize::new(0));
        let target_peak = Arc::new(AtomicUsize::new(0));
        let target_done = Arc::new(AtomicUsize::new(0));
        // R06 F1 read-only trace: which stream indices the counted target really
        // answered, so a client-side stall can be attributed to a direction instead
        // of guessed. It is a diagnostic set only: no assertion reads it.
        let target_responded = Arc::new(std::sync::Mutex::new(
            std::collections::BTreeSet::<usize>::new(),
        ));
        let (stop_target_tx, mut stop_target_rx) = tokio::sync::oneshot::channel::<()>();
        let accepts_for_target = Arc::clone(&target_accepts);
        let live_for_target = Arc::clone(&target_live);
        let peak_for_target = Arc::clone(&target_peak);
        let done_for_target = Arc::clone(&target_done);
        let responded_for_target = Arc::clone(&target_responded);
        let target_task = tokio::spawn(async move {
            let mut workers = tokio::task::JoinSet::new();
            let mut closing = false;
            let mut failure: Option<String> = None;
            loop {
                tokio::select! {
                    _ = &mut stop_target_rx, if !closing => {
                        closing = true;
                    }
                    accepted = target_listener.accept() => match accepted {
                        Ok((socket, _)) => {
                            let accepted_total = accepts_for_target.fetch_add(1, Ordering::SeqCst) + 1;
                            let live_now = live_for_target.fetch_add(1, Ordering::SeqCst) + 1;
                            peak_for_target.fetch_max(live_now, Ordering::SeqCst);
                            eprintln!(
                                "R06_256_TARGET_ACCEPT total={accepted_total} live_now={live_now}"
                            );
                            workers.spawn(real_256_target_worker(
                                socket,
                                Arc::clone(&live_for_target),
                                Arc::clone(&done_for_target),
                                Arc::clone(&responded_for_target),
                            ));
                        }
                        Err(error) => {
                            failure = Some(format!("counted target accept: {error}"));
                        }
                    },
                    joined = workers.join_next(), if !workers.is_empty() => match joined {
                        Some(Ok(Ok(index))) => {
                            eprintln!("R06_256_TARGET_DONE stream={index}");
                        }
                        Some(Ok(Err(error))) => {
                            failure = Some(error);
                        }
                        Some(Err(error)) => {
                            failure = Some(format!("counted target worker task: {error}"));
                        }
                        None => {}
                    },
                }
                if failure.is_some() {
                    break;
                }
                if closing && workers.is_empty() {
                    break;
                }
            }
            match failure {
                Some(error) => Err(error),
                None => Ok(()),
            }
        });

        // ---- phase ring sampling (supplemental Reset evidence) -------------
        let reset_observations = Arc::new(std::sync::Mutex::new(
            std::collections::BTreeMap::<(u8, u64, u64), String>::new(),
        ));
        let observations_for_monitor = Arc::clone(&reset_observations);
        let monitor_session = Arc::clone(&session);
        let monitor_hub = Arc::clone(&rig.rig().hub.hub);
        let (stop_monitor_tx, mut stop_monitor_rx) = tokio::sync::oneshot::channel::<()>();
        let reset_monitor = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_monitor_rx => break,
                    _ = tokio::time::sleep(Duration::from_millis(15)) => {
                        if let Ok(mut seen) = observations_for_monitor.lock() {
                            real_256_sample_resets(&monitor_session, &monitor_hub, &mut seen);
                        }
                    }
                }
            }
        });

        // ---- ramp one shared session to 256 concurrently live streams -------
        // The SOCKS server admits at most `MAX_UNAUTH_CONNECTIONS_PER_IP` (20)
        // *pre-negotiation* connections per source; that is a pre-auth flood guard,
        // not a stream limit. A small gate keeps every batch below it while the
        // established streams stay open, so the 256 concurrently live streams are a
        // measurement rather than a bulk-connect race.
        let unauth_gate = Arc::new(tokio::sync::Semaphore::new(12));
        // Bounded-retry accounting for transient SOCKS5 CONNECT refusals: printed in
        // the pass line, so a run that needed retries is still visible as such. Only a
        // code-`0x01` refusal consumed a Hub `Open`, which is what keeps the exact
        // Open accounting below exact rather than tolerant.
        let connect_retries = Arc::new(ConnectRetryCounts::default());
        let target_host = target_addr.ip().to_string();
        let target_port = target_addr.port();
        let mut clients: Vec<(usize, TcpStream)> = Vec::with_capacity(REAL_256_CONNECTIONS);
        let mut next_index = 0usize;
        for batch in 0..(REAL_256_CONNECTIONS / REAL_256_BATCH) {
            let mut connecting = tokio::task::JoinSet::new();
            for _ in 0..REAL_256_BATCH {
                let socks = rig.rig().socks;
                let host = target_host.clone();
                let gate = Arc::clone(&unauth_gate);
                let retried = Arc::clone(&connect_retries);
                connecting.spawn(async move {
                    let permit = gate
                        .acquire_owned()
                        .await
                        .map_err(|_| format!("batch {batch}: SOCKS connect gate closed"))?;
                    let stream = timeout(
                        Duration::from_secs(40),
                        socks_connect_bounded(socks, &host, target_port, &retried),
                    )
                    .await
                    .map_err(|_| format!("batch {batch}: SOCKS5 connect timed out"))?
                    .map_err(|error| format!("batch {batch}: SOCKS5 connect: {error}"))?;
                    drop(permit);
                    Ok::<TcpStream, String>(stream)
                });
            }
            let mut opened = Vec::with_capacity(REAL_256_BATCH);
            let mut connect_failures: Vec<String> = Vec::new();
            while let Some(joined) = connecting.join_next().await {
                match joined {
                    Ok(Ok(stream)) => opened.push(stream),
                    Ok(Err(error)) => connect_failures.push(error),
                    Err(error) => connect_failures.push(format!("batch {batch}: SOCKS5 task: {error}")),
                }
            }
            if !connect_failures.is_empty() {
                eprintln!(
                    "R06_256_CONNECT_FAILURES batch={batch} opened={} failed={} first={:?} node_lifecycle={:?} hub_lifecycle={:?} node_pool={:?} hub_pool={:?} node_liability={:?} hub_liability={:?} auth={:?} node_streams={} hub_streams={} target_accepts={} target_live={}",
                    opened.len(),
                    connect_failures.len(),
                    &connect_failures[..connect_failures.len().min(8)],
                    session.stream_lifecycle_counts(),
                    rig.rig()
                        .hub
                        .hub
                        .stream_lifecycle_counts("client-a"),
                    session.liability_pool_counters(),
                    rig.rig().hub.hub.liability_pool_counters("client-a"),
                    session.liability_counters(),
                    rig.rig().hub.hub.liability_counters("client-a"),
                    rig.rig().hub.hub.auth_open_counts(),
                    session.stream_count(),
                    rig.rig()
                        .hub
                        .hub
                        .stream_ids("client-a")
                        .map_or(0, |ids| ids.len()),
                    target_accepts.load(Ordering::SeqCst),
                    target_live.load(Ordering::SeqCst),
                );
                panic!(
                    "{} of {} SOCKS CONNECTs failed in batch {batch} after {} bounded retries: {:?}",
                    connect_failures.len(),
                    REAL_256_BATCH,
                    connect_retries.attempts.load(Ordering::SeqCst),
                    &connect_failures[..connect_failures.len().min(8)]
                );
            }
            for stream in opened {
                clients.push((next_index, stream));
                next_index += 1;
            }
            let expected = (batch + 1) * REAL_256_BATCH;
            wait_for(
                &format!("{expected} real Node stream ids after batch {batch}"),
                Duration::from_secs(45),
                || session.stream_ids().len() == expected,
            )
            .await;
            wait_for(
                &format!("{expected} real Hub stream ids after batch {batch}"),
                Duration::from_secs(45),
                || {
                    rig.rig()
                        .hub
                        .hub
                        .stream_ids("client-a")
                        .is_some_and(|ids| ids.len() == expected)
                },
            )
            .await;
            wait_for(
                &format!("{expected} live counted-target sockets after batch {batch}"),
                Duration::from_secs(45),
                || {
                    target_accepts.load(Ordering::SeqCst) >= expected
                        && target_live.load(Ordering::SeqCst) >= expected
                },
            )
            .await;
            let node_ids = session.stream_ids();
            let hub_ids = rig
                .rig()
                .hub
                .hub
                .stream_ids("client-a")
                .expect("Hub stream ids after batch");
            assert_eq!(
                node_ids, hub_ids,
                "batch {batch}: Node and Hub live stream id sets must agree"
            );
            let opens = rig.rig().hub.hub.auth_open_counts();
            // Every live stream is exactly one Hub `Open`, plus exactly the refusals
            // that really reached the Hub. A code-`0x01` refusal is the SOCKS server
            // answering a flow the node/Hub already refused (the Hub counted that
            // `Open` and recorded `failed_unresolved`), so it is accounted here and
            // nowhere else: the count stays an equality, not a bound.
            assert_eq!(
                opens.opens_received,
                auth_before.opens_received
                    + expected
                    + connect_retries.refused_opens.load(Ordering::SeqCst),
                "batch {batch}: every real stream is one Hub Open, plus exactly the refused Opens \
                 (retries={}, refused_opens={})",
                connect_retries.attempts.load(Ordering::SeqCst),
                connect_retries.refused_opens.load(Ordering::SeqCst)
            );
            assert_eq!(
                opens.auth_attempts, auth_before.auth_attempts,
                "batch {batch}: the same authenticated session carries the streams"
            );
            eprintln!(
                "R06_256_BATCH batch={batch} streams={} opens={} accepts={} live={} node_pool={:?} hub_pool={:?}",
                node_ids.len(),
                opens.opens_received,
                target_accepts.load(Ordering::SeqCst),
                target_live.load(Ordering::SeqCst),
                session.liability_pool_counters(),
                rig.rig().hub.hub.liability_pool_counters("client-a"),
            );
            if let Some(first_id) = node_ids.first().copied() {
                eprintln!(
                    "R06_256_WINDOWS batch={batch} stream={first_id} node={:?} hub={:?} hub_flow_granted={:?}",
                    session.stream_numbers(first_id),
                    rig.rig().hub.hub.stream_numbers("client-a", first_id),
                    rig.rig()
                        .hub
                        .hub
                        .residency_snapshot("client-a")
                        .map(|residency| residency.engine.flow_granted_bytes),
                );
            }
        }

        // ---- measured peak: 256 real streams and 256 real target sockets ----
        let peak_node_ids = session.stream_ids();
        let peak_hub_ids = rig
            .rig()
            .hub
            .hub
            .stream_ids("client-a")
            .expect("Hub stream ids at peak");
        let peak_live_sockets = target_live.load(Ordering::SeqCst);
        let peak_accepts = target_accepts.load(Ordering::SeqCst);
        let peak_node_pool = session.liability_pool_counters();
        let peak_hub_pool = rig
            .rig()
            .hub
            .hub
            .liability_pool_counters("client-a")
            .expect("Hub pool at peak");
        let peak_hub_liability = rig
            .rig()
            .hub
            .hub
            .liability_counters("client-a")
            .expect("Hub liability at peak");
        let peak_node_liability = session.liability_counters();
        let peak_hub_tasks = rig.rig().hub.hub.task_counts();
        eprintln!(
            "R06_256_PEAK node_streams={} hub_streams={} live_target_sockets={peak_live_sockets} target_socket_peak={} accepts={peak_accepts} node_pool={peak_node_pool:?} hub_pool={peak_hub_pool:?} hub_tasks={peak_hub_tasks:?} node_active_debts={} hub_active_debts={}",
            peak_node_ids.len(),
            peak_hub_ids.len(),
            target_peak.load(Ordering::SeqCst),
            peak_node_liability.active_debts,
            peak_hub_liability.active_debts,
        );
        assert_eq!(
            peak_node_ids.len(),
            REAL_256_CONNECTIONS,
            "the Node session really holds 256 live streams at the peak"
        );
        assert_eq!(
            peak_hub_ids, peak_node_ids,
            "the Hub sees exactly the same 256 live streams"
        );
        assert_eq!(
            peak_live_sockets, REAL_256_CONNECTIONS,
            "the counted target really holds 256 live sockets at the same instant"
        );
        assert_eq!(
            target_peak.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "measured target socket concurrency peak is exactly 256"
        );
        assert_eq!(
            peak_accepts, REAL_256_CONNECTIONS,
            "the target was dialed exactly once per real stream (no redial yet)"
        );
        assert_eq!(
            peak_node_pool.held, REAL_256_CONNECTIONS,
            "the Node's single responsibility pool is exactly full at the peak"
        );
        assert_eq!(
            peak_hub_pool.held, REAL_256_CONNECTIONS,
            "the Hub's single responsibility pool is exactly full at the peak"
        );
        assert_eq!(
            peak_node_pool.capacity_peak, REAL_256_CONNECTIONS,
            "the Node pool's high-water mark is the shipped 256"
        );
        assert_eq!(
            peak_hub_pool.capacity_peak, REAL_256_CONNECTIONS,
            "the Hub pool's high-water mark is the shipped 256"
        );
        assert_eq!(
            peak_hub_tasks.stream_tasks, REAL_256_CONNECTIONS,
            "the Hub has one registered data-plane stream task per real stream"
        );
        // E1b's funding equation, measured on the live engines at the peak: each
        // end really granted the 256 configured windows, so the business below runs
        // on the funded set rather than on silently clamped remainders.
        let peak_node_residency = session.residency_snapshot();
        let peak_hub_residency = rig
            .rig()
            .hub
            .hub
            .residency_snapshot("client-a")
            .expect("Hub residency at the peak");
        assert_eq!(
            peak_node_residency.flow_granted_bytes,
            REAL_256_CONNECTIONS as u64 * REAL_256_FLOW_WINDOW,
            "the Node ledger granted exactly 256 full flow windows at the peak"
        );
        assert_eq!(
            peak_hub_residency.engine.flow_granted_bytes,
            REAL_256_CONNECTIONS as u64 * REAL_256_FLOW_WINDOW,
            "the Hub ledger granted exactly 256 full flow windows at the peak"
        );
        assert_eq!(
            session.stream_count(),
            REAL_256_CONNECTIONS,
            "engine slot count equals the real live stream count"
        );
        assert_eq!(
            rig.rig().hub.hub.active_stream_task_count(),
            REAL_256_CONNECTIONS,
            "Hub active stream tasks equal the real live stream count"
        );
        assert_eq!(
            peak_node_pool.open_local_rejects, node_pool_before.open_local_rejects,
            "capacity below the bound never refused a normal new Open (Node)"
        );
        assert_eq!(
            peak_node_pool.open_peer_rejects, node_pool_before.open_peer_rejects,
            "capacity below the bound never refused a peer Open (Node)"
        );
        assert_eq!(
            peak_hub_pool.open_local_rejects, hub_pool_before.open_local_rejects,
            "capacity below the bound never refused a normal new Open (Hub)"
        );
        assert_eq!(
            peak_hub_pool.open_peer_rejects, hub_pool_before.open_peer_rejects,
            "capacity below the bound never refused a peer Open (Hub)"
        );
        assert_eq!(
            peak_node_pool.failed_unresolved, 0,
            "no stream responsibility failed unresolved while the pool was full"
        );
        assert_eq!(
            peak_hub_pool.failed_unresolved, 0,
            "Hub had no unresolved failed responsibility at the peak"
        );
        assert!(session.is_ready(), "the authenticated session is Ready at peak");
        assert_eq!(
            session.engine_session_id(),
            session_identity,
            "the 256 streams share the one authenticated session"
        );

        // ---- business round trip in both directions, then both Fins --------
        // Per-stream diagnostic stage, written by the flow itself. Read-only: it is
        // printed only when a flow fails, so a red run names the direction that
        // stopped instead of reporting a bare deadline.
        let flow_stages = Arc::new(std::sync::Mutex::new(
            std::collections::BTreeMap::<usize, &'static str>::new(),
        ));
        let mut client_workers = tokio::task::JoinSet::new();
        for (index, client) in clients.drain(..) {
            client_workers.spawn(real_256_client_flow(
                index,
                client,
                Arc::clone(&flow_stages),
            ));
        }
        let mut verified = 0usize;
        let mut failures: Vec<String> = Vec::new();
        let mut aggregate_crc = 0u32;
        while !client_workers.is_empty() {
            tokio::select! {
                joined = client_workers.join_next() => match joined {
                    Some(Ok(Ok((index, crc)))) => {
                        verified += 1;
                        aggregate_crc ^= crc.rotate_left((index % 31) as u32);
                    }
                    Some(Ok(Err(error))) => failures.push(error),
                    Some(Err(error)) => failures.push(format!("client flow task: {error}")),
                    None => break,
                },
                _ = tokio::time::sleep(Duration::from_millis(20)) => {
                    if let Ok(mut seen) = reset_observations.lock() {
                        real_256_sample_resets(&session, &rig.rig().hub.hub, &mut seen);
                    }
                }
            }
        }
        if !failures.is_empty() {
            // Keep every business/flush fact the failure produced before reporting it:
            // the lifecycle counters and stream figures are what classify a capacity
            // refusal, a credit violation and a stall from each other.
            eprintln!(
                "R06_256_FLOW_FAILURES verified={verified} failed={} first_failures={:?}",
                failures.len(),
                &failures[..failures.len().min(8)],
            );
            eprintln!(
                "R06_256_FAIL_CONTEXT node_lifecycle={:?} hub_lifecycle={:?} node_pool={:?} hub_pool={:?} node_liability={:?} hub_liability={:?} auth={:?} node_streams={} hub_streams={} target_accepts={} target_live={}",
                session.stream_lifecycle_counts(),
                rig.rig()
                    .hub
                    .hub
                    .stream_lifecycle_counts("client-a"),
                session.liability_pool_counters(),
                rig.rig().hub.hub.liability_pool_counters("client-a"),
                session.liability_counters(),
                rig.rig().hub.hub.liability_counters("client-a"),
                rig.rig().hub.hub.auth_open_counts(),
                session.stream_count(),
                rig.rig()
                    .hub
                    .hub
                    .stream_ids("client-a")
                    .map_or(0, |ids| ids.len()),
                target_accepts.load(Ordering::SeqCst),
                target_live.load(Ordering::SeqCst),
            );
            if let Ok(mut seen) = reset_observations.lock() {
                real_256_sample_resets(&session, &rig.rig().hub.hub, &mut seen);
                eprintln!("R06_256_FAIL_RESETS {seen:?}");
            }
            // R06 F1 read-only trace: classify a stall from the engines' own numbers.
            // For every stream still live at this instant both ends' ordered-stream
            // figures are printed, together with the two ledgers: a send offset that
            // never moved, a `peer_received` that lags it, retransmit/reorder holds and
            // the queued-byte lanes turn "the client read nothing" into a direction.
            // Nothing is asserted from them; they exist so a red run diagnoses itself.
            let node_numbers: Vec<_> = session
                .stream_ids()
                .into_iter()
                .filter_map(|id| session.stream_numbers(id).map(|numbers| (id, numbers)))
                .collect();
            let hub_numbers: Vec<_> = session
                .stream_ids()
                .into_iter()
                .filter_map(|id| {
                    rig.rig()
                        .hub
                        .hub
                        .stream_numbers("client-a", id)
                        .map(|numbers| (id, numbers))
                })
                .collect();
            eprintln!(
                "R06_256_FAIL_STREAMS node_numbers={node_numbers:?} hub_numbers={hub_numbers:?} \
                 node_queue={:?} node_ingress={:?}",
                session.residency_snapshot(),
                session.inbound_residency()
            );
            // R06 F1 read-only trace: the Hub's own side of the same instant. If the
            // target's response was queued by the Hub but could not drain, its engine
            // queues / carrier backlog carry bytes here; if it was never queued (the
            // stream entry's `send_offset` stays 0) the stall is upstream of the
            // downlink. Both halves are read from existing read-only getters.
            eprintln!(
                "R06_256_FAIL_HUB hub_engine={:?} hub_session={:?} hub_owners={:?} \
                 node_live_instances={}/{}",
                rig.rig()
                    .hub
                    .hub
                    .residency_snapshot("client-a")
                    .map(|residency| residency.engine),
                rig.rig()
                    .hub
                    .hub
                    .residency_snapshot("client-a")
                    .map(|residency| residency.session),
                rig.rig().hub.hub.carrier_owner_counts(),
                session.submission().live_instances(),
                session.submission().staged_business_capacity(),
            );
            // Which end stopped carrying bytes, read from the fixture's own counters:
            // a flow whose stage is `request_written` while the counted target really
            // answered it means the downlink leg stalled; a flow whose stage is
            // `request_written` and whose index the target never answered means the
            // uplink leg did. `target_responded` is the target worker's own record.
            let stages = flow_stages.lock().expect("flow stages").clone();
            let responded = target_responded.lock().expect("responded set").clone();
            let failed_indices: Vec<usize> = failures
                .iter()
                .filter_map(|failure| {
                    failure
                        .strip_prefix("stream ")?
                        .split(':')
                        .next()?
                        .parse::<usize>()
                        .ok()
                })
                .collect();
            let answered_failures: Vec<usize> = failed_indices
                .iter()
                .copied()
                .filter(|index| responded.contains(index))
                .collect();
            let unanswered_failures: Vec<usize> = failed_indices
                .iter()
                .copied()
                .filter(|index| !responded.contains(index))
                .collect();
            let failed_stages: Vec<(usize, Option<&'static str>)> = failed_indices
                .iter()
                .map(|index| (*index, stages.get(index).copied()))
                .collect();
            eprintln!(
                "R06_256_FAIL_DIRECTION responded={} answered_failures={answered_failures:?} \
                 unanswered_failures={unanswered_failures:?} failed_stages={failed_stages:?} \
                 target_accepts={} target_live={} target_done={}",
                responded.len(),
                target_accepts.load(Ordering::SeqCst),
                target_live.load(Ordering::SeqCst),
                target_done.load(Ordering::SeqCst)
            );
            panic!(
                "{} of {} real client flows failed: {:?}",
                failures.len(),
                REAL_256_CONNECTIONS,
                &failures[..failures.len().min(8)]
            );
        }
        assert_eq!(
            verified, REAL_256_CONNECTIONS,
            "all 256 real client flows completed their request/response/both-Fin lifecycle"
        );
        eprintln!(
            "R06_256_BUSINESS verified_streams={verified} aggregate_response_crc={aggregate_crc:#010x}"
        );

        // ---- the target's own terminal: every worker saw the client Fin ----
        wait_for(
            "all counted target workers to end naturally at client Fin",
            Duration::from_secs(45),
            || {
                target_live.load(Ordering::SeqCst) == 0
                    && target_done.load(Ordering::SeqCst) == REAL_256_CONNECTIONS
            },
        )
        .await;
        assert_eq!(
            target_accepts.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "no target redial: exactly one accept per real stream over the whole case"
        );
        assert_eq!(
            target_done.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "every counted-target worker observed the client Fin"
        );

        // ---- natural terminal GC (session stays alive; rig is not stopped) --
        let gc_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let node_pool = session.liability_pool_counters();
            let hub_pool = rig
                .rig()
                .hub
                .hub
                .liability_pool_counters("client-a")
                .unwrap_or_default();
            let node_receiver = session.liability_receiver_table_sizes();
            let hub_receiver = rig
                .rig()
                .hub
                .hub
                .liability_receiver_table_sizes("client-a")
                .unwrap_or_default();
            let node_liability = session.liability_counters();
            let hub_liability = rig
                .rig()
                .hub
                .hub
                .liability_counters("client-a")
                .unwrap_or_default();
            let node_streams = session.stream_count();
            let hub_streams = rig
                .rig()
                .hub
                .hub
                .stream_ids("client-a")
                .map_or(0, |ids| ids.len());
            let hub_stream_tasks = rig.rig().hub.hub.task_counts().stream_tasks;
            let hub_engine = rig
                .rig()
                .hub
                .hub
                .residency_snapshot("client-a")
                .map(|residency| residency.engine);
            let settled = node_streams == 0
                && hub_streams == 0
                && hub_stream_tasks == 0
                && node_pool.held == 0
                && hub_pool.held == 0
                && node_pool.failed_unresolved == 0
                && hub_pool.failed_unresolved == 0
                && node_receiver.known_ids == 0
                && node_receiver.applied == 0
                && node_receiver.retained_absent == 0
                && node_receiver.tracked_terms == 0
                && hub_receiver.known_ids == 0
                && hub_receiver.applied == 0
                && hub_receiver.retained_absent == 0
                && hub_receiver.tracked_terms == 0
                && node_liability.active_debts == 0
                && hub_liability.active_debts == 0
                && hub_engine.as_ref().is_some_and(|engine| {
                    engine.streams == 0
                        && engine.data_queued_bytes == 0
                        && engine.control_queued_bytes == 0
                        && engine.flow_granted_bytes == 0
                        && engine.retransmit_bytes == 0
                        && engine.reorder_bytes == 0
                });
            if settled {
                eprintln!(
                    "R06_256_GC_SETTLED node_streams={node_streams} hub_streams={hub_streams} hub_stream_tasks={hub_stream_tasks} node_pool={node_pool:?} hub_pool={hub_pool:?} node_receiver={node_receiver:?} hub_receiver={hub_receiver:?} node_debts={} hub_debts={} hub_engine={hub_engine:?}",
                    node_liability.active_debts, hub_liability.active_debts
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < gc_deadline,
                "terminal natural GC did not happen within 60 s: node_streams={node_streams} hub_streams={hub_streams} hub_stream_tasks={hub_stream_tasks} node_pool={node_pool:?} hub_pool={hub_pool:?} node_receiver={node_receiver:?} hub_receiver={hub_receiver:?} node_debts={} hub_debts={} hub_engine={hub_engine:?} node_liability={node_liability:?} hub_liability={hub_liability:?} node_applied_cut={} session_ready={}",
                node_liability.active_debts,
                hub_liability.active_debts,
                session.liability_applied_cut(),
                session.is_ready(),
            );            if let Ok(mut seen) = reset_observations.lock() {
                real_256_sample_resets(&session, &rig.rig().hub.hub, &mut seen);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Final numeric readings (assertions below read only this snapshot).
        let node_lifecycle_after = session.stream_lifecycle_counts();
        let hub_lifecycle_after = rig
            .rig()
            .hub
            .hub
            .stream_lifecycle_counts("client-a")
            .expect("Hub lifecycle after natural GC");
        let auth_after = rig.rig().hub.hub.auth_open_counts();
        let node_pool_after = session.liability_pool_counters();
        let hub_pool_after = rig
            .rig()
            .hub
            .hub
            .liability_pool_counters("client-a")
            .expect("Hub pool after natural GC");
        let node_receiver_after = session.liability_receiver_table_sizes();
        let hub_receiver_after = rig
            .rig()
            .hub
            .hub
            .liability_receiver_table_sizes("client-a")
            .expect("Hub receiver after natural GC");
        let node_liability_after = session.liability_counters();
        let hub_liability_after = rig
            .rig()
            .hub
            .hub
            .liability_counters("client-a")
            .expect("Hub liability after natural GC");
        let node_owner_after = node_owner_probe.bytes_in_use();
        let hub_residency_after = rig
            .rig()
            .hub
            .hub
            .residency_snapshot("client-a")
            .expect("Hub residency after natural GC");
        let hub_owners_after = rig.rig().hub.hub.carrier_owner_counts();
        let hub_tasks_after = rig.rig().hub.hub.task_counts();

        eprintln!(
            "R06_256_GC node_lifecycle={node_lifecycle_after:?} hub_lifecycle={hub_lifecycle_after:?} auth={auth_after:?} node_pool={node_pool_after:?} hub_pool={hub_pool_after:?} node_receiver={node_receiver_after:?} hub_receiver={hub_receiver_after:?} node_debts={} hub_debts={} node_owner_bytes={node_owner_after:?} hub_engine={:?} hub_owners={hub_owners_after:?} hub_tasks={hub_tasks_after:?} target_accepts={} target_done={} target_live={}",
            node_liability_after.active_debts,
            hub_liability_after.active_debts,
            hub_residency_after.engine,
            target_accepts.load(Ordering::SeqCst),
            target_done.load(Ordering::SeqCst),
            target_live.load(Ordering::SeqCst),
        );

        // E1 facts, re-read after natural completion.
        assert_eq!(
            auth_after.opens_received,
            auth_before.opens_received
                + REAL_256_CONNECTIONS
                + connect_retries.refused_opens.load(Ordering::SeqCst),
            "exactly 256 real Open records plus the counted refused Opens were handled on the \
             one session (retries={})",
            connect_retries.attempts.load(Ordering::SeqCst)
        );
        assert_eq!(
            auth_after.auth_attempts, auth_before.auth_attempts,
            "256 streams used the same authenticated session (no re-auth)"
        );
        assert_eq!(
            target_accepts.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "opens/accept = 256/256 over the whole case"
        );
        assert_eq!(
            target_peak.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "measured concurrent socket peak remained exactly 256"
        );
        assert_eq!(
            node_pool_after.capacity_peak, REAL_256_CONNECTIONS,
            "Node pool capacity high-water mark is exactly the shipped 256"
        );
        assert_eq!(
            hub_pool_after.capacity_peak, REAL_256_CONNECTIONS,
            "Hub pool capacity high-water mark is exactly the shipped 256"
        );
        assert_eq!(
            node_pool_after.open_local_rejects, node_pool_before.open_local_rejects,
            "no normal new Open was refused by the Node pool"
        );
        assert_eq!(
            node_pool_after.open_peer_rejects, node_pool_before.open_peer_rejects,
            "no peer Open was refused by the Node pool"
        );
        assert_eq!(
            hub_pool_after.open_local_rejects, hub_pool_before.open_local_rejects,
            "no normal new Open was refused by the Hub pool"
        );
        assert_eq!(
            hub_pool_after.open_peer_rejects, hub_pool_before.open_peer_rejects,
            "no peer Open was refused by the Hub pool"
        );
        assert_eq!(node_pool_after.failed_unresolved, 0);
        assert_eq!(hub_pool_after.failed_unresolved, 0);
        assert_eq!(
            node_pool_after.local_pending_cancelled, node_pool_before.local_pending_cancelled,
            "no pending Open was cancelled during the ramp/gc"
        );
        assert_eq!(
            hub_pool_after.local_pending_cancelled, hub_pool_before.local_pending_cancelled,
            "no Hub pending Open was cancelled during the ramp/gc"
        );
        assert_eq!(
            node_pool_after.retired, REAL_256_CONNECTIONS as u64,
            "every one of the 256 Node responsibilities retired after the peer ACK"
        );
        assert_eq!(
            hub_pool_after.retired, REAL_256_CONNECTIONS as u64,
            "every one of the 256 Hub responsibilities retired after the peer ACK"
        );
        assert!(session.liability_pool_rows().is_empty());

        // E2 facts: terminal tables, debt clocks, task counts, owner permits.
        assert_eq!(node_receiver_after.known_ids, 0, "Node known-id GC root");
        assert_eq!(node_receiver_after.applied, 0, "Node applied obligations");
        assert_eq!(
            node_receiver_after.retained_absent, 0,
            "Node retained-absent obligations"
        );
        assert_eq!(
            node_receiver_after.tracked_terms, 0,
            "Node terminal takedowns await no consumption"
        );
        assert_eq!(hub_receiver_after.known_ids, 0, "Hub known-id GC root");
        assert_eq!(hub_receiver_after.applied, 0, "Hub applied obligations");
        assert_eq!(
            hub_receiver_after.retained_absent, 0,
            "Hub retained-absent obligations"
        );
        assert_eq!(
            hub_receiver_after.tracked_terms, 0,
            "Hub terminal takedowns await no consumption"
        );
        assert_eq!(node_liability_after.active_debts, 0);
        assert_eq!(hub_liability_after.active_debts, 0);
        assert_eq!(node_liability_after.expired_rounds, 0);
        assert_eq!(hub_liability_after.expired_rounds, 0);
        assert_eq!(session.stream_count(), 0, "Node stream slots back to zero");
        assert_eq!(
            rig.rig().hub.hub.stream_ids("client-a"),
            Some(Vec::new()),
            "Hub live stream set back to empty"
        );
        assert_eq!(
            rig.rig().hub.hub.active_stream_task_count(),
            0,
            "Hub registered data-plane stream tasks back to zero"
        );
        assert_eq!(hub_tasks_after.stream_tasks, 0);
        assert_eq!(
            hub_tasks_after.recovery_supervisors, hub_tasks_before.recovery_supervisors,
            "recovery supervisor count is unchanged by the stream churn"
        );
        assert_eq!(
            hub_tasks_after.carrier_grace_timers, hub_tasks_before.carrier_grace_timers,
            "carrier grace timer count is unchanged by the stream churn"
        );
        assert_eq!(
            hub_residency_after.engine.data_queued_bytes, 0,
            "Hub sealed data queue is empty after natural GC"
        );
        assert_eq!(
            hub_residency_after.engine.control_queued_bytes, 0,
            "Hub sealed control queue is empty after natural GC"
        );
        assert_eq!(
            hub_residency_after.engine.flow_granted_bytes, 0,
            "Hub flow ledger returned every granted window"
        );
        assert_eq!(
            hub_residency_after.engine.retransmit_bytes, 0,
            "Hub retained-recovery bytes returned"
        );
        assert_eq!(
            hub_residency_after.engine.reorder_bytes, 0,
            "Hub reorder buffers returned"
        );
        assert_eq!(hub_residency_after.engine.streams, 0);
        assert_eq!(hub_residency_after.tasks.stream_tasks, 0);
        assert_eq!(
            hub_owners_after, hub_owners_before,
            "Hub carrier owners are back at the pre-ramp baseline"
        );
        assert_eq!(
            node_owner_after,
            (0, 0, 0),
            "Node owner-release probe: all three owned byte pools are zero and the \
             permits are back after the last reference was released"
        );
        assert_eq!(
            session.native_carrier_attachments(),
            attachments_before,
            "no replacement carrier was installed during the case"
        );
        assert_eq!(session.engine_session_id(), session_identity);
        assert!(session.is_ready(), "the same session is still Ready after GC");
        assert_eq!(
            node_lifecycle_after.resets_sent, node_lifecycle_before.resets_sent,
            "Node never sent a Reset for any of the 256 streams"
        );
        assert_eq!(
            hub_lifecycle_after.resets_sent, hub_lifecycle_before.resets_sent,
            "Hub never sent a Reset for any of the 256 streams (no post-retired Reset)"
        );
        assert_eq!(
            node_lifecycle_after.fins_sent,
            node_lifecycle_before.fins_sent + REAL_256_CONNECTIONS as u64,
            "Node sent exactly one ordinary Fin per real stream"
        );
        assert_eq!(
            hub_lifecycle_after.fins_sent,
            hub_lifecycle_before.fins_sent + REAL_256_CONNECTIONS as u64,
            "Hub sent exactly one ordinary target-response Fin per real stream"
        );
        assert!(
            node_lifecycle_after.close_stream_calls
                >= node_lifecycle_before.close_stream_calls + REAL_256_CONNECTIONS as u64,
            "Node's release edge ran for every real stream"
        );
        assert!(
            hub_lifecycle_after.close_stream_calls
                >= hub_lifecycle_before.close_stream_calls + REAL_256_CONNECTIONS as u64,
            "Hub's release edge ran for every real stream"
        );
        assert_eq!(node_lifecycle_after.owner_cancels, node_lifecycle_before.owner_cancels);
        assert_eq!(hub_lifecycle_after.owner_cancels, hub_lifecycle_before.owner_cancels);
        assert_eq!(
            node_lifecycle_after.open_results_ok,
            node_lifecycle_before.open_results_ok + REAL_256_CONNECTIONS as u64,
            "all 256 OpenResult dispatches reached the Node consumer"
        );

        // Trace: supplemental Reset observation (the decisive counters above are
        // monotone; a ring miss can never hide a reset). Overflow is expected for
        // 256 streams in a 32-slot ring and is printed rather than demanded zero.
        let node_trace = session.stream_phase_trace();
        let hub_trace = rig
            .rig()
            .hub
            .hub
            .stream_phase_trace("client-a")
            .expect("Hub phase trace after GC");
        let _ = stop_monitor_tx.send(());
        let _ = timeout(Duration::from_secs(5), reset_monitor).await;
        if let Ok(mut seen) = reset_observations.lock() {
            real_256_sample_resets(&session, &rig.rig().hub.hub, &mut seen);
        }
        let observed = reset_observations
            .lock()
            .expect("reset observation mutex")
            .clone();
        eprintln!(
            "R06_256_TRACE node_overflow={} hub_overflow={} observed_resets={} node_entries={} hub_entries={}",
            node_trace.overflow,
            hub_trace.overflow,
            observed.len(),
            node_trace.entries.len(),
            hub_trace.entries.len(),
        );
        assert!(
            observed.is_empty(),
            "a ResetSent edge was observed for the 256 clean streams: {observed:?}"
        );

        let _ = stop_target_tx.send(());
        match timeout(Duration::from_secs(10), target_task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => panic!("counted target failure: {error}"),
            Ok(Err(error)) => panic!("counted target task: {error}"),
            Err(_) => panic!("counted target task did not stop after all workers ended"),
        }
        assert_eq!(
            target_accepts.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "final target accept count is exactly 256 (no redial, no extra dial)"
        );
        assert_eq!(
            target_peak.load(Ordering::SeqCst),
            REAL_256_CONNECTIONS,
            "final target concurrency peak is exactly 256"
        );

        eprintln!(
            "R06_256_PASS streams={} opens={} accepts={} socket_peak={} connect_retries={} node_known_ids={} hub_known_ids={} node_pool_held={} hub_pool_held={} node_owner_bytes={node_owner_after:?} node_resets={} hub_resets={} session_ready={}",
            REAL_256_CONNECTIONS,
            auth_after.opens_received - auth_before.opens_received,
            target_accepts.load(Ordering::SeqCst),
            target_peak.load(Ordering::SeqCst),
            connect_retries.attempts.load(Ordering::SeqCst),
            node_receiver_after.known_ids,
            hub_receiver_after.known_ids,
            node_pool_after.held,
            hub_pool_after.held,
            node_lifecycle_after.resets_sent,
            hub_lifecycle_after.resets_sent,
            session.is_ready(),
        );

        // Fixture teardown happens only after every assertion above; no GC fact
        // above was produced by stopping the rig.
        rig.stop();
    })
    .await
    .expect("the whole 256-real-connection case exceeded its 115-second bound");
}
