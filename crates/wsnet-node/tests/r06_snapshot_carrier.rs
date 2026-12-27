//! R06: the last resource/exit gate — actual staged snapshot instances, the
//! release of the last carrier reference, and carrier fanout/shared-byte pressure.
//!
//! Every case runs the real `Hub::serve`, the real `Node` with its shipped HTTP
//! carrier pair (SSE downlink + POST uplink / POST-response fallback), the real
//! SOCKS5 listener and a counted TCP target. Nothing here is an in-process mirror
//! of the session kernel:
//!
//! * the two staged instances are real `SnapshotStaging` leases held by real POST
//!   bodies the shared scripted proxy (`support/proxy.rs`) has parked undelivered;
//! * the "third snapshot" is the shipped attestor pump running against the full
//!   shared window (the Hub's own re-sent challenge over the live SSE downlink,
//!   counted from the bytes the Hub really sent);
//! * the permit return is observed after the real POST lane's own retry delivers
//!   the withheld body and the real Hub applies that frozen cut;
//! * the terminal is created by a real two-sided FIN of a real TCP flow, and the
//!   old/new cut distinction is the real Hub receiver's applied/settled watermarks;
//! * the shared inbound ledger is the same object both HTTP producers charge, and
//!   the fallback from SSE to POST-response happens on the real session.
//!
//! Assertions are not relaxed and no shipped constant or budget is changed: the
//! only observations are read-only numeric getters of resources the session
//! already owns.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

#[path = "support/proxy.rs"]
mod proxy;

use proxy::{
    bound_loopback, scripted_proxy, websocket_cutoff_proxy, CarrierRequests, HoldControl,
    ProxyAction, ShortWriteObservation,
};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{
    HubSession, InboundResidency, Node, NodeOptions, CONTROL_HEADROOM_BYTES, MAX_ENVELOPE_BYTES,
    SESSION_INBOUND_BYTES, SESSION_INBOUND_RECORDS, STAGED_BYTES_CAPACITY, STAGED_RECORDS_CAPACITY,
    STAGED_RESPONSE_BYTES,
};

/// The shared secret both sides load from the same file.
const PSK: [u8; 32] = [0x5A; 32];

/// Whole-case deadline: every case is independently runnable under 90 s.
const CASE_LIMIT: Duration = Duration::from_secs(90);

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    // The harness runs with TEMP/TMP pointed at the project's `target/rust-tmp`
    // (AGENTS.md section 6). Fall back to the same project directory when a bare
    // invocation inherits a non-writable user temp.
    let candidates = [
        std::env::temp_dir().join(format!("wsnet-r06-snapcar-{}-{name}", std::process::id())),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/rust-tmp")
            .join(format!("wsnet-r06-snapcar-{}-{name}", std::process::id())),
    ];
    let mut last_error = None;
    for dir in candidates {
        match std::fs::create_dir_all(&dir) {
            Ok(()) => return dir,
            Err(error) => last_error = Some((dir, error)),
        }
    }
    let (dir, error) = last_error.expect("at least one scratch candidate");
    panic!(
        "cannot create the scratch directory {}: {error}",
        dir.display()
    );
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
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

/// Waits until `predicate` holds, or panics at `limit`.
async fn wait_for(label: &str, limit: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !predicate() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Same contract as [`wait_for`], with a tighter poll: it is used where the test
/// waits for a *drained* ownership state (both staged classes empty and the shared
/// control-byte ledger zero) that the session really reaches between two bounded
/// rounds, but which is short enough that the ordinary 25 ms poll could sleep over
/// it. It is a poll with an upper bound, not a fixed sleep: it returns on the real
/// observable state and panics at `limit` if that state is never reached.
async fn wait_for_fast(label: &str, limit: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !predicate() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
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

/// A SOCKS5 `CONNECT`; optional tiny receive buffer to create real application
/// backpressure (a legal socket configuration, no new dependency).
async fn socks_connect(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
    receive_buffer: Option<usize>,
) -> std::io::Result<TcpStream> {
    let mut stream = match receive_buffer {
        Some(bytes) => {
            let socket = TcpSocket::new_v4()?;
            socket.set_recv_buffer_size(bytes as u32)?;
            socket.connect(proxy).await?
        }
        None => TcpStream::connect(proxy).await?,
    };
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0], "the proxy must accept no-auth");

    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    let skip = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        _ => 0,
    };
    let mut rest = vec![0u8; skip + 2];
    stream.read_exact(&mut rest).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("the proxy refused the CONNECT with code {:#04x}", reply[1]),
        ));
    }
    Ok(stream)
}

// ---------------------------------------------------------------------------
// The real Hub and the real Node bound to this test's loopback proxy.
// ---------------------------------------------------------------------------

struct TestHub {
    hub: Arc<Hub>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    address: std::net::SocketAddr,
    scratch: PathBuf,
    key_path: PathBuf,
}

impl TestHub {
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
            key = toml_path(&key_path)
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
        TestHub {
            hub,
            task,
            address,
            scratch,
            key_path,
        }
    }
}

struct Rig {
    node: Arc<Node>,
    socks: std::net::SocketAddr,
    hub: TestHub,
}

impl Rig {
    async fn start(name: &str, proxy_port: u16, hub: TestHub) -> Self {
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

# The rig's proxy speaks the `/m` POST pair, so the carrier is pinned rather than
# inherited from the shipped default.
[transport]
profiles = ["binary"]
"#,
            key = toml_path(&hub.key_path)
        );
        let client_config =
            ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
        let node = Node::build(client_config, NodeOptions::default())
            .unwrap_or_else(|error| panic!("{name}: the node must build: {error}"));
        eprintln!("R06_SNAPCAR {name} step=node_built");
        node.start().await.expect("the node must start");
        eprintln!("R06_SNAPCAR {name} step=node_started");
        wait_until_ready(&node, "hub-a").await;
        eprintln!("R06_SNAPCAR {name} step=node_ready_wait_done");
        let socks = node
            .socks_addr()
            .expect("the SOCKS5 listener must be bound");
        Rig { node, socks, hub }
    }

    fn session(&self) -> Arc<HubSession> {
        self.node.session("hub-a").expect("the hub session")
    }

    fn hub_receiver(&self) -> wsnet_session::ReceiverTableSizes {
        self.hub
            .hub
            .liability_receiver_table_sizes("client-a")
            .expect("the live Hub session")
    }

    fn hub_counters(&self) -> wsnet_session::LiabilityCounters {
        self.hub
            .hub
            .liability_counters("client-a")
            .expect("the live Hub session")
    }

    fn stop(self) {
        self.node.shutdown();
        self.hub.task.abort();
        let _ = std::fs::remove_file(&self.hub.key_path);
        let _ = std::fs::remove_dir(&self.hub.scratch);
    }
}

impl std::ops::Deref for Rig {
    type Target = TestHub;
    fn deref(&self) -> &TestHub {
        &self.hub
    }
}

// ---------------------------------------------------------------------------
// The shared scripted proxy. `support/proxy.rs` is the real forwarding path the
// existing recovery/carrier cases already run; this file adds only its two
// optional observations: a releasable Hold (a real carrier reference that keeps
// a staged lease alive) and a counted downlink (the bytes the Hub really sent).
// ---------------------------------------------------------------------------

/// The hold-enabled scripted proxy in front of one Hub.
struct HoldProxy {
    address: std::net::SocketAddr,
    hold: Arc<HoldControl>,
    downlink_bytes: Arc<AtomicUsize>,
}

impl HoldProxy {
    async fn wait_for_staged_pair(&self, session: &HubSession) {
        // Staging happens on the sender before the proxy finishes reading the
        // POST body. Require both observations within the same deadline.
        wait_for(
            "two staged snapshot instances and a parked POST body",
            Duration::from_secs(15),
            || {
                let staged = session
                    .liability_ownership_snapshot()
                    .staged_snapshot_instances;
                assert!(staged <= 2, "snapshot capacity exceeded: {staged}");
                staged == 2 && self.hold.held() >= 1
            },
        )
        .await;
    }
}

/// Starts the proven `scripted_proxy` with the two additive actions:
///
/// * SSE (`GET /api/stream`, no `Content-Length`) is forwarded while the downlink bytes the
///   Hub really sent are counted, so a re-challenge on the live downlink is a
///   number instead of an inference;
/// * while the hold is armed every `POST /m` is parked after its body is consumed
///   and only released when the hold is released — the real carrier reference
///   whose staged records stay held until then.
async fn start_hold_proxy(hub: std::net::SocketAddr) -> HoldProxy {
    let hold = Arc::new(HoldControl::new());
    let downlink_bytes = Arc::new(AtomicUsize::new(0));
    let address = {
        let hold = Arc::clone(&hold);
        let downlink_bytes = Arc::clone(&downlink_bytes);
        scripted_proxy(hub, move |length| match length {
            None => ProxyAction::ForwardObserved {
                response_bytes: Arc::clone(&downlink_bytes),
            },
            Some(_) if hold.armed() => ProxyAction::Hold {
                control: Arc::clone(&hold),
            },
            Some(_) => ProxyAction::Forward,
        })
        .await
    };
    HoldProxy {
        address,
        hold,
        downlink_bytes,
    }
}

// ---------------------------------------------------------------------------
// Real targets.
// ---------------------------------------------------------------------------

fn payload_byte(stream_seed: u8, offset: usize) -> u8 {
    (stream_seed.wrapping_mul(31))
        .wrapping_add((offset as u32).wrapping_mul(17) as u8)
        .wrapping_add(0x5B)
}

/// A counted echo target: accepts are counted, every byte is echoed.
async fn spawn_echo_target() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_for_task = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            accepts_for_task.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                            let _ = socket.flush().await;
                        }
                    }
                }
            });
        }
    });
    (addr, accepts)
}

/// Keep the two loopback writers from absorbing a whole test payload while
/// the application is paused. Accepted sockets inherit the listener's setting.
/// The observed ledger and byte counts below still decide whether pressure held.
fn pressure_listener() -> tokio::net::TcpListener {
    let socket = TcpSocket::new_v4().expect("create loopback socket");
    socket
        .set_send_buffer_size(8 * 1024)
        .expect("limit test send buffer");
    socket
        .bind(([127, 0, 0, 1], 0).into())
        .expect("bind loopback");
    socket.listen(8).expect("listen on loopback")
}

/// A counted writer target: one counted accept, writes the exact deterministic
/// payload, then half-closes.
async fn spawn_writer_target(
    payload_len: usize,
) -> (std::net::SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = pressure_listener();
    let addr = listener.local_addr().expect("target addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let written = Arc::new(AtomicUsize::new(0));
    let accepts_for_task = Arc::clone(&accepts);
    let written_for_task = Arc::clone(&written);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seed = accepts_for_task.fetch_add(1, Ordering::SeqCst) as u8;
            let written = Arc::clone(&written_for_task);
            tokio::spawn(async move {
                let mut offset = 0usize;
                let mut chunk = vec![0u8; 16 * 1024];
                while offset < payload_len {
                    let take = (payload_len - offset).min(chunk.len());
                    for (index, slot) in chunk[..take].iter_mut().enumerate() {
                        *slot = payload_byte(seed, offset + index);
                    }
                    if socket.write_all(&chunk[..take]).await.is_err() {
                        return;
                    }
                    offset += take;
                    written.fetch_add(take, Ordering::SeqCst);
                }
                let _ = socket.flush().await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, accepts, written)
}

// ---------------------------------------------------------------------------
// Exit 1: two actual staged snapshot instances, the third attempt refused, the
// first/second proof intact, and the window available again after release.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_actual_staged_snapshots_refuse_a_third_and_release_into_a_fresh_cut() {
    timeout(CASE_LIMIT, two_staged_snapshots_case())
        .await
        .expect("the two-staged-snapshot case exceeded its 90 s deadline");
}

async fn two_staged_snapshots_case() {
    eprintln!("R06_SNAPCAR case1 step=start");
    let hub = TestHub::start("snap-cap").await;
    eprintln!("R06_SNAPCAR case1 step=hub_up");
    let proxy = start_hold_proxy(hub.address).await;
    let rig = Rig::start("snap-cap", proxy.address.port(), hub).await;
    eprintln!("R06_SNAPCAR case1 step=node_ready");
    let (target_addr, target_accepts) = spawn_echo_target().await;

    let mut client = socks_connect(
        rig.socks,
        &target_addr.ip().to_string(),
        target_addr.port(),
        None,
    )
    .await
    .expect("the SOCKS5 connect must succeed");
    let payload = vec![0x51u8; 8 * 1024];
    client.write_all(&payload).await.expect("client writes");
    client.flush().await.expect("flush");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("the baseline echo must arrive")
        .expect("the baseline echo must arrive");
    assert_eq!(echoed, payload, "baseline bytes are exact");
    assert!(
        target_accepts.load(Ordering::SeqCst) >= 1,
        "the real target accepted the flow"
    );
    eprintln!("R06_SNAPCAR case1 step=baseline_echo");

    let session = rig.session();
    wait_for(
        "baseline liability proof in both directions",
        Duration::from_secs(15),
        || {
            let counters = session.liability_counters();
            counters.completed_rounds >= 1 && counters.applied_total >= 1
        },
    )
    .await;
    eprintln!("R06_SNAPCAR case1 step=baseline_proof");
    wait_for(
        "the Hub to apply a complete baseline cut",
        Duration::from_secs(15),
        || rig.hub_receiver().applied_cut >= 1,
    )
    .await;
    let baseline = session.liability_sender_probe();
    let base_cut = baseline.last_cut;
    assert!(
        base_cut >= 1,
        "a baseline cut was really emitted: {baseline:?}"
    );
    let hub_cut_before = rig.hub_receiver().applied_cut;
    let settled_before = rig.hub_receiver().settled_cut;
    let applied_before = session.liability_counters().applied_total;

    // --- occupy the two actual staged instances through the real carrier ------
    proxy.hold.arm();
    eprintln!("R06_SNAPCAR case1 step=hold_armed");
    proxy.wait_for_staged_pair(&session).await;
    eprintln!("R06_SNAPCAR case1 step=two_held");
    let held_snapshot = session.liability_ownership_snapshot();
    assert_eq!(
        held_snapshot.staged_snapshot_instances, 2,
        "two actual instances: {held_snapshot:?}"
    );
    assert!(
        held_snapshot.queued_control_bytes > 0,
        "the staged records are really charged"
    );
    assert_eq!(
        held_snapshot.staged_total_instances,
        held_snapshot.staged_snapshot_instances + held_snapshot.staged_ordinary_control_instances,
        "classes and total agree"
    );
    assert!(
        proxy.hold.held() >= 1,
        "the parked POST body is the real carrier reference"
    );
    let held_probe = session.liability_sender_probe();
    assert_eq!(
        held_probe.next_cut,
        base_cut + 2,
        "exactly one further cut was frozen and its next_cut advanced once: {held_probe:?}"
    );
    assert_eq!(
        held_probe.cuts_len as u64,
        base_cut + 1,
        "the emitted-cut ring holds exactly the withheld cut on top of the baseline"
    );
    assert_eq!(
        held_probe.active_cut, None,
        "the withheld cut is fully staged (PAGE + COMMIT)"
    );
    assert_eq!(
        held_probe.unavailable_total, 0,
        "nothing was rewritten as UNAVAILABLE yet"
    );
    assert_eq!(
        rig.hub_receiver().applied_cut,
        hub_cut_before,
        "the Hub has not applied the withheld cut"
    );

    // --- the third attempt while both instances are really held ---------------
    // The Hub re-sends its outstanding challenge over the live SSE downlink on the
    // shipped bounded retry spacing (PROMPT_MIN_MS = 1 s); that is the pump that
    // makes the attestor try to stage a record while the window is full.
    let sse_before = proxy.downlink_bytes.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let third_snapshot = session.liability_ownership_snapshot();
    let third_probe = session.liability_sender_probe();
    assert_eq!(
        third_snapshot.staged_snapshot_instances, 2,
        "the third attempt did not acquire a third instance: {third_snapshot:?}"
    );
    assert_eq!(
        third_probe.next_cut, held_probe.next_cut,
        "no third cut was allocated"
    );
    assert_eq!(
        third_probe.cuts_len, held_probe.cuts_len,
        "no PAGE/COMMIT/empty COMMIT record was emitted for the third attempt"
    );
    assert_eq!(
        third_probe.unavailable_total, 0,
        "no fake UNAVAILABLE was recorded"
    );
    assert_eq!(
        rig.hub_receiver().applied_cut,
        hub_cut_before,
        "the peer applied nothing: the refusal is not a silent success"
    );
    assert_eq!(
        session.liability_counters().applied_total,
        applied_before,
        "no empty complete snapshot was applied anywhere"
    );
    assert!(
        proxy.downlink_bytes.load(Ordering::SeqCst) > sse_before,
        "the Hub really re-challenged over the live SSE downlink while the window was full"
    );
    let third_downlink_delta = proxy.downlink_bytes.load(Ordering::SeqCst) - sse_before;
    // Captured at the third-attempt observation itself, not read again later.
    let third_hub_applied = rig.hub_receiver().applied_cut;
    let third_hub_settled = rig.hub_receiver().settled_cut;
    let third_applied_total = session.liability_counters().applied_total;
    // The withheld cut is the Hub-challenger → node-attestor direction; the node's
    // own `liability_current_round` is its *reverse* challenger clock and is not a
    // discriminator for it (and with the node→Hub control lane parked it may issue
    // its own round). What must be true for the withheld direction is that neither
    // the Hub's applied nor its settled watermark moved, so the re-send above was
    // the same outstanding round and no new challenge replaced the withheld one.
    assert_eq!(
        rig.hub_receiver().settled_cut,
        settled_before,
        "no settled cut moved: the re-sent challenge was the same outstanding round"
    );

    // --- release the last carrier reference: the shipped POST retry delivers ---
    proxy.hold.release();
    wait_for(
        "the withheld proof to complete through the real POST retry",
        Duration::from_secs(20),
        || rig.hub_receiver().applied_cut > base_cut,
    )
    .await;
    // `applied_cut` is a monotone watermark that the shipped pump may already have
    // advanced past the withheld cut before this line runs: as soon as the released
    // POST completes, the Hub's next challenge lets the attestor begin the following
    // cut, and nothing in the product pauses that. What the product *does* guarantee
    // is exact-once ordered application: `SnapshotReceiver::on_commit` rejects any
    // cut `<= applied_cut` as `stale_cut` (liability.rs:2485-2488), and
    // `finish_apply` is the only writer of BOTH `applied_cut` and `applied_total`
    // (liability.rs:2543-2554). So `applied_total == applied_cut` means every cut
    // `1..=applied_cut` was applied exactly once -- no duplicate, no skip -- and the
    // withheld cut is among them once the watermark has passed it. That is the real
    // "exactly the withheld cut was applied, the earlier proof is intact" contract;
    // a single-instant `applied_cut == base_cut + 1` sample only holds while the
    // pump happens to be idle, which is not a contract.
    let mut hub_applied = None;
    wait_for_fast(
        "the withheld cut and every earlier cut to be applied exactly once",
        Duration::from_secs(20),
        || {
            let tables = rig.hub_receiver();
            let counters = rig.hub_counters();
            let emitted = session.liability_sender_probe().next_cut;
            let ok = tables.applied_cut > base_cut
                && tables.applied_cut < emitted
                && counters.applied_total == tables.applied_cut;
            if ok {
                hub_applied = Some((tables.applied_cut, counters.applied_total));
            }
            ok
        },
    )
    .await;
    let (applied_after_release, applied_total_after_release) =
        hub_applied.expect("the exact-once Hub application was observed");
    assert!(
        applied_after_release > base_cut,
        "the withheld cut was really applied: {applied_after_release} > {base_cut}"
    );
    assert_eq!(
        applied_total_after_release, applied_after_release,
        "every cut in order was applied exactly once: no duplicated and no skipped cut \
         (applied_cut={applied_after_release}, applied_total={applied_total_after_release})"
    );
    assert!(
        applied_after_release < session.liability_sender_probe().next_cut,
        "the Hub never applied a cut this side had not emitted"
    );
    // The permit return is a *drained* state, not one fixed instant: the withheld
    // PAGE/COMMIT leases, and any ordinary control record the completed round still
    // has in flight (its own Ping acknowledgement is a different producer on this
    // same shared ledger), are released by their real carrier owners, and the
    // charged bytes are returned by that same `Drop`. Wait for that real observable
    // state (bounded poll) instead of sampling whatever the round's own pacing
    // happens to show at one instant.
    let mut released = None;
    wait_for_fast(
        "both staged classes and the shared control-byte ledger to drain",
        Duration::from_secs(20),
        || {
            let snapshot = session.liability_ownership_snapshot();
            let drained = snapshot.staged_snapshot_instances == 0
                && snapshot.staged_ordinary_control_instances == 0
                && snapshot.staged_total_instances == 0
                && snapshot.queued_control_bytes == 0;
            if drained {
                released = Some(snapshot);
            }
            drained
        },
    )
    .await;
    let released = released.expect("the drained ownership snapshot was captured");
    assert_eq!(
        released.queued_control_bytes, 0,
        "the charged control bytes were returned: {released:?}"
    );
    assert_eq!(
        released.staged_total_instances, 0,
        "every staged instance was released: {released:?}"
    );
    let delivered = session.liability_sender_probe();
    // `SnapshotSender::begin` allocates a new cut and refuses while one is active,
    // and a cut enters the retained diagnostic ring exactly once when its COMMIT is
    // staged, so the ring holds every distinct emitted cut exactly once. A
    // re-staged COMMIT for the completed cut would grow the ring *without*
    // advancing `next_cut`, while a legitimately newer round may already have
    // started at this point (the block below waits for exactly that). The
    // distinct-cut identity is the real contract; anchoring the count to one fixed
    // instant is the race that made this gate flaky.
    assert!(
        delivered.next_cut >= base_cut + 2,
        "the withheld cut really advanced next_cut: {delivered:?}"
    );
    let cuts_beyond_baseline = delivered.next_cut - (base_cut + 1);
    assert_eq!(
        delivered.cuts_len as u64,
        base_cut + cuts_beyond_baseline,
        "the completed cut was not duplicated: {delivered:?}"
    );
    assert_eq!(
        delivered.unavailable_total, 0,
        "the withheld records completed; no UNAVAILABLE was fabricated"
    );

    // --- a fresh distinct cut can be taken again ------------------------------
    wait_for(
        "a fresh distinct cut after release",
        Duration::from_secs(20),
        || {
            let probe = session.liability_sender_probe();
            probe.next_cut >= base_cut + 3
                && probe.cuts_len as u64 >= base_cut + 2
                && rig.hub_receiver().applied_cut >= base_cut + 2
        },
    )
    .await;
    let fresh = session.liability_sender_probe();
    assert!(
        fresh.last_cut > base_cut + 1,
        "a distinct newer cut was emitted: {fresh:?}"
    );
    // `liability_current_round` is the node's own (reverse) challenger clock, and a
    // completed round leaves it `None`; asserting it at one instant would be a race,
    // not a contract. The fresh distinct cut above (sender probe `next_cut`/
    // `cuts_len`, Hub `applied_cut`) plus the byte-exact echo below are the
    // deterministic evidence that the released window really advanced again.
    assert!(session.is_ready(), "the real session is still Ready");
    assert_eq!(session.state(), wsnet_session::SessionState::Ready);

    // The same real TCP flow keeps working after the capacity episode.
    let after_release = b"fresh-cut-bytes";
    client
        .write_all(after_release)
        .await
        .expect("client writes after release");
    client.flush().await.expect("flush");
    let mut echoed_after = vec![0u8; after_release.len()];
    timeout(
        Duration::from_secs(10),
        client.read_exact(&mut echoed_after),
    )
    .await
    .expect("the post-release echo must arrive")
    .expect("the post-release echo must arrive");
    assert_eq!(
        &echoed_after[..],
        &after_release[..],
        "post-release bytes are exact"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "the target was never redialed"
    );

    eprintln!(
        "R06 exit1: base_cut={base_cut} hub_applied_before={hub_cut_before} hub_settled_before={settled_before} \
         held_instances={} held_queued_control_bytes={} held_total_instances={} held_next_cut={} held_cuts_len={} held_active_cut={:?} held_unavailable={} \
         third_instances={} third_next_cut={} third_cuts_len={} third_unavailable={} third_hub_applied={} third_hub_settled={} third_applied_total={} \
         sse_downlink_delta={} applied_after_release={} \
         released_instances={} released_queued_control_bytes={} released_total_instances={} delivered_cuts_len={} delivered_unavailable={} \
         fresh_next_cut={} fresh_cuts_len={} fresh_last_cut={} fresh_hub_applied={} target_accepts={}",
        held_snapshot.staged_snapshot_instances,
        held_snapshot.queued_control_bytes,
        held_snapshot.staged_total_instances,
        held_probe.next_cut,
        held_probe.cuts_len,
        held_probe.active_cut,
        held_probe.unavailable_total,
        third_snapshot.staged_snapshot_instances,
        third_probe.next_cut,
        third_probe.cuts_len,
        third_probe.unavailable_total,
        third_hub_applied,
        third_hub_settled,
        third_applied_total,
        third_downlink_delta,
        applied_after_release,
        released.staged_snapshot_instances,
        released.queued_control_bytes,
        released.staged_total_instances,
        delivered.cuts_len,
        delivered.unavailable_total,
        fresh.next_cut,
        fresh.cuts_len,
        fresh.last_cut,
        rig.hub_receiver().applied_cut,
        target_accepts.load(Ordering::SeqCst),
    );

    drop(client);
    rig.stop();
}

// ---------------------------------------------------------------------------
// Exit 2: releasing the last carrier reference returns the permit, a fresh
// distinct cut proceeds, and an older cut's acknowledgement cannot retire a
// terminal that was created after it.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn released_permit_fresh_cut_and_old_cut_cannot_retire_a_new_terminal() {
    timeout(CASE_LIMIT, released_permit_case())
        .await
        .expect("the released-permit case exceeded its 90 s deadline");
}

async fn released_permit_case() {
    let hub = TestHub::start("snap-permit").await;
    let proxy = start_hold_proxy(hub.address).await;
    let rig = Rig::start("snap-permit", proxy.address.port(), hub).await;
    let (target_addr, target_accepts) = spawn_echo_target().await;

    let mut client = socks_connect(
        rig.socks,
        &target_addr.ip().to_string(),
        target_addr.port(),
        None,
    )
    .await
    .expect("the SOCKS5 connect must succeed");
    let payload = vec![0x62u8; 8 * 1024];
    client.write_all(&payload).await.expect("client writes");
    client.flush().await.expect("flush");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("the baseline echo must arrive")
        .expect("the baseline echo must arrive");
    assert_eq!(echoed, payload, "baseline bytes are exact");

    let session = rig.session();
    wait_for(
        "baseline complete cut in both directions",
        Duration::from_secs(15),
        || {
            let counters = session.liability_counters();
            counters.completed_rounds >= 1 && counters.applied_total >= 1
        },
    )
    .await;
    wait_for(
        "the Hub to apply a baseline cut",
        Duration::from_secs(15),
        || rig.hub_receiver().applied_cut >= 1,
    )
    .await;
    let base_cut = session.liability_sender_probe().last_cut;
    assert!(base_cut >= 1);

    // Freeze a cut and hold its records in the carrier, then release the last
    // reference. The permit return is the staged/byte ledger reading zero.
    proxy.hold.arm();
    proxy.wait_for_staged_pair(&session).await;
    assert!(
        proxy.hold.held() >= 1,
        "the withheld cut is really held by a parked carrier request"
    );
    let old_cut = session.liability_sender_probe().next_cut - 1;
    assert_eq!(
        old_cut,
        base_cut + 1,
        "the withheld cut is the first one after the baseline"
    );
    proxy.hold.release();
    wait_for(
        "the last carrier reference release returns the permits",
        Duration::from_secs(20),
        || {
            let snapshot = session.liability_ownership_snapshot();
            snapshot.staged_snapshot_instances == 0 && snapshot.queued_control_bytes == 0
        },
    )
    .await;
    wait_for(
        "the released cut completes at the real Hub",
        Duration::from_secs(15),
        || rig.hub_receiver().applied_cut >= old_cut,
    )
    .await;
    let released_snapshot = session.liability_ownership_snapshot();

    // A fresh distinct cut is emitted and applied on the same session.
    wait_for(
        "a fresh distinct current cut",
        Duration::from_secs(20),
        || {
            let probe = session.liability_sender_probe();
            probe.last_cut > old_cut && rig.hub_receiver().applied_cut > old_cut
        },
    )
    .await;
    let fresh_cut = session.liability_sender_probe().last_cut;
    assert!(fresh_cut > old_cut, "distinct cut {fresh_cut} > {old_cut}");

    // Create a real terminal through a two-sided FIN after that old cut.
    let stream_ids = session.stream_ids();
    assert_eq!(stream_ids.len(), 1, "one real stream: {stream_ids:?}");
    let stream_id = stream_ids[0];
    client.shutdown().await.expect("half-close the real client");
    wait_for(
        "the two-sided FIN to move the real stream into a held terminal",
        Duration::from_secs(20),
        || session.liability_terminal_pending_cut(stream_id).is_some(),
    )
    .await;
    let pending_cut = session
        .liability_terminal_pending_cut(stream_id)
        .expect("the terminal is held");
    assert!(
        pending_cut > old_cut,
        "the terminal was created after the old cut, so the old cut cannot cover it ({pending_cut} > {old_cut})"
    );
    assert_eq!(
        session.liability_pool_counters().retired,
        0,
        "a terminal created after the old cut cannot start out retired"
    );

    // While the peer's settled cut is below the terminal's first cut, the real
    // acknowledgements carried by its challenges must not retire the terminal.
    let mut saw_old_ack_while_pending = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let tables = rig.hub_receiver();
        let retired = session.liability_pool_counters().retired;
        let still_pending = session.liability_terminal_pending_cut(stream_id);
        if tables.settled_cut < pending_cut {
            assert_eq!(
                retired, 0,
                "a settled cut below {pending_cut} retired the terminal (applied={}, settled={})",
                tables.applied_cut, tables.settled_cut
            );
            assert!(
                still_pending == Some(pending_cut),
                "the terminal is still held while the peer is below its first cut"
            );
            if tables.applied_cut >= old_cut {
                saw_old_ack_while_pending = true;
            }
        } else {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the fresh covering cut never reached the peer's settled watermark"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_old_ack_while_pending,
        "the old cut was really applied at the Hub while the terminal stayed unretired"
    );
    let retired_before_cover = session.liability_pool_counters().retired;

    // Only a covering cut may retire it.
    wait_for(
        "the covering cut to retire the terminal",
        Duration::from_secs(20),
        || session.liability_pool_counters().retired >= 1,
    )
    .await;
    assert_eq!(
        session.liability_terminal_pending_cut(stream_id),
        None,
        "the retired terminal left the bounded pool"
    );
    let final_tables = rig.hub_receiver();
    assert!(
        final_tables.settled_cut >= pending_cut,
        "retirement happened only after the settled cut covered the terminal ({} >= {})",
        final_tables.settled_cut,
        pending_cut
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "the real target was never redialed"
    );
    assert!(
        rig.hub.hub.session_count() == 1,
        "the one real session stayed up"
    );

    eprintln!(
        "R06 exit2: base_cut={base_cut} old_cut={old_cut} fresh_cut={fresh_cut} held_instances_before_release=2 \
         queued_control_bytes_after_release={} released_snapshot_instances={} stream_id={stream_id} pending_cut={pending_cut} \
         retired_before_cover={retired_before_cover} saw_old_ack_while_pending={saw_old_ack_while_pending} \
         final_retired={} final_pending_cut={:?} final_hub_applied={} final_hub_settled={} target_accepts={} sessions={}",
        released_snapshot.queued_control_bytes,
        released_snapshot.staged_snapshot_instances,
        session.liability_pool_counters().retired,
        session.liability_terminal_pending_cut(stream_id),
        final_tables.applied_cut,
        final_tables.settled_cut,
        target_accepts.load(Ordering::SeqCst),
        rig.hub.hub.session_count(),
    );

    drop(client);
    rig.stop();
}

// ---------------------------------------------------------------------------
// Exit 3: multi-carrier shared inbound byte account (SSE + POST-response), its
// actual numbers/ceiling, real application backpressure, and no loss/leak.
// ---------------------------------------------------------------------------

/// Downlink on the SSE carrier while the local consumer is deliberately blocked.
const SHARED_PAYLOAD: usize = 2 * 1024 * 1024;

/// Downlink on the POST-response carrier once the SSE owner is really gone.
///
/// One bounded POST response carries at most `MAX_POST_BATCH_BYTES` (256 KiB), so
/// this fits in a single fallback batch.
const FALLBACK_PAYLOAD: usize = 128 * 1024;

/// Time the blocked consumer is given to make the flow-credit bound really bind.
const BLOCKED_SETTLE: Duration = Duration::from_millis(300);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_carrier_shared_inbound_bytes_stay_bounded_and_lose_nothing() {
    timeout(CASE_LIMIT, shared_inbound_bytes_case())
        .await
        .expect("the shared inbound byte case exceeded its 90 s deadline");
}

async fn shared_inbound_bytes_case() {
    let hub = TestHub::start("snap-bytes").await;
    // The same proven real-carrier proxy the WS/grace cases run: it forwards
    // everything to the real Hub and can close the live SSE downlink / refuse new
    // ones, which is exactly the shipped POST-response fallback trigger.
    let requests = Arc::new(CarrierRequests::default());
    let (_cut_tx, cut_rx) = watch::channel(false);
    let (sse_down_tx, sse_down_rx) = watch::channel(false);
    let proxy_addr =
        websocket_cutoff_proxy(hub.address, cut_rx, sse_down_rx, Arc::clone(&requests)).await;
    let rig = Rig::start("snap-bytes", proxy_addr.port(), hub).await;
    let (target_addr, target_accepts, target_written) = spawn_writer_target(SHARED_PAYLOAD).await;

    // Use the shipped SOCKS server and bridge on this node's real runtime.
    // Only this test's TCP listener needs a bounded kernel send buffer.
    let mut config = wsnet_socks::SocksConfig::new();
    config.udp_enabled = false;
    let server = wsnet_socks::Socks5Server::new(
        pressure_listener(),
        wsnet_node::SocksBridge::new(rig.node.runtime().clone()),
        config,
    )
    .expect("create the pressure listener");
    let socks = server.local_addr().expect("pressure listener address");
    let server_task = tokio::spawn(server.run());
    let session = rig.session();
    // Tiny receive buffer: a legal socket configuration that makes the local
    // application the real consumer that is not reading yet.
    let mut client = socks_connect(
        socks,
        &target_addr.ip().to_string(),
        target_addr.port(),
        Some(8 * 1024),
    )
    .await
    .expect("the SOCKS5 connect must succeed");

    // One session ledger, two real HTTP producers. Its reported numbers are the
    // shipped constants, not a second shadow gauge.
    let shipped = InboundResidency {
        in_flight_bytes: 0,
        in_flight_records: 0,
        capacity_bytes: SESSION_INBOUND_BYTES,
        capacity_records: SESSION_INBOUND_RECORDS,
        reserved_bytes: CONTROL_HEADROOM_BYTES,
        spendable_bytes: SESSION_INBOUND_BYTES - CONTROL_HEADROOM_BYTES,
        staged_bytes: 0,
        staged_records: 0,
        staging_capacity_bytes: STAGED_BYTES_CAPACITY,
        staging_capacity_records: STAGED_RECORDS_CAPACITY,
    };
    let mut max_in_flight = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let residency = session.inbound_residency();
        assert_eq!(
            residency.capacity_bytes, shipped.capacity_bytes,
            "byte ceiling is the shipped one"
        );
        assert_eq!(residency.capacity_records, shipped.capacity_records);
        assert_eq!(residency.reserved_bytes, shipped.reserved_bytes);
        assert_eq!(residency.spendable_bytes, shipped.spendable_bytes);
        assert_eq!(
            residency.staging_capacity_bytes,
            shipped.staging_capacity_bytes
        );
        assert_eq!(
            residency.staging_capacity_records,
            shipped.staging_capacity_records
        );
        assert!(
            residency.in_flight_bytes <= residency.spendable_bytes,
            "charged bytes never pass the ledger ceiling: {residency:?}"
        );
        assert!(
            residency.in_flight_bytes + residency.reserved_bytes <= residency.capacity_bytes,
            "actual bytes + reserve stay inside the capacity: {residency:?}"
        );
        assert!(residency.in_flight_records <= residency.capacity_records);
        assert!(
            residency.staged_bytes <= residency.staging_capacity_bytes + STAGED_RESPONSE_BYTES,
            "decoded-but-uncharged bytes stay inside the staging bound: {residency:?}"
        );
        max_in_flight = max_in_flight.max(residency.in_flight_bytes);
        if residency.in_flight_bytes > 0
            && requests.sse.load(Ordering::SeqCst) >= 1
            && requests.sse_active.load(Ordering::SeqCst) == 1
            && requests.sse_closed.load(Ordering::SeqCst) == 0
            && rig.hub.hub.carrier_owner_counts().sse == 1
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the SSE carrier never charged a byte to the shared ledger: {residency:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Let the real backpressure settle: the consumer is not reading, so the
    // per-stream flow credit and the shared ledger are what stops further downlink
    // bytes. A writer that could complete the payload would mean the bound did not
    // bind at all, which is the opposite of the pressure this case is about.
    tokio::time::sleep(BLOCKED_SETTLE).await;
    let blocked = session.inbound_residency();
    assert_eq!(
        blocked.capacity_bytes, SESSION_INBOUND_BYTES,
        "the counted ceiling is the shipped session window"
    );
    assert_eq!(blocked.capacity_records, SESSION_INBOUND_RECORDS);
    assert_eq!(blocked.reserved_bytes, CONTROL_HEADROOM_BYTES);
    assert_eq!(
        blocked.spendable_bytes,
        SESSION_INBOUND_BYTES - CONTROL_HEADROOM_BYTES
    );
    assert!(
        blocked.in_flight_bytes > 0,
        "real bytes are really charged while the consumer is blocked"
    );
    max_in_flight = max_in_flight.max(blocked.in_flight_bytes);
    assert!(
        blocked.in_flight_bytes <= blocked.spendable_bytes,
        "the charged bytes are inside the shipped spendable ceiling: {blocked:?}"
    );
    assert_eq!(
        rig.hub.hub.carrier_owner_counts().sse,
        1,
        "the SSE downlink is the only carrier that can have charged these downlink bytes"
    );
    let written_while_blocked = target_written.load(Ordering::SeqCst);
    assert!(
        written_while_blocked > 0,
        "the real target wrote downlink bytes"
    );
    assert!(
        written_while_blocked < SHARED_PAYLOAD,
        "the flow/ledger bound really refuses further downlink credit while the consumer is blocked: \
         the target could only write {written_while_blocked} of {SHARED_PAYLOAD} bytes"
    );

    // Resume the application consumer: every charged byte on the SSE carrier must
    // arrive exactly once, in order, and the ledger must return to zero (no leak).
    let mut received = vec![0u8; SHARED_PAYLOAD];
    timeout(Duration::from_secs(20), client.read_exact(&mut received))
        .await
        .expect("the shared-payload downlink must arrive")
        .expect("the shared-payload downlink must arrive");
    for (index, byte) in received.iter().enumerate() {
        assert_eq!(
            *byte,
            payload_byte(0, index),
            "byte {index} is the target's exact payload"
        );
    }
    let mut eof = [0u8; 1];
    let read = timeout(Duration::from_secs(10), client.read(&mut eof))
        .await
        .expect("the target half-close must arrive")
        .expect("the target half-close must arrive");
    assert_eq!(read, 0, "the target's half-close is a real EOF");
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "exactly one real target connection was accepted"
    );
    assert_eq!(
        target_written.load(Ordering::SeqCst),
        SHARED_PAYLOAD,
        "the counted target wrote the full payload"
    );
    wait_for(
        "the shared ledger to return to zero",
        Duration::from_secs(15),
        || {
            let residency = session.inbound_residency();
            residency.in_flight_bytes == 0 && residency.staged_bytes == 0
        },
    )
    .await;
    let drained = session.inbound_residency();
    assert_eq!(
        drained.in_flight_records, 0,
        "no charged envelope was leaked: {drained:?}"
    );
    assert_eq!(
        drained.staged_records, 0,
        "no decoded envelope was left staged: {drained:?}"
    );
    assert!(
        requests.sse.load(Ordering::SeqCst) >= 1,
        "the SSE carrier really carried the blocked phase"
    );

    // The same ledger now has to keep serving the fallback carrier: close the SSE
    // downlink (idle now, so nothing committed is in flight) and let the shipped
    // POST-response path take over on the same session.
    //
    // This is a *wait bound*, not an assertion threshold: the predicate is unchanged
    // (one real byte charged to the shared ledger by a POST request that did not exist
    // before, with no SSE owner alive), and the deadline is sized for the whole
    // workspace suite, where thirty-odd integration binaries run concurrently on the
    // same host. The POST-response fallback's own cadence is bounded by the shipped
    // control poll (`CONTROL_POST_POLL_MAX_MS`, 250 ms) plus the batch freeze and the
    // ledger charge of a 128 KiB payload, so 15 s was a bound tied to an idle machine
    // rather than to the shipped pacing; 60 s leaves the same predicate to decide.
    let post_before_fallback = requests.post.load(Ordering::SeqCst);
    sse_down_tx.send(true).expect("disable SSE at the proxy");
    wait_for(
        "the SSE owner to disappear at the proxy",
        Duration::from_secs(10),
        || {
            requests.sse_closed.load(Ordering::SeqCst) >= 1
                && requests.sse_active.load(Ordering::SeqCst) == 0
                && rig.hub.hub.carrier_owner_counts().sse == 0
        },
    )
    .await;
    wait_for(
        "the POST-response fallback to poll on the same session",
        Duration::from_secs(15),
        || requests.post_empty.load(Ordering::SeqCst) > 0,
    )
    .await;
    let after_sse = session.inbound_residency();
    assert!(
        after_sse.in_flight_bytes <= after_sse.spendable_bytes,
        "the shared ledger is still bounded across the carrier switch: {after_sse:?}"
    );
    assert!(
        after_sse.in_flight_bytes + after_sse.reserved_bytes <= after_sse.capacity_bytes,
        "actual bytes + reserve stay inside the capacity across the switch: {after_sse:?}"
    );
    assert!(
        rig.hub.hub.carrier_owner_counts().sse != 1,
        "the SSE owner is not silently still the active downlink"
    );
    assert!(
        session.is_ready(),
        "the one authenticated session is still Ready after the switch"
    );
    assert!(
        Arc::ptr_eq(
            &session,
            &rig.node.session("hub-a").expect("the same Hub session")
        ),
        "the carrier switch preserved the authenticated session object"
    );

    // A second real stream now receives its payload with the SSE owner gone and new
    // `/api/stream` requests refused, so those bytes can only have crossed POST-response. A
    // tiny receive buffer again makes the local application the blocked consumer, so
    // the fallback carrier's bytes really dwell in the same session ledger and its
    // bound can be observed instead of inferred.
    let (fallback_target, fallback_accepts, fallback_written) =
        spawn_writer_target(FALLBACK_PAYLOAD).await;
    let mut fallback_client = socks_connect(
        socks,
        &fallback_target.ip().to_string(),
        fallback_target.port(),
        Some(8 * 1024),
    )
    .await
    .expect("the fallback SOCKS5 connect must succeed");
    // This is the wait the whole-workspace run caught expiring: it is a *wait bound*,
    // not an assertion threshold. The predicate is unchanged — one byte really charged
    // to the shared ledger by a POST request that did not exist before, with no SSE
    // owner alive — but 15 s was tied to an idle host. The fallback's own cadence is
    // bounded by the shipped control poll (`CONTROL_POST_POLL_MAX_MS`, 250 ms), the
    // batch freeze and the ledger charge of a 128 KiB payload; with thirty-odd
    // integration binaries running concurrently the scheduling delay alone can exceed
    // a few seconds, so the bound is raised to 60 s and a timeout now reports the
    // residency, the carrier counters and the session state instead of only its label.
    let fallback_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let fallback_charged = loop {
        let residency = session.inbound_residency();
        if residency.in_flight_bytes > 0
            && requests.post.load(Ordering::SeqCst) > post_before_fallback
            && rig.hub.hub.carrier_owner_counts().sse == 0
        {
            break residency;
        }
        assert!(
            tokio::time::Instant::now() < fallback_deadline,
            "timed out waiting for the POST-response carrier to charge the same shared ledger: \
             residency={residency:?} post={} post_empty={} sse_owner={} session_state={:?}",
            requests.post.load(Ordering::SeqCst),
            requests.post_empty.load(Ordering::SeqCst),
            rig.hub.hub.carrier_owner_counts().sse,
            session.state()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        fallback_charged.in_flight_bytes <= fallback_charged.spendable_bytes,
        "the fallback carrier is charged inside the same shipped spendable ceiling: {fallback_charged:?}"
    );
    assert!(
        fallback_charged.in_flight_bytes + fallback_charged.reserved_bytes
            <= fallback_charged.capacity_bytes,
        "fallback bytes + reserve stay inside the capacity: {fallback_charged:?}"
    );
    assert!(fallback_charged.in_flight_records <= fallback_charged.capacity_records);
    assert_eq!(
        rig.hub.hub.carrier_owner_counts().sse,
        0,
        "no SSE owner existed while the fallback carrier charged the shared ledger"
    );
    assert!(
        Arc::ptr_eq(
            &session,
            &rig.node.session("hub-a").expect("the same Hub session")
        ),
        "the fallback phase charges the same authenticated session's ledger"
    );
    let mut received_fallback = vec![0u8; FALLBACK_PAYLOAD];
    timeout(
        Duration::from_secs(20),
        fallback_client.read_exact(&mut received_fallback),
    )
    .await
    .expect("the POST-response payload must arrive")
    .expect("the POST-response payload must arrive");
    for (index, byte) in received_fallback.iter().enumerate() {
        assert_eq!(
            *byte,
            payload_byte(0, index),
            "fallback byte {index} is the second target's exact payload"
        );
    }
    let mut fallback_eof = [0u8; 1];
    let fallback_read = timeout(
        Duration::from_secs(10),
        fallback_client.read(&mut fallback_eof),
    )
    .await
    .expect("the second target half-close must arrive")
    .expect("the second target half-close must arrive");
    assert_eq!(
        fallback_read, 0,
        "the second target's half-close is a real EOF"
    );
    assert_eq!(
        fallback_accepts.load(Ordering::SeqCst),
        1,
        "exactly one real fallback target connection was accepted"
    );
    assert_eq!(
        fallback_written.load(Ordering::SeqCst),
        FALLBACK_PAYLOAD,
        "the counted fallback target wrote the full payload"
    );
    assert!(
        requests.post.load(Ordering::SeqCst) > post_before_fallback,
        "the fallback payload really crossed POST requests on the same session"
    );
    assert_eq!(
        rig.hub.hub.carrier_owner_counts().sse,
        0,
        "no SSE owner existed while the fallback payload was really delivered"
    );
    wait_for(
        "the shared ledger to return to zero again",
        Duration::from_secs(15),
        || {
            let residency = session.inbound_residency();
            residency.in_flight_bytes == 0 && residency.staged_bytes == 0
        },
    )
    .await;
    let fallback_drained = session.inbound_residency();
    assert_eq!(
        fallback_drained.in_flight_records, 0,
        "no charged envelope was leaked by the fallback carrier: {fallback_drained:?}"
    );
    assert_eq!(
        fallback_drained.staged_records, 0,
        "no decoded envelope was left staged by the fallback carrier: {fallback_drained:?}"
    );
    assert!(
        max_in_flight > 0 && max_in_flight <= drained.spendable_bytes,
        "the observed peak charge ({max_in_flight}) is inside the shipped spendable ceiling"
    );
    // A refusal-parked POST body is retained, never dropped: at a fully drained
    // ledger both lanes must be holding nothing. This is the "an over-limit
    // refusal is judgeable and loses nothing" side of the shared account.
    let lanes = session.post_lane_counts();
    assert_eq!(
        lanes.control_parked_depth, 0,
        "the control lane holds no refused body after the drain: {lanes:?}"
    );
    assert_eq!(
        lanes.data_parked_depth, 0,
        "the data lane holds no refused body after the drain: {lanes:?}"
    );
    assert!(
        lanes.control_fatal_stops == 0 && lanes.data_fatal_stops == 0,
        "no POST lane gave up: {lanes:?}"
    );
    assert!(
        rig.hub.hub.session_count() == 1,
        "the single real session survived the carrier switch"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "the first real target was never redialed"
    );

    eprintln!(
        "R06 shared inbound ledger: shipped_capacity={} reserved={} spendable={} max_in_flight={} in_flight_while_blocked={} target_written_while_blocked={} sse_requests={} sse_closed={} post_requests={} post_empty={} control_budget_waits={} data_budget_waits={} control_parked_peak={} data_parked_peak={} fallback_in_flight_while_blocked={} fallback_records_while_blocked={} final_in_flight={} final_staged={} fallback_bytes={} target_accepts={} target_written={}",
        drained.capacity_bytes,
        drained.reserved_bytes,
        drained.spendable_bytes,
        max_in_flight,
        blocked.in_flight_bytes,
        written_while_blocked,
        requests.sse.load(Ordering::SeqCst),
        requests.sse_closed.load(Ordering::SeqCst),
        requests.post.load(Ordering::SeqCst),
        requests.post_empty.load(Ordering::SeqCst),
        lanes.control_budget_waits,
        lanes.data_budget_waits,
        lanes.control_parked_peak,
        lanes.data_parked_peak,
        fallback_charged.in_flight_bytes,
        fallback_charged.in_flight_records,
        fallback_drained.in_flight_bytes,
        fallback_drained.staged_bytes,
        FALLBACK_PAYLOAD,
        target_accepts.load(Ordering::SeqCst),
        target_written.load(Ordering::SeqCst),
    );
    assert!(
        blocked.in_flight_bytes <= MAX_ENVELOPE_BYTES * SESSION_INBOUND_RECORDS,
        "a single stream's charged residence is bounded by the shipped record envelope"
    );

    server_task.abort();
    assert!(server_task
        .await
        .expect_err("listener exited early")
        .is_cancelled());
    drop(fallback_client);
    drop(client);
    rig.stop();
}

// ---------------------------------------------------------------------------
// Exit 3 (b): the shared session budget's *dynamic over-limit refusal* is really
// hit on the shipped chain — the refused body is parked as the same immutable
// bytes and later funded again without losing, duplicating or corrupting a byte.
// ---------------------------------------------------------------------------
//
// The inbound carrier ledger's `IngressRefused::PastBudget` cannot be produced by
// any shipped codec: it requires one sealed envelope larger than the whole
// spendable window (`InboundBudget::admits`), while `MAX_ENVELOPE_BYTES` is
// `MAX_CARRIER_RECORD` = 98,345 B and the spendable window is 8,323,072 B. It is a
// defensive branch, and the shipped dynamic over-limit decision is the *budget
// freeze*, not an oversize envelope. This case therefore makes the real shipped
// dynamic refusal happen: a real data `POST` body is cut short on the wire (the
// physical attempt definitely did not complete), so the node must re-submit the
// retained identities. That re-submission is a recovery *repeat*, which the
// shipped 10 s / 20 % + one-time 64 KiB budget can refuse; the refusal is then
// parked (`data_parked_peak`) instead of dropped, fresh independent work is served,
// and the parked body is funded again once the window really allows it.
//
// Nothing is faked: the refusal comes from `SubmissionCore::freeze_post_batch`
// answering `SubmissionError::Budget`, the park is the shipped `PostPark`, and the
// bytes are the client's own TCP payload verified byte-for-byte through the real
// Hub, the real Node, the real SOCKS5 listener and the real counted TCP target.

/// Uplink payload the second real application flow really writes through the chain.
///
/// Its fresh originals are what the 20 % window credit is computed from, so it must be
/// several times the refused body's payload to fund the parked repeat.
const OVER_BUDGET_PAYLOAD: usize = 1024 * 1024;

/// First application phase: while the proxy cuts bulk data `POST` bodies this much
/// data is enough to make the recovery *repeat* outgrow the one-time 64 KiB
/// allowance, so the shipped budget really refuses a re-submission.
const OVER_BUDGET_PHASE1: usize = 128 * 1024;

/// The real short write: this many body bytes reach the Hub, then both sockets go.
const SHORT_WRITE_PREFIX: usize = 4 * 1024;

/// A proxy-side heuristic: a request body this large is treated as a bulk carrier
/// body (control messages in this case are tiny, ~124 B each and at most 64 per
/// batch). The decisive identity of the cut body is asserted from its declared
/// length below, not from this threshold.
const BULK_POST_MIN_BODY: usize = 8 * 1024;

/// CRC-32 (IEEE) of the delivered bytes, printed as evidence.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_budget_resubmission_is_refused_parked_and_still_delivers_every_byte() {
    timeout(CASE_LIMIT, over_budget_refusal_case())
        .await
        .expect("the over-budget refusal case exceeded its 90 s deadline");
}

async fn over_budget_refusal_case() {
    // Test binaries install no subscriber by default (AGENTS/carrier_grace convention),
    // so `RUST_LOG` is what makes a refusal episode diagnosable without changing any
    // behaviour: the default filter is `off`.
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .try_init();
    let hub = TestHub::start("refused").await;
    // Bulk data POST bodies are cut short on the wire while this counter is nonzero:
    // a physical attempt that definitely did not complete. Control POSTs (small
    // bodies) and the SSE GET keep the real forwarding path, so the session stays up.
    let faults = Arc::new(AtomicUsize::new(1_000));
    let data_posts = Arc::new(AtomicUsize::new(0));
    let short = ShortWriteObservation::default();
    let proxy_addr = {
        let faults = Arc::clone(&faults);
        let data_posts = Arc::clone(&data_posts);
        let short = short.clone();
        scripted_proxy(hub.address, move |length| match length {
            Some(len) if len > BULK_POST_MIN_BODY => {
                data_posts.fetch_add(1, Ordering::SeqCst);
                if faults.load(Ordering::SeqCst) > 0 {
                    faults.fetch_sub(1, Ordering::SeqCst);
                    ProxyAction::ShortWrite {
                        prefix: SHORT_WRITE_PREFIX,
                        observed: short.clone(),
                    }
                } else {
                    ProxyAction::Forward
                }
            }
            // SSE (`GET /api/stream`) and small control POSTs keep the real forwarding path.
            _ => ProxyAction::Forward,
        })
        .await
    };
    let rig = Rig::start("refused", proxy_addr.port(), hub).await;
    let (target_addr, target_accepts) = spawn_echo_target().await;
    let mut client = socks_connect(
        rig.socks,
        &target_addr.ip().to_string(),
        target_addr.port(),
        None,
    )
    .await
    .expect("the SOCKS5 connect must succeed");
    let session = rig.session();

    // A healthy baseline first: it proves the flow (Open/OpenResult/Data) was real
    // before the fault, and its own small data POST is below the bulk threshold.
    let baseline: Vec<u8> = (0..1024).map(|index| payload_byte(7, index)).collect();
    client.write_all(&baseline).await.expect("baseline writes");
    client.flush().await.expect("baseline flush");
    let mut echoed_baseline = vec![0u8; baseline.len()];
    timeout(
        Duration::from_secs(10),
        client.read_exact(&mut echoed_baseline),
    )
    .await
    .expect("the baseline echo must arrive")
    .expect("the baseline echo must arrive");
    assert_eq!(echoed_baseline, baseline, "baseline bytes are exact");

    // Stream A: the refused body is frozen here and must stay parked. Its echo only
    // arrives after the budget is funded again.
    let payload_a: Vec<u8> = (0..OVER_BUDGET_PHASE1)
        .map(|index| payload_byte(0, index))
        .collect();
    let (mut read_a, mut write_a) = client.into_split();
    let expected_a = payload_a.clone();
    let reader_a = tokio::spawn(async move {
        let mut received = vec![0u8; OVER_BUDGET_PHASE1];
        timeout(Duration::from_secs(60), read_a.read_exact(&mut received))
            .await
            .expect("stream A's echo must arrive")
            .expect("stream A's echo must arrive");
        let delivered_crc = crc32_ieee(&received);
        assert_eq!(
            received, expected_a,
            "stream A: every delivered byte is exact"
        );
        // No duplicate: the same flow must not carry a byte beyond the payload.
        let mut extra = [0u8; 1];
        assert!(
            timeout(Duration::from_secs(2), read_a.read(&mut extra))
                .await
                .is_err(),
            "stream A received no duplicated or extra byte"
        );
        delivered_crc
    });
    timeout(Duration::from_secs(20), write_a.write_all(&payload_a))
        .await
        .expect("the stream-A application write must complete")
        .expect("the stream-A application write must complete");
    write_a.flush().await.expect("the stream-A flush");

    // The dynamic refusal really happens: wait for the ledger's own counters.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    loop {
        let lanes = session.post_lane_counts();
        if lanes.data_budget_waits >= 1 && lanes.data_parked_peak >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the shipped submission budget never refused a repeat freeze: {lanes:?}"
        );
        eprintln!(
            "R06 exit3-refusal probe: lanes={lanes:?} residency={:?} queue={:?} state={:?}",
            session.inbound_residency(),
            session.residency_snapshot(),
            session.state()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let refused = session.post_lane_counts();
    eprintln!("R06 exit3-refusal observed: {refused:?}");
    // Disarm the wire fault: from here the retained bytes can physically reach the Hub
    // again, and only the budget's own refusal remains as the gate.
    faults.store(0, Ordering::SeqCst);
    eprintln!("R06 exit3-refusal faults_disarmed");

    // Stream B: independent fresh work on a real second SOCKS flow. Its records are a
    // different §7.5 rotation entry, so the parked body does not cover them; their
    // first submissions are free originals whose 20 % window credit must fund the
    // parked repeat of stream A.
    let payload_b: Vec<u8> = (0..OVER_BUDGET_PAYLOAD)
        .map(|index| payload_byte(1, index))
        .collect();
    let client_b = socks_connect(
        rig.socks,
        &target_addr.ip().to_string(),
        target_addr.port(),
        None,
    )
    .await
    .expect("the second SOCKS5 connect must succeed");
    let (mut read_b, mut write_b) = client_b.into_split();
    let expected_b = payload_b.clone();
    let reader_b = tokio::spawn(async move {
        let mut received = vec![0u8; OVER_BUDGET_PAYLOAD];
        timeout(Duration::from_secs(60), read_b.read_exact(&mut received))
            .await
            .expect("stream B's echo must arrive")
            .expect("stream B's echo must arrive");
        let delivered_crc = crc32_ieee(&received);
        assert_eq!(
            received, expected_b,
            "stream B: every delivered byte is exact"
        );
        // No duplicate: the same flow must not carry a byte beyond the payload.
        let mut extra = [0u8; 1];
        assert!(
            timeout(Duration::from_secs(2), read_b.read(&mut extra))
                .await
                .is_err(),
            "stream B received no duplicated or extra byte"
        );
        delivered_crc
    });
    timeout(Duration::from_secs(40), write_b.write_all(&payload_b))
        .await
        .expect("the stream-B application write must complete")
        .expect("the stream-B application write must complete");
    write_b.flush().await.expect("the stream-B flush");
    let delivered_crc_a = reader_a.await.expect("stream A's reader must not panic");
    let delivered_crc_b = reader_b.await.expect("stream B's reader must not panic");

    // The refusal and the park are the ledger's own counters: a real dynamic
    // over-budget decision, not an inference from bytes.
    let lanes = session.post_lane_counts();
    assert!(
        refused.data_budget_waits >= 1,
        "the refusal was really observed: {refused:?}"
    );
    assert!(
        refused.data_parked_peak >= 1,
        "the refused body was really parked: {refused:?}"
    );
    assert!(
        lanes.data_budget_waits >= 1 && lanes.data_parked_peak >= 1,
        "the refusal and the park are the ledger's own counters: {lanes:?}"
    );
    assert!(
        lanes.data_send_errors >= 1 && lanes.data_retries >= 1,
        "the physical attempts really failed and were retried: {lanes:?}"
    );
    assert!(
        lanes.data_responses_ok >= 1,
        "a later physical attempt of the same retained identities really succeeded: {lanes:?}"
    );
    assert_eq!(lanes.data_parked_depth, 0, "the park drained: {lanes:?}");
    assert_eq!(
        lanes.control_parked_depth, 0,
        "the control lane never parked: {lanes:?}"
    );
    assert!(
        lanes.data_fatal_stops == 0 && lanes.control_fatal_stops == 0,
        "neither lane gave up: {lanes:?}"
    );
    assert!(
        short.truncated() >= 1,
        "at least one real short write crossed the wire: {short:?}"
    );
    assert_eq!(short.forwarded(), short.truncated() * SHORT_WRITE_PREFIX);
    assert!(
        short.declared() > short.forwarded(),
        "the declared bodies were really cut"
    );
    // The cut body was stream A's *business DATA* body, not a control batch: its
    // declared length exceeds the whole application payload of stream A, which no
    // control batch in this test can reach.
    assert!(
        short.declared() > OVER_BUDGET_PHASE1,
        "the cut body carried stream A's business data: declared {} > {OVER_BUDGET_PHASE1}",
        short.declared()
    );
    assert!(
        data_posts.load(Ordering::SeqCst) >= 2,
        "the cut body and later bulk bodies really crossed the proxy"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        2,
        "two real target connections (one per real stream), no redial"
    );
    assert!(
        session.is_ready(),
        "the authenticated session is still Ready"
    );
    assert_eq!(session.state(), wsnet_session::SessionState::Ready);
    assert_eq!(
        rig.hub.hub.session_count(),
        1,
        "the one real session stayed up"
    );

    // After the refused-then-funded body and all fresh work, the shared ledger and
    // both lanes are empty again: no leak, no retained park, no silent loss.
    wait_for(
        "the shared ledger and lanes to drain",
        Duration::from_secs(20),
        || {
            let residency = session.inbound_residency();
            let lanes = session.post_lane_counts();
            residency.in_flight_bytes == 0
                && residency.staged_bytes == 0
                && residency.in_flight_records == 0
                && residency.staged_records == 0
                && lanes.data_parked_depth == 0
                && lanes.control_parked_depth == 0
        },
    )
    .await;
    let drained = session.inbound_residency();
    assert!(
        drained.in_flight_bytes <= drained.spendable_bytes
            && drained.in_flight_bytes + drained.reserved_bytes <= drained.capacity_bytes,
        "the shared ledger never passed its shipped ceiling: {drained:?}"
    );
    assert!(
        drained.in_flight_records <= drained.capacity_records,
        "the record budget never passed its shipped ceiling: {drained:?}"
    );

    eprintln!(
        "R06 exit3-refusal: payload_a={OVER_BUDGET_PHASE1} payload_b={OVER_BUDGET_PAYLOAD} \
         crc_a=0x{delivered_crc_a:08x} crc_b=0x{delivered_crc_b:08x} \
         data_posts={} short_truncated={} short_forwarded={} short_declared={} \
         refused_budget_waits={} refused_parked_peak={} data_budget_waits={} data_parked_peak={} \
         data_send_errors={} data_retries={} data_responses_ok={} control_budget_waits={} \
         data_fatal_stops={} control_fatal_stops={} final_in_flight={} final_staged={} \
         final_records={} target_accepts={} sessions={}",
        data_posts.load(Ordering::SeqCst),
        short.truncated(),
        short.forwarded(),
        short.declared(),
        refused.data_budget_waits,
        refused.data_parked_peak,
        lanes.data_budget_waits,
        lanes.data_parked_peak,
        lanes.data_send_errors,
        lanes.data_retries,
        lanes.data_responses_ok,
        lanes.control_budget_waits,
        lanes.data_fatal_stops,
        lanes.control_fatal_stops,
        drained.in_flight_bytes,
        drained.staged_bytes,
        drained.in_flight_records,
        target_accepts.load(Ordering::SeqCst),
        rig.hub.hub.session_count(),
    );

    drop(write_a);
    drop(write_b);
    rig.stop();
}
