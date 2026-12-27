//! Section 7.3's in-session recovery, end to end and in **both** directions.
//!
//! The node asked for re-sends and the Hub answered; the Hub asked and the node
//! ignored the request, because `SessionEvent::Resume` fell into the node driver's
//! catch-all. A record lost on the *uplink* was therefore unrecoverable: the stream
//! sat on its gap until §7.3's deadline killed it, and the application saw a
//! truncated transfer with no way to tell it apart from a short one.
//!
//! The fault is injected where the carrier can feel it: a proxy in front of the Hub
//! that swallows one data-sized `POST` body and answers as if it had been delivered.
//! The Hub then holds the *later* records of that stream and knows a hole is
//! missing, which is what makes it ask. Closing the hole needs all three of the
//! pieces: the Hub noticing, the Hub asking, and the node answering.

#[path = "support/proxy.rs"]
mod proxy;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use proxy::{bound_loopback, scripted_proxy, ProxyAction};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

/// The shared secret both sides load from the same file.
const PSK: [u8; 32] = [0x5A; 32];

/// Bodies at least this large are the data batches this test is about.
const DATA_BODY_THRESHOLD: usize = 4 * 1024;

/// One chunk of the transfer. Three of them is well inside a 256 KiB window.
const CHUNK: usize = 16 * 1024;

/// How long to let a gap stand before sending more, so the Hub's 500 ms recovery
/// deadline has passed by the time the next record arrives.
const GAP_SETTLE: Duration = Duration::from_millis(700);

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-recovery-{}-{name}", std::process::id()));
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

/// A SOCKS5 `CONNECT` that returns the established stream.
async fn socks_connect(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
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
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An echo target that keeps echoing until its peer stops.
async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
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
    addr
}

/// §7.3: a record lost on the uplink is recovered, not left to the gap deadline.
#[tokio::test]
async fn a_lost_uplink_record_is_resent_by_the_node_when_the_hub_asks() {
    scenario("uplink-gap", 0, false, false).await;
}

/// §7.3: a lost **tail** block is recovered too, though nothing follows it.
///
/// This is the case the gap machinery cannot see by itself. The reorder buffer only
/// learns about a hole when something lands after it, and the last block of a stream
/// has nothing after it — so the recovery has to start from the peer's `Fin`, which
/// names a final offset the receiver cannot reach. The client half-closes so that
/// `Fin` is really sent; without it the Hub would simply be holding fewer bytes than
/// the application wrote, and would have nothing to act on.
#[tokio::test]
async fn a_lost_tail_block_is_recovered_after_the_fin_names_it() {
    scenario("tail-gap", 2, true, false).await;
}

#[cfg(feature = "length-privacy")]
#[tokio::test]
async fn grouped_recovers_a_lost_prefix_and_a_lost_tail() {
    scenario("grouped-prefix", 0, false, true).await;
    scenario("grouped-tail", 2, true, true).await;
}

/// One lost-batch scenario: write three chunks, lose the one at `drop_index`,
/// optionally half-close, and require every byte back in order.
async fn scenario(name: &str, drop_index: usize, half_close: bool, grouped: bool) {
    let scratch = scratch_dir(name);
    let key_path = scratch.join("client-a.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    // --- Hub -----------------------------------------------------------------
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
    let mut server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    if grouped {
        server_config.server.length_privacy = Some(wsnet_config::DownlinkPrivacy {
            max_padding_bytes: 512,
            max_bytes_per_sec: 4096,
        });
    }
    let secrets =
        NodeSecrets::from_server_config(&server_config).expect("the node secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // --- the fault: one data-sized POST is swallowed --------------------------
    let hub_addr = format!("127.0.0.1:{hub_port}")
        .parse()
        .expect("the Hub address");
    let dropped = Arc::new(AtomicUsize::new(0));
    let dropped_for_proxy = Arc::clone(&dropped);
    let proxy_addr = scripted_proxy(hub_addr, move |length| {
        let is_data = length.is_some_and(|length| length >= DATA_BODY_THRESHOLD);
        // Exactly one: everything else has to get through, or the Hub would never
        // see the records that reveal the hole.
        if is_data && dropped_for_proxy.fetch_add(1, Ordering::SeqCst) == drop_index {
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await;
    let proxy_port = proxy_addr.port();

    // --- node ----------------------------------------------------------------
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
"#,
        key = toml_path(&key_path)
    );
    let mut client_config =
        ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
    if grouped {
        client_config.transport.padding_shape = wsnet_config::PaddingShapeName::Grouped;
    }
    let node = Node::build(client_config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    wait_until_ready(&node, "hub-a").await;

    let target = spawn_echo_target().await;
    let socks = node
        .socks_addr()
        .expect("the SOCKS5 listener must be bound");
    let mut client = timeout(
        Duration::from_secs(15),
        socks_connect(socks, &target.ip().to_string(), target.port()),
    )
    .await
    .expect("the SOCKS5 connect timed out")
    .expect("the SOCKS5 connect must succeed");

    // --- three chunks, one of which the Hub never sees ------------------------
    let mut sent = Vec::new();
    for chunk in 0..3usize {
        let byte = 0x41 + chunk as u8;
        let payload = vec![byte; CHUNK];
        client
            .write_all(&payload)
            .await
            .expect("the client writes a chunk");
        client.flush().await.expect("flush");
        sent.extend_from_slice(&payload);
        if chunk == drop_index {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while dropped.load(Ordering::SeqCst) == 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the proxy never swallowed a data batch, so no record was lost"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Let the carrier settle before the half-close, or the `Fin` rides in
            // the same batch as the lost tail and *both* disappear. That would make
            // the loss undetectable — neither end would know anything was missing —
            // which is a different (and unrecoverable) situation from the one §7.3's
            // recovery is about.
            tokio::time::sleep(Duration::from_millis(300)).await;
        } else {
            tokio::time::sleep(GAP_SETTLE).await;
        }
    }
    if half_close {
        // A half-close, so the peer's `Fin` names the offset the tail block would
        // have carried. The read half stays open for the echo.
        client.shutdown().await.expect("half-close the client");
    }

    // --- and the whole transfer arrives at the target, in order ---------------
    // The echo proves the Hub's leg saw every byte: a hole would either be filled
    // by the node's re-send or the gap deadline would reset the stream, and a
    // reset closes the client's socket instead of echoing.
    let mut echoed = vec![0u8; sent.len()];
    timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
        .await
        .expect("the echo must arrive once the hole is filled")
        .expect("the echo must arrive once the hole is filled");
    assert_eq!(
        echoed, sent,
        "every byte must arrive exactly once and in order after recovery"
    );

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

// ---------------------------------------------------------------------------
// R06: the real bidirectional liability contract over the shipped carriers.
//
// These two cases are direction-specific and both run the real node, the real
// Hub, the real SOCKS/HTTP/SSE carriers and a real TCP target. They are not
// in-process mirrors of the session kernel:
//
// * `n2h_...`: the node's committed data never reaches the Hub (every data-sized
//   uplink POST is swallowed, retransmissions included) while control still
//   flows. The Hub can only learn about the missing prefix from the node's typed
//   attestor snapshot; its delivery-debt clock must fail that stream inside the
//   frozen 10 s window without closing the whole session.
// * `h2n_...`: after a healthy session and a real byte round trip, the node's
//   typed proof answers are swallowed on the uplink, so the Hub's own challenge
//   (the reverse direction) can never complete. The Hub's independent supervisor
//   clock must close the session on the frozen 2 s + 10 s bound instead of
//   believing an unproven peer.
// ---------------------------------------------------------------------------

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
        LiabilityHub {
            hub,
            task,
            address,
            scratch,
            key_path,
        }
    }
}

/// The real Node bound to `proxy_port`, which fronts a [`LiabilityHub`].
struct LiabilityRig {
    node: Arc<Node>,
    socks: std::net::SocketAddr,
    hub: LiabilityHub,
}

impl LiabilityRig {
    async fn start(name: &str, proxy_port: u16, hub: LiabilityHub) -> Self {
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
"#,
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

/// The real bidirectional proof chain runs before any fault.
///
/// Both directions of the typed contract have to be observable on the shipped
/// carriers: the node adopted the Hub's challenge and applied a complete peer
/// snapshot, and the Hub really answered the node's challenge with a complete
/// proof. A test that skipped this would not distinguish "the contract works" from
/// "nothing was ever asserted".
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

/// R06 N2H: a committed prefix that never arrives at the Hub is adjudicated by the
/// Hub's real delivery-debt clock, not by a hang.
#[tokio::test]
async fn a_missing_n2h_data_prefix_is_failed_inside_the_liability_debt_window() {
    if std::env::var_os("WSNET_RECOVERY_DIAG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    }
    let hub = LiabilityHub::start("liability-n2h").await;
    // Every body that can carry committed stream data is swallowed — including a
    // re-send — while control records still flow, so this is a real N2H data loss
    // and not a carrier outage.
    let swallowed = Arc::new(AtomicUsize::new(0));
    let swallowed_for_proxy = Arc::clone(&swallowed);
    let proxy_port = scripted_proxy(hub.address, move |length| {
        if length.is_some_and(|length| length >= DATA_BODY_THRESHOLD) {
            swallowed_for_proxy.fetch_add(1, Ordering::SeqCst);
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await
    .port();

    let rig = LiabilityRig::start("liability-n2h", proxy_port, hub).await;
    assert_bidirectional_typed_wire(&rig).await;

    let target = spawn_echo_target().await;
    let mut client = timeout(
        Duration::from_secs(15),
        socks_connect(rig.socks, &target.ip().to_string(), target.port()),
    )
    .await
    .expect("the SOCKS5 connect timed out")
    .expect("the SOCKS5 connect must succeed");

    let payload = vec![0x5Au8; CHUNK];
    client
        .write_all(&payload)
        .await
        .expect("the client writes its chunk");
    client.flush().await.expect("flush");
    let wrote_at = std::time::Instant::now();
    wait_for(
        "the proxy to swallow the data batch",
        Duration::from_secs(10),
        || swallowed.load(Ordering::SeqCst) > 0,
    )
    .await;

    // The Hub can only know about the missing prefix from the node's typed
    // attestor snapshot; the frozen delivery-debt window is 10 s. The verdict has
    // to arrive inside it, and it must be a failure (Reset/EOF), never echoed data
    // that pretends the transfer happened.
    let mut echoed = vec![0u8; payload.len()];
    let read = timeout(Duration::from_secs(25), client.read(&mut echoed)).await;
    let elapsed = wrote_at.elapsed();
    if read.is_err() {
        let session = rig.node.session("hub-a");
        eprintln!(
            "R06_PREFIX_TIMEOUT elapsed={elapsed:?} swallowed={} node_state={:?} hub_proofs={:?} hub_lifecycle={:?}",
            swallowed.load(Ordering::SeqCst),
            session.as_ref().map(|session| session.state()),
            rig.hub.hub.liability_counters("client-a"),
            rig.hub.hub.stream_lifecycle_counts("client-a"),
        );
        if let Some(session) = session {
            eprintln!(
                "R06_PREFIX_TIMEOUT node_proofs={:?} node_owners={:?} rows={:?}",
                session.liability_counters(),
                session.liability_ownership_snapshot(),
                session.liability_pool_rows(),
            );
            for stream_id in session.stream_ids() {
                eprintln!(
                    "R06_PREFIX_TIMEOUT stream={stream_id} node={:?} hub={:?} debt={:?}",
                    session.stream_numbers(stream_id),
                    rig.hub.hub.stream_numbers("client-a", stream_id),
                    session.liability_debt_snapshot(stream_id),
                );
            }
        }
    }
    let outcome = read.expect("the debt window must produce a verdict, not a hang");
    if let Ok(read) = outcome {
        assert_eq!(
            read, 0,
            "the Hub must not echo {read} bytes it never received (elapsed {elapsed:?})"
        );
    }
    assert!(
        elapsed >= Duration::from_secs(8),
        "the frozen 10 s debt window must actually stand before the failure (elapsed {elapsed:?})"
    );
    assert!(
        elapsed <= Duration::from_secs(25),
        "the debt failure must be bounded (elapsed {elapsed:?})"
    );
    assert!(
        rig.session().is_ready(),
        "a failed stream must not close the whole session while the cap is not reached"
    );
    rig.stop();
}

/// R06 H2N: when the node's typed proof answers are withheld, the Hub's own
/// challenge cannot complete and its independent clock must close the session on
/// the frozen 2 s + 10 s bound.
#[tokio::test]
async fn a_withheld_h2n_proof_answer_closes_the_session_on_the_liability_bound() {
    let hub = LiabilityHub::start("liability-h2n").await;
    // Arm only after the healthy phase: from then on every control-sized uplink
    // body (the node's typed proof answers among them) is swallowed, while data
    // bodies still flow. The Hub's challenge goes out over the working downlink,
    // so the only missing piece is the reverse answer.
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let armed_for_proxy = Arc::clone(&armed);
    let proxy_port = scripted_proxy(hub.address, move |length| {
        let small = length
            .map(|length| length < DATA_BODY_THRESHOLD)
            .unwrap_or(true);
        if armed_for_proxy.load(Ordering::SeqCst) && small {
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await
    .port();

    let rig = LiabilityRig::start("liability-h2n", proxy_port, hub).await;
    assert_bidirectional_typed_wire(&rig).await;
    let target = spawn_echo_target().await;
    let mut client = timeout(
        Duration::from_secs(15),
        socks_connect(rig.socks, &target.ip().to_string(), target.port()),
    )
    .await
    .expect("the SOCKS5 connect timed out")
    .expect("the SOCKS5 connect must succeed");
    // One real round trip proves the data path is healthy before the fault.
    let payload = b"liability-h2n-probe";
    client.write_all(payload).await.expect("client write");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(15), client.read_exact(&mut echoed))
        .await
        .expect("the healthy echo must arrive")
        .expect("the healthy echo must arrive");
    assert_eq!(echoed, payload, "the healthy round trip must be byte-exact");

    // Observe the challenged identity through closure. The supervisor can
    // withdraw a closed session from selection as soon as the driver notifies it.
    let challenged_session = rig.session();
    armed.store(true, Ordering::SeqCst);
    let armed_at = std::time::Instant::now();
    // The frozen contract has two observable points, and this case now checks both
    // instead of conflating them: the 2 s proof due point must be published as
    // `Degraded` (DESIGN 308), and only the 2 s + 10 s expiry may close the
    // session. Waiting for "not Ready" alone would accept a session that was closed
    // early, and waiting for `Closed` alone would miss the missing Degraded stage.
    wait_for(
        "the session to leave Ready at the 2 s proof due point",
        Duration::from_secs(10),
        || !challenged_session.is_ready(),
    )
    .await;
    let left_ready = armed_at.elapsed();
    assert!(
        left_ready <= Duration::from_secs(6),
        "the session stayed Ready past the frozen 2 s due point (elapsed {left_ready:?}); a \
         proof that is merely late must be published as Degraded, not held silently"
    );
    assert_eq!(
        challenged_session.state(),
        wsnet_session::SessionState::Degraded,
        "the 2 s proof due point must be published as Degraded, not skipped"
    );
    wait_for(
        "the session to close on the frozen proof expiry",
        Duration::from_secs(30),
        || challenged_session.state() == wsnet_session::SessionState::Closed,
    )
    .await;
    let elapsed = armed_at.elapsed();
    assert!(
        elapsed >= Duration::from_secs(8),
        "the frozen proof bound must stand before the close (elapsed {elapsed:?})"
    );
    assert!(
        elapsed <= Duration::from_secs(25),
        "the close must happen on the 2 s + 10 s proof bound, not a later grace (elapsed {elapsed:?})"
    );
    let counters = challenged_session.liability_counters();
    assert!(
        counters.expired_rounds >= 1 || counters.late_rounds >= 1,
        "the close must be the liability clock's verdict, not an unrelated carrier error: {counters:?}"
    );
    rig.stop();
}

/// Healthy real-carrier positive control: target-side EOF precedes a legal slow
/// response while the local reader delays consumption. This does not prove zero
/// credit or local queued bytes; no public observation establishes those facts.
#[tokio::test]
async fn delayed_target_response_after_half_close_is_not_a_liability_reset() {
    timeout(Duration::from_secs(43), async {
        let hub = LiabilityHub::start("slow-target-half-close").await;
        let proxy_port = scripted_proxy(hub.address, |_| ProxyAction::Forward)
            .await
            .port();
        let rig = LiabilityRig::start("slow-target-half-close", proxy_port, hub).await;
        assert_bidirectional_typed_wire(&rig).await;

        let target_listener = bound_loopback().await;
        let target_addr = target_listener.local_addr().expect("target addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let target_accepts = Arc::clone(&accepts);
        let (request_eof_tx, request_eof_rx) = tokio::sync::oneshot::channel();
        let response = (0..256 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let target_response = response.clone();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = target_listener.accept().await {
                target_accepts.fetch_add(1, Ordering::SeqCst);
                let mut request = Vec::new();
                socket
                    .read_to_end(&mut request)
                    .await
                    .expect("target reads request to EOF");
                let _ = request_eof_tx.send(request);
                tokio::time::sleep(Duration::from_secs(12)).await;
                socket
                    .write_all(&target_response)
                    .await
                    .expect("target writes deterministic response");
                socket
                    .shutdown()
                    .await
                    .expect("target half-closes after response");
            }
        });

        let mut client = timeout(
            Duration::from_secs(10),
            socks_connect(rig.socks, &target_addr.ip().to_string(), target_addr.port()),
        )
        .await
        .expect("SOCKS connect timed out")
        .expect("SOCKS connect succeeds");
        let old_session = rig.session();
        let old_identity = old_session.engine_session_id();
        let auth_before = rig.hub.hub.auth_open_counts();
        let request = vec![0x6D; 32 * 1024];
        client.write_all(&request).await.expect("send request");
        client.flush().await.expect("flush request");
        client.shutdown().await.expect("half-close client upload");

        let result = timeout(Duration::from_secs(43), async {
            let received_request = request_eof_rx.await.expect("target sees request EOF");
            assert_eq!(
                received_request, request,
                "target receives exact request before EOF"
            );
            tokio::time::sleep(Duration::from_secs(24)).await;
            let mut received = Vec::new();
            client
                .read_to_end(&mut received)
                .await
                .expect("read response through EOF");
            received
        })
        .await
        .expect("slow-target control exceeded its 43-second bound");
        assert_eq!(
            result, response,
            "delayed response bytes and EOF are intact"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "target accepted exactly once"
        );
        assert_eq!(
            rig.hub.hub.auth_open_counts(),
            auth_before,
            "no repeated Auth/Open"
        );
        let current_session = rig.session();
        assert!(
            Arc::ptr_eq(&old_session, &current_session),
            "same Node session remains"
        );
        assert_eq!(
            current_session.engine_session_id(),
            old_identity,
            "session identity/epoch unchanged"
        );
        assert!(
            current_session.is_ready(),
            "slow target response does not reset liability session"
        );
        rig.stop();
    })
    .await
    .expect("entire slow-target case exceeded its 43-second bound");
}

/// A timeout-safe owner for this test's real Hub/Node fixture only.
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

fn zero_credit_pattern_byte(offset: usize) -> u8 {
    (offset.wrapping_mul(31).wrapping_add(offset >> 3) ^ 0x5a) as u8
}

type ZeroCreditSample = (wsnet_session::StreamNumbers, wsnet_session::StreamNumbers);

/// Pair two read-only endpoint snapshots only after the observed tail arrived.
/// This does not read the application, mutate protocol state, or extend a peer deadline.
async fn settled_zero_credit_sample(
    mut read_sender: impl FnMut() -> Option<wsnet_session::StreamNumbers>,
    mut read_receiver: impl FnMut() -> Option<wsnet_session::StreamNumbers>,
    limit: Duration,
) -> Result<ZeroCreditSample, String> {
    let started = tokio::time::Instant::now();
    let deadline = started + limit;
    let mut waited = false;
    loop {
        let before = read_sender().ok_or("Hub sender disappeared during zero-credit sampling")?;
        let receiver =
            read_receiver().ok_or("Node receiver disappeared during zero-credit sampling")?;
        let sender = read_sender().ok_or("Hub sender disappeared after receiver sampling")?;
        if before.send_offset == sender.send_offset
            && before.send_limit == sender.send_limit
            && sender.send_offset == sender.send_limit
            && sender.send_offset == receiver.received_offset
            && receiver.reorder_bytes == 0
            && receiver.received_offset > receiver.consumed_offset
        {
            if waited {
                eprintln!(
                    "R06_HOLD_SAMPLE_SETTLED waited_ms={} sent={} received={} consumed={} limit={}",
                    started.elapsed().as_millis(),
                    sender.send_offset,
                    receiver.received_offset,
                    receiver.consumed_offset,
                    sender.send_limit
                );
            }
            return Ok((sender, receiver));
        }
        if !waited {
            eprintln!("R06_HOLD_SAMPLE_IN_FLIGHT before={before:?} after={sender:?} receiver={receiver:?}");
        }
        waited = true;
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("zero-credit snapshot did not converge: before={before:?} after={sender:?} receiver={receiver:?}"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn zero_credit_sampler_waits_for_the_in_flight_tail_and_rejects_a_persistent_gap() {
    use wsnet_session::StreamNumbers;
    let sender = StreamNumbers {
        stream_id: 1,
        send_offset: 466_944,
        send_limit: 466_944,
        peer_received: 425_984,
        retransmit_bytes: 40_960,
        ..StreamNumbers::default()
    };
    let pending = StreamNumbers {
        stream_id: 1,
        received_offset: 425_984,
        consumed_offset: 204_800,
        limit_offset: 466_944,
        ..StreamNumbers::default()
    };
    let arrived = StreamNumbers {
        received_offset: 466_944,
        ..pending
    };
    let mut reads = 0;
    let sample = settled_zero_credit_sample(
        || Some(sender),
        || {
            reads += 1;
            Some(if reads == 1 { pending } else { arrived })
        },
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(
        sample,
        (sender, arrived),
        "a legitimate in-flight snapshot is not a data-loss verdict"
    );
    assert_eq!(reads, 2, "the observer actually waits for convergence");
    assert!(
        settled_zero_credit_sample(|| Some(sender), || Some(pending), Duration::ZERO)
            .await
            .is_err(),
        "a persistent gap cannot be waved through or waited on indefinitely"
    );
    assert!(
        settled_zero_credit_sample(|| None, || Some(arrived), Duration::from_secs(1))
            .await
            .is_err(),
        "losing the original stream is an immediate failure, not a new session"
    );
}

/// R06: real H2N protocol-credit backpressure with no network loss.
///
/// The SOCKS application deliberately does not read until the Hub sender's real
/// available credit reaches zero and its committed prefix is contiguous at the
/// Node receiver. The same real session must continue completing liability proof
/// rounds for thirteen seconds before the application resumes consumption.
#[tokio::test]
async fn zero_credit_backpressure_is_not_missing_data() {
    timeout(Duration::from_secs(90), async {
        let hub = LiabilityHub::start("zero-credit-backpressure").await;
        let proxy_port = hub.address.port();
        let mut rig = LiabilityRigStopGuard::new(
            LiabilityRig::start("zero-credit-backpressure", proxy_port, hub).await,
        );
        assert_bidirectional_typed_wire(rig.rig()).await;

        // Capture true pre-Open baselines before the SOCKS CONNECT creates a stream.
        let session = rig.rig().session();
        let session_identity = session.engine_session_id();
        let node_attachments = session.native_carrier_attachments();
        let node_lifecycle_before = session.stream_lifecycle_counts();
        let hub_lifecycle_before = rig
            .rig()
            .hub
            .hub
            .stream_lifecycle_counts("client-a")
            .expect("Hub lifecycle counters before Open");
        let auth_before_open = rig.rig().hub.hub.auth_open_counts();

        let target_listener = bound_loopback().await;
        let target_addr = target_listener.local_addr().expect("counted target address");
        let target_accepts = Arc::new(AtomicUsize::new(0));
        let client = timeout(
            Duration::from_secs(10),
            socks_connect_with_receive_buffer(
                rig.rig().socks,
                &target_addr.ip().to_string(),
                target_addr.port(),
                32 * 1024,
            ),
        )
        .await
        .expect("zero-credit SOCKS connect timed out")
        .expect("zero-credit SOCKS connect succeeds");
        let mut client = client;

        let stream_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let stream_id = loop {
            let node_ids = session.stream_ids();
            let hub_ids = rig.rig().hub.hub.stream_ids("client-a");
            if node_ids.len() == 1 && hub_ids.as_deref() == Some(node_ids.as_slice()) {
                break node_ids[0];
            }
            assert!(
                tokio::time::Instant::now() < stream_deadline,
                "real Hub/Node stream ids did not converge: node={node_ids:?} hub={hub_ids:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(session.is_ready(), "same AuthSession remains Ready after Open");
        let auth_after_open = rig.rig().hub.hub.auth_open_counts();
        eprintln!(
            "R06_OPEN session={session_identity:?} stream={stream_id} auth_before={auth_before_open:?} auth_after={auth_after_open:?}"
        );
        assert_eq!(
            auth_after_open.auth_attempts, auth_before_open.auth_attempts,
            "opening one stream does not re-authenticate the same session"
        );
        assert_eq!(
            auth_after_open.opens_received,
            auth_before_open.opens_received + 1,
            "the real target flow is exactly one Hub Open"
        );

        let sender_initial = rig
            .rig()
            .hub
            .hub
            .stream_numbers("client-a", stream_id)
            .expect("real Hub sender StreamNumbers");
        let initial_credit = sender_initial
            .send_limit
            .saturating_sub(sender_initial.send_offset);
        eprintln!(
            "R06_INITIAL_SENDER stream={stream_id} sender={sender_initial:?} available_credit={initial_credit}"
        );
        assert!(initial_credit > 0, "Ready grants actual initial credit: {sender_initial:?}");
        let payload_len = usize::try_from(initial_credit)
            .expect("initial protocol credit fits usize")
            .saturating_add(8 * 1024 * 1024);
        assert!(
            payload_len <= 32 * 1024 * 1024,
            "measured initial credit {initial_credit} exceeds the bounded fixture budget"
        );
        let expected = (0..payload_len)
            .map(zero_credit_pattern_byte)
            .collect::<Vec<_>>();
        let target_generated = Arc::new(AtomicUsize::new(0));
        let target_written = Arc::new(AtomicUsize::new(0));
        let target_accepts_for_worker = Arc::clone(&target_accepts);
        let (mut target_socket, _) = timeout(Duration::from_secs(10), target_listener.accept())
            .await
            .expect("Hub did not connect to the counted target")
            .expect("counted target accept succeeds");
        target_accepts_for_worker.fetch_add(1, Ordering::SeqCst);

        // Keep accepting while the real stream is held so a second target
        // connection cannot hide behind the listener backlog.
        let (stop_accept_monitor, mut stop_accept_rx) = tokio::sync::oneshot::channel::<()>();
        let accepts_for_monitor = Arc::clone(&target_accepts);
        let accept_monitor = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_accept_rx => return Ok::<(), String>(()),
                    accepted = target_listener.accept() => match accepted {
                        Ok((extra, _)) => {
                            accepts_for_monitor.fetch_add(1, Ordering::SeqCst);
                            drop(extra);
                        }
                        Err(error) => return Err(format!("target accept monitor: {error}")),
                    }
                }
            }
        });

        let expected_request = b"R06 real zero-credit reverse FIN".to_vec();
        let request_for_target = expected_request.clone();
        let generated_for_target = Arc::clone(&target_generated);
        let written_for_target = Arc::clone(&target_written);
        let mut target_workers = tokio::task::JoinSet::new();
        target_workers.spawn(async move {
            let mut offset = 0usize;
            while offset < payload_len {
                let end = offset.saturating_add(64 * 1024).min(payload_len);
                let chunk = (offset..end)
                    .map(zero_credit_pattern_byte)
                    .collect::<Vec<_>>();
                generated_for_target.store(end, Ordering::SeqCst);
                target_socket
                    .write_all(&chunk)
                    .await
                    .map_err(|error| format!("counted target write: {error}"))?;
                written_for_target.store(end, Ordering::SeqCst);
                offset = end;
            }
            target_socket
                .shutdown()
                .await
                .map_err(|error| format!("counted target write-half close: {error}"))?;
            let mut request = Vec::new();
            target_socket
                .read_to_end(&mut request)
                .await
                .map_err(|error| format!("counted target read through client FIN: {error}"))?;
            if request != request_for_target {
                return Err(format!("reverse request mismatch: {} bytes", request.len()));
            }
            Ok::<(), String>(())
        });

        let request = expected_request;
        client
            .write_all(&request)
            .await
            .expect("send reverse-direction payload");
        client
            .shutdown()
            .await
            .expect("send normal SOCKS application's upload FIN");

        let zero_deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let mut next_diagnostic = tokio::time::Instant::now();
        let (zero_sender, zero_receiver, generated_at_zero, written_at_zero) = loop {
            let sender = rig
                .rig()
                .hub
                .hub
                .stream_numbers("client-a", stream_id)
                .expect("Hub sender stream remains live while waiting for credit zero");
            let receiver = session
                .stream_numbers(stream_id)
                .expect("Node receiver stream remains live while waiting for credit zero");
            let generated = target_generated.load(Ordering::SeqCst);
            let written = target_written.load(Ordering::SeqCst);
            let available_credit = sender.send_limit.saturating_sub(sender.send_offset);
            if tokio::time::Instant::now() >= next_diagnostic {
                eprintln!(
                    "R06_ZERO_WAIT credit={available_credit} hub_send_offset={} hub_send_limit={} node_received={} node_consumed={} node_reorder={} target_generated={generated} target_write_completed={written}",
                    sender.send_offset,
                    sender.send_limit,
                    receiver.received_offset,
                    receiver.consumed_offset,
                    receiver.reorder_bytes,
                );
                next_diagnostic = tokio::time::Instant::now() + Duration::from_secs(1);
            }
            if available_credit == 0
                && sender.send_offset > 0
                && sender.send_offset == receiver.received_offset
                && receiver.reorder_bytes == 0
                && receiver.received_offset > receiver.consumed_offset
                && generated as u64 >= sender.send_offset
                && written as u64 >= sender.send_offset
            {
                break (sender, receiver, generated, written);
            }
            assert!(
                tokio::time::Instant::now() < zero_deadline,
                "fixture NE: actual protocol zero-credit with contiguous received backlog was not reached"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        eprintln!(
            "R06_ZERO_ENTRY stream={stream_id} send_limit={} send_offset={} available_credit={} received_offset={} consumed_offset={} reorder_bytes={} peer_received={} target_generated={generated_at_zero} target_write_completed={written_at_zero} requested_sock_recv_buffer=32768",
            zero_sender.send_limit,
            zero_sender.send_offset,
            zero_sender.send_limit.saturating_sub(zero_sender.send_offset),
            zero_receiver.received_offset,
            zero_receiver.consumed_offset,
            zero_receiver.reorder_bytes,
            zero_sender.peer_received,
        );
        assert_eq!(
            zero_sender.send_limit.saturating_sub(zero_sender.send_offset),
            0,
            "the real Hub sender has actual protocol available_credit == 0"
        );
        assert_eq!(zero_sender.send_offset, zero_receiver.received_offset);
        assert_eq!(zero_receiver.reorder_bytes, 0);
        assert!(zero_receiver.received_offset > zero_receiver.consumed_offset);

        let open_counts_during = rig.rig().hub.hub.auth_open_counts();
        let proof_before = session.liability_counters();
        let lifecycle_node_before_hold = session.stream_lifecycle_counts();
        let lifecycle_hub_before_hold = rig
            .rig()
            .hub
            .hub
            .stream_lifecycle_counts("client-a")
            .expect("Hub lifecycle before hold");
        let initial_debt_snapshot = session.liability_debt_snapshot(stream_id);
        eprintln!(
            "R06_HOLD_BEGIN stream={stream_id} proof={proof_before:?} debt_snapshot={initial_debt_snapshot:?} node_lifecycle={lifecycle_node_before_hold:?} hub_lifecycle={lifecycle_hub_before_hold:?} opens={open_counts_during:?} target_accepts={}",
            target_accepts.load(Ordering::SeqCst),
        );
        assert_eq!(open_counts_during, auth_after_open);
        assert!(session.is_ready());
        assert_eq!(session.engine_session_id(), session_identity);
        assert_eq!(session.native_carrier_attachments(), node_attachments);
        assert_eq!(lifecycle_node_before_hold.resets_sent, node_lifecycle_before.resets_sent);
        assert_eq!(lifecycle_hub_before_hold.resets_sent, hub_lifecycle_before.resets_sent);
        assert_eq!(target_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(proof_before.active_debts, 0, "no active DataDebt at zero credit");

        let hold_started = tokio::time::Instant::now();
        let mut previous_completed = proof_before.completed_rounds;
        let mut previous_applied = proof_before.applied_total;
        let mut last_complete_at = hold_started;
        while hold_started.elapsed() < Duration::from_secs(13) {
            tokio::time::sleep(Duration::from_secs(1)).await;
            // Zero credit is a protocol state, not a cross-endpoint atomic
            // snapshot. The local TCP kernel may accept a little more data while
            // the app stays paused, returning credit that the sender immediately
            // spends. Wait for that *real in-flight tail* to arrive before making
            // the original no-gap assertions; a persistent gap still fails here.
            let (sender, receiver) = settled_zero_credit_sample(
                || rig.rig().hub.hub.stream_numbers("client-a", stream_id),
                || session.stream_numbers(stream_id),
                Duration::from_secs(3),
            ).await.expect("the real zero-credit endpoints must converge without reading the app");
            let counters = session.liability_counters();
            let node_lifecycle = session.stream_lifecycle_counts();
            let hub_lifecycle = rig
                .rig()
                .hub
                .hub
                .stream_lifecycle_counts("client-a")
                .expect("Hub lifecycle remains live through hold");
            let debt = session.liability_debt_snapshot(stream_id);
            let open_counts = rig.rig().hub.hub.auth_open_counts();
            let generated = target_generated.load(Ordering::SeqCst);
            let written = target_written.load(Ordering::SeqCst);
            let available_credit = sender.send_limit.saturating_sub(sender.send_offset);
            eprintln!(
                "R06_HOLD_SAMPLE elapsed_ms={} credit={available_credit} send_limit={} sent={} received={} consumed={} reorder={} peer_received={} generated={generated} target_written={written} proof={counters:?} debt={debt:?} ready={} node_reset={} hub_reset={} accepts={} opens={open_counts:?}",
                hold_started.elapsed().as_millis(),
                sender.send_limit,
                sender.send_offset,
                receiver.received_offset,
                receiver.consumed_offset,
                receiver.reorder_bytes,
                sender.peer_received,
                session.is_ready(),
                node_lifecycle.resets_sent,
                hub_lifecycle.resets_sent,
                target_accepts.load(Ordering::SeqCst),
            );
            assert_eq!(available_credit, 0, "zero credit stays real through hold");
            assert_eq!(sender.send_offset, receiver.received_offset, "no missing data");
            assert_eq!(receiver.reorder_bytes, 0, "no receive gap/reorder backlog");
            assert!(receiver.received_offset > receiver.consumed_offset, "SOCKS app stays blocked");
            assert!(generated as u64 >= sender.send_offset);
            assert!(written as u64 >= sender.send_offset);
            assert!(session.is_ready(), "same AuthSession remains Ready");
            assert_eq!(session.engine_session_id(), session_identity);
            assert_eq!(session.native_carrier_attachments(), node_attachments);
            assert_eq!(open_counts, auth_after_open, "no repeated Auth/Open during hold");
            assert_eq!(target_accepts.load(Ordering::SeqCst), 1, "one target accept only");
            assert_eq!(node_lifecycle.resets_sent, node_lifecycle_before.resets_sent);
            assert_eq!(hub_lifecycle.resets_sent, hub_lifecycle_before.resets_sent);
            assert_eq!(counters.active_debts, 0, "no false active DataDebt");
            assert_eq!(counters.malformed_total, proof_before.malformed_total);
            assert_eq!(counters.expired_rounds, proof_before.expired_rounds);
            assert_eq!(counters.late_rounds, proof_before.late_rounds);
            assert_eq!(counters.stale_proofs, proof_before.stale_proofs);
            assert!(counters.completed_rounds >= previous_completed);
            assert!(counters.applied_total >= previous_applied);
            if counters.completed_rounds > previous_completed {
                previous_completed = counters.completed_rounds;
                last_complete_at = tokio::time::Instant::now();
            }
            previous_applied = counters.applied_total;
            assert!(
                last_complete_at.elapsed() <= Duration::from_secs(3),
                "complete matching PAGECOMMIT proof stopped progressing during hold: {counters:?}"
            );
        }
        let proof_after_hold = session.liability_counters();
        eprintln!(
            "R06_HOLD_END elapsed_ms={} proof_before={proof_before:?} proof_after={proof_after_hold:?}",
            hold_started.elapsed().as_millis(),
        );
        assert!(hold_started.elapsed() >= Duration::from_secs(13));
        assert!(proof_after_hold.completed_rounds >= proof_before.completed_rounds + 5);
        assert!(proof_after_hold.applied_total >= proof_before.applied_total + 5);

        let expected_crc = {
            let mut crc = !0u32;
            for byte in &expected {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    let mask = 0u32.wrapping_sub(crc & 1);
                    crc = (crc >> 1) ^ (0xedb8_8320 & mask);
                }
            }
            !crc
        };
        let mut received = vec![0u8; payload_len];
        timeout(Duration::from_secs(25), client.read_exact(&mut received))
            .await
            .expect("resume/drain read timed out")
            .expect("read the full target payload");
        let received_crc = {
            let mut crc = !0u32;
            for byte in &received {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    let mask = 0u32.wrapping_sub(crc & 1);
                    crc = (crc >> 1) ^ (0xedb8_8320 & mask);
                }
            }
            !crc
        };
        eprintln!(
            "R06_DRAIN payload_bytes={} expected_crc={expected_crc:#010x} received_crc={received_crc:#010x} generated={} target_written={}",
            received.len(),
            target_generated.load(Ordering::SeqCst),
            target_written.load(Ordering::SeqCst),
        );
        assert_eq!(received, expected, "full deterministic target bytes are exact");
        assert_eq!(received_crc, expected_crc, "full payload CRC32 matches");
        let mut trailing = Vec::new();
        timeout(Duration::from_secs(10), client.read_to_end(&mut trailing))
            .await
            .expect("normal target FIN did not reach the SOCKS client")
            .expect("read through ordinary target EOF");
        assert!(trailing.is_empty(), "no duplicate or post-payload bytes");

        let target_result = timeout(Duration::from_secs(10), target_workers.join_next())
            .await
            .expect("counted target worker did not exit naturally")
            .expect("target worker exists");
        match target_result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => panic!("counted target worker failed: {error}"),
            Err(error) => panic!("counted target worker was not a natural completion: {error}"),
        }
        stop_accept_monitor
            .send(())
            .expect("stop only the post-stream accept monitor");
        match timeout(Duration::from_secs(2), accept_monitor)
            .await
            .expect("counted target accept monitor did not stop")
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => panic!("counted target accept monitor failed: {error}"),
            Err(error) => panic!("counted target accept monitor task failed: {error}"),
        }
        assert_eq!(target_accepts.load(Ordering::SeqCst), 1);

        wait_for("both real stream owners to release after bidirectional FIN", Duration::from_secs(10), || {
            session.stream_ids().is_empty()
                && rig
                    .rig()
                    .hub
                    .hub
                    .stream_ids("client-a")
                    .is_some_and(|ids| ids.is_empty())
        })
        .await;
        let node_lifecycle_after = session.stream_lifecycle_counts();
        let hub_lifecycle_after = rig
            .rig()
            .hub
            .hub
            .stream_lifecycle_counts("client-a")
            .expect("Hub lifecycle after natural cleanup");
        let final_counts = rig.rig().hub.hub.auth_open_counts();
        let node_phase_trace = session.stream_phase_trace();
        let hub_phase_trace = rig
            .rig()
            .hub
            .hub
            .stream_phase_trace("client-a")
            .expect("Hub stream phase trace after natural cleanup");
        let node_target_reset = node_phase_trace.entries.iter().any(|event| {
            event.stream_id == stream_id && event.phase == wsnet_session::StreamPhase::ResetSent
        });
        let hub_target_reset = hub_phase_trace.entries.iter().any(|event| {
            event.stream_id == stream_id && event.phase == wsnet_session::StreamPhase::ResetSent
        });
        eprintln!(
            "R06_CLEANUP node={node_lifecycle_after:?} hub={hub_lifecycle_after:?} opens={final_counts:?} session_ready={} target_accepts={} node_target_reset={node_target_reset} hub_target_reset={hub_target_reset} node_trace={node_phase_trace:?} hub_trace={hub_phase_trace:?}",
            session.is_ready(),
            target_accepts.load(Ordering::SeqCst),
        );
        assert_eq!(final_counts, auth_after_open, "no re-authentication or duplicate Open");
        assert_eq!(node_phase_trace.overflow, 0, "Node per-stream reset trace overflowed");
        assert_eq!(hub_phase_trace.overflow, 0, "Hub per-stream reset trace overflowed");
        assert!(!node_target_reset, "Node sent Reset for target stream {stream_id}");
        assert!(!hub_target_reset, "Hub sent Reset for target stream {stream_id}");
        assert_eq!(node_lifecycle_after.resets_sent, node_lifecycle_before.resets_sent);
        assert_eq!(
            node_lifecycle_after.fins_sent,
            node_lifecycle_before.fins_sent + 1,
            "Node normally sends its upload FIN"
        );
        assert_eq!(
            hub_lifecycle_after.fins_sent,
            hub_lifecycle_before.fins_sent + 1,
            "Hub normally sends target-response FIN"
        );
        assert!(node_lifecycle_after.close_stream_calls > node_lifecycle_before.close_stream_calls);
        assert!(hub_lifecycle_after.close_stream_calls > hub_lifecycle_before.close_stream_calls);
        assert!(session.is_ready(), "the same session remains Ready after stream cleanup");
        assert_eq!(session.engine_session_id(), session_identity);
        assert_eq!(session.native_carrier_attachments(), node_attachments);
        assert_eq!(session.liability_counters().active_debts, 0);
        assert_eq!(target_generated.load(Ordering::SeqCst), payload_len);
        assert_eq!(target_written.load(Ordering::SeqCst), payload_len);
        rig.stop();
    })
    .await
    .expect("entire real zero-credit case exceeded its 90-second bound");
}

async fn socks_connect_with_receive_buffer(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
    receive_buffer: u32,
) -> std::io::Result<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(receive_buffer)?;
    let mut stream = socket.connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the SOCKS endpoint rejected no-auth",
        ));
    }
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
            format!(
                "the SOCKS endpoint refused CONNECT with code {:#04x}",
                reply[1]
            ),
        ));
    }
    Ok(stream)
}
