//! WebSocket-carrier acceptance: the node reaches a Hub over `GET /ws` alone.
//!
//! DESIGN.md section 6.1 allows client-to-server data over a WebSocket *or* over
//! HTTPS `POST`, and section 6.2 allows server-to-client data over a WebSocket,
//! SSE, or a bounded `POST` response. The shipped node used only the `POST /m`
//! plus `GET /api/stream` pair, which left a deployment that disables `POST /m` with no
//! carrier at all. This test pins the other choice end to end:
//!
//! ```text
//!   tcp client -> node's forward listener -> node
//!              -> Hub's GET /ws (both directions) -> Hub exit -> echo target
//! ```
//!
//! Nothing here is stubbed and nothing is faked: one real Hub and one real node
//! run in this process, the node is built with the WebSocket factory, and the
//! assertion is that bytes written by an ordinary TCP client come back. If the
//! bootstrap exchange, the bound upgrade and its `BindProof`, the Binary record
//! framing, or the close propagation regress, this fails — and a regression in
//! "does the Hub accept a WebSocket at all" shows up as the session never
//! reaching Ready.
//!
//! The Hub is left with its default `[[acl]]` posture except for the one rule the
//! flow needs: a loopback destination is only reachable through an explicit
//! `connect_address` rule naming its `host_cidr`, which is why the test writes
//! that rule rather than relying on the address being local.

#[path = "support/proxy.rs"]
mod proxy;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use proxy::{websocket_cutoff_proxy, CarrierRequests};
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions, WsTransportFactory};

const PSK: [u8; 32] = [0x5A; 32];

/// Installs a tracing subscriber once per test binary.
///
/// Without this a hung acceptance test produces no output at all, which is the
/// difference between a five-minute diagnosis and an afternoon.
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

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir() -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-ws-carrier-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
        panic!(
            "cannot create the scratch directory {}: {error}",
            dir.display()
        )
    });
    dir
}

/// A path in the form TOML needs on Windows: a backslash in a basic string is an
/// escape sequence, not a separator.
fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn bound_loopback() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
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

/// An echo target: whatever it reads, it writes straight back.
async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                if let Ok(read) = socket.read(&mut buffer).await {
                    if read > 0 {
                        let _ = socket.write_all(&buffer[..read]).await;
                        let _ = socket.flush().await;
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

async fn wait_until_ready(node: &Arc<Node>, hub_id: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    loop {
        if node
            .session(hub_id)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node never reached Ready on {hub_id} over the websocket carrier"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A persistent echo target that records accepts and delays replies long enough
/// for the originating POST to finish before the downlink becomes available.
async fn spawn_counted_echo_target(
    echo_delay: Duration,
) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            accepts_task.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if !echo_delay.is_zero() {
                                tokio::time::sleep(echo_delay).await;
                            }
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, accepts)
}

/// A forward carried entirely by `GET /ws` echoes a client's bytes back.
#[tokio::test]
async fn a_forward_is_carried_over_the_websocket_carrier() {
    init_tracing();
    let scratch = scratch_dir();
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    let target = spawn_echo_target().await;
    let target_port = target.port();

    // --- Hub -----------------------------------------------------------------
    let hub_listener = bound_loopback().await;
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-ws"
listen = "127.0.0.1:{hub_port}"
relay_allow = []

[[nodes]]
id = "node-ws"
key_id = "ws-1"
secret_file = "{key}"

# A loopback destination is only reachable through an explicit address rule, so
# the flow this test asserts needs one; everything else stays default-deny.
[[acl]]
caller = "node-ws"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
        key = toml_path(&key_path)
    );

    let server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // --- node ----------------------------------------------------------------
    let socks = free_port().await;
    let client_toml = format!(
        r#"
[client]
node_id = "node-ws"
socks_listen = "127.0.0.1:{socks}"
carrier = "ws"

[[servers]]
hub_id = "hub-ws"
url = "http://127.0.0.1:{hub_port}"
key_id = "ws-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

# The carrier is forced to the WebSocket factory rather than trusted to the
# document, so this test cannot pass by silently using `POST /m`; the POST
# fallback set is pinned to the same pair the rig's proxy counts.
[transport]
profiles = ["binary"]

# The destination is a raw address in the Hub's own view, which the Hub dials;
# the node never reaches the target itself on this path.
[[forwards]]
name = "to-echo"
listen = "127.0.0.1:0"
proto = "tcp"
hub = "auto"
destination = {{ type = "address", host = "127.0.0.1", port = {target_port} }}
"#,
        key = toml_path(&key_path)
    );

    let client_config =
        ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
    // The carrier is forced to the WebSocket factory rather than trusted to the
    // document, so this test cannot pass by silently using `POST /m`.
    let options = NodeOptions::default().with_transport(Arc::new(WsTransportFactory::new()));
    let node = Node::build(client_config, options).expect("the node must build");
    node.start().await.expect("the node must start");

    // Reaching Ready means the Hub accepted the `Auth` bootstrap *and* the bound
    // upgrade, because the node sends `Hello` only after both.
    wait_until_ready(&node, "hub-ws").await;
    assert_eq!(
        hub.session_count(),
        1,
        "the Hub must hold exactly the session this node authenticated over GET /ws"
    );

    // --- the actual assertion ------------------------------------------------
    let listen = node
        .forward_addr("to-echo")
        .expect("the forward listener must be bound");

    let payload = b"websocket carrier";
    let mut client = timeout(Duration::from_secs(20), TcpStream::connect(listen))
        .await
        .expect("connecting to the forward timed out")
        .expect("the forward listener must accept");

    client.write_all(payload).await.expect("write payload");
    client.flush().await.expect("flush payload");

    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
        .await
        .expect("the echo timed out: the websocket carrier did not carry bytes")
        .expect("the echo must arrive");
    assert_eq!(
        &echoed, payload,
        "bytes must survive node -> GET /ws -> Hub exit -> echo target and back"
    );

    // Section 5.5's periodic liveness check must be non-destructive on this
    // carrier: the Hub ends a session when a *bound* `GET /ws` socket ends, so a
    // health check that opened and dropped a second upgrade would kill the very
    // session it was checking. Probing the carrier in place has to leave both the
    // session and the Hub's lease intact.
    let session = node.session("hub-ws").expect("the session must exist");
    timeout(Duration::from_secs(10), session.health_check())
        .await
        .expect("the health check must not hang")
        .expect("the health check must succeed on a live websocket carrier");
    assert!(
        session.is_ready(),
        "a health check must not end the session"
    );
    assert_eq!(
        hub.session_count(),
        1,
        "the Hub must still hold the session after a health check"
    );

    // A second connection proves the first flow did not consume the carrier, and
    // that the health check left it working.
    let second = b"again";
    let mut client = timeout(Duration::from_secs(20), TcpStream::connect(listen))
        .await
        .expect("second connect timed out")
        .expect("the forward must accept again");
    client.write_all(second).await.expect("write payload");
    let mut echoed = vec![0u8; second.len()];
    timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
        .await
        .expect("the second echo timed out")
        .expect("the second echo must arrive");
    assert_eq!(&echoed, second);

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// A real established TCP flow survives WS loss, then SSE loss, using POST+SSE
/// followed by bounded POST-response fallback on the same session.
#[tokio::test]
async fn established_tcp_stream_survives_websocket_and_sse_loss_on_post_response_fallback() {
    init_tracing();
    let scratch = {
        let mut path = std::env::temp_dir();
        path.push(format!("wsnet-ws-fallback-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        path
    };
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let (target, target_accepts) = spawn_counted_echo_target(Duration::from_secs(1)).await;

    let hub_listener = bound_loopback().await;
    let hub_addr = hub_listener.local_addr().expect("Hub address");
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-ws"
listen = "127.0.0.1:{port}"
relay_allow = []

[[nodes]]
id = "node-ws"
key_id = "ws-1"
secret_file = "{key}"

[[acl]]
caller = "node-ws"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
        port = hub_addr.port(),
        key = toml_path(&key_path),
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("parse server config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load secrets");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("start Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let (cut_tx, cut_rx) = tokio::sync::watch::channel(false);
    let (sse_down_tx, sse_down_rx) = tokio::sync::watch::channel(false);
    let requests = Arc::new(CarrierRequests::default());
    let proxy_addr =
        websocket_cutoff_proxy(hub_addr, cut_rx, sse_down_rx, Arc::clone(&requests)).await;
    let socks = free_port().await;
    let client_toml = format!(
        r#"
[client]
node_id = "node-ws"
socks_listen = "127.0.0.1:{socks}"
carrier = "ws"

[[servers]]
hub_id = "hub-ws"
url = "http://{proxy}"
key_id = "ws-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

# The fallback set this test waits for is the `/m` POST pair the rig's proxy
# counts, so the carrier is pinned rather than inherited from the shipped
# default.
[transport]
profiles = ["binary"]
"#,
        socks = socks,
        proxy = proxy_addr,
        key = toml_path(&key_path),
    );
    let client_config = ClientConfig::from_toml(&client_toml).expect("parse client config");
    let options = NodeOptions::default().with_transport(Arc::new(WsTransportFactory::new()));
    let node = Node::build(client_config, options).expect("build node");
    node.start().await.expect("start node");
    wait_until_ready(&node, "hub-ws").await;
    let session = node.session("hub-ws").expect("authenticated session");
    assert_eq!(hub.session_count(), 1, "one authenticated Hub session");
    let owners = hub.carrier_owner_counts();
    assert_eq!(owners.websocket, 1, "one authenticated bootstrap WS owner");
    assert_eq!(owners.sse, 0, "no SSE owner before fallback");
    let initial_ws = requests.websocket.load(Ordering::SeqCst);
    assert!(initial_ws >= 2, "bootstrap and bound WS requests observed");
    assert_eq!(requests.websocket_bootstrap.load(Ordering::SeqCst), 1);
    assert!(requests.websocket_bound.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        requests.websocket_bootstrap_active.load(Ordering::SeqCst),
        1
    );
    assert_eq!(requests.websocket_bound_active.load(Ordering::SeqCst), 1);
    assert_eq!(
        requests.websocket_active.load(Ordering::SeqCst),
        2,
        "bootstrap and bound WebSocket requests are active before the cutoff"
    );

    let socks_addr = node.socks_addr().expect("SOCKS listener");
    let mut client = timeout(Duration::from_secs(10), TcpStream::connect(socks_addr))
        .await
        .expect("connect to SOCKS listener")
        .expect("SOCKS listener accepts");
    client.write_all(&[5, 1, 0]).await.expect("offer no-auth");
    let mut method = [0u8; 2];
    client
        .read_exact(&mut method)
        .await
        .expect("read SOCKS method");
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    match target.ip() {
        std::net::IpAddr::V4(address) => request.extend_from_slice(&address.octets()),
        std::net::IpAddr::V6(_) => panic!("the loopback target must be IPv4"),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    client
        .write_all(&request)
        .await
        .expect("send SOCKS CONNECT");
    let mut reply = [0u8; 10];
    client
        .read_exact(&mut reply)
        .await
        .expect("read SOCKS reply");
    assert_eq!(reply[1], 0, "the TCP stream is established before failure");
    assert_eq!(
        hub.active_stream_task_count(),
        1,
        "the Hub owns exactly one registered data-plane task for the TCP stream"
    );
    assert_eq!(hub.task_counts().stream_tasks, 1);
    assert_eq!(hub.task_counts().recovery_supervisors, 1);

    let before = b"before-websocket-loss";
    client
        .write_all(before)
        .await
        .expect("write pre-failure bytes");
    let mut echoed = vec![0; before.len()];
    timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("pre-failure echo timed out")
        .expect("pre-failure echo");
    assert_eq!(&echoed, before);
    assert_eq!(
        session.stream_count(),
        1,
        "the established stream remains installed"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "target accepted once before failover"
    );
    let auth_open_before = hub.auth_open_counts();
    assert_eq!(
        auth_open_before.auth_attempts, 1,
        "one Auth callback for this node"
    );
    assert_eq!(
        auth_open_before.opens_received, 1,
        "one Open callback for this TCP stream"
    );

    cut_tx.send(true).expect("signal WebSocket cutoff");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let owners = hub.carrier_owner_counts();
        if requests.post.load(Ordering::SeqCst) > 0
            && requests.sse.load(Ordering::SeqCst) > 0
            && requests.websocket_active.load(Ordering::SeqCst) == 0
            && requests.sse_active.load(Ordering::SeqCst) == 1
            && owners.websocket == 0
            && owners.sse == 1
            && session.is_ready()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "POST+SSE fallback did not bind"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        hub.session_count(),
        1,
        "fallback retains the authenticated Hub session"
    );
    assert_eq!(
        session.stream_count(),
        1,
        "fallback retains the existing node stream slot"
    );
    assert_eq!(
        hub.active_stream_task_count(),
        1,
        "fallback retains exactly the original Hub data-plane stream task"
    );
    assert_eq!(hub.task_counts().stream_tasks, 1);
    assert_eq!(
        hub.auth_open_counts(),
        auth_open_before,
        "carrier fallback must not issue another Auth or Open"
    );

    let after = b"after-websocket-loss";
    client
        .write_all(after)
        .await
        .expect("write post-failure bytes on same TCP flow");
    let mut echoed = vec![0; after.len()];
    timeout(Duration::from_secs(15), client.read_exact(&mut echoed))
        .await
        .expect("post-failure echo timed out")
        .expect("post-failure echo");
    assert_eq!(
        &echoed, after,
        "the original TCP stream must continue byte-for-byte"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "fallback must not redial the target"
    );
    assert_eq!(
        requests.websocket.load(Ordering::SeqCst),
        initial_ws,
        "no new WebSocket request/probe is allowed after POST+SSE fallback binds"
    );
    assert!(requests.post.load(Ordering::SeqCst) > 0);
    assert!(requests.sse.load(Ordering::SeqCst) > 0);

    sse_down_tx.send(true).expect("disable SSE at the proxy");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let owners = hub.carrier_owner_counts();
        if requests.post_empty.load(Ordering::SeqCst) > 0
            && requests.sse_closed.load(Ordering::SeqCst) > 0
            && requests.sse_active.load(Ordering::SeqCst) == 0
            && owners.websocket == 0
            && owners.sse == 0
            && session.is_ready()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "POST-response polling did not take over after SSE was refused; empty POSTs={}, SSE requests={}, SSE closes={}, POST requests={}, ready={}",
            requests.post_empty.load(Ordering::SeqCst),
            requests.sse.load(Ordering::SeqCst),
            requests.sse_closed.load(Ordering::SeqCst),
            requests.post.load(Ordering::SeqCst),
            session.is_ready()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let empty_polls_before_trigger = requests.post_empty.load(Ordering::SeqCst);
    let post_only = b"post-response-only-fallback";
    client
        .write_all(post_only)
        .await
        .expect("write after SSE is disabled");
    let mut echoed = vec![0; post_only.len()];
    timeout(Duration::from_secs(15), client.read_exact(&mut echoed))
        .await
        .expect("POST-response fallback echo timed out")
        .expect("POST-response fallback echo");
    assert_eq!(&echoed, post_only, "response-only POST must preserve bytes");
    assert!(
        requests.post_empty.load(Ordering::SeqCst) > empty_polls_before_trigger,
        "a delayed target downlink must arrive on an empty POST response"
    );
    assert_eq!(target_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(hub.session_count(), 1);
    assert_eq!(session.stream_count(), 1);
    let owners = hub.carrier_owner_counts();
    assert_eq!(owners.websocket, 0);
    assert_eq!(owners.sse, 0);
    assert!(
        Arc::ptr_eq(&session, &node.session("hub-ws").expect("same Hub session")),
        "carrier fallback preserves the authenticated session object and epoch"
    );
    assert_eq!(
        requests.websocket.load(Ordering::SeqCst),
        initial_ws,
        "response-only fallback must not probe WebSocket"
    );
    assert_eq!(requests.websocket_active.load(Ordering::SeqCst), 0);
    assert_eq!(
        hub.active_stream_task_count(),
        1,
        "POST-response fallback still uses one Hub stream task"
    );
    assert_eq!(hub.task_counts().stream_tasks, 1);
    assert_eq!(
        requests.websocket_bootstrap_active.load(Ordering::SeqCst),
        0
    );
    assert_eq!(requests.websocket_bound_active.load(Ordering::SeqCst), 0);
    assert_eq!(requests.sse_active.load(Ordering::SeqCst), 0);
    assert_eq!(hub.auth_open_counts(), auth_open_before);
    assert!(requests.post_empty.load(Ordering::SeqCst) > 0);

    client
        .shutdown()
        .await
        .expect("half-close the original TCP client stream");
    let mut eof = [0u8; 1];
    let read = timeout(Duration::from_secs(10), client.read(&mut eof))
        .await
        .expect("the original TCP stream must finish after its half-close")
        .expect("read TCP stream EOF");
    assert_eq!(read, 0, "the old stream closes; it is never redialed");
    let cleanup_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while hub.active_stream_task_count() != 0 || hub.task_counts().stream_tasks != 0 {
        assert!(
            tokio::time::Instant::now() < cleanup_deadline,
            "Hub stream task did not retire after the TCP stream closed"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(target_accepts.load(Ordering::SeqCst), 1);

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// RFC 6455 fragments are reassembled by tungstenite before the application sees
/// a binary message; TCP read boundaries never become wsnet envelope boundaries.
#[tokio::test]
async fn randomized_websocket_frame_fragments_reassemble_byte_for_byte() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::protocol::frame::{
        coding::{Data, OpCode},
        Frame,
    };
    use tokio_tungstenite::tungstenite::Message;

    let listener = bound_loopback().await;
    let address = listener.local_addr().unwrap();
    let payload: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
    let server_payload = payload.clone();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut websocket = tokio_tungstenite::accept_async(tcp).await.unwrap();

        let mut cursor = 0usize;
        let mut seed = 0xA076_1D64_78BD_642Fu64;
        let mut first = true;
        while cursor < server_payload.len() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let end = (cursor + (seed as usize % 113 + 1)).min(server_payload.len());
            let opcode = if first {
                OpCode::Data(Data::Binary)
            } else {
                OpCode::Data(Data::Continue)
            };
            let is_final = end == server_payload.len();
            websocket
                .send(Message::Frame(Frame::message(
                    server_payload[cursor..end].to_vec(),
                    opcode,
                    is_final,
                )))
                .await
                .unwrap();
            first = false;
            cursor = end;
        }
    });

    let url = format!("ws://{address}");
    let (mut websocket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let received = timeout(Duration::from_secs(5), websocket.next())
        .await
        .expect("fragmented message must arrive")
        .expect("websocket must remain open")
        .expect("fragmentation must be valid");
    assert_eq!(received, Message::Binary(payload));
    server.await.unwrap();
}
