//! Multi-hop chains, end to end (DESIGN.md sections 7.1 and 7.6).
//!
//! Section 7.1 fixes the shape of a chain:
//!
//! > `via=[]` 在 Hub 出口；`via=[A]` 在 A 出口；`via=[A,B]` 路径为 client→H→A→H→B→target。
//! > v1 是同 Hub 星型回转链，不是任意 mesh
//!
//! So `via=[A]` moves the *exit* to A: the Hub does not dial the target, A does,
//! in A's own view and under A's own policy. That is what this file proves against
//! a real Hub and two real nodes — the Hub's ACL authorises the chain edge, and A's
//! own `allow_node_address` allowlist is the second, independent gate that section
//! 9.3 requires ("出口节点独立校验本地策略").
//!
//! The Hub's own unit and integration tests cover chain *validation* (loops,
//! duplicates, the hop budget, and the two-gate rule); this covers the chain that
//! is actually carried.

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
use wsnet_socks::Command;
use wsnet_socks::{encode_target, encode_udp_datagram, SocksTarget};

const PSK: [u8; 32] = [0x3D; 32];

/// Installs a tracing subscriber once per test binary, so a hang speaks.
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

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-multihop-{}-{name}", std::process::id()));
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
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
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
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo target");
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
            "the node never reached Ready on {hub_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn start_node(document: &str) -> Arc<Node> {
    let config = ClientConfig::from_toml(document).expect("the client configuration must parse");
    let node = Node::build(config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    wait_until_ready(&node, "hub-a").await;
    node
}

/// Sends `payload` through `listen` and requires exactly those bytes back.
async fn echo_through(listen: std::net::SocketAddr, payload: &[u8]) {
    let mut client = timeout(Duration::from_secs(20), TcpStream::connect(listen))
        .await
        .expect("connecting to the forward timed out")
        .expect("the forward listener must accept");
    client.write_all(payload).await.expect("write payload");
    client.flush().await.expect("flush payload");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
        .await
        .expect("the echo timed out: the chain did not carry bytes")
        .expect("the echo must arrive");
    assert_eq!(&echoed, payload, "bytes must survive the chain and back");
}

/// `via = [hop]` with a plain address moves the dial to the hop.
///
/// The Hub is configured so it *cannot* dial the target itself in the chain's
/// sense: the only `connect_address` rule is written with `via` in mind and there is
/// no rule letting the Hub dial without a hop. A successful flow therefore proves
/// the exit really was the hop rather than the Hub quietly dialling directly.
///
/// The destination is a plain `AddressTarget` and the hop is named only in `via`,
/// which is the shape the design's own chain validator requires: `via` names the
/// *intermediate* nodes, so naming the exit there as well is rejected as
/// `DestinationInPath`.
#[tokio::test]
async fn a_single_hop_chain_moves_the_exit_to_the_hop() {
    init_tracing();
    let scratch = scratch_dir("single");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;
    let target_port = target.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
# Section 9.3: relaying through `hop` is a capability switch, and the `relay` rule
# below is the per-edge permit. Both are required.
relay_allow = ["hop"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop"
key_id = "hop-1"
secret_file = "{key}"

# The Hub authorises the chain edge...
[[acl]]
caller = "caller"
action = "relay"
node = "hop"
allow = true

# ...and the target. A loopback address needs a `host_cidr` rule in this Hub's
# egress policy, so this rule is both the target permit and the section 9.3
# allowlist entry.
[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // --- hop -----------------------------------------------------------------
    // Section 9.3: the exit node's own allowlist is the second gate.
    let hop_socks = free_port().await;
    let hop = start_node(&format!(
        r#"
[client]
node_id = "hop"
socks_listen = "127.0.0.1:{hop_socks}"
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "hop-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    // --- caller --------------------------------------------------------------
    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[forwards]]
name = "through-hop"
listen = "127.0.0.1:0"
proto = "tcp"
hub = "auto"
via = ["hop"]
destination = {{ type = "address", host = "127.0.0.1", port = {target_port} }}
"#
    ))
    .await;

    let listen = caller
        .forward_addr("through-hop")
        .expect("the caller's forward listener must be bound");
    echo_through(listen, b"single hop").await;

    caller.shutdown();
    hop.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// A chain whose exit node has not authorised the address stays refused.
///
/// This is the negative half of the same property: the Hub's permit is not enough,
/// because section 9.3 makes the exit node check its own policy again. Without this
/// test, the second gate could be deleted and the positive test above would still
/// pass.
#[tokio::test]
async fn a_chain_whose_exit_has_not_authorised_the_address_is_refused() {
    init_tracing();
    let scratch = scratch_dir("denied");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;
    let target_port = target.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop"
key_id = "hop-1"
secret_file = "{key}"

[[acl]]
caller = "caller"
action = "relay"
node = "hop"
allow = true

[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // The hop has no `allow_node_address`, so it refuses the address even though
    // the Hub permitted it.
    let hop_socks = free_port().await;
    let hop = start_node(&format!(
        r#"
[client]
node_id = "hop"
socks_listen = "127.0.0.1:{hop_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "hop-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[forwards]]
name = "through-hop"
listen = "127.0.0.1:0"
proto = "tcp"
hub = "auto"
via = ["hop"]
destination = {{ type = "address", host = "127.0.0.1", port = {target_port} }}
"#
    ))
    .await;

    let listen = caller
        .forward_addr("through-hop")
        .expect("the caller's forward listener must be bound");

    // The local forward reports the refusal by closing the connection rather than
    // by dialling anything directly, so the client sees an immediate end of stream
    // and never a byte of the target's echo.
    let mut client = timeout(Duration::from_secs(20), TcpStream::connect(listen))
        .await
        .expect("connect timed out")
        .expect("the forward listener must accept");
    client.write_all(b"denied").await.expect("write");
    let mut echoed = Vec::new();
    timeout(Duration::from_secs(20), client.read_to_end(&mut echoed))
        .await
        .expect("the refusal must close the connection instead of hanging")
        .expect("read");
    assert!(
        echoed.is_empty(),
        "a refused chain must not carry target bytes, got {echoed:?}"
    );

    caller.shutdown();
    hop.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// `via = [hop1, hop2]` is client→H→hop1→H→hop2→target, and each hop must consent.
///
/// This is the path section 7.1 calls a star-shaped return chain: `hop1` is not an
/// exit, so it hands the flow back to the Hub with `hop2` still to run. The Hub is
/// given no way to dial the target without going through both hops, and `hop1` is
/// the node whose local `relay_forward` switch is exercised.
#[tokio::test]
async fn a_two_hop_chain_returns_through_the_hub_at_each_hop() {
    init_tracing();
    let scratch = scratch_dir("two");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;
    let target_port = target.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop1", "hop2"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop1"
key_id = "h1-1"
secret_file = "{key}"

[[nodes]]
id = "hop2"
key_id = "h2-1"
secret_file = "{key}"

# Every relay edge needs its own permit (section 7.6), including the one from the
# first hop to the second.
[[acl]]
caller = "caller"
action = "relay"
node = "hop1"
allow = true

[[acl]]
caller = "caller"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "hop1"
action = "relay"
node = "hop2"
allow = true

# The target is the second hop's exit, so `hop1` needs no address rule at all.
[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true

# Section 7.6: "多跳还需每条 relay edge 的独立 permit". The flow `hop1` hands back
# to the Hub is a *new* `Open` whose caller is `hop1`, so it needs a permit of its
# own — the caller's own rule grants nothing to an intermediate node, which is what
# keeps a hop from inheriting authority it was never given.
[[acl]]
caller = "hop1"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // hop1 consents to carrying another caller's chain; hop2 is the exit.
    let hop1_socks = free_port().await;
    let hop1 = start_node(&format!(
        r#"
[client]
node_id = "hop1"
socks_listen = "127.0.0.1:{hop1_socks}"
relay_forward = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h1-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let hop2_socks = free_port().await;
    let hop2 = start_node(&format!(
        r#"
[client]
node_id = "hop2"
socks_listen = "127.0.0.1:{hop2_socks}"
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h2-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[forwards]]
name = "through-two"
listen = "127.0.0.1:0"
proto = "tcp"
hub = "auto"
via = ["hop1", "hop2"]
destination = {{ type = "address", host = "127.0.0.1", port = {target_port} }}
"#
    ))
    .await;

    let listen = caller
        .forward_addr("through-two")
        .expect("the caller's forward listener must be bound");
    echo_through(listen, b"two hops").await;

    caller.shutdown();
    hop1.shutdown();
    hop2.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// A hop that has not consented refuses to carry the chain.
///
/// The Hub permits the whole chain, so the only thing that can stop this flow is
/// `hop1`'s own `relay_forward` switch being off. That is the local-consent half of
/// section 9.3 for an intermediate node, and it is what stops a Hub from conscripting
/// a node as a hop.
#[tokio::test]
async fn a_hop_that_has_not_consented_refuses_to_carry_the_chain() {
    init_tracing();
    let scratch = scratch_dir("nohop");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;
    let target_port = target.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop1", "hop2"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop1"
key_id = "h1-1"
secret_file = "{key}"

[[nodes]]
id = "hop2"
key_id = "h2-1"
secret_file = "{key}"

[[acl]]
caller = "caller"
action = "relay"
node = "hop1"
allow = true

[[acl]]
caller = "caller"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "hop1"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // hop1 has no `relay_forward`, so it must refuse to continue the chain.
    let hop1_socks = free_port().await;
    let hop1 = start_node(&format!(
        r#"
[client]
node_id = "hop1"
socks_listen = "127.0.0.1:{hop1_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h1-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let hop2_socks = free_port().await;
    let hop2 = start_node(&format!(
        r#"
[client]
node_id = "hop2"
socks_listen = "127.0.0.1:{hop2_socks}"
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h2-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[forwards]]
name = "through-two"
listen = "127.0.0.1:0"
proto = "tcp"
hub = "auto"
via = ["hop1", "hop2"]
destination = {{ type = "address", host = "127.0.0.1", port = {target_port} }}
"#
    ))
    .await;

    let listen = caller
        .forward_addr("through-two")
        .expect("the caller's forward listener must be bound");

    let mut client = timeout(Duration::from_secs(20), TcpStream::connect(listen))
        .await
        .expect("connect timed out")
        .expect("the forward listener must accept");
    client.write_all(b"no consent").await.expect("write");
    let mut echoed = Vec::new();
    timeout(Duration::from_secs(20), client.read_to_end(&mut echoed))
        .await
        .expect("the refusal must close the connection instead of hanging")
        .expect("read");
    assert!(
        echoed.is_empty(),
        "an unconsenting hop must not carry bytes, got {echoed:?}"
    );

    caller.shutdown();
    hop1.shutdown();
    hop2.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// Runs the RFC 1928 UDP ASSOCIATE handshake and returns the controlling TCP
/// connection plus the relay address the node advertised.
///
/// The controlling connection has to stay open: section 7.4 binds the association
/// to it, so dropping it ends the association.
async fn udp_associate(
    addr: std::net::SocketAddr,
) -> Result<(TcpStream, std::net::SocketAddr), u8> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .expect("connect timed out")
        .expect("connect");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x00], "the node must accept no-auth");

    let mut request = vec![0x05, Command::UdpAssociate.as_u8(), 0x00];
    encode_target(
        &SocksTarget::Ip("127.0.0.1".parse().expect("loopback")),
        &mut request,
    )
    .expect("encode target");
    request.extend_from_slice(&0u16.to_be_bytes());
    stream.write_all(&request).await.expect("request");

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[0], 0x05);
    let code = head[1];
    let mut body = [0u8; 6];
    stream.read_exact(&mut body).await.expect("reply body");
    if code != 0 {
        return Err(code);
    }
    let bind = std::net::SocketAddr::new(
        std::net::IpAddr::from([body[0], body[1], body[2], body[3]]),
        u16::from_be_bytes([body[4], body[5]]),
    );
    Ok((stream, bind))
}

/// One client datagram, header included.
fn udp_datagram(target: &SocksTarget, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_udp_datagram(target, port, payload, &mut out).expect("encode datagram");
    out
}

/// A datagram chain exits at the node the route names — over UDP, never over TCP.
///
/// This test used to assert the opposite, and the history is the point. `plan_inbound`
/// never read `Open.proto` and `serve_inbound` called `TcpStream::connect`, so a UDP
/// route whose exit was a node connected a *TCP* socket to the UDP port and dropped
/// every datagram with nothing reported anywhere. The refusal that pinned that defect
/// is gone because the exit exists, so the test now asserts the end-to-end delivery
/// that replaces it. The anti-assertion is kept exactly as it was, because it is the
/// one that would catch a regression to a wrong-transport dial: the target is a UDP
/// socket, so a TCP connection on that port number is proof the wrong transport was
/// used. The counter must stay zero *while* the datagram round-trips.
#[tokio::test]
async fn a_udp_route_exits_at_a_node_over_udp_and_never_over_tcp() {
    init_tracing();
    let scratch = scratch_dir("udp-exit");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    // A real UDP echo, plus a TCP listener on the *same port number* that counts
    // anything connecting to it. The counter is what fails on a wrong-transport dial.
    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the udp echo");
    let target_port = udp_echo.local_addr().expect("echo addr").port();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((len, from)) = udp_echo.recv_from(&mut buffer).await {
            if udp_echo.send_to(&buffer[..len], from).await.is_err() {
                break;
            }
        }
    });
    let tcp_probe = TcpListener::bind(("127.0.0.1", target_port))
        .await
        .expect("a tcp listener can share a port number with a udp socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((socket, _)) = tcp_probe.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop"
key_id = "hop-1"
secret_file = "{key}"

# The Hub authorises the chain edge and a *udp* rule for the target, so the Hub is
# not what refuses this: the exit node is.
[[acl]]
caller = "caller"
action = "relay"
node = "hop"
allow = true

[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "udp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let hop_socks = free_port().await;
    let hop = start_node(&format!(
        r#"
[client]
node_id = "hop"
socks_listen = "127.0.0.1:{hop_socks}"
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "hop-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"
udp_enabled = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

# The chain names `hop` as the exit for this datagram target, so the leg reaches
# `hop` as an inbound open with `proto = "udp"`.
[[router.rules]]
match = ["cidr:127.0.0.1/32"]
via = ["hop"]
"#
    ))
    .await;

    let socks = caller
        .socks_addr()
        .expect("the caller must have bound socks5");
    let (control, bind) = udp_associate(socks)
        .await
        .expect("datagram inbound is enabled on the caller");
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("client bind");
    for _ in 0..3 {
        client
            .send_to(
                &udp_datagram(
                    &SocksTarget::Ip("127.0.0.1".parse().expect("loopback")),
                    target_port,
                    b"through the chain",
                ),
                bind,
            )
            .await
            .expect("send");
        // The same payload every time, so a late answer from an earlier attempt is
        // not mistaken for the current one.
        let mut buffer = vec![0u8; 2048];
        let (len, _) =
            match tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer)).await
            {
                Ok(Ok(answer)) => answer,
                Ok(Err(error)) => panic!("recv failed: {error}"),
                Err(_) => {
                    // Reported with the counter, so a failure says *which* wrong thing
                    // happened: nothing came back, or something did over TCP.
                    assert_eq!(
                        accepts.load(Ordering::SeqCst),
                        0,
                        "the hop dialled the udp target over tcp"
                    );
                    panic!("no datagram came back through the chain");
                }
            };
        // The SOCKS5 reply header is variable length, so the payload is checked as
        // the suffix: what this test is about is that the datagram came back through
        // the chain at all, and the header shape is pinned where it is decoded
        // (`udp_associate.rs`).
        assert!(
            buffer[..len].ends_with(b"through the chain"),
            "the answer must be the echoed payload, got {:?}",
            &buffer[..len]
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the hop must answer the leg over udp, never by dialling the udp port over tcp"
    );

    drop(control);
    caller.shutdown();
    hop.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// A two-hop chain over UDP: `hop1` must *relay* a datagram leg, not exit it.
///
/// This is the datagram counterpart of `a_two_hop_chain_returns_through_the_hub_at_each_hop`,
/// and it exists because a chain is the one path where a hop has to move a leg it did
/// not originate. §7.4 keeps datagrams out of the byte path, so the byte pump a TCP hop
/// uses moves nothing here: before `relay_datagram_leg`, a UDP leg with hops left was
/// refused outright ("this node cannot relay a datagram leg"), which was honest but made
/// a UDP chain impossible to build at all.
///
/// Two facts make the pass meaningful rather than decorative:
///
/// * `hop1` is given **no `allow_node_address` at all**, so if it treated the leg as its
///   own exit it would refuse the target — the same construction the TCP test uses. A
///   datagram that arrives therefore travelled as a *relayed* datagram.
/// * `hop1` is the only node with `relay_forward = true`, so it is the node whose local
///   consent this exercises, and the Hub cannot conscript it.
#[tokio::test]
async fn a_two_hop_chain_relays_a_datagram_leg_through_the_first_hop() {
    init_tracing();
    let scratch = scratch_dir("udp-two");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    // A real UDP echo, plus a TCP listener on the same port number that counts
    // connections: a TCP dial of a datagram leg is the one failure this test must not
    // mistake for a timeout.
    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the udp echo");
    let target_port = udp_echo.local_addr().expect("echo addr").port();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((len, from)) = udp_echo.recv_from(&mut buffer).await {
            if udp_echo.send_to(&buffer[..len], from).await.is_err() {
                break;
            }
        }
    });
    let tcp_probe = TcpListener::bind(("127.0.0.1", target_port))
        .await
        .expect("a tcp listener can share a port number with a udp socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((socket, _)) = tcp_probe.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop1", "hop2"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop1"
key_id = "h1-1"
secret_file = "{key}"

[[nodes]]
id = "hop2"
key_id = "h2-1"
secret_file = "{key}"

# Every relay edge needs its own permit (section 7.6), including the one from the
# first hop back to the Hub.
[[acl]]
caller = "caller"
action = "relay"
node = "hop1"
allow = true

[[acl]]
caller = "caller"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "hop1"
action = "relay"
node = "hop2"
allow = true

# The target is hop2's exit. `hop1` gets no address rule at all, so a datagram that
# arrives can only have been relayed by it.
[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "udp"
allow = true

[[acl]]
caller = "hop1"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "udp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let hop1_socks = free_port().await;
    let hop1 = start_node(&format!(
        r#"
[client]
node_id = "hop1"
socks_listen = "127.0.0.1:{hop1_socks}"
relay_forward = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h1-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let hop2_socks = free_port().await;
    let hop2 = start_node(&format!(
        r#"
[client]
node_id = "hop2"
socks_listen = "127.0.0.1:{hop2_socks}"
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h2-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"
udp_enabled = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[router.rules]]
match = ["cidr:127.0.0.1/32"]
via = ["hop1", "hop2"]
"#
    ))
    .await;

    let socks = caller
        .socks_addr()
        .expect("the caller must have bound socks5");
    let (control, bind) = udp_associate(socks)
        .await
        .expect("datagram inbound is enabled on the caller");
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("client bind");
    let payload = b"two hops by datagram";
    let mut answered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    while tokio::time::Instant::now() < deadline {
        client
            .send_to(
                &udp_datagram(
                    &SocksTarget::Ip("127.0.0.1".parse().expect("loopback")),
                    target_port,
                    payload,
                ),
                bind,
            )
            .await
            .expect("send");
        let mut buffer = vec![0u8; 2048];
        match tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buffer)).await
        {
            Ok(Ok((len, _))) if buffer[..len].ends_with(payload) => {
                answered = true;
                break;
            }
            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {}
        }
    }
    assert!(
        answered,
        "the datagram never came back through hop1: a hop must relay a datagram leg"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "a datagram leg must never be dialled over tcp"
    );

    drop(control);
    caller.shutdown();
    hop1.shutdown();
    hop2.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
