//! A Local Forward must recover when its service comes back (DESIGN.md §5.5, §7.6;
//! USAGE.md §7 step 5).
//!
//! A forward that reported `OFFLINE` fast-fails every new connection from then on,
//! and nothing used to clear that verdict: the directory learned that the service
//! was advertised again, but no code re-evaluated the forward, so a re-registered
//! service stayed unreachable until the node was restarted. `ForwardState::is`
//! what gates `allows_open()`, so the state transition *is* the behaviour.
//!
//! The order matters: the caller starts first, while no service is advertised, so
//! its forward begins `OFFLINE` and the test asserts the recovery direction
//! (`OFFLINE → BOUND`) rather than a transition that never happens.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

const PSK: [u8; 32] = [0x6D; 32];

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-fwd-{}-{name}", std::process::id()));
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

async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo target");
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            drop(socket);
        }
    });
    addr
}

async fn start_node(document: &str) -> Arc<Node> {
    let config = ClientConfig::from_toml(document).expect("the client configuration must parse");
    let node = Node::build(config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    while !node
        .session("hub-a")
        .is_some_and(|session| session.is_ready())
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node never reached Ready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    node
}

/// The forward's state as the CLI reports it (`BOUND`, `READY`, `OFFLINE`, ...).
fn forward_state(node: &Arc<Node>, name: &str) -> Option<String> {
    node.runtime()
        .forwards()
        .and_then(|manager| manager.state(name))
        .map(|state| state.as_str().to_string())
}

/// Waits for a forward to reach one state, or fails with the last one seen.
async fn wait_for_forward(node: &Arc<Node>, name: &str, wanted: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let state = forward_state(node, name);
        if state.as_deref() == Some(wanted) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the forward never became {wanted}; it is {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_forward_recovers_when_its_service_is_published_again() {
    // Opt-in observation only: retain startup ordering and the original deadline.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scratch = scratch_dir("recovery");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = []

[[nodes]]
id = "publisher"
key_id = "pub-1"
secret_file = "{key}"

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

# The Hub filters its snapshot by the caller's ACL (§9.3), so without this rule
# the directory would stay empty and the forward would rightly stay offline.
[[acl]]
caller = "caller"
action = "connect_service"
node = "publisher"
service = "web"
allow = true
"#
    );
    let server =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let mut secrets = NodeSecrets::new();
    secrets.insert("publisher", "pub-1", wsnet_crypto::Psk::from_bytes(PSK));
    secrets.insert("caller", "call-1", wsnet_crypto::Psk::from_bytes(PSK));
    let hub = Arc::new(Hub::new(server, secrets).expect("the hub must build"));
    let serving = Arc::clone(&hub);
    let hub_task = tokio::spawn(async move {
        let _ = serving.serve(hub_listener).await;
    });

    let listen = free_port().await;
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
name = "a-web"
listen = "127.0.0.1:{listen}"
proto = "tcp"
hub = "auto"
destination = {{ type = "service", node = "publisher", name = "web" }}
"#
    ))
    .await;

    // Nothing is published yet, and the directory says so positively. The
    // forward must not keep pretending the service exists.
    wait_for_forward(&caller, "a-web", "OFFLINE").await;

    // The publisher arrives and advertises the service. The Hub broadcasts a new
    // snapshot, and that is what has to bring the forward back.
    let publisher_socks = free_port().await;
    let publisher = start_node(&format!(
        r#"
[client]
node_id = "publisher"
socks_listen = "127.0.0.1:{publisher_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "pub-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:{}"
"#,
        target.port()
    ))
    .await;

    wait_for_forward(&caller, "a-web", "BOUND").await;

    // And the reverse direction is still a directory question, not a latch: when
    // the publisher withdraws again the forward stops accepting new connections.
    let _ = publisher.mark_hub_offline("hub-a");
    wait_for_forward(&caller, "a-web", "OFFLINE").await;

    caller.shutdown();
    publisher.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// A name advertised under **another protocol** is not a usable target for a forward.
///
/// `PeerList` entries carry the protocol the publisher registered, and the Hub keys a
/// service by `(node, name)` rather than by protocol — so `publisher/web` published as UDP
/// is a *single* entry that a TCP forward reads as "it is there". The old check was exactly
/// that (`directory.contains`), so the listener reported `READY`, accepted connections, and
/// then failed every one of them at the publisher, which refuses a TCP `Open` for a UDP
/// service. That is the worst shape of wrong: the listener looks healthy, the refusal is
/// remote and per-connection, and nothing on the caller's side says why.
///
/// The test drives the real Hub and two real nodes, and flips the publisher between the two
/// protocols so both directions are covered — a version that only ever went UPSTREAM →
/// OFFLINE would pass on a latch that never recovers.
#[tokio::test]
async fn a_service_advertised_under_another_protocol_leaves_the_forward_offline() {
    let scratch = scratch_dir("proto-mismatch");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = []

[[nodes]]
id = "publisher"
key_id = "pub-1"
secret_file = "{key}"

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[acl]]
caller = "caller"
action = "connect_service"
node = "publisher"
service = "web"
allow = true
"#
    );
    let server =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let mut secrets = NodeSecrets::new();
    secrets.insert("publisher", "pub-1", wsnet_crypto::Psk::from_bytes(PSK));
    secrets.insert("caller", "call-1", wsnet_crypto::Psk::from_bytes(PSK));
    let hub = Arc::new(Hub::new(server, secrets).expect("the hub must build"));
    let serving = Arc::clone(&hub);
    let hub_task = tokio::spawn(async move {
        let _ = serving.serve(hub_listener).await;
    });

    let listen = free_port().await;
    let caller_socks = free_port().await;
    // The caller's listener is TCP, so the `Open` it drives is TCP.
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
name = "a-web"
listen = "127.0.0.1:{listen}"
proto = "tcp"
hub = "auto"
destination = {{ type = "service", node = "publisher", name = "web" }}
"#
    ))
    .await;

    // The publisher registers `web` as UDP. The name is in the snapshot, and the caller's
    // TCP listener must still not claim it.
    let publisher_socks = free_port().await;
    // `udp_enabled` is what lets a node *publish* a UDP service at all (the configuration
    // layer refuses the combination otherwise), so it is part of the setup rather than an
    // accident of it.
    let publisher = start_node(&format!(
        r#"
[client]
node_id = "publisher"
socks_listen = "127.0.0.1:{publisher_socks}"
udp_enabled = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "pub-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[services]]
name = "web"
proto = "udp"
target = "127.0.0.1:{}"
"#,
        target.port()
    ))
    .await;

    // The directory really did learn about the service — otherwise this test would pass
    // because nothing arrived, not because the protocol was compared.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    loop {
        let advertised = caller
            .runtime()
            .directory("hub-a")
            .is_some_and(|directory| directory.contains("publisher", "web"));
        if advertised {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stub never advertised the UDP service, so nothing was compared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        forward_state(&caller, "a-web").as_deref(),
        Some("OFFLINE"),
        "a name published under another protocol must not make the listener usable"
    );

    // And a connection to it is refused locally, without dialling the publisher at all.
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", listen))
        .await
        .expect("the listener is bound, so the socket connects");
    let mut buffer = [0u8; 4];
    let read = tokio::time::timeout(Duration::from_secs(15), client.read(&mut buffer))
        .await
        .expect("read timed out")
        .expect("read failed");
    assert_eq!(
        read, 0,
        "an unusable advertisement must close the connection"
    );

    // Now the publisher re-registers the same name as TCP. The forward has to recover,
    // which is what makes this a comparison rather than a latch.
    let _ = publisher.mark_hub_offline("hub-a");
    publisher.shutdown();
    let publisher_socks = free_port().await;
    let publisher = start_node(&format!(
        r#"
[client]
node_id = "publisher"
socks_listen = "127.0.0.1:{publisher_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "pub-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:{}"
"#,
        target.port()
    ))
    .await;
    wait_for_forward(&caller, "a-web", "BOUND").await;

    caller.shutdown();
    publisher.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
