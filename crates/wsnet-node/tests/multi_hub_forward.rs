//! Production-Hub acceptance for Local Forward's Auto and pinned Hub choices.
//!
//! Each production Hub has a real registry and data plane. Publishers connect to
//! only one Hub and point at distinct tagged TCP targets; the client connects to
//! both. Thus a tag and target accept count identify the Hub that actually carried
//! the flow, rather than a test stub's claimed identity.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_forward::ForwardSpec;
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};
use wsnet_routing::{Destination, Proto};

const PSK: [u8; 32] = [0x6B; 32];

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir() -> PathBuf {
    let path = std::env::temp_dir().join(format!("wsnet-multi-hub-forward-{}", std::process::id()));
    std::fs::create_dir_all(&path).expect("create isolated test directory");
    path
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn bind_loopback() -> TcpListener {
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
        let listener = bind_loopback().await;
        let port = listener.local_addr().expect("listener address").port();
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

fn hub_config(
    hub_id: &str,
    port: u16,
    publisher_id: &str,
    key_path: &std::path::Path,
) -> ServerConfig {
    let key = toml_path(key_path);
    let address_rule = if hub_id == "hub-b" {
        r#"
[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#
    } else {
        ""
    };
    let toml = format!(
        r#"
[server]
hub_id = "{hub_id}"
listen = "127.0.0.1:{port}"
relay_allow = []

[[nodes]]
id = "client-a"
key_id = "shared"
secret_file = "{key}"

[[nodes]]
id = "{publisher_id}"
key_id = "shared"
secret_file = "{key}"

[[acl]]
caller = "client-a"
action = "connect_service"
node = "{publisher_id}"
service = "web"
allow = true
"#
    );
    let toml = format!("{toml}{address_rule}");
    ServerConfig::from_toml(&toml).expect("valid production Hub config")
}

async fn start_hub(
    hub_id: &str,
    publisher_id: &str,
    key_path: &std::path::Path,
) -> (Arc<Hub>, JoinHandle<()>, u16) {
    let listener = bind_loopback().await;
    let port = listener.local_addr().expect("Hub address").port();
    let config = hub_config(hub_id, port, publisher_id, key_path);
    let secrets = NodeSecrets::from_server_config(&config).expect("load Hub secrets");
    let hub = Arc::new(Hub::new(config, secrets).expect("create production Hub"));
    let serving_hub = Arc::clone(&hub);
    let task = tokio::spawn(async move {
        serving_hub
            .serve(listener)
            .await
            .expect("production Hub serve");
    });
    (hub, task, port)
}

async fn node_config(
    node_id: &str,
    secret_path: &std::path::Path,
    endpoints: &[(&str, u16)],
    service: Option<(&str, &str)>,
) -> ClientConfig {
    let socks_port = free_port().await;
    let mut toml = format!(
        "[client]\nnode_id = \"{node_id}\"\nsocks_listen = \"127.0.0.1:{socks_port}\"\nudp_enabled = false\n\n[router]\nfinal = \"server\"\n"
    );
    let key = toml_path(secret_path);
    for (hub_id, port) in endpoints {
        toml.push_str(&format!(
            "\n[[servers]]\nhub_id = \"{hub_id}\"\nurl = \"http://127.0.0.1:{port}\"\nkey_id = \"shared\"\nsecret_file = \"{key}\"\npriority = {}\n",
            endpoints.iter().position(|(id, _)| id == hub_id).unwrap_or(0) + 1
        ));
    }
    if let Some((name, target)) = service {
        toml.push_str(&format!(
            "\n[[services]]\nname = \"{name}\"\nproto = \"tcp\"\ntarget = \"{target}\"\n"
        ));
    }
    ClientConfig::from_toml(&toml).expect("valid node config")
}

async fn wait_ready(node: &Arc<Node>, hub_id: &str) {
    timeout(Duration::from_secs(20), async {
        loop {
            if node
                .session(hub_id)
                .is_some_and(|session| session.is_ready())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("node did not become Ready on {hub_id}"));
}

async fn wait_directory(node: &Arc<Node>, hub_id: &str, publisher: &str, present: bool) {
    timeout(Duration::from_secs(10), async {
        loop {
            let found = node
                .directory(hub_id)
                .is_some_and(|directory| directory.contains(publisher, "web"));
            if found == present {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("directory state for {publisher}/web on {hub_id} did not become {present}")
    });
}

async fn spawn_tagged_target(
    tag: &'static [u8],
    request_len: usize,
) -> (std::net::SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = bind_loopback().await;
    let address = listener.local_addr().expect("target address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = vec![0; request_len];
                if socket.read_exact(&mut request).await.is_ok() {
                    let _ = socket.write_all(tag).await;
                    let _ = socket.write_all(&request).await;
                    let _ = socket.flush().await;
                }
            });
        }
    });
    (address, accepted, task)
}

async fn spawn_udp_target(
    tag: &'static [u8],
) -> (std::net::SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let address = socket.local_addr().expect("UDP target address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_535];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            count.fetch_add(1, Ordering::SeqCst);
            let mut response = tag.to_vec();
            response.extend_from_slice(&buffer[..len]);
            if socket.send_to(&response, peer).await.is_err() {
                break;
            }
        }
    });
    (address, accepted, task)
}

async fn round_trip(address: std::net::SocketAddr, payload: &[u8], tag: &[u8]) -> Vec<u8> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(address))
        .await
        .expect("local forward accept timed out")
        .expect("connect to local forward");
    stream.write_all(payload).await.expect("write full payload");
    stream.flush().await.expect("flush payload");
    let mut response = vec![0; tag.len() + payload.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut response))
        .await
        .expect("target response timed out")
        .expect("read full tagged target response");
    response
}

#[tokio::test]
async fn production_hubs_route_dynamic_local_forwards_by_directory_and_pin() {
    // Opt-in observation only: retain routing checks and the session-drain deadline.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scratch = scratch_dir();
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared test key");

    let (hub_a, hub_a_task, port_a) = start_hub("hub-a", "pub-a", &key_path).await;
    let (hub_b, hub_b_task, port_b) = start_hub("hub-b", "pub-b", &key_path).await;

    // Start the caller against both real Hubs while their service directories are
    // empty. Then register only pub-b on Hub B: Hub A stays known-empty, while B
    // advertises the service Auto must find.
    let client = Node::build(
        node_config(
            "client-a",
            &key_path,
            &[("hub-a", port_a), ("hub-b", port_b)],
            None,
        )
        .await,
        NodeOptions::default(),
    )
    .expect("build two-Hub caller");
    client.start().await.expect("start two-Hub caller");
    wait_ready(&client, "hub-a").await;
    wait_ready(&client, "hub-b").await;

    timeout(Duration::from_secs(10), async {
        loop {
            let empty = ["hub-a", "hub-b"].into_iter().all(|id| {
                client
                    .directory(id)
                    .is_some_and(|directory| directory.is_known() && directory.is_empty())
            });
            if empty {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both authenticated Hubs must publish known-empty directories");

    let payload = b"two-hub-forward-payload";
    let (target_a, accepts_a, target_a_task) = spawn_tagged_target(b"HUB-A:", payload.len()).await;
    let (target_b, accepts_b, target_b_task) = spawn_tagged_target(b"HUB-B:", payload.len()).await;
    let (udp_target_b, udp_accepts_b, udp_target_b_task) = spawn_udp_target(b"HUB-B-UDP:").await;

    // This production publisher is connected only to Hub B. Hub B's actual
    // registry advertises pub-b/web; Hub A remains known-empty for the Auto case.
    let publisher_b = Node::build(
        node_config(
            "pub-b",
            &key_path,
            &[("hub-b", port_b)],
            Some(("web", &target_b.to_string())),
        )
        .await,
        NodeOptions::default(),
    )
    .expect("build Hub B publisher");
    publisher_b.start().await.expect("start Hub B publisher");
    wait_ready(&publisher_b, "hub-b").await;
    wait_directory(&client, "hub-b", "pub-b", true).await;
    assert!(client.directory("hub-a").unwrap().is_known());
    assert!(client.directory("hub-a").unwrap().is_empty());

    let manager = client
        .runtime()
        .forwards()
        .expect("started node exposes live ForwardManager");
    let auto = manager
        .add(ForwardSpec::new(
            "auto-pub-b",
            "127.0.0.1:0",
            Proto::Tcp,
            Destination::service("pub-b", "web"),
        ))
        .expect("dynamically add Auto forward");
    assert_eq!(
        round_trip(auto.listen_addr(), payload, b"HUB-B:").await,
        [b"HUB-B:".as_slice(), payload].concat(),
        "Auto must use the Hub whose real directory advertises pub-b/web"
    );
    assert_eq!(accepts_b.load(Ordering::SeqCst), 1, "Hub B target accepted");
    assert_eq!(
        accepts_a.load(Ordering::SeqCst),
        0,
        "empty Hub A target unused"
    );

    // Now add the distinct publisher/target on Hub A, demonstrating separate
    // production directories and allowing a successful pinned-A Local Forward.
    let publisher_a = Node::build(
        node_config(
            "pub-a",
            &key_path,
            &[("hub-a", port_a)],
            Some(("web", &target_a.to_string())),
        )
        .await,
        NodeOptions::default(),
    )
    .expect("build Hub A publisher");
    publisher_a.start().await.expect("start Hub A publisher");
    wait_ready(&publisher_a, "hub-a").await;
    wait_directory(&client, "hub-a", "pub-a", true).await;

    let pinned_a = manager
        .add(
            ForwardSpec::new(
                "pinned-pub-a",
                "127.0.0.1:0",
                Proto::Tcp,
                Destination::service("pub-a", "web"),
            )
            .with_hub("hub-a"),
        )
        .expect("dynamically add Hub A-pinned forward");
    assert_eq!(
        round_trip(pinned_a.listen_addr(), payload, b"HUB-A:").await,
        [b"HUB-A:".as_slice(), payload].concat(),
        "the pinned forward must reach Hub A's distinct registered target"
    );
    assert_eq!(accepts_a.load(Ordering::SeqCst), 1, "Hub A target accepted");
    assert_eq!(
        accepts_b.load(Ordering::SeqCst),
        1,
        "Hub B target unchanged"
    );

    // UDP Local Forward uses a real Hub B egress target (Hub A has no address ACL
    // for the loopback target). The tag, accept counter, and configured pin identify
    // the actual Hub and prove a whole datagram made the round trip.
    let udp_forward = manager
        .add(
            ForwardSpec::new(
                "pinned-udp-to-hub-b",
                "127.0.0.1:0",
                Proto::Udp,
                Destination::address(udp_target_b.ip().to_string(), udp_target_b.port()),
            )
            .with_hub("hub-b"),
        )
        .expect("dynamically add Hub B-pinned UDP forward");
    let udp_client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP forward client");
    udp_client
        .send_to(payload, udp_forward.listen_addr())
        .await
        .expect("send complete UDP datagram to local forward");
    let mut datagram = vec![0; 256];
    let (datagram_len, _) = timeout(Duration::from_secs(10), udp_client.recv_from(&mut datagram))
        .await
        .expect("UDP target response timed out")
        .expect("receive UDP target response");
    datagram.truncate(datagram_len);
    assert_eq!(
        datagram,
        [b"HUB-B-UDP:".as_slice(), payload].concat(),
        "the pinned UDP flow must traverse Hub B to its real target"
    );
    assert_eq!(
        udp_accepts_b.load(Ordering::SeqCst),
        1,
        "UDP target accepted one datagram"
    );

    // A pin to Hub A cannot silently escape to Hub B even though B advertises the
    // requested service. The Hub A registry is the authority for this attempt.
    let mispinned = manager
        .add(
            ForwardSpec::new(
                "wrongly-pinned-pub-b",
                "127.0.0.1:0",
                Proto::Tcp,
                Destination::service("pub-b", "web"),
            )
            .with_hub("hub-a"),
        )
        .expect("dynamically add fail-closed pinned forward");
    let mut rejected = TcpStream::connect(mispinned.listen_addr())
        .await
        .expect("local listener accepts the request before remote authorization");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        accepts_b.load(Ordering::SeqCst),
        1,
        "a wrong pin must not escape to Hub B's target"
    );
    let mut byte = [0u8; 1];
    let result = timeout(Duration::from_secs(3), rejected.read(&mut byte))
        .await
        .expect("pinned denial must settle, not hang");
    assert!(
        result.is_err() || matches!(result, Ok(0)),
        "Hub A must deny without data: {result:?}"
    );
    assert_eq!(
        accepts_a.load(Ordering::SeqCst),
        1,
        "wrong pin never dials target A"
    );

    // Ask all nodes to stop and observe the production Hub sessions drain before
    // tearing down the listeners; this checks the test did not leave live sessions.
    client.shutdown();
    publisher_a.shutdown();
    publisher_b.shutdown();
    timeout(Duration::from_secs(10), async {
        while hub_a.session_count() != 0 || hub_b.session_count() != 0 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("all production Hub sessions drain after node shutdown");

    hub_a_task.abort();
    hub_b_task.abort();
    target_a_task.abort();
    target_b_task.abort();
    udp_target_b_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
