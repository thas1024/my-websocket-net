//! R11: real Hub fault, directory state migration, and the forward verdicts.
//!
//! Every Hub, node, publisher, and target here is production code on loopback:
//! the faults are real link failures (a carrier outage proxy in front of one
//! Hub), real supersession (one node id reconnecting), and real Hub refusals
//! (`OpenResult{Denied|Offline}` produced by `Hub::authorize_open`). Nothing in
//! this file sets a forward's state directly or fakes a Hub identity.
//!
//! Contracts covered (R11 E1, E3, E4):
//! * E1 — a main-Hub link fault ends the existing flow, leaves the target
//!   undialled afterwards, and a new flow succeeds only through a Hub where the
//!   publisher is really registered and Ready with a matching protocol.
//! * E3 — the same service name re-published at a new target: the old socket
//!   keeps its first target and is never resurrected, while new flows reach the
//!   new target; the directory stays scoped to the authorised caller.
//! * E4 — a real Hub `Denied` reaches the forward as `DENIED` and stops further
//!   target dials until the condition is corrected; a real `Offline` becomes
//!   reachable again once the publisher registers.

#[path = "support/proxy.rs"]
mod proxy;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_forward::{ForwardSpec, ForwardState};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions, WsTransportFactory};
use wsnet_routing::{Destination, Proto};

use proxy::{websocket_outage_proxy, CarrierRequests};

const PSK: [u8; 32] = [0x5C; 32];

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "wsnet-hub-failure-directory-{}-{name}",
        std::process::id()
    ));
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

/// A Hub TOML with the given node ids and ACL triples.
fn hub_toml(
    hub_id: &str,
    port: u16,
    key: &str,
    node_ids: &[&str],
    service_rules: &[(&str, &str, &str)],
    allow_loopback_address: bool,
) -> String {
    let mut toml = format!(
        "[server]\nhub_id = \"{hub_id}\"\nlisten = \"127.0.0.1:{port}\"\nrelay_allow = []\n"
    );
    for id in node_ids {
        toml.push_str(&format!(
            "\n[[nodes]]\nid = \"{id}\"\nkey_id = \"shared\"\nsecret_file = \"{key}\"\n"
        ));
    }
    if allow_loopback_address {
        toml.push_str(
            "\n[[acl]]\ncaller = \"client-a\"\naction = \"connect_address\"\nhost_cidr = \"127.0.0.1/32\"\nallow = true\n",
        );
    }
    for (caller, node, service) in service_rules {
        toml.push_str(&format!(
            "\n[[acl]]\ncaller = \"{caller}\"\naction = \"connect_service\"\nnode = \"{node}\"\nservice = \"{service}\"\nallow = true\n"
        ));
    }
    toml
}

async fn start_hub(
    hub_id: &str,
    key: &str,
    node_ids: &[&str],
    service_rules: &[(&str, &str, &str)],
    allow_loopback_address: bool,
) -> (Arc<Hub>, JoinHandle<()>, u16) {
    let listener = bind_loopback().await;
    let port = listener.local_addr().expect("Hub address").port();
    let toml = hub_toml(
        hub_id,
        port,
        key,
        node_ids,
        service_rules,
        allow_loopback_address,
    );
    let config = ServerConfig::from_toml(&toml).expect("valid production Hub config");
    let secrets = NodeSecrets::from_server_config(&config).expect("load Hub secrets");
    let hub = Arc::new(Hub::new(config, secrets).expect("create production Hub"));
    let serving = Arc::clone(&hub);
    let task = tokio::spawn(async move {
        serving.serve(listener).await.expect("production Hub serve");
    });
    (hub, task, port)
}

/// A node TOML with `[[services]]` entries as `(name, proto, target)`.
fn node_toml(
    node_id: &str,
    key: &str,
    socks_port: u16,
    endpoints: &[(&str, u16)],
    services: &[(&str, &str, &str)],
) -> String {
    // A node that publishes a UDP service has to have UDP enabled; the config
    // rejects the combination otherwise.
    let udp_enabled = services.iter().any(|(_, proto, _)| *proto == "udp");
    let mut toml = format!(
        "[client]\nnode_id = \"{node_id}\"\nsocks_listen = \"127.0.0.1:{socks_port}\"\nudp_enabled = {udp_enabled}\ncarrier = \"ws\"\n\n[router]\nfinal = \"server\"\n"
    );
    for (hub_id, port) in endpoints {
        let priority = endpoints
            .iter()
            .position(|(id, _)| id == hub_id)
            .unwrap_or(0)
            + 1;
        toml.push_str(&format!(
            "\n[[servers]]\nhub_id = \"{hub_id}\"\nurl = \"http://127.0.0.1:{port}\"\nkey_id = \"shared\"\nsecret_file = \"{key}\"\npriority = {priority}\n"
        ));
    }
    for (name, proto, target) in services {
        toml.push_str(&format!(
            "\n[[services]]\nname = \"{name}\"\nproto = \"{proto}\"\ntarget = \"{target}\"\n"
        ));
    }
    toml
}

fn node_config(
    node_id: &str,
    key: &str,
    socks_port: u16,
    endpoints: &[(&str, u16)],
    services: &[(&str, &str, &str)],
) -> ClientConfig {
    ClientConfig::from_toml(&node_toml(node_id, key, socks_port, endpoints, services))
        .expect("valid node config")
}

async fn start_node(
    node_id: &str,
    key: &str,
    endpoints: &[(&str, u16)],
    services: &[(&str, &str, &str)],
) -> Arc<Node> {
    let socks_port = free_port().await;
    let node = Node::build(
        node_config(node_id, key, socks_port, endpoints, services),
        NodeOptions::default().with_transport(Arc::new(WsTransportFactory::new())),
    )
    .expect("build node");
    node.start().await.expect("start node");
    node
}

async fn wait_for(mut condition: impl FnMut() -> bool, description: &str, limit: Duration) {
    timeout(limit, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {description}"));
}

async fn wait_ready(node: &Arc<Node>, hub_id: &str) {
    wait_for(
        || {
            node.session(hub_id)
                .is_some_and(|session| session.is_ready())
        },
        &format!("node Ready on {hub_id}"),
        Duration::from_secs(20),
    )
    .await;
}

async fn wait_directory(
    node: &Arc<Node>,
    hub_id: &str,
    publisher: &str,
    service: &str,
    present: bool,
) {
    wait_for(
        || {
            node.directory(hub_id)
                .is_some_and(|directory| directory.contains(publisher, service) == present)
        },
        &format!("directory {publisher}/{service} on {hub_id} == {present}"),
        Duration::from_secs(20),
    )
    .await;
}

/// A target that tags every answer and counts real accepts.
async fn spawn_tagged_target(
    tag: &'static [u8],
    request_len: usize,
) -> (std::net::SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = bind_loopback().await;
    let address = listener.local_addr().expect("target address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let task = tokio::spawn(async move {
        // A second accept must stay observable: a redial after the fault would
        // land here and the test's exact accept count would catch it.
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
                    // Hold the connection open until the test closes it, so an EOF
                    // observed by the test is caused by the fault, not the target.
                    let mut sink = [0u8; 1];
                    let _ = socket.read(&mut sink).await;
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

/// Opens a local forward connection and completes one tagged round trip.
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

/// Connects to a listener and requires that no byte ever arrives.
async fn connect_and_expect_no_data(address: std::net::SocketAddr, limit: Duration) {
    let mut stream = TcpStream::connect(address)
        .await
        .expect("the local listener still accepts connections");
    let mut byte = [0u8; 1];
    let outcome = timeout(limit, stream.read(&mut byte))
        .await
        .expect("a refused forward must settle rather than hang");
    match outcome {
        Ok(0) => {}
        Err(_) => {}
        Ok(read) => panic!("a refused forward delivered {read} byte(s)"),
    }
}

fn forward(hub: &str, name: &str, service: &str, node: &str) -> ForwardSpec {
    ForwardSpec::new(
        name,
        "127.0.0.1:0",
        Proto::Tcp,
        Destination::service(node, service),
    )
    .with_hub(hub)
}

/// E1: a real main-Hub link fault.
///
/// The client and the publisher of Hub A reach it through a carrier outage
/// proxy, so signalling the fault really cuts that link while every process
/// stays alive. The assertions are on real target accept counts and delivered
/// bytes: the old flow must end, the fault must not redial its target, and a new
/// flow must succeed only through a Hub where the publisher is genuinely
/// registered, Ready, and advertising the protocol the listener needs.
#[tokio::test]
async fn a_main_hub_link_fault_ends_the_old_flow_and_only_a_ready_backup_serves_new_flows() {
    let scratch = scratch_dir("e1");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);

    let (target_a, accepts_a, task_a) =
        spawn_tagged_target(b"TARGET-A:", b"e1-old-flow-payload".len()).await;
    let (target_a_only, accepts_a_only, task_a_only) =
        spawn_tagged_target(b"TARGET-A-ONLY:", b"e1-only-payload".len()).await;
    let (target_b, accepts_b, task_b) =
        spawn_tagged_target(b"TARGET-B:", b"e1-old-flow-payload".len()).await;
    let (udp_target_a, udp_accepts_a, task_udp_a) = spawn_udp_target(b"UDP-A:").await;

    let service_rules: &[(&str, &str, &str)] = &[
        ("client-a", "pub-a", "web"),
        ("client-a", "pub-a", "aonly"),
        ("client-a", "pub-b", "web"),
        ("client-a", "pub-b", "webudp"),
    ];
    let (hub_a, hub_a_task, port_a) = start_hub(
        "hub-a",
        &key,
        &["client-a", "pub-a", "pub-b"],
        service_rules,
        true,
    )
    .await;
    let (hub_b, hub_b_task, port_b) = start_hub(
        "hub-b",
        &key,
        &["client-a", "pub-a", "pub-b", "pub-c"],
        service_rules,
        true,
    )
    .await;

    // The client and publisher of Hub A go through the proxy; Hub B is direct.
    let (outage_tx, outage_rx) = tokio::sync::watch::channel(false);
    let requests = Arc::new(CarrierRequests::default());
    let proxy_port = websocket_outage_proxy(
        format!("127.0.0.1:{port_a}").parse().unwrap(),
        outage_rx,
        Arc::clone(&requests),
    )
    .await;

    let client = start_node(
        "client-a",
        &key,
        &[("hub-a", proxy_port.port()), ("hub-b", port_b)],
        &[],
    )
    .await;
    wait_ready(&client, "hub-a").await;
    wait_ready(&client, "hub-b").await;

    let publisher_a = start_node(
        "pub-a",
        &key,
        &[("hub-a", proxy_port.port())],
        &[
            ("web", "tcp", &target_a.to_string()),
            ("aonly", "tcp", &target_a_only.to_string()),
        ],
    )
    .await;
    wait_ready(&publisher_a, "hub-a").await;
    wait_directory(&client, "hub-a", "pub-a", "web", true).await;
    // Hub B has no publisher yet: its directory is known and empty.
    assert!(client.directory("hub-b").unwrap().is_known());
    assert!(client.directory("hub-b").unwrap().is_empty());

    let manager = client
        .runtime()
        .forwards()
        .expect("started node exposes a live ForwardManager");

    // --- the old flow, established while Hub A is healthy -------------------
    let payload = b"e1-old-flow-payload";
    let old_forward = manager
        .add(forward("hub-a", "old-a-web", "web", "pub-a"))
        .expect("add the Hub A pinned forward");
    let mut old_stream = {
        let mut stream = timeout(
            Duration::from_secs(10),
            TcpStream::connect(old_forward.listen_addr()),
        )
        .await
        .expect("old flow connect")
        .expect("connect old flow");
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = vec![0; b"TARGET-A:".len() + payload.len()];
        timeout(Duration::from_secs(10), stream.read_exact(&mut response))
            .await
            .expect("old flow response")
            .expect("read old flow response");
        assert_eq!(response, [b"TARGET-A:".as_slice(), payload].concat());
        stream
    };
    assert_eq!(
        accepts_a.load(Ordering::SeqCst),
        1,
        "the old flow reached target A"
    );

    let udp_forward = manager
        .add(
            ForwardSpec::new(
                "old-a-udp",
                "127.0.0.1:0",
                Proto::Udp,
                Destination::address(udp_target_a.ip().to_string(), udp_target_a.port()),
            )
            .with_hub("hub-a"),
        )
        .expect("add the Hub A pinned UDP forward");
    let udp_client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    udp_client
        .send_to(payload, udp_forward.listen_addr())
        .await
        .expect("send the first datagram");
    let mut datagram = vec![0; 256];
    let (len, _) = timeout(Duration::from_secs(10), udp_client.recv_from(&mut datagram))
        .await
        .expect("UDP association response")
        .expect("receive UDP association response");
    datagram.truncate(len);
    assert_eq!(datagram, [b"UDP-A:".as_slice(), payload].concat());
    assert_eq!(udp_accepts_a.load(Ordering::SeqCst), 1);

    // --- the unregistered backup refuses before the fault -------------------
    let backup_before = manager
        .add(forward("hub-b", "new-b-web-before", "web", "pub-b"))
        .expect("add the Hub B pinned forward before pub-b registers");
    wait_directory(&client, "hub-b", "pub-b", "web", false).await;
    connect_and_expect_no_data(backup_before.listen_addr(), Duration::from_secs(15)).await;
    assert_eq!(
        accepts_b.load(Ordering::SeqCst),
        0,
        "an unregistered backup must not dial any target"
    );
    assert_eq!(
        backup_before.state(),
        ForwardState::Offline,
        "an unregistered service must be OFFLINE"
    );

    // --- fault only the Hub A link ------------------------------------------
    outage_tx.send(true).expect("signal the outage");
    let mut old_byte = [0u8; 1];
    let ended = timeout(Duration::from_secs(20), old_stream.read(&mut old_byte))
        .await
        .expect("the old flow must settle after the fault");
    match ended {
        Ok(0) => {}
        Err(_) => {}
        Ok(read) => panic!("the old flow resumed with {read} byte(s) after the Hub A fault"),
    }
    // A fresh local source must not be able to migrate the old association to
    // another Hub.
    let fresh_source = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind fresh source");
    fresh_source
        .send_to(payload, udp_forward.listen_addr())
        .await
        .expect("send after the fault");
    let after_fault = timeout(
        Duration::from_secs(3),
        fresh_source.recv_from(&mut datagram),
    )
    .await;
    assert!(
        after_fault.is_err(),
        "a datagram after the fault must not be answered"
    );

    // A new pinned-A connection fails closed, and the dead link never redials.
    let new_on_a = manager
        .add(forward("hub-a", "new-a-web", "web", "pub-a"))
        .expect("add a fresh Hub A pinned forward");
    connect_and_expect_no_data(new_on_a.listen_addr(), Duration::from_secs(25)).await;
    // A Hub B pinned forward for a service only Hub A ever published is OFFLINE.
    let only_on_a = manager
        .add(forward("hub-b", "new-b-aonly", "aonly", "pub-a"))
        .expect("add the aonly forward");
    connect_and_expect_no_data(only_on_a.listen_addr(), Duration::from_secs(15)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        accepts_a.load(Ordering::SeqCst),
        1,
        "the faulty Hub's target must never be dialled again"
    );
    assert_eq!(
        accepts_a_only.load(Ordering::SeqCst),
        0,
        "service `aonly` was only ever published on the faulted Hub, so its target must stay untouched"
    );
    assert_eq!(
        udp_accepts_a.load(Ordering::SeqCst),
        1,
        "the faulted UDP association must not be re-dialled"
    );

    // --- the backup becomes genuinely Ready ---------------------------------
    let publisher_b = start_node(
        "pub-b",
        &key,
        &[("hub-b", port_b)],
        &[
            ("web", "tcp", &target_b.to_string()),
            ("webudp", "udp", "127.0.0.1:9"),
        ],
    )
    .await;
    wait_ready(&publisher_b, "hub-b").await;
    wait_directory(&client, "hub-b", "pub-b", "web", true).await;
    let after_ready = manager
        .add(forward("hub-b", "new-b-web-after", "web", "pub-b"))
        .expect("add the Hub B pinned forward after pub-b registers");
    assert_eq!(
        round_trip(after_ready.listen_addr(), payload, b"TARGET-B:").await,
        [b"TARGET-B:".as_slice(), payload].concat(),
        "a new flow must use the backup Hub's real registered target"
    );
    assert_eq!(accepts_b.load(Ordering::SeqCst), 1);

    // --- an advertised protocol mismatch is not READY either ----------------
    let wrong_proto = manager
        .add(forward("hub-b", "wrong-proto", "webudp", "pub-b"))
        .expect("add a forward whose service is advertised under another protocol");
    wait_directory(&client, "hub-b", "pub-b", "webudp", true).await;
    // A real directory change (a third publisher registers) makes the node
    // re-evaluate its forwards, which is the production trigger.
    let pub_c = start_node(
        "pub-c",
        &key,
        &[("hub-b", port_b)],
        &[("aux", "tcp", "127.0.0.1:9")],
    )
    .await;
    wait_ready(&pub_c, "hub-b").await;
    wait_for(
        || wrong_proto.state() == ForwardState::Offline,
        "the protocol mismatch to be OFFLINE",
        Duration::from_secs(20),
    )
    .await;
    connect_and_expect_no_data(wrong_proto.listen_addr(), Duration::from_secs(15)).await;

    assert_eq!(
        accepts_b.load(Ordering::SeqCst),
        1,
        "only the ready flow dialled"
    );

    client.shutdown();
    publisher_a.shutdown();
    publisher_b.shutdown();
    pub_c.shutdown();
    hub_a_task.abort();
    hub_b_task.abort();
    task_a.abort();
    task_a_only.abort();
    task_b.abort();
    task_udp_a.abort();
    let _ = hub_a.session_count();
    let _ = hub_b.session_count();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E3: the same service name re-published at a new target.
///
/// The publisher node id is stable; it reconnects and advertises the same
/// service name at a second target. The already-established local connection
/// keeps its first target and must never be resurrected or redialled, while new
/// connections reach the new target. The directory stays scoped: an
/// unauthorised caller sees the node but not the service.
#[tokio::test]
async fn the_same_service_re_published_to_a_new_target_only_moves_new_flows() {
    let scratch = scratch_dir("e3");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);

    let (target_one, accepts_one, task_one) =
        spawn_tagged_target(b"TARGET-1:", b"e3-payload".len()).await;
    let (target_two, accepts_two, task_two) =
        spawn_tagged_target(b"TARGET-2:", b"e3-payload".len()).await;

    let rules: &[(&str, &str, &str)] = &[("client-a", "pub-b", "web")];
    let (hub_b, hub_b_task, port_b) = start_hub(
        "hub-b",
        &key,
        &["client-a", "client-other", "pub-b"],
        rules,
        false,
    )
    .await;

    let client = start_node("client-a", &key, &[("hub-b", port_b)], &[]).await;
    wait_ready(&client, "hub-b").await;
    // The unauthorised caller authenticates too: discovery is ACL-scoped.
    let other = start_node("client-other", &key, &[("hub-b", port_b)], &[]).await;
    wait_ready(&other, "hub-b").await;

    let publisher_one = start_node(
        "pub-b",
        &key,
        &[("hub-b", port_b)],
        &[("web", "tcp", &target_one.to_string())],
    )
    .await;
    wait_ready(&publisher_one, "hub-b").await;
    wait_directory(&client, "hub-b", "pub-b", "web", true).await;
    wait_for(
        || {
            other
                .directory("hub-b")
                .is_some_and(|directory| directory.is_known())
        },
        "the unauthorised caller's directory to be known",
        Duration::from_secs(10),
    )
    .await;
    let revision_before = client.directory("hub-b").unwrap().revision();

    let manager = client
        .runtime()
        .forwards()
        .expect("started node exposes a live ForwardManager");
    let payload = b"e3-payload";
    let pinned = manager
        .add(forward("hub-b", "rev-web", "web", "pub-b"))
        .expect("add the pinned forward");
    let mut old_stream = TcpStream::connect(pinned.listen_addr())
        .await
        .expect("connect the first flow");
    old_stream.write_all(payload).await.unwrap();
    old_stream.flush().await.unwrap();
    let mut first = vec![0; b"TARGET-1:".len() + payload.len()];
    timeout(Duration::from_secs(10), old_stream.read_exact(&mut first))
        .await
        .expect("first flow response")
        .expect("read first flow response");
    assert_eq!(first, [b"TARGET-1:".as_slice(), payload].concat());
    assert_eq!(accepts_one.load(Ordering::SeqCst), 1);

    // The service moves to a second target, under the same node id.
    publisher_one.shutdown();
    wait_for(
        || hub_b.session_count() <= 2,
        "the first publisher's session to drain",
        Duration::from_secs(20),
    )
    .await;
    let publisher_two = start_node(
        "pub-b",
        &key,
        &[("hub-b", port_b)],
        &[("web", "tcp", &target_two.to_string())],
    )
    .await;
    wait_ready(&publisher_two, "hub-b").await;
    wait_directory(&client, "hub-b", "pub-b", "web", true).await;

    // A new connection uses the new target.
    assert_eq!(
        round_trip(pinned.listen_addr(), payload, b"TARGET-2:").await,
        [b"TARGET-2:".as_slice(), payload].concat(),
        "a new flow must reach the re-published target"
    );
    assert_eq!(accepts_two.load(Ordering::SeqCst), 1);

    // The old connection is still on the first target and is not resurrected.
    let mut old_byte = [0u8; 1];
    let old_read = timeout(Duration::from_secs(5), old_stream.read(&mut old_byte)).await;
    match old_read {
        // Still open and idle on target one: no new bytes were replayed.
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
        Ok(Ok(read)) => panic!("the old flow unexpectedly received {read} byte(s)"),
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        accepts_one.load(Ordering::SeqCst),
        1,
        "the old connection's target must never be dialled again"
    );
    assert_eq!(accepts_two.load(Ordering::SeqCst), 1);

    // The directory is scoped: the authorised caller sees the service, the
    // unauthorised one sees the node but not the service.
    let visible = client.directory("hub-b").unwrap();
    assert!(visible.contains("pub-b", "web"));
    assert!(
        visible.revision().unwrap_or(0) > revision_before.unwrap_or(0),
        "the re-publication must move the snapshot revision"
    );
    let hidden = other.directory("hub-b").unwrap();
    assert!(hidden.is_known());
    assert!(
        !hidden.contains("pub-b", "web"),
        "an unauthorised caller must not discover the service"
    );

    client.shutdown();
    other.shutdown();
    publisher_two.shutdown();
    hub_b_task.abort();
    task_one.abort();
    task_two.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E4: a real Hub `Denied` and a real Hub `Offline` are distinct verdicts with
/// distinct recovery conditions.
///
/// The denial is produced by `Hub::authorize_open` for a chain hop that
/// `relay_allow = []` does not permit, while the caller *is* allowed to discover
/// the service — which is what makes the denial reach the forward instead of
/// being turned into a directory absence. `Offline` is the publisher not being
/// registered yet.
#[tokio::test]
async fn a_real_denial_and_a_real_offline_are_separate_verdicts_with_separate_recovery() {
    let scratch = scratch_dir("e4");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);

    let (target, accepts, target_task) =
        spawn_tagged_target(b"DENIED-RECOVERED:", b"e4-payload".len()).await;

    let rules: &[(&str, &str, &str)] = &[
        ("client-a", "pub-b", "web"),
        ("client-a", "pub-late", "web"),
    ];
    let (hub_b, hub_b_task, port_b) = start_hub(
        "hub-b",
        &key,
        &["client-a", "pub-b", "pub-c", "pub-late"],
        rules,
        false,
    )
    .await;
    let client = start_node("client-a", &key, &[("hub-b", port_b)], &[]).await;
    wait_ready(&client, "hub-b").await;

    let publisher = start_node(
        "pub-b",
        &key,
        &[("hub-b", port_b)],
        &[("web", "tcp", &target.to_string())],
    )
    .await;
    wait_ready(&publisher, "hub-b").await;
    wait_directory(&client, "hub-b", "pub-b", "web", true).await;

    let manager = client
        .runtime()
        .forwards()
        .expect("started node exposes a live ForwardManager");
    let payload = b"e4-payload";

    // --- a real Hub denial ---------------------------------------------------
    let denied = manager
        .add(forward("hub-b", "denied-web", "web", "pub-b").with_via(vec!["hop-x".to_string()]))
        .expect("add the denied forward");
    connect_and_expect_no_data(denied.listen_addr(), Duration::from_secs(15)).await;
    assert_eq!(
        denied.state(),
        ForwardState::Denied,
        "a real Hub Denied must move the forward to DENIED"
    );
    assert_eq!(
        denied.open_attempts(),
        1,
        "exactly one target-dial attempt produced the denial"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "a denied flow must never reach the target"
    );
    assert!(denied
        .last_failure()
        .is_some_and(|reason| reason.contains("denied")));

    // Further connections fast-fail without another dial.
    connect_and_expect_no_data(denied.listen_addr(), Duration::from_secs(5)).await;
    connect_and_expect_no_data(denied.listen_addr(), Duration::from_secs(5)).await;
    assert_eq!(
        denied.open_attempts(),
        1,
        "a DENIED forward must not keep dialling the target"
    );

    // An unrelated Hub directory change must not fake a recovery.
    let unrelated = start_node(
        "pub-c",
        &key,
        &[("hub-b", port_b)],
        &[("aux", "tcp", "127.0.0.1:9")],
    )
    .await;
    wait_ready(&unrelated, "hub-b").await;
    wait_for(
        || {
            client
                .directory("hub-b")
                .and_then(|directory| directory.revision())
                .is_some()
        },
        "the directory revision to be visible",
        Duration::from_secs(10),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        denied.state(),
        ForwardState::Denied,
        "a Hub-ready change must not clear a denial"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    // Corrected authorisation: the same service, no denied hop.
    manager
        .remove("denied-web")
        .expect("remove the denied forward");
    let recovered = manager
        .add(forward("hub-b", "recovered-web", "web", "pub-b"))
        .expect("add the corrected forward");
    assert_eq!(
        round_trip(recovered.listen_addr(), payload, b"DENIED-RECOVERED:").await,
        [b"DENIED-RECOVERED:".as_slice(), payload].concat(),
        "the corrected forward must deliver real target bytes"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    // --- a real Hub offline, recovered by a real registration ---------------
    let late = manager
        .add(forward("hub-b", "late-web", "web", "pub-late"))
        .expect("add a forward for a service no Hub advertises yet");
    connect_and_expect_no_data(late.listen_addr(), Duration::from_secs(15)).await;
    wait_for(
        || late.state() == ForwardState::Offline,
        "the real Hub Offline verdict",
        Duration::from_secs(20),
    )
    .await;
    assert_eq!(late.state(), ForwardState::Offline);

    let publisher_late = start_node(
        "pub-late",
        &key,
        &[("hub-b", port_b)],
        &[("web", "tcp", &target.to_string())],
    )
    .await;
    wait_ready(&publisher_late, "hub-b").await;
    wait_directory(&client, "hub-b", "pub-late", "web", true).await;
    wait_for(
        || matches!(late.state(), ForwardState::Bound | ForwardState::Ready),
        "the service re-registration to lift OFFLINE",
        Duration::from_secs(20),
    )
    .await;
    assert_eq!(
        round_trip(late.listen_addr(), payload, b"DENIED-RECOVERED:").await,
        [b"DENIED-RECOVERED:".as_slice(), payload].concat(),
        "a re-registered service must be reachable through the same listener"
    );
    assert_eq!(late.state(), ForwardState::Ready);
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "one dial per successful flow"
    );

    client.shutdown();
    publisher.shutdown();
    publisher_late.shutdown();
    unrelated.shutdown();
    hub_b_task.abort();
    target_task.abort();
    let _ = hub_b.session_count();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
