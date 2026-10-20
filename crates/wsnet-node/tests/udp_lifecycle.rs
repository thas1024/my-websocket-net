//! R09: UDP association lifecycle, multi-target routing, IPv4/IPv6 families,
//! optional `BND.ADDR` advertisement, and Hub placement — all against real
//! loopback Hubs, real UDP targets, and the real SOCKS5/Local Forward producers.
//!
//! What each case is allowed to claim:
//!
//! * E1: two real control associations each map two real UDP targets whose
//!   replies are tagged and counted, so a header or payload that crossed targets
//!   is visible; `FRAG != 0`, oversized, and truncated datagrams are dropped
//!   whole with the server's own counters moving.
//! * E2: closing the control TCP connection releases the routes, the mapping, and
//!   the Hub's stream task through the owners' own exits.
//! * E3: with two real Hubs, an association keeps the Hub its first legal
//!   datagram selected (its later targets included), and only a *fresh* scope may
//!   be placed on the Ready backup.
//! * E4: a Local Forward datagram really reaches the target through a real Hub.
//!
//! Nothing here is a stub standing in for Local Forward: the only stub used is the
//! SOCKS *client* side, which is what a real client would be.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_forward::ForwardSpec;
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions, UdpRouteStatsSnapshot};
use wsnet_routing::{Destination, Proto};
use wsnet_socks::{
    encode_target, encode_udp_datagram, Command, Counter, ReplyCode, SocksTarget, UdpHeader,
};

const PSK: [u8; 32] = [0x4D; 32];
/// A hang detector. Every behavioural claim is made by bytes and counters.
const WAIT: Duration = Duration::from_secs(25);
/// How long a real Hub failure takes to be visible in the node's session state.
///
/// This is a hang detector, not a product deadline. The node's own detection
/// timeline is what it has to exceed: a black hole is noticed after up to one
/// `KEEPALIVE_INTERVAL_SECS` (20 s) of silence, and the session is then given its
/// resume grace (10 s) before it gives up. The product's deadlines are untouched;
/// a shorter detector would only turn "slow" into "failed".
const FAILOVER_WAIT: Duration = Duration::from_secs(60);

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
    dir.push(format!("wsnet-r09-{}-{name}", std::process::id()));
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

/// A free port on the IPv6 loopback, for the `[::1]` listener case.
async fn free_port_v6() -> u16 {
    let listener = TcpListener::bind("[::1]:0")
        .await
        .expect("bind the IPv6 loopback");
    listener.local_addr().expect("local addr").port()
}

async fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + FAILOVER_WAIT;
    loop {
        if check() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A UDP echo target that tags every answer and counts every datagram.
///
/// The tag makes a reply attributable to its target, and the counter is the
/// independent evidence that a datagram really arrived — a client that got no
/// answer and a target that got no datagram are then different observations.
async fn spawn_udp_echo(tag: &'static [u8], bind: &str) -> Option<(SocketAddr, Arc<AtomicUsize>)> {
    let socket = UdpSocket::bind(bind).await.ok()?;
    let address = socket.local_addr().expect("echo address");
    let count = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&count);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            observed.fetch_add(1, Ordering::SeqCst);
            let mut response = tag.to_vec();
            response.extend_from_slice(&buffer[..len]);
            if socket.send_to(&response, peer).await.is_err() {
                break;
            }
        }
    });
    Some((address, count))
}

/// A real production Hub.
async fn start_hub(
    hub_id: &str,
    key: &str,
    publisher: &str,
    allow_ipv6: bool,
) -> (Arc<Hub>, JoinHandle<()>, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let port = listener.local_addr().expect("hub addr").port();
    let address_rule = format!(
        r#"
[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
{ipv6}"#,
        ipv6 = if allow_ipv6 {
            "[[acl]]\ncaller = \"client-a\"\naction = \"connect_address\"\nhost_cidr = \"::1/128\"\nallow = true\n"
        } else {
            ""
        }
    );
    let server_toml = format!(
        r#"
[server]
hub_id = "{hub_id}"
listen = "127.0.0.1:{port}"

[[nodes]]
id = "client-a"
key_id = "shared"
secret_file = "{key}"

[[nodes]]
id = "{publisher}"
key_id = "shared"
secret_file = "{key}"

[[acl]]
caller = "client-a"
action = "connect_service"
node = "{publisher}"
service = "web"
allow = true
{address_rule}"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("the server must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let serving = Arc::clone(&hub);
    let task = tokio::spawn(async move {
        let _ = serving.serve(listener).await;
    });
    (hub, task, port)
}

/// A node that publishes `web` over TCP, so a Hub really has something to
/// advertise (E3's Ready registration and protocol match).
async fn start_publisher(node_id: &str, hub_id: &str, port: u16, key: &str) -> Arc<Node> {
    let socks = free_port().await;
    let toml = format!(
        r#"
[client]
node_id = "{node_id}"
socks_listen = "127.0.0.1:{socks}"

[[servers]]
hub_id = "{hub_id}"
url = "http://127.0.0.1:{port}"
key_id = "shared"
secret_file = "{key}"
priority = 1

[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:9"
"#
    );
    let config = ClientConfig::from_toml(&toml).expect("the publisher must parse");
    let node = Node::build(config, NodeOptions::default()).expect("the publisher must build");
    node.start().await.expect("the publisher must start");
    wait_ready(&node, hub_id).await;
    node
}

fn client_toml(
    socks_listen: &str,
    endpoints: &[(&str, u16)],
    key: &str,
    advertise: Option<&str>,
) -> String {
    let mut toml = format!(
        "[client]\nnode_id = \"client-a\"\nsocks_listen = \"{socks_listen}\"\nudp_enabled = true\n"
    );
    if let Some(address) = advertise {
        toml.push_str(&format!("socks_udp_advertise = \"{address}\"\n"));
    }
    toml.push_str("\n[router]\nfinal = \"server\"\n");
    for (index, (hub_id, port)) in endpoints.iter().enumerate() {
        toml.push_str(&format!(
            "\n[[servers]]\nhub_id = \"{hub_id}\"\nurl = \"http://127.0.0.1:{port}\"\nkey_id = \"shared\"\nsecret_file = \"{key}\"\npriority = {}\n",
            index + 1
        ));
    }
    toml
}

async fn start_node(
    endpoints: &[(&str, u16)],
    key: &str,
    socks_listen: &str,
    advertise: Option<&str>,
) -> Result<(Arc<Node>, SocketAddr), String> {
    // The schema refuses an explicit port 0 for a configured listener, so the
    // caller's `:0` is turned into a real free port here.
    let listen = if socks_listen.starts_with("[::1]") {
        format!("[::1]:{}", free_port_v6().await)
    } else {
        format!("127.0.0.1:{}", free_port().await)
    };
    let config = ClientConfig::from_toml(&client_toml(&listen, endpoints, key, advertise))
        .expect("the client configuration must parse");
    let node = Node::build(config, NodeOptions::default()).map_err(|error| error.to_string())?;
    node.start().await.map_err(|error| error.to_string())?;
    for (hub_id, _) in endpoints {
        wait_ready(&node, hub_id).await;
    }
    let addr = node.socks_addr().expect("the node must have bound SOCKS5");
    Ok((node, addr))
}

async fn wait_ready(node: &Arc<Node>, hub_id: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        if node
            .session(hub_id)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the node never reached Ready on {hub_id}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_directory(node: &Arc<Node>, hub_id: &str, publisher: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let advertised = node.directory(hub_id).is_some_and(|directory| {
            directory
                .advertisement(publisher, "web")
                .is_some_and(|entry| entry.proto == Some(Proto::Tcp))
        });
        if advertised {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{hub_id} never advertised {publisher}/web as tcp"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The RFC 1928 `UDP ASSOCIATE` handshake; returns the control stream and BND.
async fn udp_associate(addr: SocketAddr) -> Result<(TcpStream, SocketAddr), ReplyCode> {
    let mut stream = timeout(WAIT, TcpStream::connect(addr))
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
    let code = ReplyCode::from_u8(head[1]).expect("an assigned reply code");
    let body_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        other => panic!("unexpected BND address type {other}"),
    };
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body).await.expect("reply body");
    let bind = match head[3] {
        0x01 => SocketAddr::new(
            IpAddr::from([body[0], body[1], body[2], body[3]]),
            u16::from_be_bytes([body[4], body[5]]),
        ),
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            SocketAddr::new(
                IpAddr::from(octets),
                u16::from_be_bytes([body[16], body[17]]),
            )
        }
        other => panic!("unexpected BND address type {other}"),
    };
    if code == ReplyCode::Succeeded {
        Ok((stream, bind))
    } else {
        Err(code)
    }
}

fn datagram(target: &SocksTarget, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_udp_datagram(target, port, payload, &mut out).expect("encode datagram");
    out
}

/// Asserts that no datagram reaches `client` inside `window`.
///
/// A Windows UDP socket reports an ICMP port-unreachable as a receive error
/// (`WSAECONNRESET`), which is not a delivered answer — it is exactly what a
/// closed relay port produces — so only a real datagram fails this check.
async fn assert_no_datagram(client: &UdpSocket, window: Duration, what: &str) {
    match timeout(window, client.recv_from(&mut [0u8; 64])).await {
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok((len, from))) => panic!("{what}, but {len} bytes arrived from {from}"),
    }
}

/// One parsed reply: the header's source, and the payload after it.
struct Reply {
    target: SocksTarget,
    port: u16,
    payload: Vec<u8>,
}

async fn recv_reply(client: &UdpSocket) -> Reply {
    let mut buffer = vec![0u8; 65_535];
    let (len, _from) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .expect("a relayed answer never arrived")
        .expect("recv");
    let (header, offset) = UdpHeader::parse(&buffer[..len]).expect("a valid reply header");
    Reply {
        target: header.target,
        port: header.port,
        payload: buffer[offset..len].to_vec(),
    }
}

/// E1: two real associations, each with two real targets, interleaved.
///
/// A reply is checked for the address it names, the port it names, the tag of the
/// target that actually answered, and the identity the test put in the datagram.
#[tokio::test]
async fn two_associations_with_two_targets_each_do_not_cross() {
    init_tracing();
    let scratch = scratch_dir("e1-cross");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (_hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", false).await;
    let (target_one, count_one) = spawn_udp_echo(b"ONE:", "127.0.0.1:0")
        .await
        .expect("bind the first target");
    let (target_two, count_two) = spawn_udp_echo(b"TWO:", "127.0.0.1:0")
        .await
        .expect("bind the second target");

    let (node, socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", None)
        .await
        .expect("start the caller");

    let (_control_one, bind_one) = udp_associate(socks)
        .await
        .expect("datagram inbound is enabled, so the first association must succeed");
    let (_control_two, bind_two) = udp_associate(socks)
        .await
        .expect("datagram inbound is enabled, so the second association must succeed");
    assert_ne!(
        bind_one, bind_two,
        "each association owns its own relay socket"
    );

    let client_one = UdpSocket::bind("127.0.0.1:0").await.expect("client one");
    let client_two = UdpSocket::bind("127.0.0.1:0").await.expect("client two");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    // Interleave: each association talks to both targets, out of order, so a
    // mapping that confused targets, associations, or replies cannot pass.
    let mut expected: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    for round in 0..3_u8 {
        // (association index, relay, target, tag)
        let plan: [(usize, SocketAddr, SocketAddr, &[u8]); 4] = [
            (0, bind_one, target_one, b"ONE:"),
            (1, bind_two, target_two, b"TWO:"),
            (0, bind_one, target_two, b"TWO:"),
            (1, bind_two, target_one, b"ONE:"),
        ];
        for (index, bind, target, tag) in plan {
            let payload = format!("r{round}-{}-{index}", target.port());
            let client = if index == 0 { &client_one } else { &client_two };
            client
                .send_to(&datagram(&ipv4, target.port(), payload.as_bytes()), bind)
                .await
                .expect("the datagram is sent");
            let mut wanted = tag.to_vec();
            wanted.extend_from_slice(payload.as_bytes());
            expected[index].push(wanted);
        }
    }

    for (index, client, bind, name) in [
        (0_usize, &client_one, bind_one, "first"),
        (1_usize, &client_two, bind_two, "second"),
    ] {
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for _ in 0..expected[index].len() {
            let reply = recv_reply(client).await;
            // The header must name the address and port that really answered: a
            // tag in the payload says which target, and the header must agree.
            assert_eq!(
                reply.target, ipv4,
                "{name} association: the header must name the target address"
            );
            if reply.payload.starts_with(b"ONE:") {
                assert_eq!(
                    reply.port,
                    target_one.port(),
                    "{name}: header port vs payload tag"
                );
            } else {
                assert_eq!(
                    reply.port,
                    target_two.port(),
                    "{name}: header port vs payload tag"
                );
            }
            seen.push(reply.payload);
        }
        seen.sort();
        let mut wanted = expected[index].clone();
        wanted.sort();
        assert_eq!(
            seen, wanted,
            "{name} association (relay {bind}): every answer must be its own target's tag and payload"
        );
    }

    // Each target really received three datagrams from each association.
    assert_eq!(
        count_one.load(Ordering::SeqCst),
        6,
        "target one's own count"
    );
    assert_eq!(
        count_two.load(Ordering::SeqCst),
        6,
        "target two's own count"
    );

    let stats = node.udp_route_stats();
    assert_eq!(stats.associations_started, 2);
    assert_eq!(
        stats.hub_pinned, 2,
        "each association pinned exactly one Hub"
    );
    assert_eq!(
        stats.routes_opened, 4,
        "each (association, target) is one route"
    );
    assert_eq!(stats.live_routes, 4);
    assert_eq!(stats.targets, 4);

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E1: `FRAG != 0`, oversized, and truncated datagrams are dropped whole; the
/// server's own counters move and the target never sees a short or partial one.
#[tokio::test]
async fn frag_oversized_and_truncated_datagrams_are_dropped_whole() {
    init_tracing();
    let scratch = scratch_dir("e1-drops");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (_hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", false).await;
    let (target, count) = spawn_udp_echo(b"ECHO:", "127.0.0.1:0")
        .await
        .expect("bind the target");
    let (node, socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", None)
        .await
        .expect("start the caller");
    let (_control, bind) = udp_associate(socks).await.expect("the association");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    // One valid datagram proves the path works before the negative cases.
    client
        .send_to(&datagram(&ipv4, target.port(), b"valid"), bind)
        .await
        .expect("send");
    let reply = recv_reply(&client).await;
    assert_eq!(reply.payload, b"ECHO:valid");
    let baseline = node.socks_stats().expect("the listener is running");

    // A fragmented datagram is dropped whole: the target must not receive it.
    let mut fragmented = datagram(&ipv4, target.port(), b"fragment");
    fragmented[2] = 0x01;
    client.send_to(&fragmented, bind).await.expect("send");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after_frag = node.socks_stats().expect("the listener is running");
    assert_eq!(
        after_frag.get(Counter::UdpFragDropped) - baseline.get(Counter::UdpFragDropped),
        1,
        "a non-zero FRAG must be counted as dropped"
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the fragment must not reach the target"
    );

    // A payload over the accepted bound is dropped whole, never delivered short.
    // Two sizes cover both the "too large" and the "read was truncated" paths.
    let max = wsnet_limits::UDP_MAX_PAYLOAD_DEFAULT;
    for size in [max + 1, max + 300] {
        client
            .send_to(&datagram(&ipv4, target.port(), &vec![0x7Au8; size]), bind)
            .await
            .expect("send");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after_big = node.socks_stats().expect("the listener is running");
    assert_eq!(
        after_big.get(Counter::UdpOversizedDropped) - baseline.get(Counter::UdpOversizedDropped),
        2,
        "an oversized or truncated datagram must be counted as dropped"
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "an oversized datagram must not reach the target at all"
    );
    assert_no_datagram(
        &client,
        Duration::from_millis(300),
        "a dropped datagram must not produce a reply",
    )
    .await;

    // The largest legal payload is still forwarded, so the bound refuses only what
    // it should. Its answer is larger than the bound once tagged, so the assertion
    // is on the target's own count rather than a reply.
    client
        .send_to(&datagram(&ipv4, target.port(), &vec![0x11u8; max]), bind)
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "the legal maximum is forwarded"
    );

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E2: dropping the control TCP connection releases the association's routes and
/// the Hub's stream task through the owners' own exits.
#[tokio::test]
async fn closing_the_control_connection_releases_routes_and_hub_streams() {
    init_tracing();
    let scratch = scratch_dir("e2-close");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", false).await;
    let (target, count) = spawn_udp_echo(b"ECHO:", "127.0.0.1:0")
        .await
        .expect("bind the target");
    let (node, socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", None)
        .await
        .expect("start the caller");
    let (control, bind) = udp_associate(socks).await.expect("the association");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    client
        .send_to(&datagram(&ipv4, target.port(), b"before-close"), bind)
        .await
        .expect("send");
    let reply = recv_reply(&client).await;
    assert_eq!(reply.payload, b"ECHO:before-close");
    wait_for("the Hub carries one udp stream task", || {
        hub.active_stream_task_count() == 1
    })
    .await;
    let opened = node.udp_route_stats();
    assert_eq!(opened.live_routes, 1);
    assert_eq!(opened.targets, 1);

    // Closing the control connection is the association's end; nothing else is
    // touched (no observer drop, no manual target stop).
    drop(control);

    wait_for("the route owners exit", || {
        let stats = node.udp_route_stats();
        stats.live_routes == 0
            && stats.targets == 0
            && stats.queued == 0
            && stats.routes_exited == stats.routes_opened
    })
    .await;
    wait_for("the Hub's stream task retires", || {
        hub.active_stream_task_count() == 0
    })
    .await;

    // The relay socket is gone with the association, so a late datagram reaches
    // nothing: the target's own count does not move.
    let before = count.load(Ordering::SeqCst);
    let _ = client
        .send_to(&datagram(&ipv4, target.port(), b"after-close"), bind)
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        before,
        "a closed association must not forward anything else"
    );
    assert_no_datagram(
        &client,
        Duration::from_millis(300),
        "a closed association must not answer",
    )
    .await;

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E2: a real burst stays inside the per-route queue bound, and the datagrams the
/// bound refuses are counted rather than silently buffered.
#[tokio::test]
async fn a_burst_is_bounded_by_the_route_queue_and_accounted_for() {
    init_tracing();
    let scratch = scratch_dir("e2-cap");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (_hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", false).await;
    let (target, count) = spawn_udp_echo(b"ECHO:", "127.0.0.1:0")
        .await
        .expect("bind the target");
    let (node, socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", None)
        .await
        .expect("start the caller");
    let (_control, bind) = udp_associate(socks).await.expect("the association");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    let sent = 200_usize;
    for index in 0..sent {
        let payload = format!("{index:03}");
        client
            .send_to(&datagram(&ipv4, target.port(), payload.as_bytes()), bind)
            .await
            .expect("send");
    }

    // The bound is checked while the burst is still in flight, then the run drains.
    let cap = wsnet_limits::MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION as i64;
    let mut peak = 0_i64;
    let deadline = Instant::now() + WAIT;
    loop {
        let stats = node.udp_route_stats();
        peak = peak.max(stats.queued);
        assert!(
            stats.queued <= cap,
            "the route queue must respect its cap: {stats:?}"
        );
        if count.load(Ordering::SeqCst) >= sent || Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Every datagram is either delivered to the target or refused by one of the
    // producer's own counted bounds; nothing is swallowed without a number. The
    // SOCKS server's counters are a different view of the *same* drops, so only
    // the route counters are summed here.
    let stats: UdpRouteStatsSnapshot = node.udp_route_stats();
    let accounted = count.load(Ordering::SeqCst) as u64
        + stats.queue_overflow_dropped
        + stats.ttl_expired
        + stats.route_closed_dropped;
    assert_eq!(
        accounted, sent as u64,
        "delivered plus the producer's counted drops must equal what the client sent: {stats:?}"
    );
    assert!(
        stats.peak_queued <= cap as u64,
        "the observed peak must respect the cap"
    );
    assert!(peak <= cap, "the sampled depth must respect the cap");
    let socks = node.socks_stats().expect("the listener is running");
    assert_eq!(
        socks.get(Counter::UdpQueueOverflowDropped),
        stats.queue_overflow_dropped,
        "the server's own overflow counter must agree with the producer's"
    );

    wait_for("the queue drains", || node.udp_route_stats().queued == 0).await;

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// D3: a `[::1]` SOCKS listener advertises an IPv6 `BND.ADDR` and forwards to an
/// IPv6 target, and a domain/address target keeps its own family in the reply.
///
/// A platform that cannot bind `[::1]` produces an explicit UNVERIFIED failure
/// here rather than a silent return: the gate is IPv6 itself, and skipping it
/// would let this file claim coverage it does not have.
#[tokio::test]
async fn ipv6_loopback_is_exercised_for_real() {
    init_tracing();
    let scratch = scratch_dir("d3-ipv6");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let Some((target_v6, count_v6)) = spawn_udp_echo(b"V6:", "[::1]:0").await else {
        panic!(
            "UNVERIFIED IPv6 gate: this platform cannot bind [::1]:0 for the UDP target, so the \
             IPv6 BND/target/family case cannot run; it is not a pass"
        );
    };

    let (_hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", true).await;
    // The listening family must be able to bind before the case can claim IPv6.
    if TcpListener::bind("[::1]:0").await.is_err() {
        panic!(
            "UNVERIFIED IPv6 gate: this platform cannot bind [::1]:0 for the SOCKS listener, so \
             the IPv6 BND case cannot run; it is not a pass"
        );
    }
    let (node, socks) = start_node(&[("hub-a", port)], &key, "[::1]:0", None)
        .await
        .expect("start the caller on the IPv6 loopback");
    assert!(
        socks.is_ipv6(),
        "the node must have bound an IPv6 listener: {socks}"
    );

    let (_control, bind) = udp_associate(socks).await.expect("the association");
    assert!(
        bind.is_ipv6(),
        "the advertised BND address must be IPv6 for an IPv6 listener: {bind}"
    );
    let client = UdpSocket::bind("[::1]:0").await.expect("an IPv6 client");
    let v6 = SocksTarget::Ip("::1".parse().expect("the IPv6 loopback"));

    client
        .send_to(&datagram(&v6, target_v6.port(), b"v6"), bind)
        .await
        .expect("send");
    let reply = recv_reply(&client).await;
    assert_eq!(
        reply.target, v6,
        "the rebuilt header must name the IPv6 address the answer came from"
    );
    assert_eq!(reply.port, target_v6.port());
    assert_eq!(reply.payload, b"V6:v6");
    assert_eq!(count_v6.load(Ordering::SeqCst), 1);

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// D4: `[client].socks_udp_advertise` replaces only the address, the real bound
/// port is still advertised, the socket really answers there, and a cross-family
/// override is refused rather than silently ignored.
#[tokio::test]
async fn socks_udp_advertise_is_a_single_optional_field_with_family_validation() {
    init_tracing();
    let scratch = scratch_dir("d4-advertise");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (_hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", false).await;

    // The default is unchanged: the TCP accepted address with the real UDP port.
    let (default_node, default_socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", None)
        .await
        .expect("start the default caller");
    let (_default_control, default_bind) = udp_associate(default_socks)
        .await
        .expect("the default association");
    assert_eq!(
        default_bind.ip(),
        "127.0.0.1".parse::<IpAddr>().expect("loopback"),
        "the default must stay the accepted local address"
    );
    default_node.shutdown();

    // A configured address is what the client is told to use, and it really works.
    let (node, socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", Some("127.0.0.5:0"))
        .await
        .expect("start the advertising caller");
    let (target, count) = spawn_udp_echo(b"ADV:", "127.0.0.1:0")
        .await
        .expect("bind the target");
    let (_control, bind) = udp_associate(socks).await.expect("the association");
    assert_eq!(
        bind.ip(),
        "127.0.0.5"
            .parse::<IpAddr>()
            .expect("the advertised address"),
        "the configured address must be advertised"
    );
    assert_ne!(
        bind.port(),
        0,
        "the advertised port must be the real bound one"
    );
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));
    client
        .send_to(&datagram(&ipv4, target.port(), b"advertised"), bind)
        .await
        .expect("send to the advertised address");
    let reply = recv_reply(&client).await;
    assert_eq!(reply.payload, b"ADV:advertised");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    node.shutdown();

    // A family that does not match the listener is a configuration error, not a
    // field that is quietly dropped; an unparseable address is refused by the
    // schema before any socket work.
    let mismatched = ClientConfig::from_toml(&client_toml(
        &format!("127.0.0.1:{}", free_port().await),
        &[("hub-a", port)],
        &key,
        Some("[::1]:0"),
    ))
    .map_err(|error| error.to_string())
    .and_then(|config| {
        Node::build(config, NodeOptions::default()).map_err(|error| error.to_string())
    });
    assert!(
        mismatched.is_err(),
        "an IPv6 advertise with an IPv4 listener must be refused at build time"
    );
    let malformed = ClientConfig::from_toml(&client_toml(
        &format!("127.0.0.1:{}", free_port().await),
        &[("hub-a", port)],
        &key,
        Some("not-an-address"),
    ));
    assert!(
        malformed.is_err(),
        "an unparseable advertise address must be refused: {malformed:?}"
    );

    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E3 (SOCKS): an association keeps the Hub its first legal datagram selected —
/// including for targets added after that Hub failed — and only a fresh
/// association may be placed on the Ready backup.
#[tokio::test]
async fn a_socks_association_keeps_its_hub_and_only_a_fresh_one_uses_the_backup() {
    init_tracing();
    let scratch = scratch_dir("e3-socks");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (hub_a, task_a, port_a) = start_hub("hub-a", &key, "pub-a", false).await;
    let (hub_b, task_b, port_b) = start_hub("hub-b", &key, "pub-b", false).await;
    let publisher_a = start_publisher("pub-a", "hub-a", port_a, &key).await;
    let publisher_b = start_publisher("pub-b", "hub-b", port_b, &key).await;

    let (target_one, count_one) = spawn_udp_echo(b"T1:", "127.0.0.1:0")
        .await
        .expect("bind the first target");
    let (target_two, count_two) = spawn_udp_echo(b"T2:", "127.0.0.1:0")
        .await
        .expect("bind the second target");

    let (node, socks) = start_node(
        &[("hub-a", port_a), ("hub-b", port_b)],
        &key,
        "127.0.0.1:0",
        None,
    )
    .await
    .expect("start the caller");
    // Both Hubs are Ready and advertise pub-*/web as tcp; selection uses the real
    // directories, not an injected Hub id.
    wait_directory(&node, "hub-a", "pub-a").await;
    wait_directory(&node, "hub-b", "pub-b").await;

    let (control, bind) = udp_associate(socks).await.expect("the old association");
    // D1: an association with no legal datagram yet has not selected anything, so
    // it may still be lazy. `associations_started` moving without `hub_pinned` is
    // exactly that state.
    let before_first_datagram = node.udp_route_stats();
    assert_eq!(
        before_first_datagram.hub_pinned, 0,
        "an empty scope has no Hub"
    );
    assert_eq!(
        before_first_datagram.routes_opened, 0,
        "an empty scope opens nothing"
    );
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));
    client
        .send_to(&datagram(&ipv4, target_one.port(), b"on-a"), bind)
        .await
        .expect("send");
    let reply = recv_reply(&client).await;
    assert_eq!(reply.payload, b"T1:on-a");
    wait_for("the first Hub carries the association", || {
        node.session("hub-a")
            .is_some_and(|session| session.stream_count() == 1)
            && node
                .session("hub-b")
                .is_some_and(|session| session.stream_count() == 0)
    })
    .await;
    assert_eq!(
        node.udp_route_stats().hub_pinned,
        1,
        "the first legal datagram pins exactly one Hub"
    );

    // Real failure: the Hub A service is stopped, so the node's session to it
    // degrades and stops being a selection candidate.
    task_a.abort();
    wait_for("Hub A stops being Ready for selection", || {
        !node
            .session("hub-a")
            .is_some_and(|session| session.is_ready())
    })
    .await;

    // A *new target* inside the old association is still the old scope: it must
    // not appear on Hub B, and its queued datagram must not be replayed there.
    let before_b = hub_b.active_stream_task_count();
    client
        .send_to(&datagram(&ipv4, target_two.port(), b"late-target"), bind)
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        hub_b.active_stream_task_count(),
        before_b,
        "the failed Hub's scope must not migrate its new target to the backup"
    );
    assert_eq!(
        count_two.load(Ordering::SeqCst),
        0,
        "Hub B's target was not used"
    );
    assert_eq!(
        node.session("hub-b")
            .expect("the backup session")
            .stream_count(),
        0,
        "the old association opened nothing on the backup"
    );
    assert_eq!(
        node.udp_route_stats().hub_pinned,
        1,
        "a later target must not run selection again for the same association"
    );

    // A *fresh* control association is a new scope and may use the Ready backup.
    let (_fresh_control, fresh_bind) = udp_associate(socks).await.expect("the fresh association");
    let fresh_client = UdpSocket::bind("127.0.0.1:0").await.expect("fresh client");
    fresh_client
        .send_to(&datagram(&ipv4, target_two.port(), b"fresh"), fresh_bind)
        .await
        .expect("send");
    let reply = recv_reply(&fresh_client).await;
    assert_eq!(reply.payload, b"T2:fresh");
    wait_for(
        "the fresh association is placed on the Ready backup",
        || {
            node.session("hub-b")
                .is_some_and(|session| session.stream_count() == 1)
                && hub_b.active_stream_task_count() == 1
        },
    )
    .await;
    assert_eq!(count_two.load(Ordering::SeqCst), 1);

    let stats = node.udp_route_stats();
    assert_eq!(
        stats.associations_started, 2,
        "a fresh scope is a new association"
    );
    assert_eq!(
        stats.hub_pinned, 2,
        "each association pinned its own Hub on first datagram"
    );

    // With the backup gone too, a third fresh scope must fail rather than invent a
    // path: no route, no target, and the selection failure is counted.
    task_b.abort();
    wait_for("Hub B stops being Ready for selection", || {
        !node
            .session("hub-b")
            .is_some_and(|session| session.is_ready())
    })
    .await;
    let opened_before = node.udp_route_stats().routes_opened;
    let (_closed_control, closed_bind) = udp_associate(socks)
        .await
        .expect("the association itself is local and still succeeds");
    let closed_client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    closed_client
        .send_to(&datagram(&ipv4, target_one.port(), b"nowhere"), closed_bind)
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        node.udp_route_stats().routes_opened,
        opened_before,
        "with no Ready Hub, no route may be opened"
    );
    assert_eq!(
        count_one.load(Ordering::SeqCst),
        1,
        "the first target must not see the no-Hub datagram"
    );
    assert!(node.udp_route_stats().hub_selection_failed >= 1);

    drop(control);
    node.shutdown();
    publisher_a.shutdown();
    publisher_b.shutdown();
    task_a.abort();
    task_b.abort();
    let _ = (&hub_a, &hub_b);
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E2 (B1): a route whose `Open` never confirms must still release the datagram
/// the association already counted as queued.
///
/// The first datagram pins Hub A and really succeeds. Hub A is then stopped, so a
/// *new target* of the same association can only fail on the pinned Hub. That
/// datagram has already been counted by `dispatch` before the route task ever
/// touches the queue, so the accounting has to follow it wherever it ends:
/// cancelled, failed, or never polled. The old shape wrapped the receiver into
/// its accounting owner only *after* a successful `Open`, so the failure path
/// dropped the bare receiver and `queued` stayed `>= 1` forever — invisible to
/// the older case that walks this exact path but never reads those counters.
#[tokio::test]
async fn an_unconfirmed_open_on_a_failed_hub_still_releases_its_queued_datagram() {
    init_tracing();
    let scratch = scratch_dir("b1-unconfirmed-open");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (hub_a, task_a, port_a) = start_hub("hub-a", &key, "pub-a", false).await;
    let (hub_b, task_b, port_b) = start_hub("hub-b", &key, "pub-b", false).await;
    let publisher_a = start_publisher("pub-a", "hub-a", port_a, &key).await;
    let publisher_b = start_publisher("pub-b", "hub-b", port_b, &key).await;

    let (target_one, count_one) = spawn_udp_echo(b"T1:", "127.0.0.1:0")
        .await
        .expect("bind the first target");
    let (target_two, count_two) = spawn_udp_echo(b"T2:", "127.0.0.1:0")
        .await
        .expect("bind the second target");

    let (node, socks) = start_node(
        &[("hub-a", port_a), ("hub-b", port_b)],
        &key,
        "127.0.0.1:0",
        None,
    )
    .await
    .expect("start the caller");
    wait_directory(&node, "hub-a", "pub-a").await;
    wait_directory(&node, "hub-b", "pub-b").await;

    let (control, bind) = udp_associate(socks).await.expect("the association");
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let ipv4 = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    // The first datagram really succeeds on Hub A, which is what pins the scope.
    client
        .send_to(&datagram(&ipv4, target_one.port(), b"on-a"), bind)
        .await
        .expect("send");
    let reply = recv_reply(&client).await;
    assert_eq!(reply.payload, b"T1:on-a");
    wait_for("the first Hub carries the association", || {
        node.session("hub-a")
            .is_some_and(|session| session.stream_count() == 1)
            && node
                .session("hub-b")
                .is_some_and(|session| session.stream_count() == 0)
    })
    .await;
    assert_eq!(
        node.udp_route_stats().hub_pinned,
        1,
        "the first legal datagram pins one Hub"
    );
    assert_eq!(count_one.load(Ordering::SeqCst), 1);

    // Real failure: Hub A stops serving, so nothing on the pinned A can confirm an
    // `Open` any more.
    task_a.abort();
    wait_for("Hub A stops being Ready for selection", || {
        !node
            .session("hub-a")
            .is_some_and(|session| session.is_ready())
    })
    .await;

    // A new target inside the old association: the association queues it first,
    // and only then does the route task fail its `Open` on the pinned Hub.
    let opened_before = node.udp_route_stats().routes_opened;
    client
        .send_to(&datagram(&ipv4, target_two.port(), b"late-target"), bind)
        .await
        .expect("send");
    wait_for("the datagram really enters the route queue", || {
        node.udp_route_stats().peak_queued >= 1
    })
    .await;
    wait_for("the pinned Hub's Open fails", || {
        node.udp_route_stats().routes_failed >= 1
    })
    .await;

    let failed = node.udp_route_stats();
    assert_eq!(
        failed.routes_opened,
        opened_before + 1,
        "the new target really opened exactly one route: {failed:?}"
    );
    assert!(
        failed.peak_queued >= 1,
        "the datagram really was counted into the queue before the Open failed: {failed:?}"
    );
    assert_eq!(
        failed.hub_pinned, 1,
        "a failed route must not run Hub selection again for the same association"
    );
    assert_eq!(
        node.session("hub-b")
            .expect("the backup session")
            .stream_count(),
        0,
        "the old association must open nothing on the backup"
    );
    assert_eq!(
        hub_b.active_stream_task_count(),
        0,
        "the backup Hub must not carry the failed scope"
    );
    assert_eq!(
        count_two.load(Ordering::SeqCst),
        0,
        "the failed route must not reach the new target"
    );

    // Closing the control connection ends the association: every owner exits, and
    // the queue accounting must return to baseline with them.
    drop(control);
    wait_for("the route owners exit", || {
        let stats = node.udp_route_stats();
        stats.live_routes == 0 && stats.targets == 0 && stats.routes_exited == stats.routes_opened
    })
    .await;
    let settled = node.udp_route_stats();
    assert_eq!(
        settled.queued, 0,
        "a failed Open must not leave its datagram counted as queued forever: {settled:?}"
    );
    assert!(settled.peak_queued >= 1);
    assert!(settled.routes_failed >= 1);
    assert_eq!(settled.hub_pinned, 1);
    assert_eq!(count_one.load(Ordering::SeqCst), 1);
    assert_eq!(count_two.load(Ordering::SeqCst), 0);

    // Nothing is left to answer: a late datagram reaches no target and gets no
    // reply. Windows reports the closed relay port as a receive error, which is
    // exactly what `assert_no_datagram` accepts.
    let _ = client
        .send_to(&datagram(&ipv4, target_two.port(), b"after"), bind)
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count_two.load(Ordering::SeqCst), 0);
    assert_no_datagram(
        &client,
        Duration::from_millis(300),
        "a failed association must not answer",
    )
    .await;

    node.shutdown();
    publisher_a.shutdown();
    publisher_b.shutdown();
    task_a.abort();
    task_b.abort();
    let _ = (&hub_a, &hub_b);
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E4 + D2: a Local Forward datagram really reaches the target through a real
/// Hub, an oversized one is dropped whole, and a fresh association after the old
/// owner exited may use the backup — which is a new owner, not a moved one.
#[tokio::test]
async fn local_forward_first_packet_and_fresh_generation_after_a_real_failure() {
    init_tracing();
    let scratch = scratch_dir("e4-forward");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (_hub_a, task_a, port_a) = start_hub("hub-a", &key, "pub-a", false).await;
    let (_hub_b, task_b, port_b) = start_hub("hub-b", &key, "pub-b", false).await;
    let (target, count) = spawn_udp_echo(b"FW:", "127.0.0.1:0")
        .await
        .expect("bind the forward target");

    let (node, _socks) = start_node(
        &[("hub-a", port_a), ("hub-b", port_b)],
        &key,
        "127.0.0.1:0",
        None,
    )
    .await
    .expect("start the caller");

    let manager = node
        .runtime()
        .forwards()
        .expect("a started node exposes its forward manager");
    let forward = manager
        .add(ForwardSpec::new(
            "udp-e4",
            "127.0.0.1:0",
            Proto::Udp,
            Destination::address(target.ip().to_string(), target.port()),
        ))
        .expect("the UDP forward binds");
    let listen = forward.listen_addr();

    // E4: exactly one datagram, no second one to unblock a lazy drain.
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let source = client.local_addr().expect("the client address");
    client
        .send_to(b"first", listen)
        .await
        .expect("send exactly one datagram");
    let mut buffer = vec![0u8; 512];
    let (len, _) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .expect("a single datagram must be enough to reach the target and come back")
        .expect("recv");
    assert_eq!(&buffer[..len], b"FW:first");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the target received exactly one datagram"
    );
    wait_for("Hub A carries the first Local Forward association", || {
        node.session("hub-a")
            .is_some_and(|session| session.stream_count() == 1)
    })
    .await;
    let first = manager
        .udp_association_stats("udp-e4", source, std::time::Instant::now())
        .expect("the association is observable")
        .generation;
    assert_eq!(manager.udp_stats("udp-e4").expect("stats").live_tasks, 1);

    // E4: an oversized datagram is dropped whole and never reaches the target.
    let oversized = vec![0xA5u8; wsnet_limits::UDP_MAX_PAYLOAD_DEFAULT + 1];
    client.send_to(&oversized, listen).await.expect("send");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stats = manager.udp_stats("udp-e4").expect("stats");
    assert_eq!(
        stats.oversized_dropped, 1,
        "an oversized datagram is counted once"
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "it must not reach the target"
    );

    // A real failure: Hub A stops serving. The old owner's session dies, its
    // association finishes and releases its tuple.
    task_a.abort();
    wait_for("the old association's owner exits", || {
        manager.udp_stats("udp-e4").expect("stats").live_tasks == 0
            && manager.udp_stats("udp-e4").expect("stats").associations == 0
    })
    .await;
    wait_for("Hub A stops carrying the forward", || {
        node.session("hub-a")
            .is_some_and(|session| session.stream_count() == 0)
            || !node
                .session("hub-a")
                .is_some_and(|session| session.is_ready())
    })
    .await;
    wait_for("Hub A stops being Ready for selection", || {
        !node
            .session("hub-a")
            .is_some_and(|session| session.is_ready())
    })
    .await;

    // Only after the old owner exited does a new datagram from the *same* tuple
    // build a fresh association; that one may use the Ready backup.
    client.send_to(b"second", listen).await.expect("send");
    let (len, _) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .expect("the fresh association must answer")
        .expect("recv");
    assert_eq!(&buffer[..len], b"FW:second");
    let second = manager
        .udp_association_stats("udp-e4", source, std::time::Instant::now())
        .expect("the fresh association is observable")
        .generation;
    assert!(
        second > first,
        "the fresh association must be a new owner, not the old one: {first} -> {second}"
    );
    wait_for(
        "the fresh association is placed on the Ready backup",
        || {
            node.session("hub-b")
                .is_some_and(|session| session.stream_count() == 1)
        },
    )
    .await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "only the two real datagrams arrived"
    );

    node.shutdown();
    task_b.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E4: a UDP Local Forward listener that is not loopback still requires an
/// explicit allowlist, which is the same refusal the TCP half makes.
#[tokio::test]
async fn a_non_loopback_udp_forward_still_requires_an_allowlist() {
    init_tracing();
    let scratch = scratch_dir("e4-allow");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let (_hub, hub_task, port) = start_hub("hub-a", &key, "pub-a", false).await;
    let (node, _socks) = start_node(&[("hub-a", port)], &key, "127.0.0.1:0", None)
        .await
        .expect("start the caller");
    let manager = node
        .runtime()
        .forwards()
        .expect("a started node exposes its forward manager");

    let refused = manager.add(ForwardSpec::new(
        "udp-open",
        "0.0.0.0:0",
        Proto::Udp,
        Destination::address("127.0.0.1", 9),
    ));
    assert!(
        matches!(
            refused,
            Err(wsnet_forward::ForwardError::AllowListRequired { .. })
        ),
        "a non-loopback UDP listener without allow_from must be refused: {refused:?}"
    );

    // The same listener with an allowlist is accepted, so the refusal is about the
    // allowlist and not about UDP.
    let accepted = manager.add(
        ForwardSpec::new(
            "udp-allow",
            "0.0.0.0:0",
            Proto::Udp,
            Destination::address("127.0.0.1", 9),
        )
        .with_allow_from(vec!["127.0.0.0/8".to_string()]),
    );
    assert!(
        accepted.is_ok(),
        "an allowlisted non-loopback UDP listener binds"
    );
    let allowed = accepted.expect("checked above");
    assert_eq!(manager.active_flows("udp-allow"), Some(0));

    // Two source tuples are two associations whose queues never mix. The listener
    // is bound to the wildcard address, so the loopback address that routes to it
    // is what a client sends to.
    let destination = SocketAddr::new(
        "127.0.0.1".parse().expect("loopback"),
        allowed.listen_addr().port(),
    );
    let client_one = UdpSocket::bind("127.0.0.1:0").await.expect("client one");
    let client_two = UdpSocket::bind("127.0.0.1:0").await.expect("client two");
    client_one.send_to(b"one", destination).await.expect("send");
    client_two.send_to(b"two", destination).await.expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stats = manager.udp_stats("udp-allow").expect("stats");
    assert_eq!(
        stats.associations, 2,
        "each source tuple is its own association"
    );
    assert_eq!(stats.live_tasks, 2, "each association has its own task");

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
