//! R10 E3: the refusals must not be able to pass on their own.
//!
//! Section 7.1's negative rules (self-loop, duplicate node, more than four hops,
//! missing relay permit) are already covered where they live: `wsnet-routing`'s
//! chain validator and the Hub's own authorisation tests. What those cannot show is
//! that the *same* configuration still carries a legal chain — an "everything is
//! refused" implementation would satisfy every negative assertion.
//!
//! So this file pairs each negative with a positive over one live Hub and real
//! nodes:
//!
//! * a three-leg chain (`via=[hop1, hop2]`) really carries application bytes to a
//!   real target and back, with the target's own counters proving both directions;
//! * a five-hop chain is refused as over budget **and** a four-hop chain (the
//!   maximum section 7.1 allows, five legs) is carried end to end by the same Hub;
//! * a self-loop and a duplicate are refused at the Hub, and the session keeps
//!   working: the next legal chain on the same nodes succeeds.
//!
//! Nothing here is a stub standing in for the chain, and no NodeID is forged: every
//! hop is a real node that authenticated its own configured identity.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Instant};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeError, NodeOptions};
use wsnet_routing::{Destination, Proto};
use wsnet_session::OpenStatus;

const PSK: [u8; 32] = [0x5C; 32];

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
    dir.push(format!("wsnet-chain-e3-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch directory");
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

/// An echo target that counts what it received and what it sent back.
struct EchoTarget {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    received: Arc<AtomicUsize>,
    echoed: Arc<AtomicUsize>,
}

async fn spawn_echo_target() -> EchoTarget {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo target");
    let addr = listener.local_addr().expect("target addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));
    let echoed = Arc::new(AtomicUsize::new(0));
    let accepted_task = Arc::clone(&accepted);
    let received_task = Arc::clone(&received);
    let echoed_task = Arc::clone(&echoed);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            accepted_task.fetch_add(1, Ordering::SeqCst);
            let received = Arc::clone(&received_task);
            let echoed = Arc::clone(&echoed_task);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok(read) = socket.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    received.fetch_add(read, Ordering::SeqCst);
                    if socket.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                    let _ = socket.flush().await;
                    echoed.fetch_add(read, Ordering::SeqCst);
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    EchoTarget {
        addr,
        accepted,
        received,
        echoed,
    }
}

async fn wait_until_ready(node: &Arc<Node>, hub_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if node
            .session(hub_id)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(Instant::now() < deadline, "the node never reached Ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn start_node(document: &str) -> Arc<Node> {
    let config = ClientConfig::from_toml(document).expect("parse client config");
    let node = Node::build(config, NodeOptions::default()).expect("build node");
    node.start().await.expect("start node");
    wait_until_ready(&node, "hub-a").await;
    node
}

/// A live Hub plus the real nodes named as hops; the last hop is the exit.
struct Topology {
    hub: Arc<Hub>,
    hub_task: tokio::task::JoinHandle<std::io::Result<()>>,
    caller: Arc<Node>,
    hops: Vec<Arc<Node>>,
    target: EchoTarget,
    key_path: PathBuf,
    scratch: PathBuf,
}

/// Builds `caller → Hub → hop…` for the given hop names on one Hub.
///
/// Every hop that still has hops after it consents with `relay_forward`; the last
/// one is the exit and gets the address allowlist. The Hub is configured exactly
/// for this topology, so a hop the configuration does not know cannot be part of a
/// successful chain by accident.
async fn build_topology(name: &str, hops: &[&str]) -> Topology {
    let scratch = scratch_dir(name);
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);
    let target = spawn_echo_target().await;
    let target_port = target.addr.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let mut server_toml = String::from("[server]\n");
    server_toml.push_str("hub_id = \"hub-a\"\n");
    server_toml.push_str(&format!("listen = \"127.0.0.1:{hub_port}\"\n"));
    let relay_names: Vec<String> = hops.iter().map(|name| format!("\"{name}\"")).collect();
    server_toml.push_str(&format!("relay_allow = [{}]\n\n", relay_names.join(", ")));

    let all_nodes: Vec<&str> = std::iter::once("caller")
        .chain(hops.iter().copied())
        .collect();
    for (index, id) in all_nodes.iter().enumerate() {
        server_toml.push_str(&format!(
            "[[nodes]]\nid = \"{id}\"\nkey_id = \"k{index}-1\"\nsecret_file = \"{key}\"\n\n"
        ));
    }
    // Every node that can legally issue a leg — the caller and each hop that still
    // has hops left — needs the relay permit for each hop *it* will name, and its
    // own address permit for the final target. A hop's permit is its own; nothing
    // here grants a hop the caller's authority.
    for (position, issuer) in all_nodes.iter().enumerate() {
        for hop in hops.iter().skip(position) {
            server_toml.push_str(&format!(
                "[[acl]]\ncaller = \"{issuer}\"\naction = \"relay\"\nnode = \"{hop}\"\nallow = true\n\n"
            ));
        }
        server_toml.push_str(&format!(
            "[[acl]]\ncaller = \"{issuer}\"\naction = \"connect_address\"\nhost_cidr = \"127.0.0.1/32\"\nports = [{target_port}]\nproto = \"tcp\"\nallow = true\n\n"
        ));
    }

    let server_config = ServerConfig::from_toml(&server_toml).expect("parse server config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load secrets");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("start Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let mut nodes = Vec::new();
    for (index, id) in hops.iter().enumerate() {
        let socks = free_port().await;
        let is_exit = index + 1 == hops.len();
        let relay = if is_exit {
            String::new()
        } else {
            "relay_forward = true".to_string()
        };
        let allow = if is_exit {
            "allow_node_address = [\"127.0.0.1/32\"]".to_string()
        } else {
            String::new()
        };
        nodes.push(
            start_node(&format!(
                r#"
[client]
node_id = "{id}"
socks_listen = "127.0.0.1:{socks}"
{relay}
{allow}

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "k{key_index}-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#,
                key_index = index + 1
            ))
            .await,
        );
    }

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "k0-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    Topology {
        hub,
        hub_task,
        caller,
        hops: nodes,
        target,
        key_path,
        scratch,
    }
}

impl Topology {
    fn destination(&self) -> Destination {
        Destination::Address {
            host: "127.0.0.1".to_string(),
            port: self.target.addr.port(),
        }
    }

    fn via(&self, hops: &[&str]) -> Vec<String> {
        hops.iter().map(|name| (*name).to_string()).collect()
    }

    fn shutdown(self) {
        self.caller.shutdown();
        for node in &self.hops {
            node.shutdown();
        }
        self.hub_task.abort();
        let _ = std::fs::remove_file(&self.key_path);
        let _ = std::fs::remove_dir(&self.scratch);
    }
}

/// Writes a payload through an opened flow and requires exactly it back.
async fn round_trip(stream: &mut wsnet_node::SessionStream, payload: &[u8]) {
    stream.write_all(payload).await.expect("write payload");
    stream.flush().await.expect("flush payload");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(20), stream.read_exact(&mut echoed))
        .await
        .expect("the round trip timed out: the chain did not carry bytes")
        .expect("the echo must arrive");
    assert_eq!(
        &echoed, payload,
        "the bytes must survive the chain in both directions"
    );
}

/// A legal three-leg chain really carries application bytes both ways.
#[tokio::test]
async fn a_three_leg_chain_carries_application_bytes() {
    init_tracing();
    let topology = build_topology("positive", &["hop1", "hop2"]).await;

    let mut stream = timeout(
        Duration::from_secs(30),
        topology.caller.open_flow(
            topology.destination(),
            Proto::Tcp,
            topology.via(&["hop1", "hop2"]),
        ),
    )
    .await
    .expect("the chain open timed out")
    .expect("a legal three-leg chain must open");

    let payload = b"e3-positive-control-payload";
    round_trip(&mut stream, payload).await;

    assert_eq!(
        topology.target.accepted.load(Ordering::SeqCst),
        1,
        "exactly one target connection"
    );
    assert_eq!(
        topology.target.received.load(Ordering::SeqCst),
        payload.len(),
        "the target must have received the payload"
    );
    assert_eq!(
        topology.target.echoed.load(Ordering::SeqCst),
        payload.len(),
        "the target must have echoed it back"
    );

    // The exit hop is the one that dialled, so *it* sends the final leg's
    // `OpenResult`/`Ready`; the Hub's session with the exit is the side that
    // received them. That direction is asserted rather than a session-wide total:
    // the Hub never dialled this address itself (its configuration gives it no
    // address rule at all), and the counter moves on the side that received Ready.
    assert!(
        topology
            .hub
            .stream_lifecycle_counts("hop2")
            .expect("the Hub's session with the exit hop")
            .ready_events
            >= 1,
        "the Hub must have received the exit leg's Ready"
    );
    assert_eq!(
        topology
            .hub
            .stream_lifecycle_counts("caller")
            .expect("the Hub's session with the caller")
            .ready_events,
        0,
        "the Hub answers the caller's leg, so it receives no Ready on it"
    );

    topology.shutdown();
}

/// Five hops are refused as over budget; the same Hub carries four.
///
/// The two halves share one live Hub, one caller session, and one target, so the
/// refusal cannot be explained by "this configuration refuses everything": the
/// four-hop request in between succeeds over the same seams.
#[tokio::test]
async fn the_hop_budget_refuses_five_hops_and_still_carries_four() {
    init_tracing();
    let hops = ["hop1", "hop2", "hop3", "hop4"];
    let topology = build_topology("budget", &hops).await;

    let over = timeout(
        Duration::from_secs(30),
        topology.caller.open_flow(
            topology.destination(),
            Proto::Tcp,
            topology.via(&["hop1", "hop2", "hop3", "hop4", "hop5"]),
        ),
    )
    .await
    .expect("the over-budget open must not hang");
    match over {
        Err(NodeError::OpenFailed { status, detail }) => {
            assert_eq!(status, OpenStatus::Denied);
            assert!(
                detail.contains("hop budget"),
                "the refusal must name the hop budget, got {detail}"
            );
        }
        Ok(_) => panic!("a five-hop chain must be refused, but it opened a stream"),
        Err(other) => panic!("a five-hop chain must be refused for its budget, got {other}"),
    }
    assert_eq!(
        topology.target.accepted.load(Ordering::SeqCst),
        0,
        "a refused chain must not reach the target"
    );

    // The maximum legal chain (four hops, five legs) is carried by the same Hub.
    let mut stream = timeout(
        Duration::from_secs(30),
        topology
            .caller
            .open_flow(topology.destination(), Proto::Tcp, topology.via(&hops)),
    )
    .await
    .expect("the four-hop open timed out")
    .expect("four hops is the legal maximum and must be carried");

    let payload = b"e3-four-hop-maximum";
    round_trip(&mut stream, payload).await;
    assert_eq!(
        topology.target.accepted.load(Ordering::SeqCst),
        1,
        "the four-hop chain reaches the target exactly once"
    );
    assert_eq!(
        topology.target.echoed.load(Ordering::SeqCst),
        payload.len(),
        "and the target's echo comes back"
    );
    // Five legs on the way in, one per hop plus the caller's. Each hop answers an
    // incoming leg, so the Hub's session with every hop received that leg's Ready;
    // each *intermediate* hop also opened the next leg and so received the Hub's
    // Ready in the other direction. The exit has nothing to open, so its own
    // session receives none — asserting that zero keeps the figure honest about
    // which side of a leg it counts.
    for (index, hop) in topology.hops.iter().enumerate() {
        let name = format!("hop{}", index + 1);
        let is_exit = index + 1 == hops.len();
        assert!(
            topology
                .hub
                .stream_lifecycle_counts(&name)
                .expect("the Hub's session with that hop")
                .ready_events
                >= 1,
            "the Hub must have received {name}'s Ready for the leg it sent it"
        );
        let own = hop
            .session("hub-a")
            .expect("the hop session")
            .stream_lifecycle_counts()
            .ready_events;
        if is_exit {
            assert_eq!(
                own, 0,
                "{name} is the exit and opens no leg, so it receives no Ready"
            );
        } else {
            assert!(
                own >= 1,
                "{name} must have received the Hub's Ready for the leg it opened"
            );
        }
    }

    topology.shutdown();
}

/// A self-loop and a repeated hop are refused, and the session keeps working.
#[tokio::test]
async fn self_loops_and_repeats_are_refused_without_poisoning_the_session() {
    init_tracing();
    let topology = build_topology("loops", &["hop1", "hop2"]).await;

    for (via, expected) in [
        (vec!["caller", "hop1"], "loops back to the caller"),
        (vec!["hop1", "hop1"], "repeats a node"),
        (vec!["hop1", "hop2", "hop1"], "repeats a node"),
    ] {
        let outcome = timeout(
            Duration::from_secs(30),
            topology
                .caller
                .open_flow(topology.destination(), Proto::Tcp, topology.via(&via)),
        )
        .await
        .expect("the refused open must not hang");
        match outcome {
            Err(NodeError::OpenFailed { status, detail }) => {
                assert_eq!(status, OpenStatus::Denied);
                assert!(
                    detail.contains(expected),
                    "`{via:?}` must be refused for choosing `{expected}`, got {detail}"
                );
            }
            Ok(_) => panic!("`{via:?}` must be refused, but it opened a stream"),
            Err(other) => {
                panic!("`{via:?}` must be refused for choosing `{expected}`, got {other}")
            }
        }
    }
    assert_eq!(
        topology.target.accepted.load(Ordering::SeqCst),
        0,
        "no refused chain may reach the target"
    );

    // The session is unharmed: the next legal chain on the same nodes works.
    let mut stream = timeout(
        Duration::from_secs(30),
        topology.caller.open_flow(
            topology.destination(),
            Proto::Tcp,
            topology.via(&["hop1", "hop2"]),
        ),
    )
    .await
    .expect("the legal open timed out")
    .expect("a legal chain must still open after the refusals");
    round_trip(&mut stream, b"e3-after-refusals").await;

    // And the Hub really still owns the sessions it refused for.
    for node in ["caller", "hop1", "hop2"] {
        assert!(
            topology.hub.is_node_registered(node),
            "{node} must still hold its lease after a refusal"
        );
    }

    topology.shutdown();
}
