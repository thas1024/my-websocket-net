//! R06 / task17 E — real Node-side recovery-budget measurement over real carriers.
//!
//! Purpose: measure the *production* shared recovery budget at the real carrier
//! boundary while one authenticated Node session carries a real TCP stream
//! through WS -> WS loss -> POST+SSE -> SSE refused -> POST-response, against a
//! real in-process Hub and a real counted loopback TCP target.
//!
//! This fixture adds no production code. It uses an existing read-only API path:
//! a delegating `TransportFactory`/`HubTransport` (see `support/budget_probe.rs`)
//! records the `CarrierAccounting` each real `bind` hands out, and the fixture
//! reads the session's own `SubmissionCore` snapshots from it.
//!
//! Evidence boundary (explicit): the readings are the **Node uplink** sending
//! direction. The Hub's downlink direction is a different authority object and is
//! not observable through any current public Hub API, so this fixture does not
//! claim it. FIRST-native-handoff / Uncertain-charge / NotStarted-zero
//! classification belongs to the core's own accounting and is observed here only
//! as committed totals, not re-derived from queue, HTTP 200 or Pong.

#[path = "support/budget_probe.rs"]
mod budget_probe;
#[path = "support/proxy.rs"]
mod proxy;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use budget_probe::{BudgetProbe, BudgetProbeFactory, Measurement};
use proxy::{scripted_proxy, websocket_cutoff_proxy, CarrierRequests, ProxyAction};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions, WsTransportFactory};

const PSK: [u8; 32] = [0x5A; 32];
const LIFETIME_CAP: u64 = 65_536;

/// Bodies at least this large are the data batches the recovery fault targets.
const DATA_BODY_THRESHOLD: usize = 4 * 1024;
/// One chunk of the real transfer; three fit well inside a 256 KiB window.
const CHUNK: usize = 16 * 1024;
/// How long to let a gap stand so the Hub's 500 ms recovery deadline has passed.
const GAP_SETTLE: Duration = Duration::from_millis(700);

/// One read-only Hub-direction snapshot, resolved through the node's live lease.
fn hub_snapshot(hub: &Hub, node_id: &str) -> wsnet_session::RecoveryBudgetSnapshot {
    hub.submission_snapshot(node_id)
        .expect("the live registered node session must expose its sending-direction budget")
}

fn hub_json(
    first: &wsnet_session::RecoveryBudgetSnapshot,
    rebound: &wsnet_session::RecoveryBudgetSnapshot,
    post_sse: &wsnet_session::RecoveryBudgetSnapshot,
    post_only: &wsnet_session::RecoveryBudgetSnapshot,
) -> String {
    let row = |reading: &wsnet_session::RecoveryBudgetSnapshot| {
        format!(
            "{{\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{}}}",
            reading.original_payload,
            reading.repeated_payload,
            reading.rolling_used,
            reading.rolling_available,
            reading.initial_remaining,
            reading.lifetime_cap,
            reading.recovery_spent,
            reading.history_len,
        )
    };
    format!(
        "\"hub_downlink\":{{\"healthy_ws\":{},\"after_rebind\":{},\"after_post_sse\":{},\"after_post_only\":{}}}",
        row(first),
        row(rebound),
        row(post_sse),
        row(post_only),
    )
}

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn evidence_dir() -> PathBuf {
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.pop();
    dir.pop();
    dir.push("target");
    std::fs::create_dir_all(&dir).expect("create the project target directory");
    dir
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

/// A persistent echo target that counts how many times it accepted a connection.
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
                while let Ok(read) = socket.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    if !echo_delay.is_zero() {
                        tokio::time::sleep(echo_delay).await;
                    }
                    if socket.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                    let _ = socket.flush().await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, accepts)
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

/// One real authenticated Node->Hub->target stream over the full carrier sequence,
/// with the production uplink budget read at each phase.
#[tokio::test]
async fn real_carriers_share_one_uplink_budget_that_rebinds_without_refill() {
    let scratch = {
        let mut path = std::env::temp_dir();
        path.push(format!("wsnet-budget-real-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        path
    };
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let (target, target_accepts) = spawn_counted_echo_target(Duration::from_millis(200)).await;

    let hub_listener = bound_loopback().await;
    let hub_addr = hub_listener.local_addr().expect("Hub address");
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-budget"
listen = "127.0.0.1:{port}"
relay_allow = []

[[nodes]]
id = "node-budget"
key_id = "budget-1"
secret_file = "{key}"

[[acl]]
caller = "node-budget"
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
node_id = "node-budget"
socks_listen = "127.0.0.1:{socks}"
carrier = "ws"

[[servers]]
hub_id = "hub-budget"
url = "http://{proxy}"
key_id = "budget-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#,
        socks = socks,
        proxy = proxy_addr,
        key = toml_path(&key_path),
    );
    let client_config = ClientConfig::from_toml(&client_toml).expect("parse client config");

    // The primary is the WebSocket carrier; §6.3's fallback set is the POST pair.
    // Both are wrapped so that every real carrier generation of this one session is
    // observed, and both delegate to the real production transports.
    let probe = BudgetProbe::new();
    let primary = Arc::new(BudgetProbeFactory::with_probe(
        Arc::new(WsTransportFactory::new()),
        probe.clone(),
    ));
    let fallback = Arc::new(BudgetProbeFactory::with_probe(
        Arc::new(wsnet_node::HttpTransportFactory::new()),
        probe.clone(),
    ));
    let options = NodeOptions::default()
        .with_transport(primary as Arc<dyn wsnet_node::TransportFactory>)
        .with_fallback(fallback as Arc<dyn wsnet_node::TransportFactory>);
    let node = Node::build(client_config, options).expect("build node");
    node.start().await.expect("start node");
    wait_until_ready(&node, "hub-budget").await;

    assert_eq!(hub.session_count(), 1, "one authenticated Hub session");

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

    let mut measurement = Measurement::new();
    let started = std::time::Instant::now();

    // --- phase 1: healthy WS uplink ----------------------------------------
    let before = b"before-websocket-loss";
    client.write_all(before).await.expect("write before bytes");
    client.flush().await.expect("flush before bytes");
    let mut echoed = vec![0u8; before.len()];
    timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("pre-failure echo timed out")
        .expect("pre-failure echo");
    assert_eq!(&echoed, before);

    // Baseline taken only after the real stream's Open has been dispatched, so the
    // final comparison really tests "a carrier switch does not re-auth or re-open".
    let auth_open_baseline = hub.auth_open_counts();
    assert_eq!(
        auth_open_baseline.auth_attempts, 1,
        "exactly one Auth for this authenticated session"
    );
    assert_eq!(
        auth_open_baseline.opens_received, 1,
        "exactly one Open for this TCP stream"
    );

    let first = probe.reading().expect("a real carrier bound");
    measurement.push("healthy_ws_after_first_business", Some(first), started);
    assert_eq!(
        first.lifetime_cap, LIFETIME_CAP,
        "the frozen lifetime supplement is 64 KiB"
    );
    assert_eq!(
        first.recovery_spent, 0,
        "a healthy first submission spends no recovery selection"
    );
    assert_eq!(
        first.repeated_payload, 0,
        "a healthy first submission repeats nothing"
    );
    assert!(
        first.original_payload >= before.len() as u64,
        "the first real business bytes must be counted as unique originals: {} < {}",
        first.original_payload,
        before.len()
    );
    assert_eq!(
        first.initial_remaining, LIFETIME_CAP,
        "no lifetime supplement may be spent before any repeat"
    );

    // The other direction of the SAME real session: the Hub's downlink sending
    // budget, resolved through the node's live lease. OpenResult/downlink records
    // may already have started, so this is a snapshot, not a zero baseline.
    let first_hub = hub_snapshot(&hub, "node-budget");
    assert_eq!(
        first_hub.lifetime_cap, LIFETIME_CAP,
        "the Hub downlink has the same frozen 64 KiB supplement"
    );
    assert_eq!(
        first_hub.repeated_payload, 0,
        "a healthy downlink first submission repeats nothing"
    );
    assert_eq!(
        first_hub.recovery_spent, 0,
        "a healthy downlink first submission spends no recovery selection"
    );

    let first_bind = probe.latest().expect("first bind recorded");
    assert_eq!(
        first_bind.generation, 1,
        "first real carrier bind is generation 1"
    );

    // --- phase 2: real WS loss forces a POST+SSE rebind on the same session --
    cut_tx.send(true).expect("signal WebSocket cutoff");
    let owners_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let owners = hub.carrier_owner_counts();
        if requests.post.load(Ordering::SeqCst) > 0
            && requests.sse.load(Ordering::SeqCst) > 0
            && requests.websocket_active.load(Ordering::SeqCst) == 0
            && requests.sse_active.load(Ordering::SeqCst) == 1
            && owners.websocket == 0
            && owners.sse == 1
            && node.session("hub-budget").is_some_and(|s| s.is_ready())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < owners_deadline,
            "POST+SSE fallback did not bind"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    budget_probe::wait_until(
        "a rebound carrier generation",
        Duration::from_secs(15),
        || probe.bind_count() >= 2,
    )
    .await;

    let rebound = probe.reading().expect("rebound accounting");
    measurement.push("after_ws_to_post_sse_rebind", Some(rebound), started);
    let rebound_bind = probe.latest().expect("rebind recorded");
    assert!(
        rebound_bind.session_id == first_bind.session_id
            && rebound_bind.session_epoch == first_bind.session_epoch,
        "a rebind must keep the same authenticated session id and epoch"
    );
    assert_eq!(
        rebound.initial_remaining, first.initial_remaining,
        "a carrier rebind must not refill or reset the one-time lifetime allowance"
    );
    assert_eq!(
        rebound.recovery_spent, first.recovery_spent,
        "a carrier rebind must not reset consumed recovery selections"
    );
    assert!(
        rebound.original_payload >= first.original_payload,
        "the shared uplink budget must not be reset by a carrier generation change"
    );

    let rebound_hub = hub_snapshot(&hub, "node-budget");
    assert_eq!(
        rebound_hub.initial_remaining, first_hub.initial_remaining,
        "a carrier rebind must not refill the Hub downlink lifetime allowance"
    );
    assert_eq!(
        rebound_hub.recovery_spent, first_hub.recovery_spent,
        "a carrier rebind must not reset the Hub downlink recovery selections"
    );
    assert!(
        rebound_hub.original_payload >= first_hub.original_payload,
        "the Hub downlink budget is not reset by a carrier generation change"
    );

    // Byte continuity across the switch, on the SAME TCP flow.
    let after = b"after-websocket-loss";
    client
        .write_all(after)
        .await
        .expect("write after bytes on the same flow");
    let mut echoed = vec![0u8; after.len()];
    timeout(Duration::from_secs(15), client.read_exact(&mut echoed))
        .await
        .expect("post-failure echo timed out")
        .expect("post-failure echo");
    assert_eq!(
        &echoed, after,
        "the same TCP stream continues after the switch"
    );

    let post_sse = probe.reading().expect("accounting after POST+SSE");
    measurement.push("after_post_sse_business", Some(post_sse), started);
    let post_sse_hub = hub_snapshot(&hub, "node-budget");

    // --- phase 3: SSE refused -> POST-response only -------------------------
    sse_down_tx.send(true).expect("disable SSE at the proxy");
    let post_only_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let owners = hub.carrier_owner_counts();
        if requests.sse_closed.load(Ordering::SeqCst) > 0
            && requests.sse_active.load(Ordering::SeqCst) == 0
            && owners.websocket == 0
            && owners.sse == 0
            && node.session("hub-budget").is_some_and(|s| s.is_ready())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < post_only_deadline,
            "POST-response polling did not take over"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let post_only = b"post-response-only-fallback";
    client
        .write_all(post_only)
        .await
        .expect("write after SSE is disabled");
    let mut echoed = vec![0u8; post_only.len()];
    timeout(Duration::from_secs(15), client.read_exact(&mut echoed))
        .await
        .expect("POST-response fallback echo timed out")
        .expect("POST-response fallback echo");
    assert_eq!(&echoed, post_only, "response-only POST preserves bytes");

    let final_reading = probe.reading().expect("accounting after POST-only");
    measurement.push("after_post_only_business", Some(final_reading), started);
    let final_hub = hub_snapshot(&hub, "node-budget");

    // --- invariants across every phase --------------------------------------
    let readings = [first, rebound, post_sse, final_reading];
    for window in readings.windows(2) {
        let (previous, current) = (window[0], window[1]);
        assert_eq!(
            current.lifetime_cap, LIFETIME_CAP,
            "the lifetime cap is a constant, not a per-carrier value"
        );
        assert!(
            current.original_payload >= previous.original_payload,
            "unique-original accounting is monotone across carriers"
        );
        assert!(
            current.recovery_spent >= previous.recovery_spent,
            "consumed recovery selections never decrease"
        );
        assert!(
            current.initial_remaining <= previous.initial_remaining,
            "the one-time allowance never increases (no refill, no reset)"
        );
    }
    let expected_originals = (before.len() + after.len() + post_only.len()) as u64;
    assert!(
        final_reading.original_payload >= expected_originals,
        "all three real business writes must be counted once as originals: {} < {}",
        final_reading.original_payload,
        expected_originals
    );

    // The same invariants for the Hub's downlink direction of this one session.
    let hub_readings = [first_hub, rebound_hub, post_sse_hub, final_hub];
    for window in hub_readings.windows(2) {
        let (previous, current) = (window[0], window[1]);
        assert_eq!(
            current.lifetime_cap, LIFETIME_CAP,
            "the Hub downlink lifetime cap is a constant"
        );
        assert!(
            current.original_payload >= previous.original_payload,
            "Hub downlink unique-original accounting is monotone across carriers"
        );
        assert!(
            current.recovery_spent >= previous.recovery_spent,
            "Hub downlink recovery selections never decrease"
        );
        assert!(
            current.initial_remaining <= previous.initial_remaining,
            "the Hub downlink one-time allowance never refills or resets"
        );
    }
    assert!(
        final_hub.original_payload >= expected_originals,
        "every echoed client byte must be charged once as a Hub downlink original: {} < {}",
        final_hub.original_payload,
        expected_originals
    );

    // Identity: one Auth/Open, one target accept, one real Hub session.
    assert_eq!(
        hub.session_count(),
        1,
        "one session across the whole sequence"
    );
    assert_eq!(
        hub.auth_open_counts(),
        auth_open_baseline,
        "carrier switches must not re-authenticate or re-open"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "no target redial across carriers"
    );

    // --- raw evidence --------------------------------------------------------
    let binds: Vec<String> = probe
        .binds()
        .iter()
        .map(|bind| {
            format!(
                "{{\"generation\":{},\"bound_at_ms\":{:.3},\"session_id\":\"{}\",\"session_epoch\":\"{}\"}}",
                bind.generation,
                budget_probe::millis_between(started, bind.bound_at),
                bind.session_id
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                bind.session_epoch
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            )
        })
        .collect();
    let extra = format!(
        "\"direction\":\"node_uplink\",\
         \"numerator_definition\":\"sum of encode_record(Data) plaintext lengths minted by the production engine (BusinessRecord::payload_bytes): client payload + canonical Data metadata (stream/offset) + record framing, NOT raw payload and NOT ciphertext\",\
         \"client_payload_bytes\":{{\"before\":{},\"after\":{},\"post_only\":{}}},\
         \"hub_id\":\"hub-budget\",\"node_id\":\"node-budget\",\
         \"binds\":[{}],\"bind_count\":{},\"expected_originals\":{},\"target_accepts\":{},\
         \"sessions\":{},\"auth_open\":{{\"auth\":{},\"open\":{}}}",
        before.len(),
        after.len(),
        post_only.len(),
        binds.join(","),
        probe.bind_count(),
        expected_originals,
        target_accepts.load(Ordering::SeqCst),
        hub.session_count(),
        hub.auth_open_counts().auth_attempts,
        hub.auth_open_counts().opens_received,
    );
    let extra = format!(
        "{extra},{}",
        hub_json(&first_hub, &rebound_hub, &post_sse_hub, &final_hub)
    );
    let path = evidence_dir().join("r06-real-acceptance-node-budget.json");
    std::fs::write(&path, measurement.to_json(&extra)).expect("write the measurement JSON");

    client
        .shutdown()
        .await
        .expect("half-close the original TCP stream");
    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// R06/E: a real lost uplink batch is recovered by re-sending the SAME original,
/// and the production submission core charges that as repeated payload — spending
/// the non-replenishing 64 KiB supplement — while the unique-original total stays
/// at the three real chunks. The fault is injected by the existing scripted proxy
/// that swallows exactly one data-sized POST; every other request reaches the real
/// Hub, and the observation is the same read-only Node uplink accounting as the
/// first test.
#[tokio::test]
async fn a_lost_uplink_batch_is_resent_under_the_same_original_and_spends_the_lifetime_supplement()
{
    let scratch = {
        let mut path = std::env::temp_dir();
        path.push(format!("wsnet-budget-recovery-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        path
    };
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let (target, target_accepts) = spawn_counted_echo_target(Duration::ZERO).await;

    let hub_listener = bound_loopback().await;
    let hub_addr = hub_listener.local_addr().expect("Hub address");
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-recovery"
listen = "127.0.0.1:{port}"
relay_allow = []

[[nodes]]
id = "node-recovery"
key_id = "recovery-1"
secret_file = "{key}"

[[acl]]
caller = "node-recovery"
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

    // The real fault: one data-sized POST is swallowed by the proxy and answered
    // with an empty 200, so the Node believes the batch was delivered and the Hub
    // learns about the hole only from the records that follow it.
    let dropped = Arc::new(AtomicUsize::new(0));
    let dropped_for_proxy = Arc::clone(&dropped);
    let proxy_addr = scripted_proxy(hub_addr, move |length| {
        let is_data = length.is_some_and(|length| length >= DATA_BODY_THRESHOLD);
        if is_data && dropped_for_proxy.fetch_add(1, Ordering::SeqCst) == 0 {
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await;

    let socks = free_port().await;
    let client_toml = format!(
        r#"
[client]
node_id = "node-recovery"
socks_listen = "127.0.0.1:{socks}"
carrier = "post"

[[servers]]
hub_id = "hub-recovery"
url = "http://{proxy}"
key_id = "recovery-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#,
        socks = socks,
        proxy = proxy_addr,
        key = toml_path(&key_path),
    );
    let client_config = ClientConfig::from_toml(&client_toml).expect("parse client config");

    let probe = BudgetProbe::new();
    // POST carriers are what the line-level scripted proxy can fault without
    // breaking a WebSocket upgrade; the probe wraps the real production factory, so
    // the bytes and the accounting path are the un-wrapped ones.
    let primary = Arc::new(BudgetProbeFactory::with_probe(
        Arc::new(wsnet_node::HttpTransportFactory::new()),
        probe.clone(),
    ));
    let options =
        NodeOptions::default().with_transport(primary as Arc<dyn wsnet_node::TransportFactory>);
    let node = Node::build(client_config, options).expect("build node");
    node.start().await.expect("start node");
    wait_until_ready(&node, "hub-recovery").await;

    assert_eq!(hub.session_count(), 1, "one authenticated Hub session");
    assert!(
        hub.is_node_registered("node-recovery"),
        "Hello must register the lease the Hub observation resolves through"
    );
    assert!(
        hub.submission_snapshot("node-recovery").is_some(),
        "the live lease must resolve to the session's sending-direction budget"
    );
    let baseline = probe.reading().expect("a real carrier bound");
    assert_eq!(
        baseline.original_payload, 0,
        "no business before the stream"
    );
    assert_eq!(baseline.repeated_payload, 0, "nothing was repeated");
    assert_eq!(
        baseline.recovery_spent, 0,
        "no recovery selection was spent"
    );
    assert_eq!(
        baseline.initial_remaining, LIFETIME_CAP,
        "the lifetime supplement starts full"
    );
    let baseline_identity = probe.latest().expect("first bind recorded");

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
    assert_eq!(
        reply[1], 0,
        "the TCP stream is established before the fault"
    );

    // Three real chunks; the first (drop index 0) is the one the Hub never sees.
    let mut sent = Vec::with_capacity(3 * CHUNK);
    for chunk in 0..3usize {
        let byte = 0x41 + chunk as u8;
        let payload = vec![byte; CHUNK];
        client.write_all(&payload).await.expect("write a chunk");
        client.flush().await.expect("flush the chunk");
        sent.extend_from_slice(&payload);
        if chunk == 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while dropped.load(Ordering::SeqCst) == 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the proxy never swallowed a data batch, so no record was lost"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        } else {
            tokio::time::sleep(GAP_SETTLE).await;
        }
    }

    // The echo proves the Hub's leg saw every byte in order: the hole at offset 0
    // was filled by the Node's legal Data recovery, not by a redial or a new stream.
    let mut echoed = vec![0u8; sent.len()];
    timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
        .await
        .expect("the echo must arrive once the hole is filled")
        .expect("the echo must arrive once the hole is filled");
    assert_eq!(
        echoed, sent,
        "every byte must arrive exactly once and in order after recovery"
    );

    budget_probe::wait_until(
        "the recovered budget to be visible",
        Duration::from_secs(5),
        || {
            probe
                .reading()
                .is_some_and(|reading| reading.repeated_payload > 0)
        },
    )
    .await;
    let after = probe.reading().expect("accounting after recovery");

    let hub_after = hub
        .submission_snapshot("node-recovery")
        .expect("the same live session must still expose its budget");
    let identity = probe.latest().expect("bind still recorded");

    eprintln!(
        "R06 real lost-uplink recovery budget: baseline={{original:{},repeated:{},initial_remaining:{},recovery_spent:{},attempts:{},exposure:{:?}}}, after={{original:{},repeated:{},rolling_used:{},rolling_available:{},initial_remaining:{},recovery_spent:{},attempts:{},exposure:{:?}}}, chunks={}x{}, hub_downlink_original={}, target_accepts={}",
        baseline.original_payload,
        baseline.repeated_payload,
        baseline.initial_remaining,
        baseline.recovery_spent,
        baseline.attempts,
        baseline.exposure,
        after.original_payload,
        after.repeated_payload,
        after.rolling_used,
        after.rolling_available,
        after.initial_remaining,
        after.recovery_spent,
        after.attempts,
        after.exposure,
        CHUNK,
        3,
        hub_after.original_payload,
        target_accepts.load(Ordering::SeqCst),
    );

    // The repeat is the SAME original: no fourth unique original may appear.
    assert!(
        after.original_payload >= (3 * CHUNK) as u64,
        "all three real chunks must be funded as unique originals: {} < {}",
        after.original_payload,
        3 * CHUNK
    );
    assert!(
        after.original_payload < (4 * CHUNK) as u64,
        "the resent chunk must keep its original identity instead of becoming a fourth original: {}",
        after.original_payload
    );
    assert!(
        after.repeated_payload >= CHUNK as u64,
        "the recovered chunk must be charged as repeated payload: {}",
        after.repeated_payload
    );
    assert!(
        after.recovery_spent > baseline.recovery_spent,
        "the legal Data recovery must consume a recovery selection: {} -> {}",
        baseline.recovery_spent,
        after.recovery_spent
    );
    assert!(
        after.initial_remaining < LIFETIME_CAP,
        "the repeat must actually spend the non-replenishing 64 KiB supplement: {}",
        after.initial_remaining
    );
    assert!(
        after.initial_remaining < baseline.initial_remaining,
        "the one-time allowance must never refill across the recovery: {} -> {}",
        baseline.initial_remaining,
        after.initial_remaining
    );
    assert_eq!(
        after.lifetime_cap, LIFETIME_CAP,
        "the lifetime cap stays the frozen constant"
    );

    // Identity: same authenticated session/epoch, one Auth/Open, no target redial.
    assert_eq!(
        identity.session_id, baseline_identity.session_id,
        "recovery must not change the session id"
    );
    assert_eq!(
        identity.session_epoch, baseline_identity.session_epoch,
        "recovery must not change the session epoch"
    );
    assert_eq!(hub.session_count(), 1, "one session across the recovery");
    let counts = hub.auth_open_counts();
    assert_eq!(
        (counts.auth_attempts, counts.opens_received),
        (1, 1),
        "recovery must not re-authenticate or re-open"
    );
    assert_eq!(
        target_accepts.load(Ordering::SeqCst),
        1,
        "recovery must not redial the target"
    );

    // --- raw evidence --------------------------------------------------------
    let reading_json = |reading: &budget_probe::BudgetReading| {
        format!(
            "{{\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{},\"genesis_packet\":{},\"exposure_anchor\":{},\"burned_allocations\":{},\"attempts\":{},\"live_business_instances\":{}}}",
            reading.original_payload,
            reading.repeated_payload,
            reading.rolling_used,
            reading.rolling_available,
            reading.initial_remaining,
            reading.lifetime_cap,
            reading.recovery_spent,
            reading.history_len,
            reading
                .exposure
                .0
                .map(|value| value.to_string())
                .unwrap_or_else(|| "null".to_string()),
            reading.exposure.1,
            reading.exposure.2,
            reading.attempts,
            reading.live_business_instances,
        )
    };
    let hub_after_json = format!(
        "{{\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{}}}",
        hub_after.original_payload,
        hub_after.repeated_payload,
        hub_after.rolling_used,
        hub_after.rolling_available,
        hub_after.initial_remaining,
        hub_after.lifetime_cap,
        hub_after.recovery_spent,
        hub_after.history_len,
    );
    let extra = format!(
        "\"direction\":\"node_uplink\",\
         \"fault\":\"scripted_proxy dropped exactly one data-sized POST (index 0)\",\
         \"recovery_trigger\":\"the Hub observed the offset-0 hole from the following records and issued Resume; the Node re-sent the same original\",\
         \"chunk_bytes\":{},\"chunks\":3,\"client_payload_bytes\":{},\
         \"session_id\":\"{}\",\"session_epoch\":\"{}\",\
         \"target_accepts\":{},\"sessions\":{},\"auth_open\":{{\"auth\":{},\"open\":{}}},\
         \"baseline\":{},\"after\":{},\"hub_downlink_after\":{},\"hub_downlink_after_original\":{}",
        CHUNK,
        sent.len(),
        baseline_identity
            .session_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        baseline_identity
            .session_epoch
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        target_accepts.load(Ordering::SeqCst),
        hub.session_count(),
        counts.auth_attempts,
        counts.opens_received,
        reading_json(&baseline),
        reading_json(&after),
        hub_after_json,
        hub_after.original_payload,
    );
    let path = evidence_dir().join("r06-real-acceptance-node-budget-recovery.json");
    std::fs::write(&path, format!("{{\"rows\":[],{extra}}}"))
        .expect("write the recovery measurement JSON");

    client
        .shutdown()
        .await
        .expect("half-close the recovered stream");
    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
