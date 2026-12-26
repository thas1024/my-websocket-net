//! Real production carrier-grace exhaustion: WS -> automatic fallback -> Closed.
//! The proxy cuts live carriers and returns 503 for every future carrier request.
//! No test calls fallback, backdates a clock, closes a session, or sends TCP FIN
//! before the independently observed local and Hub-target EOFs.

#[path = "support/proxy.rs"]
mod proxy;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{timeout, Instant};
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions, WsTransportFactory};
use wsnet_session::SessionState;

use proxy::{websocket_outage_proxy, CarrierRequests};

const NORMAL: &[u8] = b"ordinary-SOCKS-TCP-before-total-carrier-outage";
const LOWER_GRACE: Duration = Duration::from_millis(9500);
const TERMINAL_LIMIT: Duration = Duration::from_secs(15);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
}

async fn socks_connect(socks: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(socks).await.expect("connect SOCKS");
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    match target.ip() {
        std::net::IpAddr::V4(address) => request.extend_from_slice(&address.octets()),
        _ => panic!("the target must be IPv4 loopback"),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0..4], [5, 0, 0, 1], "SOCKS CONNECT must succeed");
    client
}

#[tokio::test]
async fn a_real_node_automatically_exhausts_carrier_grace_and_closes_both_tcp_ends() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_test_writer()
        .try_init();
    timeout(Duration::from_secs(40), async {
        let scratch = std::env::temp_dir().join(format!(
            "wsnet-carrier-grace-{}", std::process::id()
        ));
        std::fs::create_dir_all(&scratch).expect("create isolated key directory");
        let key_path = scratch.join("node.key");
        let psk: String = [0x5au8; 32].iter().map(|byte| format!("{byte:02x}")).collect();
        std::fs::write(&key_path, psk).expect("write shared key");
        let key = key_path.display().to_string().replace('\\', "/");

        let target_listener = listener().await;
        let target_address = target_listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let target_accepts = Arc::clone(&accepts);
        let (target_closed_tx, mut target_closed_rx) = oneshot::channel();
        let (release_listener_tx, mut release_listener_rx) = oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (mut target, _) = target_listener.accept().await.unwrap();
            target_accepts.fetch_add(1, Ordering::SeqCst);
            let mut normal = vec![0; NORMAL.len()];
            target.read_exact(&mut normal).await.unwrap();
            assert_eq!(normal, NORMAL, "real target must receive exact baseline bytes");
            target.write_all(&normal).await.unwrap();
            // Keep both directions open. This EOF is caused by the Hub's own
            // grace, not by a test-side half-close or target FIN.
            let read_eof = async {
                let mut remainder = Vec::new();
                target.read_to_end(&mut remainder).await.expect("read target EOF");
                (Instant::now(), remainder)
            };
            tokio::pin!(read_eof);
            let eof = loop {
                tokio::select! {
                    eof = &mut read_eof => break eof,
                    extra = target_listener.accept() => {
                        let (socket, _) = extra.unwrap();
                        target_accepts.fetch_add(1, Ordering::SeqCst);
                        drop(socket);
                    }
                }
            };
            target_closed_tx.send(eof).unwrap();
            // Main releases this only after BOTH EOFs, resource cleanup, and a
            // further 500 ms quiet interval. Any redial remains observable.
            loop {
                tokio::select! {
                    biased;
                    extra = target_listener.accept() => {
                        let (socket, _) = extra.unwrap();
                        target_accepts.fetch_add(1, Ordering::SeqCst);
                        drop(socket);
                    }
                    _ = &mut release_listener_rx => break,
                }
            }
        });

        let hub_listener = listener().await;
        let hub_address = hub_listener.local_addr().unwrap();
        let server_config = ServerConfig::from_toml(&format!(r#"
[server]
hub_id = "hub-grace"
listen = "{hub_address}"
relay_allow = []

[[nodes]]
id = "node-grace"
key_id = "grace-1"
secret_file = "{key}"

[[acl]]
caller = "node-grace"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#)).expect("parse Hub config");
        let secrets = NodeSecrets::from_server_config(&server_config).unwrap();
        let hub = Arc::new(Hub::new(server_config, secrets).unwrap());
        let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));
        let requests = Arc::new(CarrierRequests::default());
        let (outage_tx, outage_rx) = watch::channel(false);
        let proxy_address = websocket_outage_proxy(
            hub_address, outage_rx, Arc::clone(&requests)
        ).await;
        let socks_reservation = listener().await;
        let socks_address = socks_reservation.local_addr().unwrap();
        drop(socks_reservation);
        let client_config = ClientConfig::from_toml(&format!(r#"
[client]
node_id = "node-grace"
socks_listen = "{socks_address}"
carrier = "ws"

[[servers]]
hub_id = "hub-grace"
url = "http://{proxy_address}"
key_id = "grace-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

# The automatic fallback this test observes on the wire is the `/m` POST pair,
# so the carrier is pinned rather than inherited from the shipped default.
[transport]
profiles = ["binary"]
"#)).expect("parse Node config");
        let node = Node::build(client_config, NodeOptions::default()
            .with_transport(Arc::new(WsTransportFactory::new()))).unwrap();
        node.start().await.expect("start production Node");
        let ready_deadline = Instant::now() + Duration::from_secs(5);
        let session = loop {
            if let Some(session) = node.session("hub-grace") {
                if session.is_ready() { break session; }
            }
            assert!(Instant::now() < ready_deadline, "WS session never reached Ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let mut client = timeout(Duration::from_secs(5), socks_connect(
            node.socks_addr().unwrap(), target_address
        )).await.expect("ordinary SOCKS CONNECT timed out");
        client.write_all(NORMAL).await.unwrap();
        let mut echoed = vec![0; NORMAL.len()];
        timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await.expect("normal TCP echo timed out").unwrap();
        assert_eq!(echoed, NORMAL, "normal bidirectional bytes must be exact");
        let counts = hub.auth_open_counts();
        assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(session.stream_count(), 1);
        assert_eq!(hub.session_count(), 1);
        assert_eq!(hub.active_stream_task_count(), 1);
        assert_eq!(hub.task_counts().stream_tasks, 1);
        assert_eq!(hub.task_counts().recovery_supervisors, 1);
        assert_eq!(hub.carrier_owner_counts().websocket, 1);
        assert_eq!(hub.carrier_owner_counts().sse, 0);
        let initial_ws = requests.websocket.load(Ordering::SeqCst);
        assert_eq!(requests.websocket_bootstrap.load(Ordering::SeqCst), 1);
        assert!(requests.websocket_bound.load(Ordering::SeqCst) >= 1);
        assert_eq!(requests.websocket_bootstrap_active.load(Ordering::SeqCst), 1);
        assert_eq!(requests.websocket_bound_active.load(Ordering::SeqCst), 1);
        assert_eq!(requests.websocket_active.load(Ordering::SeqCst), 2);
        let initial_post = requests.post.load(Ordering::SeqCst);
        let initial_sse = requests.sse.load(Ordering::SeqCst);

        let (local_closed_tx, mut local_closed_rx) = oneshot::channel();
        let local_task = tokio::spawn(async move {
            let mut remainder = Vec::new();
            client.read_to_end(&mut remainder).await.expect("read local SOCKS TCP EOF");
            local_closed_tx.send((Instant::now(), remainder)).unwrap();
        });
        let outage_started = Instant::now();
        outage_tx.send(true).expect("cut all current and future carriers");
        // Production grace is ten real seconds; no grace configuration override
        // is installed. Anchor both timing bounds to this immutable wire fault,
        // not a Degraded sample that a defective optimistic rebind can erase.
        // Sample Degraded only diagnostically until terminal evidence is gathered.
        let mut first_degraded = None;
        let initial_observation_end = outage_started + Duration::from_secs(2);
        while Instant::now() < initial_observation_end {
            if session.state() == SessionState::Degraded && first_degraded.is_none() {
                first_degraded = Some(Instant::now());
            }
            assert_ne!(session.state(), SessionState::Closed, "session closed without honoring grace");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The public HubSession does not expose id/epoch. Retaining the exact
        // same Arc proves the immutable handle and binding context are retained;
        // unchanged Hub Auth/Open counts independently exclude re-establishment.
        assert!(Arc::ptr_eq(&session, &node.session("hub-grace").unwrap()));
        let early_observation_end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < early_observation_end {
            if session.state() == SessionState::Degraded && first_degraded.is_none() {
                first_degraded = Some(Instant::now());
            }
            assert_ne!(session.state(), SessionState::Closed, "session closed before the grace");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(matches!(local_closed_rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "local EOF arrived before the production grace");
        assert!(matches!(target_closed_rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "target EOF arrived before the Hub grace");
        assert_ne!(session.state(), SessionState::Closed);
        // A rebind may transiently report Ready before its network request fails.
        // Do not require a permanently Degraded sample: terminal timing is the
        // discriminator for repeatedly restarting grace during failed recovery.
        assert!(Arc::ptr_eq(&session, &node.session("hub-grace").unwrap()));
        assert_eq!(session.stream_count(), 1);
        assert_eq!(hub.session_count(), 1);
        assert!(hub.is_node_registered("node-grace"));
        assert_eq!(hub.active_stream_task_count(), 1);
        assert_eq!(hub.task_counts().stream_tasks, 1);
        assert_eq!(hub.auth_open_counts(), counts);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let mut local_eof = None;
        let mut target_eof = None;
        let mut closed_at = None;
        let terminal_deadline = outage_started + TERMINAL_LIMIT;
        loop {
            if session.state() == SessionState::Degraded && first_degraded.is_none() {
                first_degraded = Some(Instant::now());
            }
            if local_eof.is_none() {
                match local_closed_rx.try_recv() {
                    Ok(eof) => local_eof = Some(eof),
                    Err(oneshot::error::TryRecvError::Empty) => {},
                    Err(oneshot::error::TryRecvError::Closed) => panic!("local EOF observer failed"),
                }
            }
            if target_eof.is_none() {
                match target_closed_rx.try_recv() {
                    Ok(eof) => target_eof = Some(eof),
                    Err(oneshot::error::TryRecvError::Empty) => {},
                    Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
                }
            }
            if session.state() == SessionState::Closed && closed_at.is_none() {
                closed_at = Some(Instant::now());
            }
            assert_eq!(hub.auth_open_counts(), counts, "outage must not re-Auth/re-Open");
            assert_eq!(accepts.load(Ordering::SeqCst), 1, "outage must not redial the target");
            if let Some(current) = node.session("hub-grace") {
                assert!(Arc::ptr_eq(&session, &current), "outage replaced the original authenticated session handle");
            }
            assert!(Instant::now() < terminal_deadline,
                "automatic grace did not close both ends within 15s of the wire fault: fault_elapsed={:?}, first_Degraded={:?}, state={:?}, local_EOF={}, target_EOF={}, Hub_sessions={}, slots={}, stream_tasks={}, grace_timers={}, WS={}, POST={}, SSE={}, rejected={}",
                outage_started.elapsed(), first_degraded.map(|at| at.duration_since(outage_started)),
                session.state(), local_eof.is_some(), target_eof.is_some(),
                hub.session_count(), hub.active_stream_task_count(), hub.task_counts().stream_tasks,
                hub.task_counts().carrier_grace_timers, requests.websocket.load(Ordering::SeqCst),
                requests.post.load(Ordering::SeqCst), requests.sse.load(Ordering::SeqCst),
                requests.outage_rejections.load(Ordering::SeqCst));
            if local_eof.is_some() && target_eof.is_some() && closed_at.is_some()
                && session.stream_count() == 0 && hub.session_count() == 0
                && hub.active_stream_task_count() == 0 && hub.task_counts().stream_tasks == 0
                && hub.task_counts().carrier_grace_timers == 0
                && hub.carrier_owner_counts().websocket == 0 && hub.carrier_owner_counts().sse == 0
                && requests.websocket_active.load(Ordering::SeqCst) == 0
                && requests.post_active.load(Ordering::SeqCst) == 0
                && requests.sse_active.load(Ordering::SeqCst) == 0
            { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (local_at, local_remainder) = local_eof.unwrap();
        let (target_at, target_remainder) = target_eof.unwrap();
        let node_closed_at = closed_at.unwrap();
        for (name, at) in [("Node Closed", node_closed_at), ("local EOF", local_at), ("target EOF", target_at)] {
            let elapsed = at.duration_since(outage_started);
            assert!(elapsed >= LOWER_GRACE, "{name} bypassed the grace at {elapsed:?}");
            assert!(elapsed < TERMINAL_LIMIT, "{name} exceeded terminal timing at {elapsed:?}");
        }
        // Only after the independently timed terminal outcomes require a real
        // Degraded observation. A fixed run remains degraded for its full grace;
        // a false Ready/missed transient must instead reach the 15s diagnostic.
        assert!(first_degraded.is_some(), "terminal run never exposed Degraded during recovery");
        assert!(local_remainder.is_empty(), "unexpected extra local downlink bytes");
        assert!(target_remainder.is_empty(), "unexpected extra target uplink bytes");
        assert!(!hub.is_node_registered("node-grace"));
        // Finite primary/fallback rebinds during total outage are legitimate:
        // spawn_rebind explicitly alternates sets after a failed attempt. They
        // are not healthy-session background WS probes. Require a conservative
        // bounded episode, then stable counters after the original handle closes.
        let terminal_ws = requests.websocket.load(Ordering::SeqCst);
        let terminal_post = requests.post.load(Ordering::SeqCst);
        let terminal_sse = requests.sse.load(Ordering::SeqCst);
        // Keep the real target listener live AFTER both independent closure
        // observations. This is a bounded quiet/redial check, not teardown.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(requests.websocket.load(Ordering::SeqCst), terminal_ws,
            "WS requests continued after the original session closed");
        assert_eq!(requests.post.load(Ordering::SeqCst), terminal_post,
            "POST retries continued after the original session closed");
        assert_eq!(requests.sse.load(Ordering::SeqCst), terminal_sse,
            "SSE requests continued after the original session closed");
        let websocket_rebinds = terminal_ws - initial_ws;
        assert!(websocket_rebinds <= 32,
            "observed WS rebind burst exceeded the conservative acceptance bound: {websocket_rebinds}");
        let posts = terminal_post - initial_post;
        let sses = terminal_sse - initial_sse;
        assert!(posts > 0, "automatic fallback did not attempt POST on the wire");
        assert!(requests.outage_rejections.load(Ordering::SeqCst) > 0,
            "the complete carrier outage never rejected a request");
        assert!(posts <= 32, "observed POST retry burst exceeded the conservative acceptance bound: {posts}");
        // 32 is deliberately a conservative observed-test ceiling, not a new
        // normative retry-policy requirement. SSE/POST totals are printed too.
        assert_eq!(requests.websocket_active.load(Ordering::SeqCst), 0);
        assert_eq!(requests.websocket_bootstrap_active.load(Ordering::SeqCst), 0);
        assert_eq!(requests.websocket_bound_active.load(Ordering::SeqCst), 0);
        assert_eq!(requests.sse_active.load(Ordering::SeqCst), 0);
        assert_eq!(requests.post_active.load(Ordering::SeqCst), 0);
        assert_eq!(hub.carrier_owner_counts().websocket, 0);
        assert_eq!(hub.carrier_owner_counts().sse, 0);
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(session.stream_count(), 0);
        assert_eq!(hub.session_count(), 0);
        assert_eq!(hub.active_stream_task_count(), 0);
        assert_eq!(hub.task_counts().stream_tasks, 0);
        assert_eq!(hub.task_counts().carrier_grace_timers, 0);
        assert_eq!(hub.task_counts().recovery_supervisors, 1,
            "the Hub-wide supervisor remains intentionally alive until teardown");
        assert_eq!(hub.auth_open_counts(), counts);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        eprintln!("R06 real Node automatic grace: first_Degraded_after_fault={:?}, fault_to_Node_Closed={:?}, fault_to_local_EOF={:?}, fault_to_target_EOF={:?}, observed_Degraded_to_Node_Closed={:?}, observed_Degraded_to_local_EOF={:?}, observed_Degraded_to_target_EOF={:?}, target_accepts=1, target_extra=0, local_extra=0, Auth/Open=1/1, same_session_handle=true, Node_slots=0, Hub_sessions/slots/tasks/timers=0/0/0/0, initial_WS={initial_ws}, outage_WS_rebinds={websocket_rebinds}, outage_POST={posts}, outage_SSE={sses}, rejections={}, postclosure_quiet=500ms",
            first_degraded.map(|at| at.duration_since(outage_started)),
            node_closed_at.duration_since(outage_started), local_at.duration_since(outage_started),
            target_at.duration_since(outage_started),
            first_degraded.map(|at| node_closed_at.duration_since(at)),
            first_degraded.map(|at| local_at.duration_since(at)),
            first_degraded.map(|at| target_at.duration_since(at)),
            requests.outage_rejections.load(Ordering::SeqCst));
        release_listener_tx.send(()).unwrap();
        target_task.await.unwrap();
        local_task.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        // Teardown comes strictly AFTER all timing, EOF, and quiet assertions.
        node.shutdown();
        hub_task.abort();
    }).await.expect("real carrier-grace acceptance exceeded its overall deadline");
}
