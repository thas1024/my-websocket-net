//! Real attached-SSE Data blackhole, with no Fin/later Data to reveal the tail.
#[path = "support/a2_classifier.rs"]
mod a2_classifier;
#[path = "support/carrier_fault_proxy.rs"]
mod fault_proxy;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_sse_data_blackhole_recovers_a_finless_tail_over_post() {
    timeout(Duration::from_secs(30), async {
        let scratch = std::env::temp_dir().join(format!("wsnet-sse-tail-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&scratch).unwrap();
        let key = scratch.join("node.key");
        std::fs::write(&key, "5a".repeat(32)).unwrap();
        let key_toml = key.to_string_lossy().replace('\\', "/");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = listener.local_addr().unwrap();
        let config = ServerConfig::from_toml(&format!(r#"
[server]
hub_id = "hub-a"
listen = "{hub_addr}"
[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "{key_toml}"
[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#)).unwrap();
        let secrets = NodeSecrets::from_server_config(&config).unwrap();
        let hub = Arc::new(Hub::new(config, secrets).unwrap());
        let hub_task = tokio::spawn(Arc::clone(&hub).serve(listener));
        let requests = Arc::new(fault_proxy::FaultRequests {
            classifier: Some(a2_classifier::A2Classifier::new([0x5a; 32])),
            ..Default::default()
        });
        requests.sse_data_only.store(true, Ordering::SeqCst);
        let (fault_tx, fault_rx) = watch::channel(fault_proxy::CarrierFault::Healthy);
        let proxy = fault_proxy::joint_carrier_fault_proxy(hub_addr, fault_rx, Arc::clone(&requests)).await;
        let socks_reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_reservation.local_addr().unwrap();
        drop(socks_reservation);
        let client_config = ClientConfig::from_toml(&format!(r#"
[client]
node_id = "client-a"
socks_listen = "{socks_addr}"
udp_enabled = false
[[servers]]
hub_id = "hub-a"
url = "http://{proxy}"
key_id = "a-1"
secret_file = "{key_toml}"
priority = 1
[router]
final = "server"
"#)).unwrap();
        let node = Node::build(client_config, NodeOptions::default()).unwrap();
        node.start().await.unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                if node.session("hub-a").is_some_and(|session| session.is_ready())
                    && requests.sse.load(Ordering::SeqCst) > 0
                    && hub.carrier_owner_counts().sse == 1 { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("the real HTTP/SSE session becomes ready");
        let session = node.session("hub-a").unwrap();
        let session_id = session.engine_session_id();
        let attachments = session.native_carrier_attachments();
        let lifecycle = session.stream_lifecycle_counts();
        fault_tx.send(fault_proxy::CarrierFault::DataOnlySseFilter).unwrap();

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let (socket_tx, socket_rx) = oneshot::channel();
        let (accept_stop, mut accept_stopped) = watch::channel(false);
        let accept_count = Arc::clone(&accepts);
        let accept_task = tokio::spawn(async move {
            let mut first = Some(socket_tx);
            loop {
                tokio::select! {
                    changed = accept_stopped.changed() => {
                        if changed.is_err() || *accept_stopped.borrow() { break; }
                    }
                    accepted = target.accept() => {
                        let (socket, _) = accepted.unwrap();
                        accept_count.fetch_add(1, Ordering::SeqCst);
                        if let Some(tx) = first.take() { let _ = tx.send(socket); }
                    }
                }
            }
        });
        // SplitMix-style indexed bytes, not a repeated chunk that could hide reordering.
        let expected = (0..32 * 1024).map(|index| {
            let mut value = (index as u64).wrapping_add(0x9e3779b97f4a7c15);
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
            (value ^ (value >> 31)) as u8
        }).collect::<Vec<_>>();
        let payload = expected.clone();
        let (release_fin, hold_fin) = oneshot::channel();
        let fin_sent = Arc::new(AtomicBool::new(false));
        let target_fin = Arc::clone(&fin_sent);
        let target_task = tokio::spawn(async move {
            let mut socket = socket_rx.await.unwrap();
            socket.write_all(&payload).await.unwrap();
            hold_fin.await.expect("test releases FIN only after exact Data arrived");
            target_fin.store(true, Ordering::SeqCst);
            socket.shutdown().await.unwrap();
            let mut reverse = Vec::new();
            socket.read_to_end(&mut reverse).await.unwrap();
            assert_eq!(reverse, b"reverse direction still belongs to this stream");
        });
        let mut client = TcpStream::connect(node.socks_addr().unwrap()).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect.extend_from_slice(&target_addr.port().to_be_bytes());
        client.write_all(&connect).await.unwrap();
        let mut reply = [0; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        let tail = match reply[3] { 1 => 6, 4 => 18, _ => panic!("unexpected SOCKS address") };
        let mut address = vec![0; tail];
        client.read_exact(&mut address).await.unwrap();
        let opened = hub.auth_open_counts();
        client.write_all(b"reverse direction still belongs to this stream").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = vec![0; expected.len()];
        timeout(Duration::from_secs(8), client.read_exact(&mut received)).await
            .expect("complete proof must recover the finless tail over POST before DataDebt expiry")
            .expect("the original TCP stream stays alive");
        assert_eq!(received, expected);
        assert!(!fin_sent.load(Ordering::SeqCst), "no FIN revealed this missing tail");
        assert!(requests.sse_data_filtered_events.load(Ordering::SeqCst) > 0);
        assert_eq!(requests.classifier_errors.load(Ordering::SeqCst), 0);
        assert_eq!(requests.sse_data_invalid_events.load(Ordering::SeqCst), 0);
        assert_eq!(requests.sse_killed_at_fault.load(Ordering::SeqCst), 0, "SSE remained attached");
        assert_eq!(session.engine_session_id(), session_id);
        assert!(Arc::ptr_eq(&node.session("hub-a").unwrap(), &session));
        assert_eq!(session.native_carrier_attachments(), attachments);
        assert_eq!(hub.carrier_owner_counts().sse, 1);
        assert_eq!(hub.auth_open_counts(), opened);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(session.stream_lifecycle_counts().resets_sent, lifecycle.resets_sent);
        assert!(session.liability_counters().completed_rounds > 0);
        release_fin.send(()).unwrap();
        let mut extra = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut extra)).await.unwrap().unwrap();
        assert!(extra.is_empty());
        timeout(Duration::from_secs(3), target_task).await.unwrap().unwrap();
        accept_stop.send(true).unwrap();
        accept_task.await.unwrap();
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        eprintln!("SSE_FINLESS_RECOVERY bytes={} filtered_sse_data={} completed_proofs={} same_session=true target_accepts=1 no_fin_until_data=true",
            received.len(), requests.sse_data_filtered_events.load(Ordering::SeqCst), session.liability_counters().completed_rounds);
        node.shutdown();
        hub_task.abort();
        let _ = hub_task.await;
        std::fs::remove_file(&key).unwrap();
        std::fs::remove_dir(&scratch).unwrap();
    }).await.expect("the owned recovery fixture must terminate");
}
