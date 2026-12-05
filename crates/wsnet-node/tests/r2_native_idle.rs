//! Real Node + Hub supervisors and WS carrier, observed by a wire proxy.
//! Proof counters must freeze after natural Idle. Authenticated WS/HTTP
//! health probes are forbidden; the separate jittered legacy Ping is allowed.
#[path = "support/proxy.rs"]
mod proxy;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Instant};
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};
use wsnet_session::LiabilityPhase;

#[tokio::test]
async fn real_node_and_hub_stay_idle_without_proofs_or_supervisor_probes() {
    timeout(Duration::from_secs(125), async {
        let scratch = std::env::temp_dir().join(format!("native-idle-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let key = scratch.join("node.key");
        std::fs::write(&key, "5a".repeat(32)).unwrap();
        let key = key.to_string_lossy().replace('\\', "/");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = listener.local_addr().unwrap();
        let config = ServerConfig::from_toml(&format!(
            "[server]\nhub_id=\"idle-hub\"\nlisten=\"{hub_addr}\"\n\
             [[nodes]]\nid=\"idle-node\"\nkey_id=\"idle-key\"\nsecret_file=\"{key}\"\n"
        ))
        .unwrap();
        let secrets = NodeSecrets::from_server_config(&config).unwrap();
        let hub = Arc::new(Hub::new(config, secrets).unwrap());
        let server = tokio::spawn(Arc::clone(&hub).serve(listener));
        let requests = Arc::new(proxy::CarrierRequests::default());
        let (_outage, receiver) = watch::channel(false);
        let front = proxy::websocket_outage_proxy(hub_addr, receiver, Arc::clone(&requests)).await;
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks.local_addr().unwrap();
        drop(socks);
        let config = ClientConfig::from_toml(&format!(
            "[client]\nnode_id=\"idle-node\"\nsocks_listen=\"{socks_addr}\"\ncarrier=\"ws\"\n\
             [[servers]]\nhub_id=\"idle-hub\"\nurl=\"http://{front}\"\n\
             key_id=\"idle-key\"\nsecret_file=\"{key}\"\n\
             [router]\nfinal=\"server\"\n[transport]\nprofiles=[\"binary\"]\n"
        ))
        .unwrap();
        let node = Node::build(config, NodeOptions::default()).unwrap();
        node.start().await.unwrap();
        let ready_deadline = Instant::now() + Duration::from_secs(15);
        let session = loop {
            if let Some(session) = node.session("idle-hub") {
                if session.is_ready() && session.liability_phase() == LiabilityPhase::Idle {
                    break session;
                }
            }
            assert!(
                Instant::now() < ready_deadline,
                "real Node never reached natural Idle"
            );
            sleep(Duration::from_millis(50)).await;
        };
        // Let the two independent 250 ms drivers settle their last active round.
        sleep(Duration::from_secs(1)).await;
        let node_before = session.liability_counters();
        let hub_before = hub.liability_counters("idle-node").unwrap();
        assert!(node_before.completed_rounds > 0);
        assert!(hub_before.completed_rounds > 0);
        let empty_before = requests.post_empty.load(Ordering::SeqCst);
        let bound_before = requests.websocket_bound.load(Ordering::SeqCst);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(90) {
            assert_eq!(session.liability_phase(), LiabilityPhase::Idle);
            assert_eq!(
                session.liability_counters(),
                node_before,
                "Node proof driver ran in Idle"
            );
            assert_eq!(
                hub.liability_counters("idle-node").unwrap(),
                hub_before,
                "Hub challenger ran in Idle"
            );
            assert_eq!(
                requests.post_empty.load(Ordering::SeqCst),
                empty_before,
                "supervisor sent an authenticated empty probe after entering Idle"
            );
            assert_eq!(
                requests.websocket_bound.load(Ordering::SeqCst),
                bound_before,
                "supervisor opened an authenticated WS probe after entering Idle"
            );
            assert!(session.is_ready());
            assert!(Arc::ptr_eq(&session, &node.session("idle-hub").unwrap()));
            sleep(Duration::from_millis(250)).await;
        }
        println!(
            "NATIVE_IDLE elapsed={:?} node_completed={} hub_completed={} empty_probe_delta=0 ws={}",
            started.elapsed(),
            node_before.completed_rounds,
            hub_before.completed_rounds,
            requests.websocket_bound.load(Ordering::SeqCst)
        );
        node.shutdown();
        server.abort();
        let _ = server.await;
    })
    .await
    .expect("native Idle acceptance deadline");
}
