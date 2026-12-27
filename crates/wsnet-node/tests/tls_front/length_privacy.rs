use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wsnet_node::R15Metering;
use wsnet_session::PaddingObservation;

async fn exercise(carrier: &str, budget: u64) {
    let name = format!("grouped-{carrier}-{budget}");
    let hub_settings =
        format!("[server.length_privacy]\nmax_padding_bytes = 512\nmax_bytes_per_sec = {budget}");
    let (_hub, front, target, key, dir, cert) = setup_with_settings(&name, &hub_settings).await;
    let ca = dir.join("local.pem");
    std::fs::write(&ca, cert.pem).unwrap();
    let mut text = client_toml(front, free_port().await, target, &toml_path(&key))
        .replace("[client]", &format!("[client]\ncarrier = \"{carrier}\""));
    text.push_str(&format!(
        r#"
[transport]
padding_shape = "grouped"
padding_max_bytes = 512
extra_ca_files = ["{}"]
[decoy]
max_bytes_per_sec = {budget}
"#,
        toml_path(&ca)
    ));
    let observed = Arc::new(PaddingObservation::new());
    let options = NodeOptions::default().with_r15_metering(R15Metering {
        padding: Some(observed.clone()),
        background: None,
    });
    let node = Node::build(ClientConfig::from_toml(&text).unwrap(), options).unwrap();
    node.start().await.unwrap();
    wait_until_ready(&node, "hub-a", &name).await;
    let addr = node.forward_addr("to-echo").unwrap();
    for size in [80, 144] {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let sent = vec![size as u8; size];
        socket.write_all(&sent).await.unwrap();
        let mut received = Vec::new();
        socket.take(1024).read_to_end(&mut received).await.unwrap();
        assert_eq!(received, sent);
    }
    if budget == 1 {
        assert!(observed.unfunded_samples() > 0);
    } else {
        assert!(observed.padded_records() > 0);
    }
    node.shutdown();
    std::fs::remove_file(ca).unwrap();
    std::fs::remove_file(key).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn grouped_two_way_forward_works_even_when_padding_is_unfunded() {
    for carrier in ["post", "ws"] {
        for budget in [4096, 1] {
            timeout(Duration::from_secs(45), exercise(carrier, budget))
                .await
                .unwrap();
        }
    }
}
