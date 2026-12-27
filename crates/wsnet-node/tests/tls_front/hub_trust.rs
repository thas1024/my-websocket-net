//! Loopback only. Give two issuers the same DNS name and measure whether the
//! client sends even a single HTTP byte to the alternate TLS terminator.
use super::*;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn issued_by(issuer: &str, dns: &str, expired: bool) -> FrontCertificate {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, issuer);
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![dns.into()]).unwrap();
    if expired {
        params.not_before = rcgen::date_time_ymd(2019, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    }
    let leaf = params.signed_by(&key, &ca, &ca_key).unwrap();
    FrontCertificate {
        chain: vec![leaf.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        pem: ca.pem(),
    }
}

async fn check_echo(node: &Arc<Node>) {
    let mut socket = TcpStream::connect(node.forward_addr("to-echo").unwrap())
        .await
        .unwrap();
    let sent = b"wsnet TLS control\x00\xff";
    socket.write_all(sent).await.unwrap();
    let mut received = vec![0u8; sent.len()];
    socket.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, sent);
}

async fn through_front(carrier: &str, scoped: bool) {
    let name = format!("tls-{carrier}-{scoped}");
    let (hub, _, target, key, dir, _) = setup(&name).await;
    let front = issued_by("deployment", "localhost", false);
    let ca = dir.join("deployment.pem");
    std::fs::write(&ca, &front.pem).unwrap();
    let port = spawn_tls_front(front, hub.listen().port()).await;
    let socks = free_port().await;
    let mut text = client_toml(port, socks, target, &toml_path(&key))
        .replace("[client]", &format!("[client]\ncarrier = \"{carrier}\""));
    let ca_path = toml_path(&ca);
    if scoped {
        text.push_str(&format!(
            "\n[transport.hub_ca_files]\nhub-a = [\"{ca_path}\"]\n"
        ));
    } else {
        text.push_str(&format!(
            "\n[transport]\nextra_ca_files = [\"{ca_path}\"]\n"
        ));
    }
    let node = Node::build(
        ClientConfig::from_toml(&text).unwrap(),
        NodeOptions::default(),
    )
    .unwrap();
    timeout(Duration::from_secs(30), node.start())
        .await
        .unwrap()
        .unwrap();
    wait_until_ready(&node, "hub-a", &name).await;
    timeout(Duration::from_secs(20), check_echo(&node))
        .await
        .unwrap();
    node.shutdown();
    std::fs::remove_file(key).unwrap();
    std::fs::remove_file(ca).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn ordinary_extra_ca_allows_a_valid_same_name_issuer() {
    through_front("post", false).await;
    through_front("ws", false).await;
}

#[tokio::test]
async fn dedicated_issuer_preserves_post_sse_and_wss_echo() {
    through_front("post", true).await;
    through_front("ws", true).await;
}

#[derive(Debug, Clone, Copy)]
enum Refusal {
    OtherIssuer,
    WrongName,
    Expired,
}

async fn refused(carrier: &str, reason: Refusal) {
    let name = format!("deny-{carrier}-{reason:?}");
    let dir = scratch_dir(&name);
    let key = dir.join("node.key");
    let ca = dir.join("root.pem");
    let other = dir.join("other.pem");
    std::fs::write(&key, psk_hex()).unwrap();

    let presented = match reason {
        Refusal::OtherIssuer => issued_by("other deployment", "localhost", false),
        Refusal::WrongName => issued_by("deployment", "wrong.invalid", false),
        Refusal::Expired => issued_by("deployment", "localhost", true),
    };
    // The presenting CA is on the ordinary trust list in every case. The
    // wrong-name and expired cases even use the configured dedicated CA.
    let allowed = if matches!(reason, Refusal::OtherIssuer) {
        issued_by("deployment", "localhost", false).pem
    } else {
        presented.pem.clone()
    };
    std::fs::write(&ca, allowed).unwrap();
    std::fs::write(&other, &presented.pem).unwrap();
    let tls = TlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(presented.chain, presented.key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let socks = free_port().await;
    let text = format!(
        r#"
[client]
node_id = "client-a"
carrier = "{carrier}"
socks_listen = "127.0.0.1:{socks}"
[[servers]]
hub_id = "hub-a"
url = "https://localhost:{port}"
key_id = "a-1"
secret_file = "{}"
gate = "local-fixture-only"
[transport]
extra_ca_files = ["{}"]
page_load_prefix = true
[transport.hub_ca_files]
hub-a = ["{}"]
"#,
        toml_path(&key),
        toml_path(&other),
        toml_path(&ca)
    );
    let config = ClientConfig::from_toml(&text).unwrap();
    let node = Node::build(config, NodeOptions::default()).unwrap();
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let witness = tokio::spawn(async move {
        let mut attempts = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    let acceptor = acceptor.clone();
                    attempts.spawn(async move {
                        if let Ok(mut stream) = acceptor.accept(stream).await {
                            // Never record the contents of a request.
                            return (true, stream.read(&mut [0; 1]).await.unwrap_or(0));
                        }
                        (false, 0)
                    });
                }
            }
        }
        assert!(
            !attempts.is_empty(),
            "no TLS connection reached the test front"
        );
        while let Some(result) = attempts.join_next().await {
            let (accepted, bytes) = result.unwrap();
            assert_eq!(bytes, 0, "received application bytes before refusal");
            assert!(!accepted, "unexpectedly completed a TLS handshake");
        }
    });
    let result = timeout(Duration::from_secs(30), node.start())
        .await
        .unwrap();
    node.shutdown();
    stop.send(()).unwrap();
    timeout(Duration::from_secs(5), witness)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Err(wsnet_node::NodeError::Transport(_))),
        "{result:?}"
    );
    assert!(node.session("hub-a").is_none());
    assert!(node.socks_addr().is_none());
    TcpListener::bind(("127.0.0.1", socks)).await.unwrap();
    TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    for path in [ca, other, key] {
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn rejects_an_otherwise_trusted_issuer_before_any_http_bytes() {
    for carrier in ["post", "ws"] {
        refused(carrier, Refusal::OtherIssuer).await;
    }
}

#[tokio::test]
async fn dedicated_roots_still_require_valid_dates_and_hostname() {
    for carrier in ["post", "ws"] {
        refused(carrier, Refusal::WrongName).await;
        refused(carrier, Refusal::Expired).await;
    }
}

#[tokio::test]
async fn rejecting_one_hub_does_not_disable_an_ordinary_hub() {
    let (hub, _, target, key, dir, _) = setup("mixed-trust").await;
    let front = issued_by("ordinary", "localhost", false);
    let ca = dir.join("ordinary.pem");
    let other = dir.join("other.pem");
    std::fs::write(&ca, &front.pem).unwrap();
    std::fs::write(&other, issued_by("private", "localhost", false).pem).unwrap();
    let port = spawn_tls_front(front, hub.listen().port()).await;
    let mut text = client_toml(port, free_port().await, target, &toml_path(&key));
    text.push_str(&format!(
        r#"
[[servers]]
hub_id = "isolated"
url = "https://localhost:{port}"
key_id = "other-key"
secret_file = "{}"
priority = 2
[transport]
extra_ca_files = ["{}"]
[transport.hub_ca_files]
isolated = ["{}"]
"#,
        toml_path(&key),
        toml_path(&ca),
        toml_path(&other)
    ));
    let config = ClientConfig::from_toml(&text).unwrap();
    let node = Node::build(config, NodeOptions::default()).unwrap();
    timeout(Duration::from_secs(30), node.start())
        .await
        .unwrap()
        .unwrap();
    assert!(node.session("isolated").is_none());
    wait_until_ready(&node, "hub-a", "ordinary Hub still usable").await;
    timeout(Duration::from_secs(20), check_echo(&node))
        .await
        .unwrap();
    node.shutdown();
    for path in [ca, other, key] {
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
}
