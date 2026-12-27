//! Exercise the actual WSS -> HTTPS fallback factory independently of the
//! session scheduler. One URL serves Hubs with separate or rotating roots.
use super::*;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;
use tokio_rustls::rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn fallback_selects_roots_by_hub_even_at_the_same_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut transport = wsnet_config::TransportSection::default();
    let mut files = BTreeMap::new();
    let mut acceptors = Vec::new();
    let dir = std::env::temp_dir().join(format!("wsnet-fallback-{}-{port}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    for name in ["first", "second"] {
        // Keep the same SAN but give each trust anchor a different subject.
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, cert.pem()).unwrap();
        let file = path.to_str().unwrap().to_owned();
        files.insert(name.to_owned(), vec![file.clone()]);
        transport.extra_ca_files.push(file);
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        acceptors.push(TlsAcceptor::from(Arc::new(config)));
    }
    files.insert("rotating".to_owned(), transport.extra_ca_files.clone());
    transport.hub_ca_files = Some(files);
    let trust = crate::TrustConfig::from_transport(&transport).unwrap();
    for name in ["first", "second"] {
        std::fs::remove_file(dir.join(name)).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
    let fallback = fallback_factory(
        &None,
        &transport,
        wsnet_config::ClientCarrier::Ws,
        &trust,
        None,
        &crate::GateKeys::new(),
    )
    .unwrap()
    .expect("configured POST fallback");
    for (issuer, acceptor) in ["first", "second"].into_iter().zip(acceptors) {
        for hub in ["first", "second", "rotating", "unlisted"] {
            let opened = fallback
                .open(&HubEndpoint {
                    hub_id: hub.to_owned(),
                    url: format!("https://localhost:{port}"),
                    key_id: "fixture".into(),
                    priority: 1,
                })
                .await
                .unwrap();
            let probe = async {
                let (connection, _) = listener.accept().await.unwrap();
                match acceptor.accept(connection).await {
                    Ok(mut stream) => stream.read(&mut [0; 1]).await.unwrap_or(0),
                    Err(_) => 0,
                }
            };
            // Close immediately after one byte. No real credentials or network
            // access are needed to observe TLS acceptance vs. refusal.
            let (received, _) = timeout(Duration::from_secs(5), async {
                tokio::join!(probe, opened.authenticate(vec![0x11; 8]))
            })
            .await
            .unwrap();
            assert_eq!(
                received != 0,
                hub == issuer || matches!(hub, "rotating" | "unlisted"),
                "{hub} / {issuer}"
            );
        }
    }
}

#[test]
fn scoped_policy_rejects_transport_overrides_before_reading_files() {
    let mut config = ClientConfig::from_toml(
        r#"
[[servers]]
hub_id = "hub-a"
url = "https://localhost:443"
key_id = "key"
secret_file = "unused"
"#,
    )
    .unwrap();
    config.transport.hub_ca_files = Some(BTreeMap::from([(
        "hub-a".into(),
        vec!["unused.pem".into()],
    )]));
    for options in [
        NodeOptions::default().with_transport(Arc::new(crate::HttpTransportFactory::new())),
        NodeOptions::default().with_fallback(Arc::new(crate::HttpTransportFactory::new())),
    ] {
        assert!(matches!(Node::build(config.clone(), options),
            Err(NodeError::Transport(detail)) if detail.contains("hub_ca_files")));
    }
}
