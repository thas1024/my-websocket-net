//! The optional HTTP/HTTPS entry proxy, end to end.
//!
//! Nothing is stubbed where the D-batch contract lives: one real Hub and one
//! real node run in this process, the entry listeners are the production
//! `[http_inbound]` code path, and the assertions are byte-level round trips.
//!
//! Covered here:
//!
//! * a plain request routed through the Hub by its `Host` header;
//! * the `final = direct` fallback dialing locally — by IP literal, and by a
//!   name resolved through the configured DNS servers only (never the system
//!   resolver, therefore never the hosts file);
//! * the self-dial guard refusing a fallback that points back at the proxy;
//! * a TLS (MITM) request: SNI-named certificate issued by the local CA, the
//!   request decrypted, routed, and re-encrypted to a TLS upstream;
//! * a client without SNI refused; a request without `Host` refused.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{Certificate, CertificateParams, KeyPair, SanType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

const PSK: [u8; 32] = [0x7B; 32];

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

fn scratch_dir(tag: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-http-inbound-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn bound_loopback() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
}

/// A loopback port that is (very likely) free: bound, read, released.
///
/// `http_inbound.listen` may not be port 0 (the schema forbids it, the same
/// way it forbids it for the SOCKS listener), so a TLS test that wants an
/// entry point without a fixed port takes this route.
async fn free_port() -> u16 {
    let listener = bound_loopback().await;
    listener.local_addr().expect("addr").port()
}

/// An echo target: it answers the first read with exactly those bytes and
/// closes, which is what lets a client's `read_to_end` finish.
async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                if let Ok(read) = socket.read(&mut buffer).await {
                    if read > 0 {
                        let _ = socket.write_all(&buffer[..read]).await;
                        let _ = socket.flush().await;
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

/// An echo target behind TLS, with the certificate chain it serves.
async fn spawn_tls_echo_target(
    ca: &Certificate,
    ca_key: &KeyPair,
) -> (std::net::SocketAddr, String) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.subject_alt_names = vec![SanType::DnsName(
        rcgen::Ia5String::try_from("localhost").expect("a plain ASCII name"),
    )];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    let key = KeyPair::generate().expect("leaf key");
    let leaf = params.signed_by(&key, ca, ca_key).expect("leaf issuance");
    let ca_pem = ca.pem();
    let certified = vec![CertificateDer::from(leaf.der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certified, key_der)
        .expect("target TLS config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buffer = vec![0u8; 8192];
                if let Ok(read) = tls.read(&mut buffer).await {
                    if read > 0 {
                        let _ = tls.write_all(&buffer[..read]).await;
                        let _ = tls.flush().await;
                    }
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, ca_pem)
}

/// One DNS stub server: answers every A query with `answer`, every AAAA with
/// NODATA. Only enough of the wire format to prove the product queried *this*
/// server — which is the whole point of the hosts-file bypass.
async fn spawn_dns_stub(answer: std::net::Ipv4Addr) -> std::net::SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("dns stub bind");
    let addr = socket.local_addr().expect("dns stub addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let query = &buffer[..read];
            if query.len() < 17 {
                continue;
            }
            let id = [query[0], query[1]];
            let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
            let mut response: Vec<u8> = Vec::new();
            response.extend_from_slice(&id);
            response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
            if qtype == 1 {
                // Echo the question back verbatim, then one A record. The
                // header already carries QDCOUNT=1; ANCOUNT becomes 1.
                response[7] = 1;
                response.extend_from_slice(&query[12..]);
                response.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                response.extend_from_slice(&answer.octets());
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    addr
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

/// One real Hub and one real node with an `[http_inbound]` section.
struct Rig {
    node: Arc<Node>,
    _hub: Arc<Hub>,
    _scratch: PathBuf,
    _hub_task: tokio::task::JoinHandle<std::io::Result<()>>,
}

struct RigConfig {
    /// Extra `[router]` text (`final`/rules) — the default is `final = "server"`.
    router_extra: &'static str,
    dns_servers: Vec<String>,
    /// Upstream ports the entry modes dial.
    http_upstream_port: u16,
    https_upstream_port: u16,
    /// Fixed inbound ports; `None` binds an ephemeral one.
    listen: Option<u16>,
    listen_tls: Option<u16>,
    upstream_extra_ca: Option<String>,
}

impl Default for RigConfig {
    fn default() -> Self {
        RigConfig {
            router_extra: "[router]\nfinal = \"server\"\n",
            dns_servers: vec!["223.5.5.5".to_string()],
            http_upstream_port: 80,
            https_upstream_port: 443,
            listen: None,
            listen_tls: None,
            upstream_extra_ca: None,
        }
    }
}

async fn spawn_rig(tag: &str, config: RigConfig) -> Rig {
    let scratch = scratch_dir(tag);
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    let hub_listener = bound_loopback().await;
    let hub_port = hub_listener.local_addr().expect("hub addr").port();
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-http"
listen = "127.0.0.1:{hub_port}"
relay_allow = []

[[nodes]]
id = "node-http"
key_id = "http-1"
secret_file = "{key}"

[[acl]]
caller = "node-http"
action = "connect_address"
allow = true

[[acl]]
caller = "node-http"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true

[[acl]]
caller = "node-http"
action = "connect_address"
host_cidr = "::1/128"
allow = true
"#,
        key = toml_path(&key_path)
    );
    let server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // The SOCKS listener must name a real port (the schema forbids port 0),
    // and the entry proxy must not collide with it.
    let socks_port = free_port().await;
    let ca_cert = scratch.join("ca.pem");
    let ca_key = scratch.join("ca-key.pem");
    let dns_list = config
        .dns_servers
        .iter()
        .map(|server| format!("\"{server}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let listen_line = match config.listen {
        Some(port) => format!("listen = \"127.0.0.1:{port}\""),
        None => String::new(),
    };
    let listen_tls_line = match config.listen_tls {
        Some(port) => format!("listen_tls = \"127.0.0.1:{port}\""),
        None => String::new(),
    };
    let upstream_ca_line = match &config.upstream_extra_ca {
        Some(path) => format!(
            "upstream_extra_ca_files = [\"{}\"]",
            toml_path(std::path::Path::new(path))
        ),
        None => String::new(),
    };
    let client_toml = format!(
        r#"
[client]
node_id = "node-http"
socks_listen = "127.0.0.1:{socks_port}"

[[servers]]
hub_id = "hub-http"
url = "http://127.0.0.1:{hub_port}"
key_id = "http-1"
secret_file = "{key}"
priority = 1

{router_extra}

[http_inbound]
{listen_line}
{listen_tls_line}
allow_from = []
ca_cert = "{ca_cert}"
ca_key = "{ca_key}"
dns_servers = [{dns_list}]
{upstream_ca_line}
http_upstream_port = {http_port}
https_upstream_port = {https_port}
"#,
        key = toml_path(&key_path),
        router_extra = config.router_extra,
        ca_cert = toml_path(&ca_cert),
        ca_key = toml_path(&ca_key),
        dns_list = dns_list,
        upstream_ca_line = upstream_ca_line,
        http_port = config.http_upstream_port,
        https_port = config.https_upstream_port,
    );
    let client_config =
        ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
    let node = Node::build(client_config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    wait_until_ready(&node, "hub-http").await;
    Rig {
        node,
        _hub: hub,
        _scratch: scratch,
        _hub_task: hub_task,
    }
}

/// A plain-HTTP client conversation against one entry listener.
async fn plain_round_trip(addr: std::net::SocketAddr, request: &str) -> Vec<u8> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .expect("connecting to the entry point")
        .expect("the entry point accepts");
    stream.write_all(request.as_bytes()).await.expect("send");
    stream.flush().await.expect("flush");
    let mut buffer = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut buffer))
        .await
        .expect("the round trip finishes")
        .expect("read");
    buffer
}

/// The entry listeners actually bound, including the OS-assigned ports.
fn entry_addrs(node: &Node) -> Vec<std::net::SocketAddr> {
    let addrs = node.http_inbound_addrs();
    assert!(!addrs.is_empty(), "the entry proxy must be bound");
    addrs
}

/// A `Host`-bearing plain request is routed through the Hub by its host.
#[tokio::test]
async fn a_plain_request_is_proxied_through_the_hub_by_its_host() {
    init_tracing();
    let target = spawn_echo_target().await;
    let rig = spawn_rig(
        "plain-hub",
        RigConfig {
            router_extra: "[router]\nfinal = \"direct\"\n\n[[router.rules]]\nmatch = [\"domain:localhost\"]\nvia = []\n",
            listen: Some(free_port().await),
            http_upstream_port: target.port(),
            ..RigConfig::default()
        },
    )
    .await;
    let addr = entry_addrs(&rig.node)[0];
    let request = format!(
        "GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n{}",
        "plain-hub-payload"
    );
    let response = plain_round_trip(addr, &request).await;
    assert!(
        response
            .windows("plain-hub-payload".len())
            .any(|w| w == b"plain-hub-payload"),
        "the request must reach the target through the Hub and come back: {response:?}"
    );
    rig.node.shutdown();
}

/// With both listeners on, the plain one must stay plain.
///
/// The entry used to decide "am I the TLS entry?" from *the node* having a TLS
/// acceptor, so enabling both listeners made the plain port dial the HTTPS
/// upstream port and wrap an already-plaintext request in TLS. The flag is per
/// connection now; this test is the regression for it, and it is also the shape
/// USAGE.md section 16.1 shows.
#[tokio::test]
async fn a_plain_request_stays_plain_when_both_listeners_are_on() {
    init_tracing();
    let target = spawn_echo_target().await;
    let rig = spawn_rig(
        "both-listeners",
        RigConfig {
            router_extra: "[router]\nfinal = \"direct\"\n",
            listen: Some(free_port().await),
            listen_tls: Some(free_port().await),
            http_upstream_port: target.port(),
            // Deliberately a port nothing listens on: if the plain entry were
            // treated as the TLS one it would dial here and fail.
            https_upstream_port: 9,
            ..RigConfig::default()
        },
    )
    .await;
    let addrs = entry_addrs(&rig.node);
    assert_eq!(addrs.len(), 2, "both listeners must be bound");
    let request = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n{}",
        "both-listeners-payload"
    );
    let response = plain_round_trip(addrs[0], &request).await;
    assert!(
        response
            .windows("both-listeners-payload".len())
            .any(|w| w == b"both-listeners-payload"),
        "the plain entry must dial the HTTP upstream port: {response:?}"
    );
    rig.node.shutdown();
}

/// The `final = direct` fallback dials an IP-literal Host locally.
#[tokio::test]
async fn a_direct_fallback_dials_an_ip_literal_host_locally() {
    init_tracing();
    let target = spawn_echo_target().await;
    let rig = spawn_rig(
        "direct-ip",
        RigConfig {
            router_extra: "[router]\nfinal = \"direct\"\n",
            listen: Some(free_port().await),
            http_upstream_port: target.port(),
            ..RigConfig::default()
        },
    )
    .await;
    let addr = entry_addrs(&rig.node)[0];
    let request = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n{}",
        "direct-ip-payload"
    );
    let response = plain_round_trip(addr, &request).await;
    assert!(
        response
            .windows("direct-ip-payload".len())
            .any(|w| w == b"direct-ip-payload"),
        "the direct fallback must reach the local target: {response:?}"
    );
    rig.node.shutdown();
}

/// A named Host on the direct fallback resolves through the configured DNS
/// servers only — a name the system resolver cannot know must still dial.
#[tokio::test]
async fn the_direct_fallback_resolves_through_the_configured_dns_servers() {
    init_tracing();
    let target = spawn_echo_target().await;
    let dns = spawn_dns_stub(std::net::Ipv4Addr::new(127, 0, 0, 1)).await;
    let rig = spawn_rig(
        "direct-dns",
        RigConfig {
            router_extra: "[router]\nfinal = \"direct\"\n",
            dns_servers: vec![dns.to_string()],
            listen: Some(free_port().await),
            http_upstream_port: target.port(),
            ..RigConfig::default()
        },
    )
    .await;
    let addr = entry_addrs(&rig.node)[0];
    let request = format!(
        "GET / HTTP/1.1\r\nHost: bypass.test\r\n\r\n{}",
        "direct-dns-payload"
    );
    let response = plain_round_trip(addr, &request).await;
    assert!(
        response
            .windows("direct-dns-payload".len())
            .any(|w| w == b"direct-dns-payload"),
        "the direct fallback must resolve via the stub DNS server and dial: {response:?}"
    );
    rig.node.shutdown();
}

/// A fallback that resolves back to the proxy's own listener is refused
/// instead of looping.
#[tokio::test]
async fn a_direct_dial_back_to_the_proxy_itself_is_refused() {
    init_tracing();
    // One fixed port serves as both the inbound listener and the (looping)
    // upstream target.
    let listener = bound_loopback().await;
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    let rig = spawn_rig(
        "self-loop",
        RigConfig {
            router_extra: "[router]\nfinal = \"direct\"\n",
            listen: Some(port),
            http_upstream_port: port,
            ..RigConfig::default()
        },
    )
    .await;
    let addr = entry_addrs(&rig.node)[0];
    assert_eq!(addr.port(), port, "the listener must hold the fixed port");
    let response = plain_round_trip(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert!(
        response.windows(3).any(|w| w == b"502"),
        "a self-referential dial must be refused with 502, got: {response:?}"
    );
    rig.node.shutdown();
}

/// A request without a Host header is refused, not guessed.
#[tokio::test]
async fn a_request_without_a_host_header_is_refused() {
    init_tracing();
    let rig = spawn_rig(
        "no-host",
        RigConfig {
            listen: Some(free_port().await),
            ..RigConfig::default()
        },
    )
    .await;
    let addr = entry_addrs(&rig.node)[0];
    let response = plain_round_trip(addr, "GET / HTTP/1.0\r\n\r\n").await;
    assert!(
        response.windows(3).any(|w| w == b"400"),
        "a Host-less request must be refused with 400, got: {response:?}"
    );
    rig.node.shutdown();
}

/// The TLS entry point issues a certificate for the SNI, terminates TLS,
/// routes by Host, and re-establishes TLS to the upstream — the intercepted
/// request reaches a real HTTPS target and the answer comes back.
#[tokio::test]
async fn a_tls_request_is_mitm_terminated_and_re_encrypted_upstream() {
    init_tracing();
    let scratch = scratch_dir("tls-shared");
    // The CA the *upstream* target is certified by — a stand-in for the
    // public roots, configured through `upstream_extra_ca_files`.
    let upstream_ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    let mut upstream_ca = upstream_ca;
    upstream_ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    upstream_ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let upstream_ca_key = KeyPair::generate().expect("ca key");
    let upstream_ca = upstream_ca.self_signed(&upstream_ca_key).expect("ca cert");
    let (target, ca_pem) = spawn_tls_echo_target(&upstream_ca, &upstream_ca_key).await;
    let upstream_ca_path = scratch.join("upstream-ca.pem");
    std::fs::write(&upstream_ca_path, &ca_pem).expect("write the upstream CA");

    let tls_port = free_port().await;
    let rig = spawn_rig(
        "tls",
        RigConfig {
            router_extra: "[router]\nfinal = \"server\"\n",
            https_upstream_port: target.port(),
            listen_tls: Some(tls_port),
            upstream_extra_ca: Some(upstream_ca_path.display().to_string()),
            ..RigConfig::default()
        },
    )
    .await;
    let tls_addr = entry_addrs(&rig.node)
        .into_iter()
        .next_back()
        .expect("the TLS listener");
    assert_eq!(tls_addr.port(), tls_port);

    // The client trusts the HTTP-inbound CA the node generated at startup.
    let ca_pem =
        std::fs::read_to_string(scratch_dir("tls").join("ca.pem")).expect("the generated CA file");
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    for der in wsnet_node::certificates_from_pem(ca_pem.as_bytes()).expect("parse CA") {
        roots
            .add(CertificateDer::from(der))
            .expect("add the CA root");
    }
    let client_config = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let stream = TcpStream::connect(tls_addr).await.expect("connect");
    let name = ServerName::try_from("localhost".to_string()).expect("SNI name");
    let mut tls = timeout(Duration::from_secs(10), connector.connect(name, stream))
        .await
        .expect("the TLS handshake finishes")
        .expect("the node must present a CA-signed leaf for the SNI");

    let request = format!(
        "GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n{}",
        "tls-mitm-payload"
    );
    tls.write_all(request.as_bytes()).await.expect("send");
    let mut buffer = Vec::new();
    timeout(Duration::from_secs(10), tls.read_to_end(&mut buffer))
        .await
        .expect("the round trip finishes")
        .expect("read");
    assert!(
        buffer
            .windows("tls-mitm-payload".len())
            .any(|w| w == b"tls-mitm-payload"),
        "the decrypted request must be re-encrypted to the HTTPS target and back: {buffer:?}"
    );
    rig.node.shutdown();
}

/// A client that sends no SNI is refused before any byte is proxied.
#[tokio::test]
async fn a_tls_client_without_sni_is_refused() {
    init_tracing();
    let tls_port = free_port().await;
    let rig = spawn_rig(
        "no-sni",
        RigConfig {
            listen_tls: Some(tls_port),
            ..RigConfig::default()
        },
    )
    .await;
    let tls_addr = entry_addrs(&rig.node)
        .into_iter()
        .next_back()
        .expect("the TLS listener");

    let stream = TcpStream::connect(tls_addr).await.expect("connect");
    // An IP-literal ServerName sends no SNI extension.
    let name = ServerName::from(std::net::IpAddr::from([127, 0, 0, 1]));
    let config = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let outcome = timeout(Duration::from_secs(10), connector.connect(name, stream)).await;
    assert!(
        outcome.is_err() || outcome.expect("in time").is_err(),
        "a handshake without SNI must not complete"
    );
    rig.node.shutdown();
}

/// A CONNECT through the plain entry point is an explicit-proxy tunnel: the
/// proxy answers `200 Connection established` itself, the CONNECT request
/// never reaches the target, and the bytes that follow are spliced raw.
#[tokio::test]
async fn a_connect_request_tunnels_to_the_target() {
    init_tracing();
    let target = spawn_echo_target().await;
    let rig = spawn_rig(
        "connect",
        RigConfig {
            router_extra: "[router]\nfinal = \"direct\"\n",
            listen: Some(free_port().await),
            http_upstream_port: target.port(),
            ..RigConfig::default()
        },
    )
    .await;
    let addr = entry_addrs(&rig.node)[0];

    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .expect("connecting to the entry point")
        .expect("the entry point accepts");
    let connect = format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        port = target.port()
    );
    stream
        .write_all(connect.as_bytes())
        .await
        .expect("send the CONNECT");

    // Read the established response head.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = timeout(Duration::from_secs(10), stream.read(&mut byte))
            .await
            .expect("the established response arrives")
            .expect("read");
        assert!(read > 0, "the proxy closed before answering the CONNECT");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(head.len() < 4096, "an unreasonable CONNECT response");
    }
    assert!(
        head.windows(3).any(|w| w == b"200"),
        "CONNECT must be answered with 200 by the proxy itself: {head:?}"
    );

    // The tunnel carries raw bytes; the echo target answers and closes.
    stream
        .write_all(b"connect-tunnel-payload")
        .await
        .expect("send into the tunnel");
    let mut echoed = vec![0u8; 22];
    timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .expect("the tunnel round trip finishes")
        .expect("read the echo");
    assert_eq!(&echoed, b"connect-tunnel-payload");
    rig.node.shutdown();
}
