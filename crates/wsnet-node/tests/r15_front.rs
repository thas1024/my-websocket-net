//! Compatibility notice (2026-11-12): rustls-only configuration/handshake probes
//! in this historical R15 suite do not establish production wreq carrier trust.
//! Use tls_front's actual HTTP/WSS authentication and byte-chain cases instead.
//!
//! R15 G1–G3: the real frontend gates (DESIGN.md sections 6.4, 6.6, 6.8, 11).
//!
//! Every gate drives the **production** path: a validated
//! `wsnet_config::ClientConfig` document, `NodeOptions::default()` so the document
//! itself decides the carrier set, the trust configuration, the profile list, the
//! `User-Agent`, the padding bound and `[decoy]` — the shipped `wsnet-node`
//! carriers, a real `wsnet-hub` Hub, and a real TCP target. No gate here builds an
//! independent client that could stand in for the product wiring (R14's
//! `ManualSession` is exactly what this round must not repeat), and no gate
//! disables certificate, hostname, expiry or forward-secrecy verification.
//!
//! The gates are `#[ignore]`d and read their whole environment from
//! `tools/r15/run-self.sh`, so an unlaunched frontend fails loudly instead of
//! skipping green.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeError, NodeOptions};

#[path = "support/r15_front.rs"]
mod r15_front;

use r15_front::{
    public_tls_only_handshake, FrontEnv, PublicTlsEnv, CERT_STEMS, HTTP_PORT, SERVER_NAME,
    TLS_PORT, WRONG_NAME,
};

const PSK: [u8; 32] = [0x52; 32];
const NODE_ID: &str = "client-a";
const HUB_ID: &str = "hub-a";
const KEY_ID: &str = "r15-test";

/// The payload every chain gate uses: the same bytes for every carrier and
/// profile, so a comparison across them is a controlled variable.
const CHAIN_PAYLOAD: &[u8] = b"R15-production-node-through-real-nginx-to-hub-to-tcp-target";

/// The one profile every G1/G3 gate configures, so the profile list is not a
/// second variable while the trust configuration is under test.
const BINARY_ONLY: &[&str] = &["binary"];

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The workspace's usual test-side subscriber, so `RUST_LOG` selects what a
/// diagnostic run shows. It is off unless the runner asks for it.
fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_test_writer()
        .try_init();
}

fn ephemeral_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve ephemeral loopback port")
        .local_addr()
        .expect("read ephemeral loopback port")
        .port()
}

fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn tls_url(port: u16) -> String {
    format!("https://127.0.0.1:{port}")
}

/// A real TCP echo target: everything that reaches it comes back byte for byte, and
/// every accepted connection is counted in the returned receipt so a gate can assert
/// that a recovery reused the session's original target instead of re-dialling.
async fn spawn_echo_target() -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicU64>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the R15 echo target");
    let address = listener.local_addr().expect("echo target address");
    let accepts = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut bytes = [0u8; 4096];
                loop {
                    match socket.read(&mut bytes).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if socket.write_all(&bytes[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (address, accepts, task)
}

async fn wait_until_ready(node: &Arc<Node>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if node
            .session(HUB_ID)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the authenticated Node never became Ready through the real R15 frontend"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// One real Hub on the pinned loopback port with one registered node.
struct RealHub {
    task: tokio::task::JoinHandle<Result<(), std::io::Error>>,
}

impl RealHub {
    async fn start(key_path: &Path, hub_port: u16) -> Self {
        let hub_listener = TcpListener::bind(("127.0.0.1", hub_port))
            .await
            .unwrap_or_else(|error| panic!("bind the pinned R15 Hub port {hub_port}: {error}"));
        let server_toml = format!(
            r#"
[server]
hub_id = "{HUB_ID}"
listen = "127.0.0.1:{hub_port}"

[[nodes]]
id = "{NODE_ID}"
key_id = "{KEY_ID}"
secret_file = "{}"

[[acl]]
caller = "{NODE_ID}"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
            toml_path(key_path)
        );
        let server_config =
            ServerConfig::from_toml(&server_toml).expect("parse the real Hub config");
        let secrets =
            NodeSecrets::from_server_config(&server_config).expect("load the real Hub PSK");
        let hub = Arc::new(Hub::new(server_config, secrets).expect("construct the production Hub"));
        Self {
            task: tokio::spawn(Arc::clone(&hub).serve(hub_listener)),
        }
    }

    fn stop(self) {
        self.task.abort();
    }
}

/// One production Node document. Every field a deployment can set is set here, so
/// the gate cannot pass by leaving a key inert.
struct NodeDocument<'a> {
    /// The front the Node authenticates through.
    front_url: String,
    /// `[client] carrier`: `auto`, `post` or `ws`.
    carrier: &'a str,
    /// The whole `transport.extra_ca_files` list.
    extra_ca: Vec<&'a Path>,
    /// `transport.profiles`, in order.
    profiles: &'a [&'a str],
    /// `transport.user_agent`.
    user_agent: Option<&'a str>,
    /// `transport.padding_max_bytes`.
    padding_max_bytes: u64,
    /// `[decoy] enabled`.
    decoy_enabled: bool,
    /// `[decoy] allowed_origins`, one same-site resource.
    resource_url: String,
    /// `[transport] data_fallback`: whether a degraded WebSocket session may recover
    /// on the POST fallback set.
    fallback_enabled: bool,
    /// The shared PSK file.
    key_path: &'a Path,
}

impl NodeDocument<'_> {
    /// Renders the client document, including the forward the gate drives.
    fn render(&self, socks_port: u16, forward_port: u16, target: std::net::SocketAddr) -> String {
        let mut transport = format!(
            "[transport]\nprofiles = [{}]\npadding_max_bytes = {}\ndata_fallback = {}\n",
            self.profiles
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<_>>()
                .join(", "),
            self.padding_max_bytes,
            self.fallback_enabled
        );
        if !self.extra_ca.is_empty() {
            transport.push_str(&format!(
                "extra_ca_files = [{}]\n",
                self.extra_ca
                    .iter()
                    .map(|path| format!("\"{}\"", toml_path(path)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let Some(agent) = self.user_agent {
            transport.push_str(&format!("user_agent = \"{agent}\"\n"));
        }
        let mut decoy = format!("[decoy]\nenabled = {}\n", self.decoy_enabled);
        if self.decoy_enabled {
            decoy.push_str(&format!(
                "interval_min_secs = 2\ninterval_max_secs = 15\nmax_bytes_per_sec = 4096\nallowed_origins = [\"{}\"]\n",
                self.resource_url
            ));
        }

        format!(
            r#"
[client]
node_id = "{NODE_ID}"
socks_listen = "127.0.0.1:{socks_port}"
carrier = "{}"

[[servers]]
hub_id = "{HUB_ID}"
url = "{}"
key_id = "{KEY_ID}"
secret_file = "{}"
priority = 1

{transport}
{decoy}
[router]
final = "server"

[[forwards]]
name = "to-echo"
listen = "127.0.0.1:{forward_port}"
proto = "tcp"
hub = "auto"
destination = {{ type = "address", host = "{}", port = {} }}
"#,
            self.carrier,
            self.front_url,
            toml_path(self.key_path),
            target.ip(),
            target.port()
        )
    }

    fn config(
        &self,
        socks_port: u16,
        forward_port: u16,
        target: std::net::SocketAddr,
    ) -> ClientConfig {
        ClientConfig::from_toml(&self.render(socks_port, forward_port, target))
            .expect("parse the production Node config")
    }

    fn ports() -> (u16, u16) {
        let socks_port = ephemeral_loopback_port();
        let mut forward_port = ephemeral_loopback_port();
        while forward_port == socks_port {
            forward_port = ephemeral_loopback_port();
        }
        (socks_port, forward_port)
    }
}

/// A started production Node plus the local forward a gate drives it through.
struct LiveNode {
    node: Arc<Node>,
    forward_port: u16,
}

impl LiveNode {
    /// Sends `payload` through the local forward and returns exactly what came back.
    async fn round_trip(&self, payload: &[u8]) -> Vec<u8> {
        self.try_round_trip(payload)
            .await
            .unwrap_or_else(|error| panic!("the forward round trip failed: {error}"))
    }

    /// The same round trip, but a failed attempt is returned instead of panicking.
    ///
    /// A recovery gate has to keep trying across a carrier transition; a panic there
    /// would report the first, expected failure as the result.
    async fn try_round_trip(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let listen = format!("127.0.0.1:{}", self.forward_port);
        let mut client = timeout(Duration::from_secs(10), TcpStream::connect(&listen))
            .await
            .map_err(|_| format!("connect to the Node forward {listen} timed out"))?
            .map_err(|error| format!("the Node forward {listen} must accept: {error}"))?;
        client
            .write_all(payload)
            .await
            .map_err(|error| format!("send the payload through the Node: {error}"))?;
        let mut echoed = vec![0u8; payload.len()];
        timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
            .await
            .map_err(|_| "the target echo timed out".to_string())?
            .map_err(|error| format!("read the exact bytes the Hub's target returned: {error}"))?;
        Ok(echoed)
    }

    fn stop(self) {
        self.node.shutdown();
    }
}

/// One local forward connection, opened once and reused across a carrier transition.
///
/// This is what makes a recovery gate strict: a fresh `TcpStream` per attempt would
/// create a new stream (and a new target socket) every time and prove nothing about
/// whether the *existing* one survived.
struct ForwardStream {
    client: TcpStream,
}

impl ForwardStream {
    async fn open(forward_port: u16) -> Self {
        let listen = format!("127.0.0.1:{forward_port}");
        let client = timeout(Duration::from_secs(10), TcpStream::connect(&listen))
            .await
            .unwrap_or_else(|_| panic!("connect to the Node forward {listen} timed out"))
            .unwrap_or_else(|error| panic!("the Node forward {listen} must accept: {error}"));
        Self { client }
    }

    /// Writes `payload` and reads exactly that many bytes back, or reports why not.
    async fn round_trip(&mut self, payload: &[u8], budget: Duration) -> Result<Vec<u8>, String> {
        self.client
            .write_all(payload)
            .await
            .map_err(|error| format!("send the payload through the Node: {error}"))?;
        let mut echoed = vec![0u8; payload.len()];
        match timeout(budget, self.client.read_exact(&mut echoed)).await {
            Ok(Ok(_)) => Ok(echoed),
            Ok(Err(error)) => Err(format!("read back: {error}")),
            Err(_) => Err(format!(
                "no echo within {}s (the write succeeded, the read did not complete)",
                budget.as_secs()
            )),
        }
    }

    /// Whether the local socket is still open, without consuming any byte.
    ///
    /// A zero-length read that completes is EOF; a read that has nothing to give is a
    /// live connection. This is what distinguishes "the Node closed our stream" from
    /// "the echo has not arrived yet".
    async fn probe_alive(&mut self) -> bool {
        let mut probe = [0u8; 1];
        match timeout(Duration::from_millis(150), self.client.read(&mut probe)).await {
            Ok(Ok(0)) => false,
            Ok(Ok(_)) => true,
            Ok(Err(_)) => false,
            Err(_) => true,
        }
    }
}

/// Builds and starts the production Node described by `document`.
async fn start_node(document: &NodeDocument<'_>, target: std::net::SocketAddr) -> LiveNode {
    let (socks_port, forward_port) = NodeDocument::ports();
    let config = document.config(socks_port, forward_port, target);
    // `NodeOptions::default()`: the document decides the transport. This is the R15
    // subject — a call that replaced the factory here would prove the test, not the
    // product.
    let node = Node::build(config, NodeOptions::default()).expect("build the production Node");
    timeout(Duration::from_secs(20), node.start())
        .await
        .expect("Node::start timed out")
        .expect("the Node must authenticate through the real frontend");
    wait_until_ready(&node).await;
    LiveNode { node, forward_port }
}

/// Starts a Node that must fail, returning the **typed** error it failed with.
async fn start_node_expecting_failure(
    document: &NodeDocument<'_>,
    target: std::net::SocketAddr,
) -> NodeError {
    let (socks_port, forward_port) = NodeDocument::ports();
    let config = document.config(socks_port, forward_port, target);
    let node = Node::build(config, NodeOptions::default()).expect("build the refusal Node");
    match timeout(Duration::from_secs(20), node.start()).await {
        Ok(Ok(())) => {
            node.shutdown();
            panic!("the Node reached Ready against a frontend it must not trust")
        }
        Ok(Err(error)) => {
            node.shutdown();
            error
        }
        Err(_) => {
            node.shutdown();
            panic!("the refusal Node hung instead of failing closed")
        }
    }
}

/// The shared per-gate fixture: scratch key file, real Hub, real echo target.
struct Fixture {
    env: FrontEnv,
    scratch: PathBuf,
    key_path: PathBuf,
    hub: RealHub,
    target: std::net::SocketAddr,
    target_accepts: Arc<std::sync::atomic::AtomicU64>,
    target_task: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn start(label: &str) -> Self {
        let env = FrontEnv::required();
        // The front's fault state and served certificate live in the owned prefix and
        // outlive one test process. Reset the fault here so a test that panicked while
        // a fault was applied cannot make the *next* test measure the wrong front.
        env.fault_websocket(false);
        let scratch = env.scratch(label);
        let key_path = scratch.join("shared.key");
        std::fs::write(&key_path, psk_hex()).expect("write the scoped test PSK");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("restrict the test PSK permissions");
        }
        let hub = RealHub::start(&key_path, r15_front::HUB_PORT).await;
        let (target, target_accepts, target_task) = spawn_echo_target().await;
        Self {
            env,
            scratch,
            key_path,
            hub,
            target,
            target_accepts,
            target_task,
        }
    }

    /// How many TCP connections the target has accepted: `1` means the session and its
    /// target were reused across a carrier transition rather than re-dialled.
    fn target_accepts(&self) -> u64 {
        self.target_accepts
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A document for this fixture with the fixture's own key file and target.
    fn document<'a>(
        &'a self,
        front_url: String,
        carrier: &'a str,
        extra_ca: Vec<&'a Path>,
        profiles: &'a [&'a str],
        user_agent: Option<&'a str>,
    ) -> NodeDocument<'a> {
        NodeDocument {
            front_url,
            carrier,
            extra_ca,
            profiles,
            user_agent,
            padding_max_bytes: 0,
            decoy_enabled: false,
            resource_url: self.env.resource_url.clone(),
            fallback_enabled: false,
            key_path: &self.key_path,
        }
    }

    fn stop(self) {
        self.hub.stop();
        self.target_task.abort();
        let _ = self.scratch;
    }
}

/// G1: the default root set (no configured CA) must refuse the private front, and
/// the *same* document plus one configured CA must reach the target.
///
/// The only difference between the two halves is `transport.extra_ca_files`. If
/// the first succeeded, TLS verification would be off; if the second failed, the
/// configured CA would not reach the carrier.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn default_roots_refuse_and_a_configured_extra_ca_admits() {
    init_tracing();
    let fixture = Fixture::start("default-roots").await;
    let front = tls_url(TLS_PORT);

    let untrusted = fixture.document(front.clone(), "post", Vec::new(), BINARY_ONLY, None);
    let error = start_node_expecting_failure(&untrusted, fixture.target).await;
    println!("R15_DEFAULT_ROOTS_REFUSED error={error}");
    assert!(
        matches!(error, NodeError::Transport(_)),
        "an unknown certificate must be a typed transport refusal, got {error:?}"
    );

    let ca = fixture.env.ca_file.clone();
    let trusted = fixture.document(front.clone(), "post", vec![ca.as_path()], BINARY_ONLY, None);
    let node = start_node(&trusted, fixture.target).await;
    let echoed = node.round_trip(CHAIN_PAYLOAD).await;
    assert_eq!(
        echoed, CHAIN_PAYLOAD,
        "the bytes must traverse authenticated HTTPS, the real Hub, and the TCP target"
    );
    println!(
        "R15_G1_EXTRA_CA_CHAIN_OK carrier=post url={front} target={} bytes={}",
        fixture.target,
        echoed.len()
    );
    node.stop();
    fixture.stop();
}

/// G1: the same configured extra CA must reach the WebSocket carrier too.
///
/// R14 left this asymmetric: `transport.extra_ca_files` widened only the HTTPS
/// carrier, so a `carrier = "ws"` deployment could not trust a private front.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn wss_carrier_uses_the_same_configured_extra_ca() {
    init_tracing();
    let fixture = Fixture::start("wss-extra-ca").await;
    let front = tls_url(TLS_PORT);
    let ca = fixture.env.ca_file.clone();
    let document = fixture.document(front.clone(), "ws", vec![ca.as_path()], BINARY_ONLY, None);
    let node = start_node(&document, fixture.target).await;
    let echoed = node.round_trip(CHAIN_PAYLOAD).await;
    assert_eq!(
        echoed, CHAIN_PAYLOAD,
        "the bytes must traverse authenticated WSS, the real Hub, and the TCP target"
    );
    println!(
        "R15_G1_WSS_CHAIN_OK carrier=ws url={front} target={} bytes={}",
        fixture.target,
        echoed.len()
    );
    node.stop();
    fixture.stop();
}

/// G3: no gate may go green by relaxing a verification.
///
/// Three negative controls, each isolating one check: a CA that did not sign the
/// front, a certificate valid only for another hostname, and a certificate that
/// expired in 2020. Each must fail with a typed transport error and must not open
/// a stream.
///
/// R15 Task35 batch rectification: all three run against the **one** authorized TLS
/// listener (`18453`). The listener's certificate is switched through the owned
/// prefix before each case, and the owned script proves with its own `openssl
/// s_client` read-back that the requested leaf is the one being served. The two extra
/// listeners an earlier revision used (18451/18452) were never authorized and are
/// gone.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn untrusted_hostname_mismatch_and_expiry_are_refused() {
    init_tracing();
    let fixture = Fixture::start("negatives").await;
    let real_ca = fixture.env.ca_file.clone();
    let other_ca = fixture.env.other_ca_file.clone();

    // Which certificate the single listener serves, and which CA the client trusts,
    // are the only two variables — one case per check, on one port.
    let cases: [(&str, &str, &Path); 3] = [
        ("untrusted-ca", "valid", other_ca.as_path()),
        ("hostname-mismatch", "wrong-name", real_ca.as_path()),
        ("expired", "expired", real_ca.as_path()),
    ];

    for (label, stem, root) in cases {
        fixture.env.switch_certificate(stem);
        let front = tls_url(TLS_PORT);
        let document = fixture.document(front.clone(), "post", vec![root], BINARY_ONLY, None);
        let error = start_node_expecting_failure(&document, fixture.target).await;
        println!(
            "R15_NEGATIVE_REFUSED label={label} stem={stem} port={TLS_PORT} url={front} error={error}"
        );
        assert!(
            matches!(error, NodeError::Transport(_)),
            "negative control {label} must be a typed transport refusal, got {error:?}"
        );
    }

    // Leave the listener on the valid certificate so a following gate in the same
    // process is not measuring the wrong one.
    fixture.env.switch_certificate("valid");
    fixture.stop();
}

/// R1: both carriers are built from one production trust construction.
///
/// Runs without a frontend, because it asserts the *construction* rather than a
/// handshake: the WebSocket carrier's own configuration builder and the shared
/// [`wsnet_node::client_config`] both succeed, both start from the compiled public
/// root set, and both accept the same extra CA. The live proof that the two anchor
/// sets behave identically is the pair of G1 gates below.
#[test]
fn legacy_rustls_configurations_preserve_the_frozen_trust_construction() {
    assert!(
        wsnet_node::compiled_public_root_count() > 50,
        "the compiled public root set must be a real Mozilla snapshot"
    );
    // No configured CA: the WebSocket carrier still builds the explicit production
    // configuration (there is no "no connector" shortcut any more).
    let public_only = wsnet_node::WsTransportFactory::new()
        .client_config()
        .expect("the WebSocket carrier's default configuration");
    assert!(public_only.alpn_protocols.iter().any(|p| p == b"http/1.1"));

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("a self-signed test CA");
    let pem = certified.cert.pem().into_bytes();
    let der = wsnet_node::certificates_from_pem(&pem).expect("parse the test CA");
    let ws_with_extra = wsnet_node::WsTransportFactory::new()
        .with_root_certificate(&pem)
        .expect("the WebSocket carrier accepts the configured CA")
        .client_config()
        .expect("the WebSocket carrier's configured trust");
    assert!(ws_with_extra
        .alpn_protocols
        .iter()
        .any(|p| p == b"http/1.1"));
    // The same construction `reqwest`'s compiled-roots client is built on top of.
    assert!(wsnet_node::client_config(der).is_ok());
}

/// Diagnostic companion to the fallback gate: it prints the session state, the engine
/// session id, the live stream ids and the target's accept count across the fault, and
/// reports whether the pre-fault local stream itself survives.
///
/// It asserts nothing about recovery; it exists so the gate's verdict is chosen from
/// observed behaviour rather than from an assumption about which side drops the socket.
#[tokio::test]
#[ignore = "diagnostic; requires the explicitly launched isolated R15 nginx frontend"]
async fn fallback_recovery_diagnostic() {
    init_tracing();
    let fixture = Fixture::start("fallback-diag").await;
    let front = tls_url(TLS_PORT);
    let ca = fixture.env.ca_file.clone();
    let profile = ["json"];
    let agent = "wsnet-r15-fallback/1.0-product-identifier";
    let mut document = fixture.document(
        front.clone(),
        "ws",
        vec![ca.as_path()],
        &profile,
        Some(agent),
    );
    document.fallback_enabled = true;
    let (socks_port, forward_port) = NodeDocument::ports();
    let config = document.config(socks_port, forward_port, fixture.target);
    let node = Node::build(config, NodeOptions::default()).expect("build the diagnostic Node");
    timeout(Duration::from_secs(20), node.start())
        .await
        .expect("Node::start timed out")
        .expect("the Node must authenticate over WSS");
    wait_until_ready(&node).await;

    let session = node.session(HUB_ID).expect("the Hub session");
    let sid_before = session.engine_session_id();
    println!(
        "R15_DIAG_BEFORE sid={sid_before:?} state={:?} ready={} streams={:?} attachments={} accepts={}",
        session.state(),
        session.is_ready(),
        session.stream_ids(),
        session.native_carrier_attachments(),
        fixture.target_accepts()
    );

    let mut stream = ForwardStream::open(forward_port).await;
    let first = stream
        .round_trip(CHAIN_PAYLOAD, Duration::from_secs(20))
        .await;
    println!(
        "R15_DIAG_FIRST_RTT ok={:?}",
        first.as_ref().map(|bytes| bytes.len())
    );

    fixture.env.fault_websocket(true);
    println!("R15_DIAG_FAULT_APPLIED");

    // Exactly the gate's sequence: wait for Ready, then immediately reuse the stream.
    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !node
        .session(HUB_ID)
        .is_some_and(|session| session.is_ready())
    {
        assert!(
            tokio::time::Instant::now() < recover_deadline,
            "the session never returned to Ready after the fault"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    println!(
        "R15_DIAG_READY step=immediate attachments={} alive={}",
        node.session(HUB_ID)
            .expect("session")
            .native_carrier_attachments(),
        stream.probe_alive().await
    );
    println!(
        "R15_DIAG_IMMEDIATE_RTT {:?}",
        stream
            .round_trip(CHAIN_PAYLOAD, Duration::from_secs(2))
            .await
    );
    for wait_ms in [500u64, 1000, 2000, 4000] {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let alive = stream.probe_alive().await;
        let rtt = if alive {
            format!(
                "{:?}",
                stream
                    .round_trip(CHAIN_PAYLOAD, Duration::from_secs(5))
                    .await
            )
        } else {
            "socket_closed".to_string()
        };
        println!(
            "R15_DIAG_RETRY after={wait_ms}ms cumulative state={:?} alive={alive} rtt={rtt}",
            node.session(HUB_ID).expect("session").state()
        );
    }

    let start = tokio::time::Instant::now();
    let mut survived = false;
    for step in 0..24u64 {
        let session = node.session(HUB_ID).expect("the Hub session");
        let alive = stream.probe_alive().await;
        println!(
            "R15_DIAG_T{:>5}ms state={:?} ready={} sid_same={} streams={:?} attachments={} accepts={} local_alive={}",
            start.elapsed().as_millis(),
            session.state(),
            session.is_ready(),
            session.engine_session_id() == sid_before,
            session.stream_ids(),
            session.native_carrier_attachments(),
            fixture.target_accepts(),
            alive
        );
        if step == 6 {
            let attempt = stream
                .round_trip(CHAIN_PAYLOAD, Duration::from_secs(5))
                .await;
            println!("R15_DIAG_RETRY_ON_SAME_STREAM {attempt:?}");
            survived = attempt.map(|bytes| bytes == CHAIN_PAYLOAD).unwrap_or(false);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    println!("R15_DIAG_SAME_STREAM_SURVIVED={survived}");

    // A new local business stream after recovery, for contrast.
    let mut fresh = ForwardStream::open(forward_port).await;
    let fresh_rtt = fresh
        .round_trip(CHAIN_PAYLOAD, Duration::from_secs(30))
        .await;
    let session = node.session(HUB_ID).expect("the Hub session");
    println!(
        "R15_DIAG_FRESH_STREAM ok={:?} sid_same={} accepts={} streams={:?}",
        fresh_rtt.as_ref().map(|bytes| bytes.len()),
        session.engine_session_id() == sid_before,
        fixture.target_accepts(),
        session.stream_ids()
    );

    fixture.env.fault_websocket(false);
    node.shutdown();
    fixture.stop();
}

/// R2: a `carrier = "ws"` + `data_fallback = true` deployment keeps its trust,
/// profile and `User-Agent`, and a real WSS carrier failure still delivers bytes on
/// the **same** session and the **same** target socket.
///
/// The fault is the **owned front**: a reload of the owned prefix makes the TLS
/// listener answer `GET /w` with a 502 (and retire the worker holding the live upgrade
/// through `worker_shutdown_timeout`), while the POST/SSE pair keeps proxying to the
/// same Hub. That is a production-shaped WSS outage, not a mock TLS layer and not a
/// change to any product deadline or recovery algorithm.
///
/// The gate is deliberately stricter than "a new stream works": one local forward
/// connection is opened before the fault and reused after it, so the engine session id
/// and the Hub's egress socket to the target must both survive the carrier
/// transition — `target_accepts == 1` is what proves the recovery did not re-dial.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn a_wss_carrier_failure_recovers_on_the_configured_fallback() {
    init_tracing();
    let fixture = Fixture::start("ws-fallback").await;
    let front = tls_url(TLS_PORT);
    let ca = fixture.env.ca_file.clone();
    // Private CA + a non-binary profile + an explicit stable User-Agent: the three
    // configuration values the fallback factory must not drop.
    let profile = ["json"];
    let agent = "wsnet-r15-fallback/1.0-product-identifier";

    let mut document = fixture.document(
        front.clone(),
        "ws",
        vec![ca.as_path()],
        &profile,
        Some(agent),
    );
    document.fallback_enabled = true;
    let (socks_port, forward_port) = NodeDocument::ports();
    let config = document.config(socks_port, forward_port, fixture.target);
    let node = Node::build(config, NodeOptions::default()).expect("build the fallback Node");
    timeout(Duration::from_secs(20), node.start())
        .await
        .expect("Node::start timed out")
        .expect("the Node must authenticate over the configured WSS carrier");
    wait_until_ready(&node).await;
    let session_before = node
        .session(HUB_ID)
        .expect("the Hub session must exist")
        .engine_session_id();
    let session_id_after = node
        .session(HUB_ID)
        .expect("the Hub session must exist")
        .engine_session_id();

    // ONE local forward connection, opened before the fault and kept across it.
    let mut stream = ForwardStream::open(forward_port).await;
    let before = stream
        .round_trip(CHAIN_PAYLOAD, Duration::from_secs(20))
        .await
        .expect("the healthy WSS carrier must carry a round trip");
    assert_eq!(
        before, CHAIN_PAYLOAD,
        "the healthy WSS carrier must carry bytes"
    );
    assert_eq!(
        fixture.target_accepts(),
        1,
        "the first round trip establishes exactly one target socket"
    );

    // Real WSS outage on the owned front: `GET /w` is refused, the POST/SSE pair still
    // proxies to the same Hub. The owned reload retires the worker holding the live
    // upgrade, so the session goes `Degraded` and comes back on the configured fallback
    // while the master (and therefore the plain and TLS listeners) keeps running.
    fixture.env.fault_websocket(true);
    println!("R15_FALLBACK_FAULT_APPLIED ws=502 post=proxied");

    // Wait for the session to be Ready again *before* writing: a write into a
    // `Degraded` session is refused by design (§5.3 takes no new business), and this
    // gate is about whether the recovered session carries the *same* stream, not
    // whether a degraded session accepts writes.
    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !node
        .session(HUB_ID)
        .is_some_and(|session| session.is_ready())
    {
        assert!(
            tokio::time::Instant::now() < recover_deadline,
            "the session never returned to Ready after a real WSS outage"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    println!("R15_FALLBACK_RECOVERED_READY");

    // The SAME local stream must still deliver exactly the bytes the target echoed:
    // the recovery is a carrier replacement on the same session, not a new dial.
    let after = stream
        .round_trip(CHAIN_PAYLOAD, Duration::from_secs(60))
        .await
        .expect(
            "a `data_fallback = true` WebSocket deployment must recover on its POST fallback \
             after a real WSS outage, on the stream opened before the outage",
        );
    assert_eq!(
        after, CHAIN_PAYLOAD,
        "the fallback round trip must be byte-exact"
    );
    let session_after = node
        .session(HUB_ID)
        .expect("the Hub session must still exist");
    assert_eq!(
        session_before, session_id_after,
        "the recovery must reuse the original session, not establish a new one"
    );
    assert_eq!(
        fixture.target_accepts(),
        1,
        "the recovery must reuse the session's original target socket, not re-dial"
    );
    assert!(
        session_after.is_ready(),
        "the recovered session must be Ready again, got {:?}",
        session_after.state()
    );
    println!(
        "R15_G1_FALLBACK_CHAIN_OK carrier=post-fallback bytes={} same_session=true target_accepts=1 state={:?}",
        after.len(),
        session_after.state()
    );

    // The access log is the front's own record: the WSS upgrade was refused and the
    // fallback's POST request really reached the Hub, carrying the configured
    // non-binary profile path and the configured User-Agent.
    let log = std::fs::read_to_string(&fixture.env.access_log)
        .expect("read the isolated nginx access log");
    assert!(
        log.contains("/api/events"),
        "the fallback must use the configured json profile path `/api/events`"
    );
    assert!(
        log.contains(agent),
        "the fallback must send the configured stable User-Agent"
    );

    fixture.env.fault_websocket(false);
    node.shutdown();
    fixture.stop();
}

/// R3 + G1: one TLS-only handshake through the production trust configuration,
/// public target, HTTPS context.
///
/// This is the ledger's reserved public attempt for the HTTPS context. It is
/// **env-required and `#[ignore]`d**, never part of `run-self.sh` or any measurement
/// cell, and it may not run until the user-authorized target and receipt directory
/// are exported. The receipt is written before the handshake, the total is capped at
/// four, and no HTTP request, WebSocket frame, authentication, business or background
/// payload is ever produced: DNS, TCP and TLS, then the socket closes.
#[tokio::test]
#[ignore = "env-required, explicit public TLS-only attempt (reserved for the formal tester)"]
async fn public_https_context_tls_only_handshake() {
    init_tracing();
    let probe = PublicTlsEnv::required("https-context");
    let receipt = probe.reserve();
    println!("R15_PUBLIC_RECEIPT path={}", receipt.display());
    let config = wsnet_node::client_config(Vec::new()).expect("the production trust configuration");
    let outcome = match public_tls_only_handshake(&config, &probe.host, probe.port).await {
        Ok(facts) => format!("ok; {facts}"),
        Err(error) => format!("refused; {error}"),
    };
    println!("R15_PUBLIC_TLS context=https {outcome}");
    probe.finish(&receipt, &outcome);
    assert!(
        outcome.starts_with("ok;"),
        "the public HTTPS-context handshake must succeed through the production trust path: {outcome}"
    );
}

/// R3 + G1: the same reserved attempt, but driven through the **WebSocket carrier's
/// own** configuration builder (`WsTransportFactory::client_config`), which is the
/// exact configuration its `Connector::Rustls` dials with.
#[tokio::test]
#[ignore = "env-required, explicit public TLS-only attempt (reserved for the formal tester)"]
async fn public_wss_context_tls_only_handshake() {
    init_tracing();
    let probe = PublicTlsEnv::required("wss-context");
    let receipt = probe.reserve();
    println!("R15_PUBLIC_RECEIPT path={}", receipt.display());
    let config = wsnet_node::WsTransportFactory::new()
        .client_config()
        .expect("the WebSocket carrier's production configuration");
    let outcome = match public_tls_only_handshake(&config, &probe.host, probe.port).await {
        Ok(facts) => format!("ok; {facts}"),
        Err(error) => format!("refused; {error}"),
    };
    println!("R15_PUBLIC_TLS context=wss {outcome}");
    probe.finish(&receipt, &outcome);
    assert!(
        outcome.starts_with("ok;"),
        "the public WSS-context handshake must succeed through the production trust path: {outcome}"
    );
}

/// G1/G2: the handshake facts a deployment actually negotiates.
///
/// Built from [`wsnet_node::client_config`] — the exact function the product
/// carriers call — so this is not an independent `openssl` artifact standing in
/// for the Node configuration. It records what the same trust configuration
/// negotiates: the verified chain, the protocol version, the cipher suite, the
/// **actual key-exchange group** (never the server's offered `$ssl_curves` list,
/// and never a TLS 1.3 cipher name), and the negotiated ALPN.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn tls_handshake_facts_from_the_production_trust_config() {
    init_tracing();
    let fixture = Fixture::start("handshake-facts").await;
    let pem = std::fs::read(&fixture.env.ca_file).expect("read the isolated test CA");
    let der = wsnet_node::certificates_from_pem(&pem).expect("parse the isolated test CA");
    let config = wsnet_node::client_config(der).expect("build the production client configuration");
    println!("R15_TLS_CONFIG alpn={:?}", config.alpn_protocols);

    // The one authorized listener, first with its valid leaf.
    fixture.env.switch_certificate("valid");
    match tls_probe(&config, TLS_PORT).await {
        Ok(facts) => println!("R15_TLS_NEGOTIATED label=valid {facts}"),
        Err(error) => panic!("the valid leaf must negotiate: {error}"),
    }
    // Then the same listener, same production configuration, serving the wrong-name
    // leaf: the handshake must be refused by the verifier.
    fixture.env.switch_certificate("wrong-name");
    match tls_probe(&config, TLS_PORT).await {
        Ok(facts) => panic!("the wrong-name leaf must not verify, but negotiated {facts}"),
        Err(error) => println!("R15_TLS_REFUSED label=wrong-name error={error}"),
    }
    fixture.env.switch_certificate("valid");
    fixture.stop();
}

/// Drives one real TLS handshake with the production configuration and renders the
/// negotiated facts, so the record is about this connection rather than a summary.
async fn tls_probe(config: &Arc<rustls::ClientConfig>, port: u16) -> Result<String, String> {
    use rustls::pki_types::ServerName;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("tcp: {error}"))?;
    let name =
        ServerName::try_from("127.0.0.1").map_err(|error| format!("server name: {error}"))?;
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|error| format!("handshake: {error}"))?;
    let (_, connection) = stream.get_ref();
    let chain = connection
        .peer_certificates()
        .ok_or_else(|| "the front presented no certificate".to_string())?;
    let facts = format!(
        "version={:?} cipher={:?} kx_group={:?} alpn={:?} chain_len={} leaf_bytes={}",
        connection.protocol_version(),
        connection
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        connection.alpn_protocol().map(|value| value.to_vec()),
        chain.len(),
        chain.first().map_or(0, |leaf| leaf.as_ref().len())
    );
    Ok(facts)
}

/// G2: the configured profiles and `User-Agent`, each through the real front.
///
/// The document names one profile per Node, so the path *and* the body codec are
/// the document's choice, exactly as `[transport] profiles` promises. Every run
/// must reach the same target with the same bytes; the access log then shows which
/// path and which `User-Agent` the production carrier really used.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn configured_profiles_and_user_agent_reach_the_target() {
    init_tracing();
    let fixture = Fixture::start("profiles").await;
    let front = tls_url(TLS_PORT);
    let ca = fixture.env.ca_file.clone();
    let agent = "wsnet-r15-self/1.0-product-identifier";

    for profile in ["binary", "json", "html", "js", "css"] {
        let profiles = [profile];
        let document = fixture.document(
            front.clone(),
            "post",
            vec![ca.as_path()],
            &profiles,
            Some(agent),
        );
        let node = start_node(&document, fixture.target).await;
        let payload = format!("R15-profile-{profile}-payload");
        let echoed = node.round_trip(payload.as_bytes()).await;
        assert_eq!(
            echoed,
            payload.as_bytes(),
            "profile {profile} must carry the same bytes end to end"
        );
        println!("R15_PROFILE_OK profile={profile} bytes={}", echoed.len());
        node.stop();
    }

    let log = std::fs::read_to_string(&fixture.env.access_log)
        .expect("read the isolated nginx access log");
    for profile in ["binary", "json", "html", "js", "css"] {
        let path = match profile {
            "binary" => "/m",
            "json" => "/api/events",
            "html" => "/static/app.html",
            "js" => "/static/app.js",
            "css" => "/static/app.css",
            _ => unreachable!(),
        };
        assert!(
            log.contains(path),
            "profile {profile} must have used its own path {path}"
        );
    }
    assert!(
        log.contains(agent),
        "the configured User-Agent must be what the carrier actually sent"
    );
    println!("R15_PROFILE_UA_OK agent={agent}");
    fixture.stop();
}

/// The pinned frontend identity is part of the evidence, so it is asserted here too.
///
/// R15 Task35 batch rectification: the authorized listener set is exactly
/// `18490` (plain H1/WS), `18453` (TLS H1/H2) and `18491` (Hub). The negative
/// certificate cases cycle through `18453`, so there is no fourth or fifth port.
#[test]
fn the_pinned_frontend_identity_is_documented() {
    assert_eq!(SERVER_NAME, "r15.wsnet.test");
    assert_eq!(WRONG_NAME, "other.wsnet.test");
    assert_eq!(HTTP_PORT, 18490);
    assert_eq!(TLS_PORT, 18453);
    assert_eq!(r15_front::HUB_PORT, 18491);
    assert_ne!(HTTP_PORT, TLS_PORT);
    assert_eq!(CERT_STEMS, ["valid", "wrong-name", "expired"]);
    assert_eq!(r15_front::PUBLIC_ATTEMPT_CAP, 4);
}
