//! The browser exit (E batch, merged into `[router]` by the F batch), end to
//! end.
//!
//! One real Hub and one real node run in this process, and the node publishes
//! **fake exit tabs**: loopback listeners that speak the same wire protocol as
//! `web/portal/exit-service.js` (one JSON line, then raw bytes). What is
//! asserted is the wiring the unit tests cannot reach — that a `[[router.rules]]`
//! rule naming an `exit` actually claims a SOCKS flow and an `[http_inbound]`
//! request, that a flow it cannot claim keeps the route it would have had, and
//! that two exits can split traffic between them on the rules alone.
//!
//! Covered here:
//!
//! * an HTTP request through SOCKS5 carried by the exit tab, with the body and
//!   the URL arriving exactly as the protocol requires;
//! * bytes that are not HTTP on a claimed port falling back to the router's
//!   decision — which, for a destination the rule matched, is the rule's own
//!   route through the Hub;
//! * a request on the `[http_inbound]` plain entry carried by the same exit;
//! * two exits, split by `match`: the first matching rule names the exit that
//!   serves the request, and nothing else has to agree with it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

const PSK: [u8; 32] = [0x5E; 32];
const IO: Duration = Duration::from_secs(20);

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
    dir.push(format!("wsnet-browser-exit-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    listener.local_addr().expect("addr").port()
}

/// The fake exit tab, plus the request lines it received.
struct FakeExit {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeExit {
    fn lines(&self) -> Vec<String> {
        self.seen.lock().expect("the seen log").clone()
    }
}

/// A loopback stand-in for the portal's exit service.
async fn spawn_fake_exit() -> FakeExit {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind exit");
    let addr = listener.local_addr().expect("the exit address");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                let line = loop {
                    if let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
                        break String::from_utf8(buffer[..position].to_vec()).expect("UTF-8 line");
                    }
                    let read = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => read,
                    };
                    buffer.extend_from_slice(&chunk[..read]);
                };
                let rest = buffer[line.len() + 1..].to_vec();
                log.lock().expect("the seen log").push(line.clone());
                let value: serde_json::Value =
                    serde_json::from_str(&line).expect("a JSON request line");
                let body_len = value["body_len"].as_u64().unwrap_or(0) as usize;
                let mut body = rest;
                while body.len() < body_len {
                    let read = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    body.extend_from_slice(&chunk[..read]);
                }
                body.truncate(body_len);
                let reply = serde_json::json!({
                    "status": 200,
                    "headers": [
                        ["content-type", "text/plain"],
                        ["x-url", value["url"]],
                        // Header values are strings on the wire: the portal
                        // builds them from `Headers.forEach`, never from a
                        // number, and the client refuses anything else.
                        ["x-body-len", value["body_len"].to_string()],
                    ],
                });
                let mut head = serde_json::to_string(&reply).expect("a reply line");
                head.push('\n');
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            });
        }
    });
    FakeExit { addr, seen }
}

/// A target that echoes the first read and closes.
async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("the echo address");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let read = match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                let _ = socket.write_all(&buffer[..read]).await;
            });
        }
    });
    addr
}

/// One Hub, one node that publishes the exit services and consumes them
/// through `[[router.rules]] exit`.
struct Rig {
    node: Arc<Node>,
    socks: std::net::SocketAddr,
    entry: std::net::SocketAddr,
    _hub: Arc<Hub>,
    _hub_task: tokio::task::JoinHandle<std::io::Result<()>>,
    _scratch: PathBuf,
}

/// What one rig publishes and how its rules name the exits.
struct ExitService {
    name: &'static str,
    target: std::net::SocketAddr,
}

async fn spawn_rig_services(
    tag: &str,
    services: &[ExitService],
    rules_toml: &str,
    http_ports: &[u16],
) -> Rig {
    let scratch = scratch_dir(tag);
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();
    let mut server_toml = format!(
        r#"
[server]
hub_id = "hub-exit"
listen = "127.0.0.1:{hub_port}"
relay_allow = []

[[nodes]]
id = "node-exit"
key_id = "exit-1"
secret_file = "{key}"

"#,
        key = toml_path(&key_path)
    );
    // The exit services are opened by the very node that publishes them: the
    // browser tab belongs to the same machine, and the Hub is only the
    // switchboard.
    for service in services {
        server_toml.push_str(&format!(
            "[[acl]]\ncaller = \"node-exit\"\naction = \"connect_service\"\n\
             node = \"node-exit\"\nservice = \"{}\"\nallow = true\n\n",
            service.name
        ));
    }
    // The fallback route for a claimed destination is the rule's own, a Hub
    // tunnel. The egress guard refuses loopback unless a rule *names* the
    // range, so the explicit entries come before the broad one.
    server_toml.push_str(
        "[[acl]]\ncaller = \"node-exit\"\naction = \"connect_address\"\n\
         host_cidr = \"127.0.0.1/32\"\nallow = true\n\n\
         [[acl]]\ncaller = \"node-exit\"\naction = \"connect_address\"\n\
         host_cidr = \"::1/128\"\nallow = true\n\n\
         [[acl]]\ncaller = \"node-exit\"\naction = \"connect_address\"\nallow = true\n",
    );
    let server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let socks_port = free_port().await;
    let entry_port = free_port().await;
    let ports = http_ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut services_toml = String::new();
    for service in services {
        services_toml.push_str(&format!(
            "[[services]]\nname = \"{}\"\nproto = \"tcp\"\ntarget = \"{}\"\n\n",
            service.name, service.target
        ));
    }
    let client_toml = format!(
        r#"
[client]
node_id = "node-exit"
socks_listen = "127.0.0.1:{socks_port}"

[[servers]]
hub_id = "hub-exit"
url = "http://127.0.0.1:{hub_port}"
key_id = "exit-1"
secret_file = "{key}"
priority = 1

{services_toml}[router]
final = "direct"

{rules_toml}
[browser_exit]
http_ports = [{ports}]

[http_inbound]
listen = "127.0.0.1:{entry_port}"
allow_from = []
ca_cert = "{ca_cert}"
ca_key = "{ca_key}"
"#,
        key = toml_path(&key_path),
        ca_cert = toml_path(&scratch.join("ca.pem")),
        ca_key = toml_path(&scratch.join("ca-key.pem")),
    );
    let client_config =
        ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
    let node = Node::build(client_config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    wait_until_ready(&node, "hub-exit").await;
    let socks = node.socks_addr().expect("the SOCKS listener is bound");
    let entry = node.http_inbound_addrs()[0];
    Rig {
        node,
        socks,
        entry,
        _hub: hub,
        _hub_task: hub_task,
        _scratch: scratch,
    }
}

/// One exit service, claimed by one catch-all rule.
async fn spawn_rig(tag: &str, exit_target: std::net::SocketAddr, http_ports: &[u16]) -> Rig {
    spawn_rig_services(
        tag,
        &[ExitService {
            name: "exit",
            target: exit_target,
        }],
        "[[router.rules]]\nmatch = [\"*\"]\nexit = \"node-exit/exit\"\n",
        http_ports,
    )
    .await
}

async fn wait_until_ready(node: &Node, hub_id: &str) {
    for _ in 0..200 {
        if node
            .session(hub_id)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the node never became ready on {hub_id}");
}

/// One SOCKS5 CONNECT, with the method negotiation already done.
async fn socks_connect(socks: std::net::SocketAddr, port: u16) -> TcpStream {
    let mut client = timeout(IO, TcpStream::connect(socks))
        .await
        .expect("connecting to the SOCKS listener")
        .expect("the SOCKS listener accepts");
    timeout(IO, client.write_all(&[0x05, 0x01, 0x00]))
        .await
        .expect("the greeting is sent")
        .expect("write");
    let mut method = [0u8; 2];
    timeout(IO, client.read_exact(&mut method))
        .await
        .expect("the method answer arrives")
        .expect("read");
    assert_eq!(method, [0x05, 0x00], "no-auth must be selected");
    // CONNECT 127.0.0.1:port as ATYP=IPv4.
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(&port.to_be_bytes());
    timeout(IO, client.write_all(&request))
        .await
        .expect("the CONNECT is sent")
        .expect("write");
    let mut head = [0u8; 4];
    timeout(IO, client.read_exact(&mut head))
        .await
        .expect("the CONNECT answer arrives")
        .expect("read");
    assert_eq!(head[1], 0x00, "the CONNECT was refused");
    let bound = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        other => panic!("unexpected ATYP {other}"),
    };
    let mut tail = vec![0u8; bound];
    timeout(IO, client.read_exact(&mut tail))
        .await
        .expect("the bound address arrives")
        .expect("read");
    client
}

async fn read_to_end(mut client: TcpStream) -> Vec<u8> {
    let mut buffer = Vec::new();
    timeout(IO, client.read_to_end(&mut buffer))
        .await
        .expect("the response finishes")
        .expect("read");
    buffer
}

/// One SOCKS5 CONNECT to a *domain* destination, the form the `domain:` match
/// patterns need to be exercised with.
async fn socks_connect_domain(socks: std::net::SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut client = timeout(IO, TcpStream::connect(socks))
        .await
        .expect("connecting to the SOCKS listener")
        .expect("the SOCKS listener accepts");
    timeout(IO, client.write_all(&[0x05, 0x01, 0x00]))
        .await
        .expect("the greeting is sent")
        .expect("write");
    let mut method = [0u8; 2];
    timeout(IO, client.read_exact(&mut method))
        .await
        .expect("the method answer arrives")
        .expect("read");
    assert_eq!(method, [0x05, 0x00], "no-auth must be selected");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    timeout(IO, client.write_all(&request))
        .await
        .expect("the CONNECT is sent")
        .expect("write");
    let mut head = [0u8; 4];
    timeout(IO, client.read_exact(&mut head))
        .await
        .expect("the CONNECT answer arrives")
        .expect("read");
    assert_eq!(head[1], 0x00, "the CONNECT was refused");
    let bound = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        other => panic!("unexpected ATYP {other}"),
    };
    let mut tail = vec![0u8; bound];
    timeout(IO, client.read_exact(&mut tail))
        .await
        .expect("the bound address arrives")
        .expect("read");
    client
}

/// A request through SOCKS5 is answered by the exit tab, not by the target.
#[tokio::test]
async fn a_socks_http_request_is_carried_by_the_exit() {
    init_tracing();
    let exit = spawn_fake_exit().await;
    // The destination port only has to be one the exit is allowed to claim;
    // nothing ever listens there, which is the point: the exit tab answers.
    let claimed_port = free_port().await;
    let rig = spawn_rig("socks-http", exit.addr, &[claimed_port]).await;

    let mut client = socks_connect(rig.socks, claimed_port).await;
    let request = "POST /form HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\nping";
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .expect("the request is sent")
        .expect("write");
    let response = read_to_end(client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(
        text.contains(&format!("x-url: http://127.0.0.1:{claimed_port}/form\r\n")),
        "{text}"
    );
    assert!(text.contains("x-body-len: 4\r\n"), "{text}");
    assert!(text.ends_with("\r\n\r\nping"), "{text}");

    let lines = exit.lines();
    assert_eq!(lines.len(), 1, "one request is one exit call");
    let sent: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
    assert_eq!(sent["method"], "POST");
    assert_eq!(sent["body_len"], 4);
    rig.node.shutdown();
}

/// Bytes that are not HTTP keep the route the router chose, byte for byte.
///
/// The destination matched the catch-all rule, so the route the router chose is
/// that rule's own: a Hub tunnel to the target. The exit must stay out of it.
#[tokio::test]
async fn a_non_http_flow_falls_back_to_the_router() {
    init_tracing();
    let exit = spawn_fake_exit().await;
    let target = spawn_echo_target().await;
    let rig = spawn_rig("socks-fallback", exit.addr, &[target.port()]).await;

    let mut client = socks_connect(rig.socks, target.port()).await;
    // Not a request line and not a ClientHello.
    let payload = b"\x00\x01binary-protocol";
    timeout(IO, client.write_all(payload))
        .await
        .expect("the payload is sent")
        .expect("write");
    let mut echoed = vec![0u8; payload.len()];
    timeout(IO, client.read_exact(&mut echoed))
        .await
        .expect("the fallback echoes")
        .expect("read");
    assert_eq!(echoed, payload.to_vec());
    assert!(
        exit.lines().is_empty(),
        "the exit must not be called for a non-HTTP flow"
    );
    rig.node.shutdown();
}

/// The `[http_inbound]` plain entry uses the same exit.
#[tokio::test]
async fn an_http_inbound_request_is_carried_by_the_exit() {
    init_tracing();
    let exit = spawn_fake_exit().await;
    // `[http_inbound]` sniffs port 80 for an origin-form request, so that is the
    // port the exit has to be allowed to claim.
    let rig = spawn_rig("entry-http", exit.addr, &[80]).await;

    let mut client = timeout(IO, TcpStream::connect(rig.entry))
        .await
        .expect("connecting to the entry point")
        .expect("the entry point accepts");
    let request = "GET /index.html?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .expect("the request is sent")
        .expect("write");
    let response = read_to_end(client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(
        text.contains("x-url: http://example.com/index.html?q=1\r\n"),
        "{text}"
    );

    let lines = exit.lines();
    assert_eq!(lines.len(), 1);
    let sent: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
    assert_eq!(sent["method"], "GET");
    assert_eq!(sent["body_len"], 0);
    rig.node.shutdown();
}

/// Two exits, split by the rules alone: the first matching rule names the exit
/// that serves the request. This is what merging the exit into `[router]` buys
/// — one precedence order for both the route and the exit.
#[tokio::test]
async fn two_exits_are_split_by_their_rules() {
    init_tracing();
    let exit_a = spawn_fake_exit().await;
    let exit_b = spawn_fake_exit().await;
    let claimed_port = free_port().await;
    let rig = spawn_rig_services(
        "two-exits",
        &[
            ExitService {
                name: "exit-a",
                target: exit_a.addr,
            },
            ExitService {
                name: "exit-b",
                target: exit_b.addr,
            },
        ],
        "[[router.rules]]\nmatch = [\"domain:*.a.test\"]\n\
         exit = \"node-exit/exit-a\"\n\n\
         [[router.rules]]\nmatch = [\"*\"]\nexit = \"node-exit/exit-b\"\n",
        &[claimed_port],
    )
    .await;

    // The first rule matches `home.a.test` and only the first: `exit-a`.
    let mut client = socks_connect_domain(rig.socks, "home.a.test", claimed_port).await;
    let request = "GET /on-a HTTP/1.1\r\nHost: home.a.test\r\n\r\n";
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .expect("the request is sent")
        .expect("write");
    let response = read_to_end(client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(exit_a.lines().len() == 1, "{:?}", exit_a.lines());
    assert!(exit_b.lines().is_empty(), "{:?}", exit_b.lines());

    // Everything else falls to the catch-all rule and its exit.
    let mut client = socks_connect_domain(rig.socks, "other.test", claimed_port).await;
    let request = "GET /on-b HTTP/1.1\r\nHost: other.test\r\n\r\n";
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .expect("the request is sent")
        .expect("write");
    let response = read_to_end(client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert_eq!(
        exit_a.lines().len(),
        1,
        "the first exit is not called again"
    );
    assert_eq!(exit_b.lines().len(), 1, "{:?}", exit_b.lines());
    rig.node.shutdown();
}
