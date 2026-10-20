//! Section 7.5's control lane on the shipped HTTP carrier.
//!
//! A `POST` carrier serves one request at a time and retries it until it is
//! delivered. That is right for a data batch and wrong for control: `Progress` is
//! what unblocks a sender whose data is stuck, so a data request sitting in
//! backoff must not be able to hold one. The carrier therefore runs a loop per lane
//! ([`wsnet_node`] `spawn_post_carrier`), and this test is what says so.
//!
//! The fault is injected where the carrier can actually feel it: a loopback proxy
//! in front of the Hub that **never answers a request with a large body**. Auth,
//! `Hello` and stream setup are small and go through; the first real data batch is
//! big and hangs. The assertion is that a *second* connection can still be
//! established and echoed end to end while that data request is stuck — which
//! fails outright if one loop owns both lanes.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

/// The shared secret both sides load from the same file.
const PSK: [u8; 32] = [0x5A; 32];

/// Bodies larger than this are treated as data and hung; smaller ones are relayed.
///
/// The split is deliberately generous in both directions: a control batch holds a
/// handful of small records, and the data batch the test provokes is 16 KiB. The
/// proxy is modelling "the big request is stuck", not measuring sizes.
const DATA_BODY_THRESHOLD: usize = 4 * 1024;

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-post-lanes-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
        panic!(
            "cannot create the scratch directory {}: {error}",
            dir.display()
        )
    });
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

/// A SOCKS5 `CONNECT` that returns the established stream.
async fn socks_connect(
    proxy: std::net::SocketAddr,
    host: &str,
    port: u16,
) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;

    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0], "the proxy must accept no-auth");

    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    let skip = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        _ => 0,
    };
    let mut rest = vec![0u8; skip + 2];
    stream.read_exact(&mut rest).await?;

    if reply[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("the proxy refused the CONNECT with code {:#04x}", reply[1]),
        ));
    }
    Ok(stream)
}

async fn wait_until_ready(node: &Arc<Node>, hub_id: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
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

/// An echo target that answers once per connection, like the acceptance test's.
async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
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

/// Forwards to `hub`, hanging any request whose body is at least
/// [`DATA_BODY_THRESHOLD`] bytes, and counting the ones it hangs.
///
/// Every request is framed explicitly and answered with `Connection: close`, so the
/// carrier has to open a fresh connection for each one. That is what makes the fault
/// observable: a kept-alive connection would carry later requests past a proxy that
/// only inspected the first one, and the test would pass without ever stalling
/// anything. A response without a `Content-Length` is a stream (the SSE downlink) and
/// falls back to a byte pipe.
async fn stalling_proxy(
    hub: std::net::SocketAddr,
    stalled: Arc<AtomicUsize>,
) -> std::net::SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("proxy addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let stalled = Arc::clone(&stalled);
            tokio::spawn(async move {
                let head = match read_request_head(&mut client).await {
                    Some(head) => head,
                    None => return,
                };
                let length = content_length(&head);
                if length.is_some_and(|length| length >= DATA_BODY_THRESHOLD) {
                    // The stuck data request: hold the socket open and never
                    // answer, so the carrier's retry loop stays occupied.
                    stalled.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(hub).await else {
                    return;
                };
                if upstream.write_all(&head).await.is_err() {
                    return;
                }
                if let Some(length) = length {
                    let mut body = vec![0u8; length];
                    if client.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if upstream.write_all(&body).await.is_err() {
                        return;
                    }
                }
                if upstream.flush().await.is_err() {
                    return;
                }
                let Some(response_head) = read_request_head(&mut upstream).await else {
                    return;
                };
                let response_length = content_length(&response_head);
                let close = with_connection_close(&response_head);
                if client.write_all(&close).await.is_err() {
                    return;
                }
                match response_length {
                    Some(length) => {
                        let mut body = vec![0u8; length];
                        if upstream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let _ = client.write_all(&body).await;
                        let _ = client.flush().await;
                    }
                    // A streamed response: hand both halves over as a byte pipe.
                    None => {
                        let _ = client.flush().await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                }
            });
        }
    });
    addr
}

/// Reads up to and including the blank line that ends a message head.
async fn read_request_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }
    Some(head)
}

/// The same head with `Connection: close`, so the peer does not keep it alive.
///
/// Rebuilt from the status line and the headers rather than string-spliced: the
/// first version inserted at `len - 2` and produced `\r\rconnection: close\r\n\n\r`,
/// which is not a head any client will parse.
fn with_connection_close(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let Some(end) = text.rfind("\r\n\r\n") else {
        return head.to_vec();
    };
    let mut out = String::new();
    for line in text[..end].split("\r\n") {
        if line.to_ascii_lowercase().starts_with("connection:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("connection: close\r\n\r\n");
    out.into_bytes()
}

/// The `Content-Length` a request head declares, if any.
fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().ok();
        }
    }
    None
}

/// A stuck data request must not hold a new stream's `Open` behind it.
#[tokio::test]
async fn a_stalled_data_post_does_not_block_a_new_stream() {
    let scratch = scratch_dir("control-lane");
    let key_path = scratch.join("client-a.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    // --- Hub -----------------------------------------------------------------
    let hub_listener = bound_loopback().await;
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = []

[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "{key}"

[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
        key = toml_path(&key_path)
    );
    let server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let secrets =
        NodeSecrets::from_server_config(&server_config).expect("the node secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // --- the fault: a proxy that hangs big requests --------------------------
    let hub_addr = format!("127.0.0.1:{hub_port}")
        .parse()
        .expect("the Hub address");
    let stalled = Arc::new(AtomicUsize::new(0));
    let proxy_addr = stalling_proxy(hub_addr, Arc::clone(&stalled)).await;
    let proxy_port = proxy_addr.port();

    // --- node ----------------------------------------------------------------
    let socks_port = free_port().await;
    let client_toml = format!(
        r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:{socks_port}"
udp_enabled = false

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{proxy_port}"
key_id = "a-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#,
        key = toml_path(&key_path)
    );
    let client_config =
        ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
    let node = Node::build(client_config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    wait_until_ready(&node, "hub-a").await;

    let target = spawn_echo_target().await;
    let socks = node
        .socks_addr()
        .expect("the SOCKS5 listener must be bound");

    // --- one stream writes enough to make its POST the stuck one -------------
    let mut stuck = timeout(
        Duration::from_secs(15),
        socks_connect(socks, &target.ip().to_string(), target.port()),
    )
    .await
    .expect("the first SOCKS5 connect timed out")
    .expect("the first SOCKS5 connect must succeed");
    stuck
        .write_all(&vec![0x41_u8; 16 * 1024])
        .await
        .expect("the first connection writes a full window");
    stuck.flush().await.expect("flush");
    // The fault has to have happened, or the test proves nothing: wait until the
    // proxy has actually hung the batch this write produced.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while stalled.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the proxy never saw a data-sized request, so no data POST was stalled"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // --- and a second stream still has to open -------------------------------
    // The node answers the SOCKS request only after the Hub has accepted the
    // stream, so a successful connect here *is* the assertion: the `Open` and its
    // `OpenResult` travelled while the data lane was stuck.
    let mut second = timeout(
        Duration::from_secs(15),
        socks_connect(socks, &target.ip().to_string(), target.port()),
    )
    .await
    .expect("a new stream must not wait for the stuck data request")
    .expect("the second SOCKS5 connect must succeed while a data POST is stuck");
    let payload = b"second stream";

    // Its bytes are payload, and the payload lane is exactly what is stuck. That
    // is the point of the split rather than a defect: control gets through, bulk
    // stays bounded and waits.
    second.write_all(payload).await.expect("write payload");
    second.flush().await.expect("flush payload");
    let mut echoed = vec![0u8; payload.len()];
    match timeout(Duration::from_secs(1), second.read_exact(&mut echoed)).await {
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("the payload lane delivered bytes while its batch was stalled"),
    }

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
