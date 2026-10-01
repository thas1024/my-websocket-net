//! Section 7.3's in-session recovery, end to end and in **both** directions.
//!
//! The node asked for re-sends and the Hub answered; the Hub asked and the node
//! ignored the request, because `SessionEvent::Resume` fell into the node driver's
//! catch-all. A record lost on the *uplink* was therefore unrecoverable: the stream
//! sat on its gap until §7.3's deadline killed it, and the application saw a
//! truncated transfer with no way to tell it apart from a short one.
//!
//! The fault is injected where the carrier can feel it: a proxy in front of the Hub
//! that swallows one data-sized `POST` body and answers as if it had been delivered.
//! The Hub then holds the *later* records of that stream and knows a hole is
//! missing, which is what makes it ask. Closing the hole needs all three of the
//! pieces: the Hub noticing, the Hub asking, and the node answering.

#[path = "support/proxy.rs"]
mod proxy;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use proxy::{bound_loopback, scripted_proxy, ProxyAction};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

/// The shared secret both sides load from the same file.
const PSK: [u8; 32] = [0x5A; 32];

/// Bodies at least this large are the data batches this test is about.
const DATA_BODY_THRESHOLD: usize = 4 * 1024;

/// One chunk of the transfer. Three of them is well inside a 256 KiB window.
const CHUNK: usize = 16 * 1024;

/// How long to let a gap stand before sending more, so the Hub's 500 ms recovery
/// deadline has passed by the time the next record arrives.
const GAP_SETTLE: Duration = Duration::from_millis(700);

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-recovery-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("cannot create the scratch directory {}: {error}", dir.display()));
    dir
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn free_port() -> u16 {
    let listener = bound_loopback().await;
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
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

/// An echo target that keeps echoing until its peer stops.
async fn spawn_echo_target() -> std::net::SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                            let _ = socket.flush().await;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// §7.3: a record lost on the uplink is recovered, not left to the gap deadline.
#[tokio::test]
async fn a_lost_uplink_record_is_resent_by_the_node_when_the_hub_asks() {
    scenario("uplink-gap", 0, false).await;
}

/// §7.3: a lost **tail** block is recovered too, though nothing follows it.
///
/// This is the case the gap machinery cannot see by itself. The reorder buffer only
/// learns about a hole when something lands after it, and the last block of a stream
/// has nothing after it — so the recovery has to start from the peer's `Fin`, which
/// names a final offset the receiver cannot reach. The client half-closes so that
/// `Fin` is really sent; without it the Hub would simply be holding fewer bytes than
/// the application wrote, and would have nothing to act on.
#[tokio::test]
async fn a_lost_tail_block_is_recovered_after_the_fin_names_it() {
    scenario("tail-gap", 2, true).await;
}

/// One lost-batch scenario: write three chunks, lose the one at `drop_index`,
/// optionally half-close, and require every byte back in order.
async fn scenario(name: &str, drop_index: usize, half_close: bool) {
    let scratch = scratch_dir(name);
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

    // --- the fault: one data-sized POST is swallowed --------------------------
    let hub_addr = format!("127.0.0.1:{hub_port}")
        .parse()
        .expect("the Hub address");
    let dropped = Arc::new(AtomicUsize::new(0));
    let dropped_for_proxy = Arc::clone(&dropped);
    let proxy_addr = scripted_proxy(hub_addr, move |length| {
        let is_data = length.is_some_and(|length| length >= DATA_BODY_THRESHOLD);
        // Exactly one: everything else has to get through, or the Hub would never
        // see the records that reveal the hole.
        if is_data && dropped_for_proxy.fetch_add(1, Ordering::SeqCst) == drop_index {
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await;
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
    let socks = node.socks_addr().expect("the SOCKS5 listener must be bound");
    let mut client = timeout(
        Duration::from_secs(15),
        socks_connect(socks, &target.ip().to_string(), target.port()),
    )
    .await
    .expect("the SOCKS5 connect timed out")
    .expect("the SOCKS5 connect must succeed");

    // --- three chunks, one of which the Hub never sees ------------------------
    let mut sent = Vec::new();
    for chunk in 0..3usize {
        let byte = 0x41 + chunk as u8;
        let payload = vec![byte; CHUNK];
        client
            .write_all(&payload)
            .await
            .expect("the client writes a chunk");
        client.flush().await.expect("flush");
        sent.extend_from_slice(&payload);
        if chunk == drop_index {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while dropped.load(Ordering::SeqCst) == 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the proxy never swallowed a data batch, so no record was lost"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Let the carrier settle before the half-close, or the `Fin` rides in
            // the same batch as the lost tail and *both* disappear. That would make
            // the loss undetectable — neither end would know anything was missing —
            // which is a different (and unrecoverable) situation from the one §7.3's
            // recovery is about.
            tokio::time::sleep(Duration::from_millis(300)).await;
        } else {
            tokio::time::sleep(GAP_SETTLE).await;
        }
    }
    if half_close {
        // A half-close, so the peer's `Fin` names the offset the tail block would
        // have carried. The read half stays open for the echo.
        client.shutdown().await.expect("half-close the client");
    }

    // --- and the whole transfer arrives at the target, in order ---------------
    // The echo proves the Hub's leg saw every byte: a hole would either be filled
    // by the node's re-send or the gap deadline would reset the stream, and a
    // reset closes the client's socket instead of echoing.
    let mut echoed = vec![0u8; sent.len()];
    timeout(Duration::from_secs(20), client.read_exact(&mut echoed))
        .await
        .expect("the echo must arrive once the hole is filled")
        .expect("the echo must arrive once the hole is filled");
    assert_eq!(
        echoed, sent,
        "every byte must arrive exactly once and in order after recovery"
    );

    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
