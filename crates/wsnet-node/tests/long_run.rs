//! Long-run acceptance: one node proxies another's traffic, for a while.
//!
//! ```text
//!   app -> caller's SOCKS5 -> caller node -> Hub -> publisher node -> target
//! ```
//!
//! `reverse_access.rs` proves this path *works*. This file asks the different
//! question the deployment actually cares about: does it keep working? A tunnel
//! that carries a kilobyte and then wedges is indistinguishable from a working one
//! in every short test, and the failure modes that produce it — a stream that leaks
//! its registration, a credit that never returns, a keepalive that resets the
//! session, a retransmit budget that runs out on a long flow — all need time to
//! appear.
//!
//! So the shape here is: a deterministic byte stream, a sustained transfer, a real
//! idle gap that crosses the keepalive interval, then another transfer on the same
//! session. Every byte is hashed on both ends; the assertion is equality, not
//! "something arrived".
//!
//! Duration is bounded by two environment variables so the default run stays
//! reasonable and a soak can be longer:
//!
//! ```text
//!   WSNET_LONG_RUN_MIB=256 WSNET_LONG_RUN_IDLE_SECS=120 cargo test -p wsnet-node --test long_run
//! ```

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};

const PSK: [u8; 32] = [0x7C; 32];
const HUB_ID: &str = "hub-a";

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-longrun-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the scratch directory");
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

#[derive(Debug)]
struct TargetStats {
    bytes: u64,
    digest: [u8; 32],
    first_mismatch: Option<(u64, u8, u8)>,
}

/// A target that echoes every byte it receives, for as long as the peer keeps
/// sending.
///
/// Deliberately streaming rather than one-shot: a single read-and-reply target
/// would let a tunnel that can only carry one chunk pass the test.
async fn spawn_streaming_echo() -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<TargetStats>,
) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    let (stats_tx, stats_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let stats_tx = stats_tx.clone();
            tokio::spawn(async move {
                const CHUNK: usize = 64 * 1024;
                let mut buffer = vec![0u8; CHUNK];
                let mut pending = Vec::new();
                let mut received = Sha256::new();
                let mut count = 0u64;
                let mut compared = 0u64;
                let mut first_mismatch = None;
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) => {
                            if !pending.is_empty() && first_mismatch.is_none() {
                                first_mismatch = compare_target_chunk(compared, &pending);
                            }
                            let digest: [u8; 32] = received.finalize().into();
                            let _ = stats_tx.send(TargetStats {
                                bytes: count,
                                digest,
                                first_mismatch,
                            });
                            break;
                        }
                        Ok(read) => {
                            received.update(&buffer[..read]);
                            count += read as u64;
                            pending.extend_from_slice(&buffer[..read]);
                            while pending.len() >= CHUNK {
                                if first_mismatch.is_none() {
                                    first_mismatch =
                                        compare_target_chunk(compared, &pending[..CHUNK]);
                                }
                                pending.drain(..CHUNK);
                                compared += CHUNK as u64;
                            }
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                            if socket.flush().await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, stats_rx)
}

fn compare_target_chunk(offset: u64, actual: &[u8]) -> Option<(u64, u8, u8)> {
    let mut expected = vec![0u8; actual.len()];
    fill_from(offset, &mut expected);
    expected
        .iter()
        .zip(actual)
        .position(|(expected, actual)| expected != actual)
        .map(|index| (offset + index as u64, expected[index], actual[index]))
}

/// A SOCKS5 `CONNECT` by domain name, which is what the service namespace needs.
async fn socks_connect(proxy: std::net::SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut stream = timeout(Duration::from_secs(20), TcpStream::connect(proxy))
        .await
        .expect("connecting to the SOCKS listener timed out")
        .expect("the SOCKS listener must accept");

    stream.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [5, 0], "the proxy must accept no-auth");

    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.expect("connect request");

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.expect("connect reply");
    let skip = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("bound length");
            len[0] as usize
        }
        _ => 0,
    };
    let mut rest = vec![0u8; skip + 2];
    stream.read_exact(&mut rest).await.expect("bound address");
    assert_eq!(
        reply[1], 0,
        "the proxy refused the CONNECT with code {:#04x}",
        reply[1]
    );
    stream
}

async fn wait_until_ready(node: &Arc<Node>, hub_id: &str) -> [u8; 16] {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(session) = node.session(hub_id).filter(|session| session.is_ready()) {
            return session.engine_session_id();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node never reached Ready on {hub_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A deterministic, incompressible-enough byte stream.
///
/// A counter run through SplitMix64: reproducible from the offset alone, so the
/// reader can regenerate what it expects without keeping the whole stream in
/// memory, and not a constant, so a tunnel that duplicates or reorders a block
/// cannot pass by accident.
fn fill_from(offset: u64, out: &mut [u8]) {
    let mut state = offset;
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// The two bounds this test runs under.
struct Bounds {
    total_bytes: u64,
    idle: Duration,
}

impl Bounds {
    fn from_env() -> Self {
        let mib: u64 = std::env::var("WSNET_LONG_RUN_MIB")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(32);
        let idle_secs: u64 = std::env::var("WSNET_LONG_RUN_IDLE_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(30);
        Bounds {
            total_bytes: mib.saturating_mul(1024 * 1024).max(1024 * 1024),
            idle: Duration::from_secs(idle_secs.max(1)),
        }
    }
}

/// Pushes `bytes` through an already-connected stream and verifies the echo.
///
/// Full duplex on purpose: the reader runs concurrently with the writer, so the
/// flow-control windows on both directions are under pressure at the same time —
/// which is the state a long transfer actually spends its time in, and the state a
/// credit leak shows up in.
async fn transfer(stream: TcpStream, bytes: u64, label: &'static str) -> (u64, [u8; 32], [u8; 32]) {
    const CHUNK: usize = 64 * 1024;
    let (mut reader, mut writer) = stream.into_split();

    let write = tokio::spawn(async move {
        let mut sent = Sha256::new();
        let mut buffer = vec![0u8; CHUNK];
        let mut offset = 0u64;
        while offset < bytes {
            let want = CHUNK.min((bytes - offset) as usize);
            fill_from(offset, &mut buffer[..want]);
            writer
                .write_all(&buffer[..want])
                .await
                .unwrap_or_else(|error| panic!("{label}: write failed at {offset}: {error}"));
            sent.update(&buffer[..want]);
            offset += want as u64;
        }
        writer.flush().await.expect("flush");
        writer
            .shutdown()
            .await
            .expect("half-close the sending side");
        let digest: [u8; 32] = sent.finalize().into();
        digest
    });

    let mut received = Sha256::new();
    let mut got = 0u64;
    let mut buffer = vec![0u8; CHUNK];
    while got < bytes {
        let read = timeout(
            Duration::from_secs(120),
            reader.read(&mut buffer[..CHUNK.min((bytes - got) as usize)]),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: the echo stalled at {got} of {bytes} bytes"))
        .unwrap_or_else(|error| panic!("{label}: read failed at {got}: {error}"));
        assert!(
            read > 0,
            "{label}: the tunnel closed after {got} of {bytes} bytes"
        );
        received.update(&buffer[..read]);
        got += read as u64;
    }

    let mut extra = [0u8; 1];
    let eof = timeout(Duration::from_secs(120), reader.read(&mut extra))
        .await
        .unwrap_or_else(|_| panic!("{label}: the echo did not half-close after {got} bytes"))
        .unwrap_or_else(|error| panic!("{label}: read after the payload failed: {error}"));
    assert_eq!(
        eof, 0,
        "{label}: the echo sent bytes beyond the expected payload"
    );

    let sent: [u8; 32] = write.await.expect("the writer task must finish");
    let received: [u8; 32] = received.finalize().into();
    (got, sent, received)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_proxies_through_another_node_and_survives_a_long_run() {
    let bounds = Bounds::from_env();
    let profile = diagnostic_profile();
    let transport = transport_config(profile.as_deref());
    let scratch = scratch_dir("proxy");
    let key_path = scratch.join("node.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    let (target, mut target_stats) = spawn_streaming_echo().await;

    // --- Hub -----------------------------------------------------------------
    let hub_listener = bound_loopback().await;
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "{HUB_ID}"
listen = "127.0.0.1:{hub_port}"

[[nodes]]
id = "exit"
key_id = "exit-1"
secret_file = "{key}"

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

# The caller may reach the exit node's named service. The Hub never dials on this
# path: the exit node resolves its own target from its own configuration.
[[acl]]
caller = "caller"
action = "connect_service"
node = "exit"
service = "echo"
allow = true
"#,
        key = toml_path(&key_path)
    );
    let server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("the secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // --- the exit node: it owns the target ------------------------------------
    let exit_socks = free_port().await;
    let exit_toml = format!(
        r#"
[client]
node_id = "exit"
socks_listen = "127.0.0.1:{exit_socks}"
udp_enabled = false

[[servers]]
hub_id = "{HUB_ID}"
url = "http://127.0.0.1:{hub_port}"
key_id = "exit-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[services]]
name = "echo"
proto = "tcp"
target = "{target}"
{transport}
"#,
        key = toml_path(&key_path),
        target = target,
        transport = transport
    );
    let exit_config =
        ClientConfig::from_toml(&exit_toml).expect("the exit configuration must parse");
    if let Some(profile) = profile.as_deref() {
        assert_eq!(exit_config.transport.profiles, [profile.to_owned()]);
    }
    let exit_profiles = exit_config.transport.profiles.clone();
    let exit = Node::build(exit_config, NodeOptions::default()).expect("the exit node must build");
    exit.start().await.expect("the exit node must start");
    let exit_id = wait_until_ready(&exit, HUB_ID).await;

    // --- the caller: a SOCKS5 proxy that reaches the exit's service ----------
    let caller_socks = free_port().await;
    let caller_toml = format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"
udp_enabled = false

[[servers]]
hub_id = "{HUB_ID}"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[socks_service_namespace]
enabled = true
suffix = "wsnet"
{transport}
"#,
        key = toml_path(&key_path),
        transport = transport
    );
    let caller_config =
        ClientConfig::from_toml(&caller_toml).expect("the caller configuration must parse");
    if let Some(profile) = profile.as_deref() {
        assert_eq!(caller_config.transport.profiles, [profile]);
        println!(
            "PROFILE_MATRIX override={profile} exit_profiles={:?} caller_profiles={:?} hub_endpoint=http://127.0.0.1:{hub_port}",
            exit_profiles, caller_config.transport.profiles
        );
    }
    let caller =
        Node::build(caller_config, NodeOptions::default()).expect("the caller node must build");
    caller.start().await.expect("the caller must start");
    let caller_id = wait_until_ready(&caller, HUB_ID).await;

    // A newly authenticated replacement can also be Ready.
    let check_sessions = |phase: &str| {
        for (role, node, original) in [("caller", &caller, caller_id), ("exit", &exit, exit_id)] {
            let current = node
                .session(HUB_ID)
                .unwrap_or_else(|| panic!("{role} lost its session {phase}"));
            assert!(current.is_ready(), "{role} is not Ready {phase}");
            assert_eq!(
                current.engine_session_id(),
                original,
                "{role} replaced its session {phase}"
            );
        }
    };

    let proxy = format!("127.0.0.1:{caller_socks}")
        .parse()
        .expect("the caller's SOCKS address");
    let service_host = "svc.exit.echo.wsnet";

    // --- phase 1: a sustained transfer --------------------------------------
    let started = std::time::Instant::now();
    let stream = socks_connect(proxy, service_host, 80).await;
    let (got, sent_hash, received_hash) = transfer(stream, bounds.total_bytes, "sustained").await;
    let elapsed = started.elapsed();

    assert_eq!(
        got, bounds.total_bytes,
        "the echo must return every byte it was sent"
    );
    let target = timeout(Duration::from_secs(120), target_stats.recv())
        .await
        .expect("the target must report EOF after the sustained transfer")
        .expect("the target stats channel must remain open");
    assert_eq!(target.bytes, bounds.total_bytes, "target uplink byte count");
    assert_eq!(target.digest, sent_hash, "target uplink stats: {target:?}");
    assert_eq!(
        target.first_mismatch, None,
        "target echo mismatch: {target:?}"
    );
    assert_eq!(
        sent_hash, received_hash,
        "the bytes that came back are not the bytes that went out"
    );
    check_sessions("after sustained transfer");
    println!(
        "sustained: {} MiB in {:.1}s ({:.2} MiB/s), sha256 {}",
        bounds.total_bytes / (1024 * 1024),
        elapsed.as_secs_f64(),
        (bounds.total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(0.001),
        hex32(&received_hash)
    );

    // --- phase 2: idle across the keepalive, then use the same session again --
    //
    // This is the part a short test cannot cover. A session that survives traffic
    // but dies of boredom — a keepalive that is counted as a stall, a carrier that
    // is retired for silence, a candidate group that expires while nobody is
    // watching — fails here and nowhere else.
    println!("idling for {:?} ...", bounds.idle);
    tokio::time::sleep(bounds.idle).await;

    check_sessions("after idle");

    let resumed = socks_connect(proxy, service_host, 80).await;
    let probe = 512 * 1024u64;
    let (got, sent_hash, received_hash) = transfer(resumed, probe, "after idle").await;
    assert_eq!(got, probe);
    let target = timeout(Duration::from_secs(120), target_stats.recv())
        .await
        .expect("the target must report EOF after the post-idle transfer")
        .expect("the target stats channel must remain open");
    assert_eq!(target.bytes, probe, "post-idle target uplink byte count");
    assert_eq!(
        target.digest, sent_hash,
        "post-idle target stats: {target:?}"
    );
    assert_eq!(
        target.first_mismatch, None,
        "post-idle target echo mismatch: {target:?}"
    );
    assert_eq!(
        sent_hash, received_hash,
        "the stream after the idle gap is not byte-exact"
    );

    check_sessions("after the post-idle probe");

    caller.shutdown();
    exit.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

fn diagnostic_profile() -> Option<String> {
    let profile = std::env::var("WSNET_LONG_RUN_PROFILE").ok()?;
    assert!(
        ["binary", "json", "html", "js", "css"].contains(&profile.as_str()),
        "WSNET_LONG_RUN_PROFILE must be binary, json, html, js, or css"
    );
    Some(profile)
}

fn transport_config(profile: Option<&str>) -> String {
    profile.map_or_else(String::new, |profile| {
        format!("\n[transport]\nprofiles = [\"{profile}\"]\n")
    })
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
