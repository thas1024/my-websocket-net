//! R12 release CLI gates: real `target/release/wsnet.exe` processes — one binary
//! in both roles (`wsnet hub serve` for the Hub, `wsnet run` for the node), real
//! control-endpoint CLI calls, and real TCP/UDP/TLS targets.
//!
//! The four contracts (plan lines 912–915) are:
//!
//! * E1 — the release binaries boot (literal empty `server.toml`; literal empty
//!   `client.toml` fails closed with `NoHub`; minimal identity + Hub + empty
//!   `[[forwards]]`), and `forward add/list/status/remove` expose the real
//!   counters, a real `:0` address, atomic duplicate rejection, the live-flow
//!   contract on removal, and a restart that drops dynamic forwards while a
//!   configured one persists.
//! * E2 — a CLI `--hub` choice and the identical static `[[forwards]]` spec reach
//!   the target of the Hub they name, for TCP and UDP, with whole datagrams and
//!   the target's own source tuple.
//! * E3 — the virtual domain works only for a SOCKS5 `ATYP=DOMAIN` remote-DNS
//!   request; illegal names are refused, an application that resolved the name
//!   itself cannot get it back, and ordinary raw-IP proxying still succeeds.
//! * E4 — a real TLS verifier: a certificate whose SAN matches succeeds with real
//!   TLS response bytes, a virtual name as ServerName under the *same* trusted CA
//!   fails as a hostname mismatch, and the CLI/USAGE state the limits.
//!
//! `status` deliberately prints `bytes counters not wired`: no producer counts
//! carrier bytes, so E1's traffic evidence is `forward list` `flows=N` plus the
//! bytes the fixture target itself served. Nothing here prints an unproduced 0 as
//! traffic, and no source outside `bins/wsnet`, `docs/USAGE.md` and these test
//! files is touched.

#[path = "support/r12_process.rs"]
mod r12_process;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};

use r12_process::{ChildGuard, CliRun};

const TARGET_TAG: &[u8] = b"E1-TARGET:";
const TAG_A: &[u8] = b"HUB-A:";
const TAG_B: &[u8] = b"HUB-B:";
const SERVICE_TAG: &[u8] = b"SVC-WEB:";
const RAW_TAG: &[u8] = b"RAW-IP:";
const UDP_TAG_B: &[u8] = b"UDP-HUB-B:";
const TLS_TAG: &[u8] = b"TLS-FIXTURE-OK";
const VIRTUAL_NAME: &str = "svc.pub-a.web.wsnet.invalid";

fn cli(endpoint: &str, args: &[&str]) -> CliRun {
    let mut all: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    all.push("--endpoint".to_string());
    all.push(endpoint.to_string());
    r12_process::run_cli(&r12_process::release_binaries().wsnet, &all)
}

async fn start_hub(
    scratch: &Path,
    tag: &str,
    hub_id: &str,
    key: &Path,
    node_ids: &[&str],
    acl: &str,
) -> (ChildGuard, u16) {
    let port = r12_process::free_port();
    let document = r12_process::server_toml(hub_id, port, key, node_ids, acl);
    let config = r12_process::write_scratch(scratch, &format!("server-{tag}.toml"), &document);
    let binaries = r12_process::release_binaries();
    let guard = ChildGuard::spawn(
        &format!("hub-{tag}"),
        &binaries.wsnet,
        &[
            "hub".to_string(),
            "serve".to_string(),
            "--config".to_string(),
            config.display().to_string(),
        ],
        scratch,
    );
    r12_process::wait_tcp_listen(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &format!("hub {hub_id}"),
    )
    .await;
    (guard, port)
}

async fn start_node(scratch: &Path, tag: &str, config: &Path, endpoint: &str) -> ChildGuard {
    let binaries = r12_process::release_binaries();
    let guard = ChildGuard::spawn(
        &format!("wsnet-{tag}"),
        &binaries.wsnet,
        &[
            "run".to_string(),
            "--config".to_string(),
            config.display().to_string(),
            "--endpoint".to_string(),
            endpoint.to_string(),
        ],
        scratch,
    );
    r12_process::wait_cli_ready(&binaries.wsnet, endpoint);
    guard
}

fn parse_added(stdout: &str) -> SocketAddr {
    let line = stdout
        .lines()
        .find(|line| line.starts_with("added "))
        .unwrap_or_else(|| panic!("no `added` line in: {stdout}"));
    let address = line.rsplit(" on ").next().unwrap_or(line).trim();
    address
        .parse()
        .unwrap_or_else(|error| panic!("`{address}` is not an address: {error}"))
}

fn resolved_addr(stdout: &str, name: &str) -> SocketAddr {
    let line = stdout
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap_or_else(|| panic!("no forward `{name}` in:\n{stdout}"));
    let address = line
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("no resolved address in `{line}`"));
    address
        .parse()
        .unwrap_or_else(|error| panic!("`{address}` is not an address: {error}"))
}

fn entry_line<'a>(stdout: &'a str, name: &str) -> Option<&'a str> {
    stdout
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
}

fn names(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|line| {
            line.split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .filter(|name| !name.is_empty())
        .collect()
}

fn counter(stdout: &str, label: &str) -> u64 {
    stdout
        .lines()
        .find(|line| line.contains(label))
        .and_then(|line| line.rsplit(':').next())
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| panic!("no numeric `{label}` in:\n{stdout}"))
}

async fn wait_until(endpoint: &str, args: &[&str], predicate: impl Fn(&str) -> bool, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let run = cli(endpoint, args);
        if run.code == Some(0) && predicate(&run.stdout) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what} never held; last stdout={} stderr={}",
            run.stdout,
            run.stderr
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn read_tag(stream: &mut TcpStream, tag: &[u8]) {
    let mut got = vec![0u8; tag.len()];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut got))
        .await
        .expect("the target tag timed out")
        .expect("read the target tag");
    assert_eq!(got, tag, "the flow must reach the tagged target");
}

async fn udp_round_trip(client: &UdpSocket, to: SocketAddr, payload: &[u8], tag: &[u8]) -> Vec<u8> {
    client
        .send_to(payload, to)
        .await
        .expect("send the datagram to the forward");
    let mut buffer = vec![0u8; 65_535];
    let (len, _) = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut buffer))
        .await
        .expect("the datagram reply timed out")
        .expect("receive the datagram reply");
    buffer.truncate(len);
    assert_eq!(
        buffer,
        [tag, payload].concat(),
        "the whole tagged datagram must survive"
    );
    buffer
}

fn connect_address_acl(caller: &str, ports: &[u16]) -> String {
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "\n[[acl]]\ncaller = \"{caller}\"\naction = \"connect_address\"\n\
         host_cidr = \"127.0.0.1/32\"\nports = [{ports}]\nallow = true\n"
    )
}

/// A restart may rebind a port the previous process just released; Windows can
/// hold the old socket briefly, so the bind is retried with a real deadline.
async fn rebind(addr: SocketAddr) -> bool {
    for _ in 0..60 {
        if std::net::TcpListener::bind(addr).is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

// ---------------------------------------------------------------- E1

#[tokio::test]
async fn e1_literal_empty_server_boots_on_the_default_loopback_port() {
    let scratch = r12_process::scratch_dir("e1-empty-server");
    // The default Hub port is the contract (127.0.0.1:8443). If a non-fixture
    // service already owns it, this gate records the condition and stops rather
    // than killing a service it does not own.
    match std::net::TcpListener::bind("127.0.0.1:8443") {
        Ok(listener) => drop(listener),
        Err(error) => panic!(
            "CONDITION for Root: the default Hub port 127.0.0.1:8443 is occupied ({error}); \
             a non-fixture service may own it and this gate must not kill it"
        ),
    }

    let config = r12_process::write_scratch(&scratch, "server-empty.toml", "");
    let binaries = r12_process::release_binaries();
    let mut hub = ChildGuard::spawn(
        "hub-empty-server",
        &binaries.wsnet,
        &[
            "hub".to_string(),
            "serve".to_string(),
            "--config".to_string(),
            config.display().to_string(),
        ],
        &scratch,
    );
    r12_process::wait_tcp_listen(
        SocketAddr::from(([127, 0, 0, 1], 8443)),
        "the literal empty server",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        hub.is_running(),
        "the literal empty server must stay up; stderr={}",
        hub.stderr_text()
    );
    let exit = hub.terminate();
    eprintln!(
        "[e1] empty server stopped pid={} exit={exit:?} stderr={}",
        hub.pid,
        hub.stderr_text()
    );
    r12_process::remove_scratch(&scratch);
}

#[tokio::test]
async fn e1_literal_empty_client_fails_closed_without_a_hub() {
    let scratch = r12_process::scratch_dir("e1-empty-client");
    let config = r12_process::write_scratch(&scratch, "client-empty.toml", "");
    let endpoint = r12_process::unique_endpoint("e1-empty-client");
    let binaries = r12_process::release_binaries();
    let run = r12_process::run_cli(
        &binaries.wsnet,
        &[
            "run".to_string(),
            "--config".to_string(),
            config.display().to_string(),
            "--endpoint".to_string(),
            endpoint,
        ],
    );
    run.expect_failure();
    assert!(
        run.combined().contains("no healthy hub is ready"),
        "a literal empty client must fail closed with NoHub; stdout={} stderr={}",
        run.stdout,
        run.stderr
    );
    r12_process::remove_scratch(&scratch);
}

#[tokio::test]
async fn e1_release_node_adds_lists_status_and_removes_a_forward() {
    let scratch = r12_process::scratch_dir("e1-cli");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let target = r12_process::tcp_echo_target(TARGET_TAG).await;
    let acl = connect_address_acl("client-a", &[target.addr.port()]);
    let (_hub, hub_port) = start_hub(&scratch, "e1c", "hub-a", &key, &["client-a"], &acl).await;

    let socks_port = r12_process::free_port();
    let key_toml = r12_process::toml_path(&key);
    let document = r12_process::client_toml(
        "client-a",
        socks_port,
        &[("hub-a", hub_port, key_toml.as_str())],
        &[],
        &[],
        None,
    );
    let config = r12_process::write_scratch(&scratch, "client.toml", &document);
    let endpoint = r12_process::unique_endpoint("e1cli");
    let _node = start_node(&scratch, "e1c", &config, &endpoint).await;

    // The initial state is the Q1 positive: real identity + Hub, empty forwards.
    let list = cli(&endpoint, &["forward", "list"]);
    list.expect_ok();
    assert!(
        list.stdout.contains("no forwards"),
        "the initial list must be empty: {}",
        list.stdout
    );

    let status = cli(&endpoint, &["status"]);
    status.expect_ok();
    for needle in [
        "streams open",
        "forwards active",
        "services published",
        "control requests",
        "bytes counters",
        "not wired",
    ] {
        assert!(
            status.stdout.contains(needle),
            "status must print `{needle}`: {}",
            status.stdout
        );
    }
    assert!(
        !status.stdout.to_lowercase().contains("bytes sent"),
        "status must not print an unproduced byte total: {}",
        status.stdout
    );
    assert_eq!(counter(&status.stdout, "streams open"), 0);
    assert_eq!(counter(&status.stdout, "forwards active"), 0);

    // `:0` must be resolved by the OS to a real, reachable address.
    let target_arg = format!("127.0.0.1:{}", target.addr.port());
    let add = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "f1",
            "--listen",
            "127.0.0.1:0",
            "--target",
            &target_arg,
        ],
    );
    add.expect_ok();
    let f1 = parse_added(&add.stdout);
    assert!(
        f1.ip().is_loopback(),
        "the resolved address {f1} must be loopback"
    );
    assert_ne!(
        f1.port(),
        0,
        "`listen = \":0\"` must resolve to a real port"
    );
    // A `forward add` reply is only produced after the listener is bound, so wait
    // on the CLI's own view rather than probing the listener with a TCP connect:
    // a probe connect is a real flow and would dial the target itself, making the
    // target's accept count a fixture artifact instead of traffic evidence.
    wait_until(
        &endpoint,
        &["forward", "list"],
        |out| entry_line(out, "f1").is_some_and(|line| line.contains("flows=0")),
        "the added forward appears in `forward list`",
    )
    .await;
    assert_eq!(
        target.accepts.load(Ordering::SeqCst),
        0,
        "binding a forward must not dial the target by itself"
    );

    // Real traffic: the target counts the bytes it served, and the CLI counts the
    // flow while it is live and zero after it ends.
    let payload = b"e1-forward-payload";
    let mut stream = r12_process::connect_tcp_with_tag(f1, TARGET_TAG).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, payload).await,
        payload
    );
    assert_eq!(target.accepts.load(Ordering::SeqCst), 1, "one real dial");
    assert_eq!(
        target.served_bytes.load(Ordering::SeqCst),
        TARGET_TAG.len() + payload.len(),
        "the target itself served the tag and the echo"
    );
    wait_until(
        &endpoint,
        &["forward", "list"],
        |out| entry_line(out, "f1").is_some_and(|line| line.contains("flows=1")),
        "`forward list` flows=1 while the flow is live",
    )
    .await;
    wait_until(
        &endpoint,
        &["status"],
        |out| counter(out, "streams open") >= 1,
        "`status` streams open >= 1 while the flow is live",
    )
    .await;
    drop(stream);
    wait_until(
        &endpoint,
        &["forward", "list"],
        |out| entry_line(out, "f1").is_some_and(|line| line.contains("flows=0")),
        "`forward list` flows back to zero",
    )
    .await;
    wait_until(
        &endpoint,
        &["status"],
        |out| counter(out, "streams open") == 0,
        "`status` streams open back to zero",
    )
    .await;

    // Duplicate name: real Conflict exit, and the live entry is untouched.
    let duplicate = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "f1",
            "--listen",
            "127.0.0.1:0",
            "--target",
            &target_arg,
        ],
    );
    duplicate.expect_failure();
    assert!(
        duplicate.combined().contains("already taken"),
        "a duplicate name must be reported as taken: {}",
        duplicate.combined()
    );
    let after = cli(&endpoint, &["forward", "list"]);
    after.expect_ok();
    assert_eq!(
        resolved_addr(&after.stdout, "f1"),
        f1,
        "the rejected duplicate must not move the live listener"
    );
    assert_eq!(names(&after.stdout), vec!["f1".to_string()]);
    assert_eq!(target.accepts.load(Ordering::SeqCst), 1);

    // Occupied listen: bind it first, and prove the refusal is atomic.
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a loopback port");
    let held_addr = held.local_addr().expect("held address");
    let occupied = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "f2",
            "--listen",
            &held_addr.to_string(),
            "--target",
            &target_arg,
        ],
    );
    occupied.expect_failure();
    let after = cli(&endpoint, &["forward", "list"]);
    after.expect_ok();
    assert_eq!(
        names(&after.stdout),
        vec!["f1".to_string()],
        "a failed bind must leave no entry: {}",
        after.stdout
    );
    drop(held);

    // Remove: new connections stop, no new dial, and the port is reusable.
    let remove = cli(&endpoint, &["forward", "remove", "f1"]);
    remove.expect_ok();
    assert!(remove.stdout.contains("removed f1"), "{}", remove.stdout);
    let refused = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(f1)).await;
    assert!(
        matches!(refused, Err(_) | Ok(Err(_))),
        "a removed forward must refuse new connections"
    );
    assert_eq!(
        target.accepts.load(Ordering::SeqCst),
        1,
        "a removed forward must not dial again"
    );
    assert!(
        rebind(f1).await,
        "removing the forward must free its listen socket"
    );

    r12_process::remove_scratch(&scratch);
}

#[tokio::test]
async fn e1_removing_a_forward_keeps_the_live_tcp_flow() {
    let scratch = r12_process::scratch_dir("e1-live-flow");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let target = r12_process::tcp_echo_target(TARGET_TAG).await;
    let acl = connect_address_acl("client-a", &[target.addr.port()]);
    let (_hub, hub_port) = start_hub(&scratch, "e1l", "hub-a", &key, &["client-a"], &acl).await;
    let key_toml = r12_process::toml_path(&key);
    let document = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &[("hub-a", hub_port, key_toml.as_str())],
        &[],
        &[],
        None,
    );
    let config = r12_process::write_scratch(&scratch, "client.toml", &document);
    let endpoint = r12_process::unique_endpoint("e1live");
    let _node = start_node(&scratch, "e1l", &config, &endpoint).await;

    let target_arg = format!("127.0.0.1:{}", target.addr.port());
    let add = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "f1",
            "--listen",
            "127.0.0.1:0",
            "--target",
            &target_arg,
        ],
    );
    add.expect_ok();
    let f1 = parse_added(&add.stdout);

    let before = b"before-removal";
    let after = b"after-removal";
    let mut stream = r12_process::connect_tcp_with_tag(f1, TARGET_TAG).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, before).await,
        before
    );

    let remove = cli(&endpoint, &["forward", "remove", "f1"]);
    remove.expect_ok();
    assert!(remove.stdout.contains("removed f1"), "{}", remove.stdout);

    // The design keeps the live flow: the remaining bytes still traverse it.
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, after).await,
        after,
        "the live TCP flow must keep serving after its forward is removed"
    );
    assert_eq!(
        target.served_bytes.load(Ordering::SeqCst),
        TARGET_TAG.len() + before.len() + after.len(),
        "the target served every payload, before and after the removal"
    );
    assert_eq!(
        target.accepts.load(Ordering::SeqCst),
        1,
        "the surviving flow must not be re-dialed"
    );

    // New connections stop, and the socket is released.
    let refused = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(f1)).await;
    assert!(
        matches!(refused, Err(_) | Ok(Err(_))),
        "a removed forward must refuse new connections"
    );
    drop(stream);
    assert!(
        rebind(f1).await,
        "the removed listener must free its socket"
    );

    r12_process::remove_scratch(&scratch);
}

#[tokio::test]
async fn e1_udp_forward_removal_stops_the_association() {
    let scratch = r12_process::scratch_dir("e1-udp");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let target = r12_process::udp_tag_target(UDP_TAG_B).await;
    let acl = connect_address_acl("client-a", &[target.addr.port()]);
    let (_hub, hub_port) = start_hub(&scratch, "e1u", "hub-a", &key, &["client-a"], &acl).await;
    let key_toml = r12_process::toml_path(&key);
    let document = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &[("hub-a", hub_port, key_toml.as_str())],
        &[],
        &[],
        None,
    );
    let config = r12_process::write_scratch(&scratch, "client.toml", &document);
    let endpoint = r12_process::unique_endpoint("e1udp");
    let _node = start_node(&scratch, "e1u", &config, &endpoint).await;

    let target_arg = format!("127.0.0.1:{}", target.addr.port());
    let add = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "u1",
            "--listen",
            "127.0.0.1:0",
            "--proto",
            "udp",
            "--target",
            &target_arg,
        ],
    );
    add.expect_ok();
    let u1 = parse_added(&add.stdout);

    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the UDP client");
    let payload = b"udp-e1-payload";
    udp_round_trip(&client, u1, payload, UDP_TAG_B).await;
    assert_eq!(target.datagrams.load(Ordering::SeqCst), 1);
    assert_eq!(target.received_bytes.load(Ordering::SeqCst), payload.len());
    let peer = target
        .last_peer
        .lock()
        .expect("peer lock")
        .expect("the target saw a source tuple");
    assert!(
        peer.ip().is_loopback() && peer.port() != 0,
        "the datagram must arrive from a real loopback source tuple, got {peer}"
    );

    let remove = cli(&endpoint, &["forward", "remove", "u1"]);
    remove.expect_ok();
    assert!(remove.stdout.contains("removed u1"), "{}", remove.stdout);

    // The association is gone: no delivery, no redial, no late datagram.
    let _ = client.send_to(b"late-datagram", u1).await;
    let mut buffer = vec![0u8; 256];
    let late = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer)).await;
    assert!(
        late.is_err() || late.unwrap().is_err(),
        "a removed UDP association must not deliver"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        target.datagrams.load(Ordering::SeqCst),
        1,
        "the old association must not be re-dialed after removal"
    );

    r12_process::remove_scratch(&scratch);
}

#[tokio::test]
async fn e1_restart_drops_dynamic_forwards_and_keeps_static_ones() {
    let scratch = r12_process::scratch_dir("e1-restart");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let target = r12_process::tcp_echo_target(TARGET_TAG).await;
    let acl = connect_address_acl("client-a", &[target.addr.port()]);
    let (_hub, hub_port) = start_hub(&scratch, "e1r", "hub-a", &key, &["client-a"], &acl).await;
    let key_toml = r12_process::toml_path(&key);
    let servers = [("hub-a", hub_port, key_toml.as_str())];

    let document = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &servers,
        &[],
        &[],
        None,
    );
    let config_one = r12_process::write_scratch(&scratch, "client-one.toml", &document);
    let endpoint = r12_process::unique_endpoint("e1restart1");
    let mut first = start_node(&scratch, "e1r1", &config_one, &endpoint).await;

    let target_arg = format!("127.0.0.1:{}", target.addr.port());
    let add = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "f-dyn",
            "--listen",
            "127.0.0.1:0",
            "--target",
            &target_arg,
        ],
    );
    add.expect_ok();
    let list = cli(&endpoint, &["forward", "list"]);
    list.expect_ok();
    assert_eq!(names(&list.stdout), vec!["f-dyn".to_string()]);
    let exit = first.terminate();
    eprintln!("[e1] first node pid={} exit={exit:?}", first.pid);

    // Same identity/Hub/endpoint family, but the document now has one static
    // forward: the dynamic one must be gone and the configured one must persist.
    let static_forwards = [("f-static", 0u16, "tcp", "hub-a", target.addr.port())];
    let document = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &servers,
        &[],
        &static_forwards,
        None,
    );
    let config_two = r12_process::write_scratch(&scratch, "client-two.toml", &document);
    let endpoint = r12_process::unique_endpoint("e1restart2");
    let _second = start_node(&scratch, "e1r2", &config_two, &endpoint).await;

    let list = cli(&endpoint, &["forward", "list"]);
    list.expect_ok();
    assert_eq!(
        names(&list.stdout),
        vec!["f-static".to_string()],
        "a restart must drop dynamic forwards and keep configured ones: {}",
        list.stdout
    );
    let configured = cli(&endpoint, &["forward", "remove", "f-static"]);
    configured.expect_failure();
    assert!(
        configured
            .combined()
            .contains("configured forwards cannot be removed"),
        "a configured forward is owned by the document: {}",
        configured.combined()
    );

    let static_addr = resolved_addr(&list.stdout, "f-static");
    let payload = b"static-payload";
    let mut stream = r12_process::connect_tcp_with_tag(static_addr, TARGET_TAG).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, payload).await,
        payload
    );
    assert_eq!(target.accepts.load(Ordering::SeqCst), 1);
    drop(stream);

    r12_process::remove_scratch(&scratch);
}

// ---------------------------------------------------------------- E2

#[tokio::test]
async fn e2_cli_and_static_forwards_reach_the_hub_they_name() {
    let scratch = r12_process::scratch_dir("e2");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let target_a = r12_process::tcp_echo_target(TAG_A).await;
    let target_b = r12_process::tcp_echo_target(TAG_B).await;
    let udp_b = r12_process::udp_tag_target(UDP_TAG_B).await;

    // Each Hub is authoritative for its own targets: Hub A is allowed only to
    // dial target A, Hub B only target B / UDP B. A success therefore identifies
    // the Hub that really carried the flow, not a fake HubId.
    let acl_a = connect_address_acl("client-a", &[target_a.addr.port()]);
    let acl_b = connect_address_acl("client-a", &[target_b.addr.port(), udp_b.addr.port()]);
    let (_hub_a, port_a) = start_hub(&scratch, "a", "hub-a", &key, &["client-a"], &acl_a).await;
    let (_hub_b, port_b) = start_hub(&scratch, "b", "hub-b", &key, &["client-a"], &acl_b).await;

    let key_toml = r12_process::toml_path(&key);
    let servers = [
        ("hub-a", port_a, key_toml.as_str()),
        ("hub-b", port_b, key_toml.as_str()),
    ];
    let static_forwards = [
        ("static-tcp-a", 0u16, "tcp", "hub-a", target_a.addr.port()),
        ("static-udp-b", 0u16, "udp", "hub-b", udp_b.addr.port()),
    ];
    let document = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &servers,
        &[],
        &static_forwards,
        None,
    );
    let config = r12_process::write_scratch(&scratch, "client.toml", &document);
    let endpoint = r12_process::unique_endpoint("e2");
    let _node = start_node(&scratch, "e2", &config, &endpoint).await;

    let list = cli(&endpoint, &["forward", "list"]);
    list.expect_ok();
    assert_eq!(
        names(&list.stdout),
        vec!["static-tcp-a".to_string(), "static-udp-b".to_string()]
    );

    // Static TCP, pinned to Hub A.
    let static_a = resolved_addr(&list.stdout, "static-tcp-a");
    let mut stream = r12_process::connect_tcp_with_tag(static_a, TAG_A).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, b"static-a").await,
        b"static-a"
    );
    drop(stream);
    assert_eq!(target_a.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(target_b.accepts.load(Ordering::SeqCst), 0);

    // Static UDP, pinned to Hub B: whole datagram + the target's source tuple.
    let static_udp = resolved_addr(&list.stdout, "static-udp-b");
    let udp_client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the UDP client");
    udp_round_trip(&udp_client, static_udp, b"static-udp", UDP_TAG_B).await;
    assert_eq!(udp_b.datagrams.load(Ordering::SeqCst), 1);
    let peer = udp_b
        .last_peer
        .lock()
        .expect("peer lock")
        .expect("the UDP target saw a source tuple");
    assert!(
        peer.ip().is_loopback() && peer.port() != 0,
        "the datagram must arrive from a real loopback source tuple, got {peer}"
    );

    // CLI TCP, `--hub hub-b`: the same spec as the static entries, chosen by CLI.
    let clip_b = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "clip-tcp-b",
            "--listen",
            "127.0.0.1:0",
            "--proto",
            "tcp",
            "--hub",
            "hub-b",
            "--target",
            &format!("127.0.0.1:{}", target_b.addr.port()),
        ],
    );
    clip_b.expect_ok();
    let clip_b = parse_added(&clip_b.stdout);
    let mut stream = r12_process::connect_tcp_with_tag(clip_b, TAG_B).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, b"clip-b").await,
        b"clip-b"
    );
    drop(stream);
    assert_eq!(target_b.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        target_a.accepts.load(Ordering::SeqCst),
        1,
        "Hub B placement must not touch target A"
    );

    // CLI TCP, `--hub hub-a`: same shape, other Hub, other target.
    let clip_a = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "clip-tcp-a",
            "--listen",
            "127.0.0.1:0",
            "--proto",
            "tcp",
            "--hub",
            "hub-a",
            "--target",
            &format!("127.0.0.1:{}", target_a.addr.port()),
        ],
    );
    clip_a.expect_ok();
    let clip_a = parse_added(&clip_a.stdout);
    let mut stream = r12_process::connect_tcp_with_tag(clip_a, TAG_A).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, b"clip-a").await,
        b"clip-a"
    );
    drop(stream);
    assert_eq!(target_a.accepts.load(Ordering::SeqCst), 2);

    // A pin to the wrong Hub must fail closed instead of escaping to Hub B.
    let denied = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "clip-deny",
            "--listen",
            "127.0.0.1:0",
            "--proto",
            "tcp",
            "--hub",
            "hub-a",
            "--target",
            &format!("127.0.0.1:{}", target_b.addr.port()),
        ],
    );
    denied.expect_ok();
    let denied = parse_added(&denied.stdout);
    let mut rejected = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(denied))
        .await
        .expect("the pinned denial must settle")
        .expect("the local listener still accepts the request");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), rejected.read(&mut byte)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
        "the wrong Hub must deny without data: {read:?}"
    );
    assert_eq!(
        target_b.accepts.load(Ordering::SeqCst),
        1,
        "a wrong pin must never dial target B"
    );

    // CLI UDP, `--hub hub-b`: whole datagram through the chosen Hub.
    let clip_udp = cli(
        &endpoint,
        &[
            "forward",
            "add",
            "--name",
            "clip-udp-b",
            "--listen",
            "127.0.0.1:0",
            "--proto",
            "udp",
            "--hub",
            "hub-b",
            "--target",
            &format!("127.0.0.1:{}", udp_b.addr.port()),
        ],
    );
    clip_udp.expect_ok();
    let clip_udp = parse_added(&clip_udp.stdout);
    udp_round_trip(&udp_client, clip_udp, b"clip-udp", UDP_TAG_B).await;
    assert_eq!(udp_b.datagrams.load(Ordering::SeqCst), 2);

    r12_process::remove_scratch(&scratch);
}

// ---------------------------------------------------------------- E3

#[tokio::test]
async fn e3_virtual_service_domain_is_socks_domain_only() {
    let scratch = r12_process::scratch_dir("e3");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let service_target = r12_process::tcp_echo_target(SERVICE_TAG).await;
    let raw_target = r12_process::tcp_echo_target(RAW_TAG).await;

    let acl = format!(
        "\n[[acl]]\ncaller = \"client-a\"\naction = \"connect_service\"\n\
         node = \"pub-a\"\nservice = \"web\"\nallow = true\n{}",
        connect_address_acl("client-a", &[raw_target.addr.port()])
    );
    let (_hub, hub_port) =
        start_hub(&scratch, "e3", "hub-a", &key, &["client-a", "pub-a"], &acl).await;

    // The publisher really registers `web` -> the tagged target.
    let key_toml = r12_process::toml_path(&key);
    let service_address = service_target.addr.to_string();
    let publisher_doc = r12_process::client_toml(
        "pub-a",
        r12_process::free_port(),
        &[("hub-a", hub_port, key_toml.as_str())],
        &[("web", service_address.as_str())],
        &[],
        None,
    );
    let publisher_config = r12_process::write_scratch(&scratch, "publisher.toml", &publisher_doc);
    let publisher_endpoint = r12_process::unique_endpoint("e3pub");
    let _publisher = start_node(&scratch, "e3pub", &publisher_config, &publisher_endpoint).await;

    let caller_doc = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &[("hub-a", hub_port, key_toml.as_str())],
        &[],
        &[],
        Some("wsnet.invalid"),
    );
    let caller_config = r12_process::write_scratch(&scratch, "caller.toml", &caller_doc);
    let caller_endpoint = r12_process::unique_endpoint("e3caller");
    let _caller = start_node(&scratch, "e3caller", &caller_config, &caller_endpoint).await;

    // The caller's honest directory must show the registered service as Ready.
    wait_until(
        &caller_endpoint,
        &["services", "list"],
        |out| out.contains("pub-a") && out.contains("web") && out.contains("Ready"),
        "the registered service becomes Ready in the caller's directory",
    )
    .await;

    // The SOCKS listener port is the caller node's configured `socks_listen`; read
    // it back from the configuration we wrote rather than guessing.
    let socks = socks_listen(&caller_doc);

    // 1) A legal virtual name over the real SOCKS5 wire (ATYP=DOMAIN).
    let (code, stream) = r12_process::socks5_domain(socks, VIRTUAL_NAME, 80).await;
    assert_eq!(code, 0x00, "a legal virtual name must be accepted");
    let mut stream = stream.expect("a successful reply carries the relayed stream");
    read_tag(&mut stream, SERVICE_TAG).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut stream, b"virtual").await,
        b"virtual"
    );
    drop(stream);
    assert_eq!(
        service_target.accepts.load(Ordering::SeqCst),
        1,
        "the virtual name must reach the published service target"
    );
    assert_eq!(raw_target.accepts.load(Ordering::SeqCst), 0);

    // 2) Illegal shape (four labels) and illegal slug (`/`) are refused.
    for bad in [
        "svc.pub-a.web.extra.wsnet.invalid",
        "svc.pub-a.we/b.wsnet.invalid",
    ] {
        let (code, stream) = r12_process::socks5_domain(socks, bad, 80).await;
        assert_eq!(
            code, 0x02,
            "`{bad}` must be refused with ConnectionNotAllowed"
        );
        assert!(stream.is_none(), "a refusal must carry no stream");
    }
    assert_eq!(
        service_target.accepts.load(Ordering::SeqCst),
        1,
        "a refused virtual name must not dial the service target"
    );

    // 3) Ordinary raw-IP proxying is still allowed (not all raw IP is banned).
    let (code, stream) =
        r12_process::socks5_ipv4(socks, [127, 0, 0, 1], raw_target.addr.port()).await;
    assert_eq!(code, 0x00, "ordinary raw-IP CONNECT must still succeed");
    let mut raw_stream = stream.expect("raw IP success carries the relayed stream");
    read_tag(&mut raw_stream, RAW_TAG).await;
    assert_eq!(
        r12_process::echo_round_trip(&mut raw_stream, b"raw-ip").await,
        b"raw-ip"
    );
    drop(raw_stream);
    assert_eq!(raw_target.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(service_target.accepts.load(Ordering::SeqCst), 1);

    // 4) A client that resolved the virtual name itself has an address, not a
    //    name: the node cannot recover the virtual service, and the controlled
    //    local resolver is what supplied the address.
    let pre_resolved = local_pre_resolve(VIRTUAL_NAME, raw_target.addr);
    let (code, stream) = r12_process::socks5_ipv4(socks, [127, 0, 0, 1], pre_resolved.port()).await;
    assert_eq!(
        code, 0x00,
        "the pre-resolved address must proxy as an address"
    );
    let mut pre_stream = stream.expect("pre-resolved success carries the relayed stream");
    read_tag(&mut pre_stream, RAW_TAG).await;
    drop(pre_stream);
    assert_eq!(
        raw_target.accepts.load(Ordering::SeqCst),
        2,
        "the pre-resolved flow reaches the address target"
    );
    assert_eq!(
        service_target.accepts.load(Ordering::SeqCst),
        1,
        "a pre-resolved client cannot get the virtual service back"
    );

    r12_process::remove_scratch(&scratch);
}

/// The caller's configured SOCKS5 listen address, read back from the document.
fn socks_listen(document: &str) -> SocketAddr {
    let line = document
        .lines()
        .find(|line| line.starts_with("socks_listen"))
        .expect("socks_listen in the client document");
    let value = line
        .split('"')
        .nth(1)
        .expect("socks_listen value")
        .to_string();
    value
        .parse()
        .unwrap_or_else(|error| panic!("`{value}` is not an address: {error}"))
}

/// The controlled local resolver: it answers the virtual name with an address,
/// which is exactly what a client that resolved before handing the name to SOCKS
/// would do. The name is then gone from the wire.
fn local_pre_resolve(name: &str, address: SocketAddr) -> SocketAddr {
    assert_eq!(
        name, VIRTUAL_NAME,
        "the controlled resolver only answers the fixture's virtual name"
    );
    address
}

// ---------------------------------------------------------------- E4

#[tokio::test]
async fn e4_https_certificate_verification_is_real_and_not_bypassed() {
    let scratch = r12_process::scratch_dir("e4");
    let key = r12_process::write_scratch(&scratch, "shared.key", &r12_process::psk_hex());
    let tls = r12_process::tls_tag_target(TLS_TAG).await;
    let acl = connect_address_acl("client-a", &[tls.addr.port()]);
    let (_hub, hub_port) = start_hub(&scratch, "e4", "hub-a", &key, &["client-a"], &acl).await;

    let forwards = [("https-target", 0u16, "tcp", "hub-a", tls.addr.port())];
    let key_toml = r12_process::toml_path(&key);
    let document = r12_process::client_toml(
        "client-a",
        r12_process::free_port(),
        &[("hub-a", hub_port, key_toml.as_str())],
        &[],
        &forwards,
        None,
    );
    let config = r12_process::write_scratch(&scratch, "client.toml", &document);
    let endpoint = r12_process::unique_endpoint("e4");
    let _node = start_node(&scratch, "e4", &config, &endpoint).await;
    let list = cli(&endpoint, &["forward", "list"]);
    list.expect_ok();
    let forward_addr = resolved_addr(&list.stdout, "https-target");

    // Positive: the application trusts the fixture CA and the certificate's SAN
    // matches the name it dials, through the real forward (opaque TCP).
    let request = b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n";
    let response = r12_process::tls_client_round_trip(
        forward_addr,
        "fixture.test",
        tls.ca_der.clone(),
        request,
        TLS_TAG.len(),
    )
    .await
    .expect("a SAN-matching certificate under a trusted CA must verify");
    assert_eq!(response, TLS_TAG, "the real TLS response bytes must arrive");
    assert_eq!(
        tls.accepts.load(Ordering::SeqCst),
        1,
        "one completed handshake"
    );
    assert!(
        tls.served_bytes.load(Ordering::SeqCst) >= TLS_TAG.len() + request.len(),
        "the TLS target served the request and the response"
    );

    // Negative: the same CA, the same certificate, but the ServerName is the
    // virtual service name, which is not in the SAN. Only the *name* differs, so
    // this cannot be explained by an untrusted issuer.
    let mismatch = r12_process::tls_client_round_trip(
        forward_addr,
        VIRTUAL_NAME,
        tls.ca_der.clone(),
        request,
        TLS_TAG.len(),
    )
    .await;
    let error = mismatch.expect_err("the virtual name must not verify against the SAN");
    let lowered = error.to_lowercase();
    assert!(
        lowered.contains("notvalidforname") || lowered.contains("not valid for name"),
        "the failure must be a hostname mismatch, got: {error}"
    );
    assert_eq!(
        tls.accepts.load(Ordering::SeqCst),
        1,
        "a failed verification must never complete a handshake"
    );

    // The user-facing limits: CLI help and USAGE both state them, and neither
    // offers a bypass.
    let binaries = r12_process::release_binaries();
    let help = r12_process::run_cli(&binaries.wsnet, &["run".to_string(), "--help".to_string()]);
    help.expect_ok();
    // Clap wraps help at the terminal width, so compare against the text with
    // line breaks folded back into single spaces.
    let help_text = help.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "svc.<node>.<service>.<suffix>",
        "ATYP=DOMAIN",
        "remote DNS",
        "opaque TCP",
        "never bypassed",
    ] {
        assert!(
            help_text.contains(needle),
            "`wsnet run --help` must state `{needle}`: {help_text}"
        );
    }
    assert!(
        !help_text.to_lowercase().contains("insecure"),
        "the CLI must not advertise a verification bypass: {help_text}"
    );

    let usage = std::fs::read_to_string(binaries.root.join("docs").join("USAGE.md"))
        .expect("docs/USAGE.md must be readable");
    assert!(
        usage.contains("bytes counters not wired"),
        "USAGE must state the E1 traffic standard"
    );
    assert!(
        usage.contains("从不绕过 TLS 校验"),
        "USAGE must state that TLS verification is never bypassed"
    );

    r12_process::remove_scratch(&scratch);
}
