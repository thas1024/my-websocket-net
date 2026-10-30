//! Black-box CLI tests over real local control IPC. The fixture supplies wire
//! states (not formatted CLI output); a separate test starts the real daemon.
use std::{
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use wsnet_control::{
    BoxFuture, ControlHandler, ControlServer, Counters, DaemonState, Endpoint, ErrorCode,
    HubSession, Request, Response, SessionState, StatusReport,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
fn endpoint() -> Endpoint {
    let name = format!(
        "wsnet-json-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    #[cfg(windows)]
    return Endpoint::new(name).unwrap();
    #[cfg(unix)]
    Endpoint::new(std::env::temp_dir().join(name).to_str().unwrap()).unwrap()
}

// Kill/wait even if an assertion panics. Bound every child so a faulty CLI
// cannot hang the suite or leave a daemon behind.
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn cli(args: &[&str]) -> Output {
    let mut child = OwnedChild(
        Command::new(env!("CARGO_BIN_EXE_wsnet"))
            .args(args)
            .env("RUST_LOG", "trace")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    while child.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < until, "CLI timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Child has exited; collect without moving it out of its RAII guard.
    use std::io::Read;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    Output {
        status: child.0.wait().unwrap(),
        stdout,
        stderr,
    }
}

struct Fixture(Response);
impl ControlHandler for Fixture {
    fn handle(&self, request: Request) -> BoxFuture<'static, Response> {
        assert_eq!(request, Request::Status);
        let response = self.0.clone();
        Box::pin(async move { response })
    }
}
fn report() -> StatusReport {
    StatusReport {
        daemon: DaemonState::Running,
        node_id: "node-引号\"反斜杠\\\n".into(),
        uptime_secs: 9007199254740993,
        hubs: vec![
            SessionState::Offline,
            SessionState::Authenticating,
            SessionState::Binding,
            SessionState::HelloPending,
            SessionState::Ready,
            SessionState::Degraded,
            SessionState::Closed,
        ]
        .into_iter()
        .enumerate()
        .map(|(n, state)| HubSession {
            hub_id: format!("hub-{n}"),
            state,
        })
        .collect(),
        counters: Counters {
            streams_open: 3,
            forwards_active: 2,
            services_published: 1,
            control_requests: 42,
            bytes_sent: 0,
            bytes_received: 0,
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_and_text_share_real_ipc_without_fabricating_unavailable_counters() {
    let endpoint = endpoint();
    let server = ControlServer::bind(&endpoint).await.unwrap();
    let task = tokio::spawn(server.serve(Fixture(Response::Status(report()))));
    for _ in 0..2 {
        let e = endpoint.as_str().to_owned();
        let out = tokio::task::spawn_blocking(move || cli(&["status", "--json", "--endpoint", &e]))
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["schema"], "wsnet.status/v1");
        assert_eq!(value["endpoint"], endpoint.as_str());
        assert_eq!(value["node_id"], report().node_id);
        assert_eq!(value["uptime_secs"].as_u64(), Some(9007199254740993));
        assert_eq!(value["daemon"], "running");
        let names: Vec<_> = value["hubs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["state"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "offline",
                "authenticating",
                "binding",
                "hello_pending",
                "ready",
                "degraded",
                "closed"
            ]
        );
        assert_eq!(value["counters"]["control_requests"], 42);
        assert_eq!(value["counters"]["streams_open"], 3);
        assert!(value["counters"]["bytes_sent"].is_null());
        assert!(value["counters"]["bytes_received"].is_null());
        assert_eq!(
            value["unavailable"],
            serde_json::json!(["counters.bytes_sent", "counters.bytes_received"])
        );
        assert!(value["unavailable_reason"]
            .as_str()
            .unwrap()
            .contains("no carrier byte accounting"));
        assert_eq!(
            out.stdout.iter().filter(|b| **b == b'\n').count(),
            1,
            "one complete JSON line"
        );
    }
    let e = endpoint.as_str().to_owned();
    let text = tokio::task::spawn_blocking(move || cli(&["status", "--endpoint", &e]))
        .await
        .unwrap();
    let text_stdout = String::from_utf8(text.stdout).unwrap();
    assert!(text.status.success());
    assert!(text_stdout.starts_with("daemon   : Running"));
    assert!(text_stdout.contains("bytes counters    : not wired"));
    assert!(text_stdout.contains("control requests  : 42"));
    task.abort();
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_and_unexpected_replies_never_print_json_success() {
    for response in [
        Response::error(ErrorCode::Denied, "fixture refused"),
        Response::ForwardRemoved {
            name: "not-a-status".into(),
        },
    ] {
        let endpoint = endpoint();
        let server = ControlServer::bind(&endpoint).await.unwrap();
        let task = tokio::spawn(server.serve(Fixture(response)));
        let e = endpoint.as_str().to_owned();
        let out = tokio::task::spawn_blocking(move || cli(&["status", "--endpoint", &e, "--json"]))
            .await
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
        task.abort();
        let _ = task.await;
    }
}

#[test]
fn missing_daemon_and_invalid_endpoint_fail_on_stderr_only() {
    let endpoint = endpoint();
    for value in [endpoint.as_str(), "127.0.0.1:1"] {
        let out = cli(&["status", "--json", "--endpoint", value]);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    let help = cli(&["status", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("--json"));
}

#[test]
fn real_daemon_status_has_live_request_count_and_does_not_leak_secrets() {
    let endpoint = endpoint();
    let scratch = std::env::temp_dir().join(format!("wsnet-json-live-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    // Test-owned known key; never read an installed daemon's credentials.
    let key = "5a".repeat(32);
    std::fs::write(scratch.join("fixture.key"), &key).unwrap();
    let cfg = scratch.join("client.toml");
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    drop(reservation); // The config deliberately rejects port zero.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hub_addr = reservation.local_addr().unwrap();
    drop(reservation);
    let hub_cfg = scratch.join("hub.toml");
    std::fs::write(&hub_cfg, format!("[server]\nhub_id = \"json-hub\"\nlisten = \"{hub_addr}\"\n[[nodes]]\nid = \"json-live\"\nkey_id = \"fixture-key-id\"\nsecret_file = \"fixture.key\"\n")).unwrap();
    let hub_log = scratch.join("hub.stderr.log");
    let mut hub = OwnedChild(
        Command::new(env!("CARGO_BIN_EXE_wsnet"))
            .args(["hub", "serve", "--config", hub_cfg.to_str().unwrap()])
            .current_dir(&scratch)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&hub_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect_timeout(&hub_addr, Duration::from_millis(100)).is_err() {
        assert!(
            hub.0.try_wait().unwrap().is_none() && Instant::now() < until,
            "fixture Hub not ready: {}",
            std::fs::read_to_string(&hub_log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    std::fs::write(&cfg, format!("[client]\nnode_id = \"json-live\"\nsocks_listen = \"{socks}\"\ncarrier = \"ws\"\nudp_enabled = false\n[[servers]]\nhub_id = \"json-hub\"\nurl = \"http://{hub_addr}\"\nkey_id = \"fixture-key-id\"\nsecret_file = \"fixture.key\"\npriority = 1\n[router]\nfinal = \"server\"\n")).unwrap();
    let daemon_log = scratch.join("daemon.stderr.log");
    let mut daemon = OwnedChild(
        Command::new(env!("CARGO_BIN_EXE_wsnet"))
            .args([
                "run",
                "--config",
                cfg.to_str().unwrap(),
                "--endpoint",
                endpoint.as_str(),
            ])
            .current_dir(&scratch)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&daemon_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    let first = loop {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "daemon exited before control became ready: {}",
            std::fs::read_to_string(&daemon_log).unwrap_or_default()
        );
        let out = cli(&["status", "--json", "--endpoint", endpoint.as_str()]);
        if out.status.success() {
            break out;
        }
        assert!(
            Instant::now() < until,
            "daemon never became ready: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(Duration::from_millis(30));
    };
    let second = cli(&["status", "--json", "--endpoint", endpoint.as_str()]);
    assert!(second.status.success());
    let a: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let b: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(b["node_id"], "json-live");
    assert_eq!(b["hubs"][0]["hub_id"], "json-hub");
    assert_eq!(b["hubs"][0]["state"], "ready");
    assert!(
        b["counters"]["control_requests"].as_u64().unwrap()
            > a["counters"]["control_requests"].as_u64().unwrap()
    );
    let output = String::from_utf8(second.stdout).unwrap();
    assert!(!output.contains(&key));
    assert!(!output.contains("fixture.key"));
    assert!(!output.contains("fixture-key-id"));
    assert!(!output.contains("secret_file"));
    let text = cli(&["status", "--endpoint", endpoint.as_str()]);
    assert!(text.status.success());
    assert!(String::from_utf8(text.stdout)
        .unwrap()
        .contains("node     : json-live"));
    // Drop kills and waits our own daemon; never touches another node.
}
