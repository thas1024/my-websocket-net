//! R12 release-process fixtures.
//!
//! R12's four contracts are about the *shipped* `wsnet` binary — one file, two
//! roles (`wsnet run` is the node, `wsnet hub serve` is the Hub) — so this module
//! owns everything a real OS-process gate needs and nothing else: the
//! `target/release` path plus its freshness, tracked children whose
//! PID/exit/stdout/stderr are reported, CLI runs with their real exit codes, and
//! the TCP/UDP/TLS targets an in-test fixture serves.
//!
//! It deliberately does not use `CARGO_BIN_EXE_*`: that macro only exists for a
//! package's own test targets, and this test lives in `wsnet-node`. It does not
//! invoke Cargo either — the release binary must already exist and be current
//! (the batch builds it once, source-frozen).

#![allow(dead_code)]

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use tokio_rustls::rustls::ServerConfig as TlsServerConfig;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// The four contracts' pre-shared key; it only ever exists in fixture files.
pub const PSK: [u8; 32] = [0x5A; 32];

/// The hex form of [`PSK`] that a fixture writes into `shared.key`.
pub fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The release binary this gate drives.
pub struct ReleaseBinaries {
    /// Workspace root, so the freshness check and the report can name it.
    pub root: PathBuf,
    /// `target/release/wsnet.exe` — the node *and* the Hub.
    pub wsnet: PathBuf,
}

/// Resolves the workspace `target/release` binary and refuses a stale one.
///
/// A release binary older than any build input is exactly the failure mode R12
/// calls out (`2026-10-02` artifacts must never stand in for current source), so
/// freshness is checked here rather than trusted.
pub fn release_binaries() -> ReleaseBinaries {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let wsnet = root
        .join("target")
        .join("release")
        .join(format!("wsnet{suffix}"));
    assert_release_fresh(&wsnet, &root, "wsnet");
    ReleaseBinaries { root, wsnet }
}

/// Fails unless `binary` exists and is newer than every input of its own build.
///
/// The inputs are `Cargo.toml`/`Cargo.lock`, every workspace `crates/*` package,
/// and the binary's own package under `bins/`. There is one binary now, so the
/// old "never compare against the other binary's package" caveat is gone with the
/// second binary.
pub fn assert_release_fresh(binary: &Path, root: &Path, package: &str) {
    let meta = std::fs::metadata(binary).unwrap_or_else(|error| {
        panic!(
            "release binary {} is missing ({error}); build it with \
             `cargo build --release --offline --bins` before running this gate",
            binary.display()
        )
    });
    assert!(
        meta.len() > 0,
        "release binary {} is empty",
        binary.display()
    );
    let binary_mtime = meta.modified().expect("binary mtime");
    let (input, input_mtime) = newest_build_input(root, package).expect("at least one build input");
    assert!(
        binary_mtime >= input_mtime,
        "stale release binary {} (mtime {:?}) is older than build input {} (mtime {:?}); \
         rebuild with `cargo build --release --offline --bins`",
        binary.display(),
        binary_mtime,
        input.display(),
        input_mtime
    );
    eprintln!(
        "[r12] release binary {} bytes={} mtime={:?} newest_input={}",
        binary.display(),
        meta.len(),
        binary_mtime,
        input.display()
    );
}

/// The newest source/Cargo input of one binary's build; tests are excluded.
pub fn newest_build_input(root: &Path, package: &str) -> Option<(PathBuf, SystemTime)> {
    let mut best: Option<(PathBuf, SystemTime)> = None;
    consider(&mut best, &root.join("Cargo.toml"));
    consider(&mut best, &root.join("Cargo.lock"));
    let crates_dir = root.join("crates");
    if let Ok(entries) = std::fs::read_dir(&crates_dir) {
        for entry in entries.flatten() {
            let dependency = entry.path();
            if !dependency.is_dir() {
                continue;
            }
            consider(&mut best, &dependency.join("Cargo.toml"));
            walk_rust_sources(&dependency.join("src"), &mut best);
        }
    }
    let own = root.join("bins").join(package);
    consider(&mut best, &own.join("Cargo.toml"));
    walk_rust_sources(&own.join("src"), &mut best);
    best
}

fn consider(best: &mut Option<(PathBuf, SystemTime)>, path: &Path) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let Ok(mtime) = meta.modified() else {
        return;
    };
    let replace = match best.as_ref() {
        Some((_, current)) => mtime > *current,
        None => true,
    };
    if replace {
        *best = Some((path.to_path_buf(), mtime));
    }
}

fn walk_rust_sources(dir: &Path, best: &mut Option<(PathBuf, SystemTime)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rust_sources(&path, best);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            consider(best, &path);
        }
    }
}

/// An isolated fixture directory under the process TEMP (project `target/rust-tmp`).
pub fn scratch_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("r12-{tag}-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the fixture scratch directory");
    dir
}

/// Removes the fixture directory after proving it is the one TEMP handed out.
pub fn remove_scratch(dir: &Path) {
    let temp = std::env::temp_dir();
    let resolved = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let resolved_temp = temp.canonicalize().unwrap_or(temp);
    assert!(
        resolved.starts_with(&resolved_temp),
        "refusing to delete {}: it is not under the fixture TEMP {}",
        resolved.display(),
        resolved_temp.display()
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Writes one fixture file and returns its path.
pub fn write_scratch(scratch: &Path, name: &str, contents: &str) -> PathBuf {
    let path = scratch.join(name);
    std::fs::write(&path, contents)
        .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
    path
}

/// A forward-slash path for TOML string values.
pub fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// A control-endpoint pipe name unique to this test process.
/// A control endpoint unique to this test process.
///
/// Windows addresses a named pipe, so a bare name *is* the endpoint. Unix
/// addresses a socket **path**: `Endpoint::os_name` hands the value straight to
/// `UnixStream::connect`, so a bare name would be resolved against the test
/// binary's working directory and could never exist — which is why every gate
/// built on this helper used to be Windows-only.
pub fn unique_endpoint(tag: &str) -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    endpoint_for(&format!("r12-{tag}-{}-{unique}", std::process::id()))
}

#[cfg(windows)]
fn endpoint_for(name: &str) -> String {
    name.to_string()
}

#[cfg(unix)]
fn endpoint_for(name: &str) -> String {
    // Kept short on purpose: a unix socket path is limited to about 108 bytes,
    // and the fixture temp directory name is already long.
    std::env::temp_dir()
        .join(format!("{name}.sock"))
        .display()
        .to_string()
}

/// A loopback port nothing is listening on.
pub fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    listener.local_addr().expect("probe address").port()
}

/// The `server.toml` a release Hub is started with.
pub fn server_toml(hub_id: &str, port: u16, key: &Path, node_ids: &[&str], acl: &str) -> String {
    let key = toml_path(key);
    let mut doc = format!("[server]\nhub_id = \"{hub_id}\"\nlisten = \"127.0.0.1:{port}\"\n");
    for id in node_ids {
        doc.push_str(&format!(
            "\n[[nodes]]\nid = \"{id}\"\nkey_id = \"shared\"\nsecret_file = \"{key}\"\n"
        ));
    }
    doc.push_str(acl);
    doc
}

/// The `client.toml` a release node is started with.
///
/// `forwards` entries are plain `address` destinations so a CLI-added forward
/// and a configured one name the same shape (`host:port` reached at the exit).
/// `udp_enabled = true` is written unconditionally: a configured UDP forward is
/// refused by configuration validation without it (`ConfigError::UdpDisabled`),
/// and the fixture is the deployment that asks for datagrams.
pub fn client_toml(
    node_id: &str,
    socks_port: u16,
    servers: &[(&str, u16, &str)],
    services: &[(&str, &str)],
    forwards: &[(&str, u16, &str, &str, u16)],
    namespace: Option<&str>,
) -> String {
    let mut doc = format!(
        "[client]\nnode_id = \"{node_id}\"\nsocks_listen = \"127.0.0.1:{socks_port}\"\n\
         udp_enabled = true\n\n\
         [router]\nfinal = \"server\"\n"
    );
    for (index, (hub_id, port, key)) in servers.iter().enumerate() {
        doc.push_str(&format!(
            "\n[[servers]]\nhub_id = \"{hub_id}\"\nurl = \"http://127.0.0.1:{port}\"\n\
             key_id = \"shared\"\nsecret_file = \"{key}\"\npriority = {}\n",
            index + 1
        ));
    }
    for (name, target) in services {
        doc.push_str(&format!(
            "\n[[services]]\nname = \"{name}\"\nproto = \"tcp\"\ntarget = \"{target}\"\n"
        ));
    }
    for (name, listen_port, proto, hub, target_port) in forwards {
        doc.push_str(&format!(
            "\n[[forwards]]\nname = \"{name}\"\nlisten = \"127.0.0.1:{listen_port}\"\n\
             proto = \"{proto}\"\nhub = \"{hub}\"\n\
             destination = {{ type = \"address\", host = \"127.0.0.1\", port = {target_port} }}\n"
        ));
    }
    if let Some(suffix) = namespace {
        doc.push_str(&format!(
            "\n[socks_service_namespace]\nenabled = true\nsuffix = \"{suffix}\"\n"
        ));
    }
    doc
}

/// One tracked fixture child: real PID, real command, real exit code, its logs.
pub struct ChildGuard {
    /// Fixture role, for the report.
    pub name: String,
    /// The exact command line that was started.
    pub command: String,
    /// The real OS PID.
    pub pid: u32,
    /// Where the child's stdout goes.
    pub stdout_path: PathBuf,
    /// Where the child's stderr goes.
    pub stderr_path: PathBuf,
    child: Option<Child>,
}

impl ChildGuard {
    /// Starts one fixture child with its output on disk and reports its PID.
    pub fn spawn(name: &str, program: &Path, args: &[String], scratch: &Path) -> ChildGuard {
        let stdout_path = scratch.join(format!("{name}.stdout.log"));
        let stderr_path = scratch.join(format!("{name}.stderr.log"));
        let stdout = std::fs::File::create(&stdout_path).expect("child stdout log");
        let stderr = std::fs::File::create(&stderr_path).expect("child stderr log");
        let command = format!("{} {}", program.display(), args.join(" "));
        let child = Command::new(program)
            .args(args)
            .current_dir(scratch)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .env("RUST_LOG", "info")
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {command}: {error}"));
        let pid = child.id();
        eprintln!(
            "[r12] spawn {name} pid={pid} cmd={command} stdout={} stderr={}",
            stdout_path.display(),
            stderr_path.display()
        );
        ChildGuard {
            name: name.to_string(),
            command,
            pid,
            stdout_path,
            stderr_path,
            child: Some(child),
        }
    }

    /// The child's stdout so far.
    pub fn stdout_text(&self) -> String {
        std::fs::read_to_string(&self.stdout_path).unwrap_or_default()
    }

    /// The child's stderr so far.
    pub fn stderr_text(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    /// Whether the child is still alive.
    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Kills exactly this fixture PID, reaps it, and returns its exit code.
    pub fn terminate(&mut self) -> Option<i32> {
        let child = self.child.take()?;
        let mut child = child;
        let _ = child.kill();
        let code = child.wait().ok().and_then(|status| status.code());
        eprintln!("[r12] stop {} pid={} exit={code:?}", self.name, self.pid);
        code
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

/// One real CLI invocation with its real exit code and captured streams.
pub struct CliRun {
    /// The exact command line.
    pub command: String,
    /// The real process exit code.
    pub code: Option<i32>,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
}

impl CliRun {
    /// Fails unless the CLI exited zero.
    pub fn expect_ok(&self) -> &Self {
        assert_eq!(
            self.code,
            Some(0),
            "{} must succeed; stdout={} stderr={}",
            self.command,
            self.stdout,
            self.stderr
        );
        self
    }

    /// Fails unless the CLI exited non-zero.
    pub fn expect_failure(&self) -> &Self {
        assert_ne!(
            self.code,
            Some(0),
            "{} must fail; stdout={} stderr={}",
            self.command,
            self.stdout,
            self.stderr
        );
        self
    }

    /// stdout and stderr together, for diagnostics.
    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

/// Runs one CLI invocation and captures its real exit code.
pub fn run_cli(program: &Path, args: &[String]) -> CliRun {
    let command = format!("{} {}", program.display(), args.join(" "));
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("run {command}: {error}"));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child
            .try_wait()
            .unwrap_or_else(|error| panic!("wait {command}: {error}"))
        {
            Some(status) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_string(&mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    let _ = err.read_to_string(&mut stderr);
                }
                eprintln!("[r12] cli exit={:?} {command}", status.code());
                return CliRun {
                    command,
                    code: status.code(),
                    stdout,
                    stderr,
                };
            }
            None => {
                assert!(
                    Instant::now() < deadline,
                    "CLI timed out after 30 s: {command}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Runs `wsnet status --endpoint <endpoint>` until the control server answers.
pub fn wait_cli_ready(bin: &Path, endpoint: &str) -> CliRun {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let run = run_cli(
            bin,
            &[
                "status".to_string(),
                "--endpoint".to_string(),
                endpoint.to_string(),
            ],
        );
        if run.code == Some(0) {
            return run;
        }
        assert!(
            Instant::now() < deadline,
            "the control endpoint {endpoint} never answered; last stdout={} stderr={}",
            run.stdout,
            run.stderr
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits until a real TCP connect to `addr` succeeds.
pub async fn wait_tcp_listen(addr: SocketAddr, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let connected =
            tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(addr)).await;
        if matches!(connected, Ok(Ok(_))) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what} never accepted a TCP connection on {addr}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A real TCP target that tags every accepted connection and echoes afterwards.
pub struct TcpTarget {
    /// The target address a Hub exit dials.
    pub addr: SocketAddr,
    /// Accepted connections, counted by the target itself.
    pub accepts: Arc<AtomicUsize>,
    /// Bytes written back by the target.
    pub served_bytes: Arc<AtomicUsize>,
}

/// Serves `tag` then echoes until the peer closes.
pub async fn tcp_echo_target(tag: &'static [u8]) -> TcpTarget {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the TCP target");
    let addr = listener.local_addr().expect("TCP target address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let served_bytes = Arc::new(AtomicUsize::new(0));
    let accepts_task = Arc::clone(&accepts);
    let served_task = Arc::clone(&served_bytes);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            accepts_task.fetch_add(1, Ordering::SeqCst);
            let served = Arc::clone(&served_task);
            tokio::spawn(async move {
                if socket.write_all(tag).await.is_err() {
                    return;
                }
                served.fetch_add(tag.len(), Ordering::SeqCst);
                let _ = socket.flush().await;
                let mut buffer = vec![0u8; 4096];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                            served.fetch_add(read, Ordering::SeqCst);
                            let _ = socket.flush().await;
                        }
                    }
                }
            });
        }
    });
    TcpTarget {
        addr,
        accepts,
        served_bytes,
    }
}

/// Connects to a forward, reads the target's tag, and returns the live stream.
pub async fn connect_tcp_with_tag(addr: SocketAddr, tag: &[u8]) -> TcpStream {
    let mut stream = tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(addr))
        .await
        .expect("connecting to the forward timed out")
        .expect("the forward must accept");
    let mut got = vec![0u8; tag.len()];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut got))
        .await
        .expect("the target tag timed out")
        .expect("read the target tag");
    assert_eq!(got, tag, "the flow must reach the tagged target");
    stream
}

/// Writes `payload` and reads exactly that many bytes back.
pub async fn echo_round_trip(stream: &mut TcpStream, payload: &[u8]) -> Vec<u8> {
    stream.write_all(payload).await.expect("write the payload");
    stream.flush().await.expect("flush the payload");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut echoed))
        .await
        .expect("the echo timed out")
        .expect("read the echo");
    echoed
}

/// A real UDP target that tags every datagram and echoes the payload back.
pub struct UdpTarget {
    /// The target address a Hub exit dials.
    pub addr: SocketAddr,
    /// Datagrams counted by the target itself.
    pub datagrams: Arc<AtomicUsize>,
    /// Payload bytes counted by the target itself.
    pub received_bytes: Arc<AtomicUsize>,
    /// Source tuple of the last datagram the target saw.
    pub last_peer: Arc<Mutex<Option<SocketAddr>>>,
}

/// Serves whole datagrams: `tag || payload` back to the sender.
pub async fn udp_tag_target(tag: &'static [u8]) -> UdpTarget {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the UDP target");
    let addr = socket.local_addr().expect("UDP target address");
    let datagrams = Arc::new(AtomicUsize::new(0));
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let last_peer = Arc::new(Mutex::new(None));
    let datagrams_task = Arc::clone(&datagrams);
    let bytes_task = Arc::clone(&received_bytes);
    let peer_task = Arc::clone(&last_peer);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            datagrams_task.fetch_add(1, Ordering::SeqCst);
            bytes_task.fetch_add(len, Ordering::SeqCst);
            *peer_task.lock().expect("peer lock") = Some(peer);
            let mut response = tag.to_vec();
            response.extend_from_slice(&buffer[..len]);
            if socket.send_to(&response, peer).await.is_err() {
                break;
            }
        }
    });
    UdpTarget {
        addr,
        datagrams,
        received_bytes,
        last_peer,
    }
}

/// A fixture HTTPS endpoint whose certificate carries SAN `fixture.test`.
pub struct TlsTarget {
    /// The target address a Hub exit dials.
    pub addr: SocketAddr,
    /// The fixture CA a test application roots its own verifier with.
    pub ca_der: Vec<u8>,
    /// Completed handshakes, counted by the target itself.
    pub accepts: Arc<AtomicUsize>,
    /// TLS bytes the target wrote back.
    pub served_bytes: Arc<AtomicUsize>,
}

/// Serves a TLS endpoint that answers a request with `tag`.
pub async fn tls_tag_target(tag: &'static [u8]) -> TlsTarget {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
    let ca_der = ca_cert.der().to_vec();

    let leaf_params =
        CertificateParams::new(vec!["fixture.test".to_string()]).expect("leaf parameters");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("leaf certificate");
    let chain = vec![
        CertificateDer::from(leaf.der().to_vec()),
        CertificateDer::from(ca_der.clone()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let config = TlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("TLS server configuration");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the TLS target");
    let addr = listener.local_addr().expect("TLS target address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let served_bytes = Arc::new(AtomicUsize::new(0));
    let accepts_task = Arc::clone(&accepts);
    let served_task = Arc::clone(&served_bytes);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let accepts = Arc::clone(&accepts_task);
            let served = Arc::clone(&served_task);
            tokio::spawn(async move {
                // A client that refuses the certificate never reaches here, so
                // the accept counter separates a completed handshake from a
                // verification failure.
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                accepts.fetch_add(1, Ordering::SeqCst);
                let mut request = vec![0u8; 1024];
                let read = tls.read(&mut request).await.unwrap_or(0);
                served.fetch_add(read, Ordering::SeqCst);
                if tls.write_all(tag).await.is_ok() {
                    served.fetch_add(tag.len(), Ordering::SeqCst);
                    let _ = tls.flush().await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    TlsTarget {
        addr,
        ca_der,
        accepts,
        served_bytes,
    }
}

/// A TLS client with exactly one trusted root: the fixture CA.
///
/// The server name is what the application believes it is talking to, so a name
/// that is absent from the certificate SAN must fail the handshake under the
/// *same* trusted CA.
pub async fn tls_client_round_trip(
    connect: SocketAddr,
    server_name: &str,
    ca_der: Vec<u8>,
    request: &[u8],
    expect: usize,
) -> Result<Vec<u8>, String> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der))
        .map_err(|error| format!("the fixture CA was rejected as a root: {error}"))?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|error| format!("server name `{server_name}`: {error}"))?;
    let tcp = tokio::time::timeout(Duration::from_secs(20), TcpStream::connect(connect))
        .await
        .map_err(|_| "connecting to the forward timed out".to_string())?
        .map_err(|error| format!("connect: {error}"))?;
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|error| format!("{error}"))?;
    tls.write_all(request)
        .await
        .map_err(|error| format!("write: {error}"))?;
    tls.flush()
        .await
        .map_err(|error| format!("flush: {error}"))?;
    let mut out = vec![0u8; expect];
    tokio::time::timeout(Duration::from_secs(20), tls.read_exact(&mut out))
        .await
        .map_err(|_| "the TLS response timed out".to_string())?
        .map_err(|error| format!("read: {error}"))?;
    Ok(out)
}

/// One SOCKS5 `CONNECT` whose reply code and (on success) stream are returned.
pub async fn socks5_domain(proxy: SocketAddr, name: &str, port: u16) -> (u8, Option<TcpStream>) {
    socks5_request(proxy, 0x03, name.as_bytes(), port).await
}

/// One SOCKS5 `CONNECT` to an IPv4 literal.
pub async fn socks5_ipv4(proxy: SocketAddr, ip: [u8; 4], port: u16) -> (u8, Option<TcpStream>) {
    socks5_request(proxy, 0x01, &ip, port).await
}

async fn socks5_request(
    proxy: SocketAddr,
    atyp: u8,
    address: &[u8],
    port: u16,
) -> (u8, Option<TcpStream>) {
    let exchange = async move {
        let mut stream = TcpStream::connect(proxy)
            .await
            .expect("connect to the SOCKS5 listener");
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("write the SOCKS5 greeting");
        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .await
            .expect("read the SOCKS5 greeting reply");
        assert_eq!(
            greeting,
            [0x05, 0x00],
            "the fixture SOCKS5 server is no-auth"
        );
        let mut request = vec![0x05, 0x01, 0x00, atyp];
        match atyp {
            0x01 => request.extend_from_slice(address),
            0x03 => {
                request.push(address.len() as u8);
                request.extend_from_slice(address);
            }
            0x04 => request.extend_from_slice(address),
            _ => panic!("unsupported fixture ATYP {atyp}"),
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream
            .write_all(&request)
            .await
            .expect("write the SOCKS5 request");
        stream.flush().await.expect("flush the SOCKS5 request");
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .expect("read the SOCKS5 reply header");
        assert_eq!(head[0], 0x05, "the SOCKS5 reply version");
        let address_len = match head[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .expect("read the SOCKS5 reply name length");
                len[0] as usize
            }
            other => panic!("unexpected SOCKS5 reply ATYP {other}"),
        };
        let mut tail = vec![0u8; address_len + 2];
        stream
            .read_exact(&mut tail)
            .await
            .expect("read the SOCKS5 reply address");
        if head[1] == 0x00 {
            (0x00, Some(stream))
        } else {
            (head[1], None)
        }
    };
    tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .expect("the SOCKS5 exchange timed out")
}
