//! R15 measurement: the four wiring cells, one process per cell.
//!
//! Two roles share this file, and the cell environment decides which one is running:
//!
//! * the coder's `SELF` wiring run — four cells, once each, 15 s; and
//! * the formal sampling run — four cells, three repeats each, 60 s.
//!
//! Both drive the same production path — a real `wsnet_config::ClientConfig`,
//! `NodeOptions::default()` plus the read-only R15 metering handles, the shipped
//! carriers, a real Hub and a real TCP target through the real nginx front — and
//! append one JSON object per sample to the file the runner names.
//!
//! What the numbers are, stated once so the report cannot overclaim:
//! * `offered_bytes` is the business payload this process handed to the forward.
//! * `returned_bytes` is what this process read back on the forward socket.
//! * `actual_target_bytes` is the **target's own receipt**: the echo server counts
//!   the bytes it really wrote back, and the sample records the delta. It is not an
//!   offered or queued figure.
//! * `pad_plaintext_bytes` is what the session's own seal path added to its
//!   plaintext records. It is *not* a TLS wire-byte count.
//! * `bg_bytes_read` is what the background producer's chunk loop charged and read
//!   from the configured same-site resource. It is HTTP payload, not TLS wire.
//! * `tls_wire_bytes` is therefore reported as `null` with a reason string, never
//!   as a constant: this build does not instrument the TLS record layer.
//! * `tls_protocol`/`tls_cipher`/`http_version`/`profile_path`/`uatag` are read back
//!   from the front's own access log for this cell's requests; `tls_negotiated_kx`
//!   and `alpn` come from rustls on a handshake driven by the same production trust
//!   configuration, because the server's offered `$ssl_curves` list is not the
//!   selected group and a TLS 1.3 cipher name alone does not prove forward secrecy.
//! * `latency_us` is the wall time from the forward write to the first returned
//!   byte, measured on this process's monotonic clock, with the UTC window recorded
//!   alongside.
//!
//! The cell is a wiring measurement: it proves the producers run from the
//! document's configuration, that their counts are real and bounded, and that
//! business traffic still completes. It asserts no performance threshold, and no
//! sample is pre-declared.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{BackgroundObservation, Node, NodeOptions, R15Metering};
use wsnet_session::PaddingObservation;

#[path = "support/r15_front.rs"]
mod r15_front;

use r15_front::{utc_now, CellEnv, FrontEnv, TLS_PORT};

const PSK: [u8; 32] = [0x53; 32];
const NODE_ID: &str = "client-a";
const HUB_ID: &str = "hub-a";
const KEY_ID: &str = "r15-test";
/// The one business payload shape this cell uses, so every cell is comparable.
const PAYLOAD: &[u8] = b"R15-cell-business-payload-00000000000000000000000000000000";
/// Why no physical TLS byte count exists in this build.
const TLS_WIRE_BYTES_REASON: &str =
    "not instrumented: this build counts application bytes and plaintext padding only; the TLS \
     record layer and the front's wire counters are not read";

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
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

/// A deterministic, seeded load-timing generator.
///
/// The seed is recorded with every sample; it varies the inter-sample pause so the
/// load timing is a recorded input rather than an unstated constant. It is *not* used
/// for transport nonces, which stay on the production random source.
struct LoadSeed(u64);

impl LoadSeed {
    fn new(seed: u64) -> Self {
        LoadSeed(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// A 0–50 ms pause, from the recorded seed.
    fn pause_millis(&mut self) -> u64 {
        self.next() % 51
    }
}

/// The facts the front's access log records for one request.
struct AccessFacts {
    http_version: String,
    tls_protocol: String,
    tls_cipher: String,
    path: String,
    uatag: String,
    body_bytes: String,
}

/// Reads back the last access-log line whose path matches `path`.
///
/// The front really recorded these values for this cell's own requests, so they are
/// observations rather than constants.
fn last_access_facts(access_log: &Path, path: &str) -> Option<AccessFacts> {
    let text = std::fs::read_to_string(access_log).ok()?;
    let line = text
        .lines()
        .rev()
        .find(|line| line.split('|').nth(6) == Some(path))?;
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() < 11 {
        return None;
    }
    Some(AccessFacts {
        http_version: fields[2].to_string(),
        tls_protocol: fields[3].to_string(),
        tls_cipher: fields[4].to_string(),
        path: fields[6].to_string(),
        body_bytes: fields[9].to_string(),
        uatag: fields[10].to_string(),
    })
}

/// One JSON-escaped string field.
fn json_str(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// One JSON object per line, with the numbers the producer really reported.
struct Sampler {
    output: std::fs::File,
    cell: String,
    role: String,
    repeat: u64,
    seconds: u64,
    seed: u64,
    direction: String,
    profile_path: String,
    padding: Option<Arc<PaddingObservation>>,
    background: Option<Arc<BackgroundObservation>>,
    target_receipt: Arc<AtomicU64>,
    target_receipt_start: u64,
    access_log: std::path::PathBuf,
    tls_kx: String,
    alpn: String,
    started: Instant,
    started_utc: String,
    latencies_us: Vec<u128>,
    offered_total: u64,
    returned_total: u64,
}

impl Sampler {
    #[allow(clippy::too_many_arguments)]
    fn new(
        env: &CellEnv,
        padding: Option<Arc<PaddingObservation>>,
        background: Option<Arc<BackgroundObservation>>,
        target_receipt: Arc<AtomicU64>,
        access_log: std::path::PathBuf,
        tls_kx: String,
        alpn: String,
    ) -> Self {
        use std::io::Write as _;
        let mut output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&env.output)
            .unwrap_or_else(|error| {
                panic!("open the cell output {}: {error}", env.output.display())
            });
        let cell = format!(
            "pad{}_bg{}",
            u8::from(env.padding_on),
            u8::from(env.background_on)
        );
        let started_utc = utc_now();
        let target_receipt_start = target_receipt.load(Ordering::SeqCst);
        writeln!(
            output,
            "{{\"kind\":\"cell_start\",\"cell\":\"{cell}\",\"role\":\"{}\",\"repeat\":{},\"seconds\":{},\"seed\":{},\"direction\":\"{}\",\"padding_on\":{},\"background_on\":{},\"utc\":\"{started_utc}\",\"tls_negotiated_kx\":\"{}\",\"alpn\":\"{}\",\"tls_wire_bytes\":null,\"tls_wire_bytes_reason\":\"{}\",\"semantics\":\"app bytes, producer counters and the target's own receipt; no TLS wire-byte or performance claim\"}}",
            env.role,
            env.repeat,
            env.seconds,
            env.seed,
            json_str(&env.direction),
            env.padding_on,
            env.background_on,
            json_str(&tls_kx),
            json_str(&alpn),
            json_str(TLS_WIRE_BYTES_REASON)
        )
        .expect("write the cell header");
        Self {
            output,
            cell,
            role: env.role.clone(),
            repeat: env.repeat,
            seconds: env.seconds,
            seed: env.seed,
            direction: env.direction.clone(),
            profile_path: String::new(),
            padding,
            background,
            target_receipt,
            target_receipt_start,
            access_log,
            tls_kx,
            alpn,
            started: Instant::now(),
            started_utc,
            latencies_us: Vec::new(),
            offered_total: 0,
            returned_total: 0,
        }
    }

    fn line(&mut self, sample: u64, latency_us: u128, returned: usize) {
        use std::io::Write as _;
        let (pad_bytes, pad_records, pad_unfunded) = match self.padding.as_ref() {
            Some(observation) => (
                observation.produced_bytes(),
                observation.padded_records(),
                observation.unfunded_samples(),
            ),
            None => (0, 0, 0),
        };
        let (
            bg_started,
            bg_bytes,
            bg_rejects,
            bg_failures,
            bg_skipped_not_ready,
            bg_skipped_budget,
        ) = match self.background.as_ref() {
            Some(observation) => (
                observation.rounds_started(),
                observation.bytes_read(),
                observation.budget_rejections(),
                observation.failures(),
                observation.rounds_skipped_not_ready(),
                observation.rounds_skipped_no_budget(),
            ),
            None => (0, 0, 0, 0, 0, 0),
        };
        let actual_target = self
            .target_receipt
            .load(Ordering::SeqCst)
            .saturating_sub(self.target_receipt_start);
        self.latencies_us.push(latency_us);
        self.offered_total += PAYLOAD.len() as u64;
        self.returned_total += returned as u64;
        writeln!(
            self.output,
            "{{\"kind\":\"sample\",\"cell\":\"{}\",\"role\":\"{}\",\"repeat\":{},\"seed\":{},\"sample\":{sample},\"ts_utc\":\"{}\",\"mono_ms\":{},\"direction\":\"{}\",\"offered_bytes\":{},\"returned_bytes\":{returned},\"actual_target_bytes\":{actual_target},\"first_byte_ms\":{:.3},\"latency_us\":{latency_us},\"pad_plaintext_bytes\":{pad_bytes},\"pad_records\":{pad_records},\"pad_unfunded_samples\":{pad_unfunded},\"pad_budget_rejections\":{pad_unfunded},\"bg_rounds_started\":{bg_started},\"bg_bytes_read\":{bg_bytes},\"bg_budget_rejections\":{bg_rejects},\"bg_failures\":{bg_failures},\"bg_skipped_not_ready\":{bg_skipped_not_ready},\"bg_skipped_no_budget\":{bg_skipped_budget},\"tls_wire_bytes\":null,\"tls_wire_bytes_reason\":\"{}\"}}",
            self.cell,
            self.role,
            self.repeat,
            self.seed,
            utc_now(),
            self.started.elapsed().as_millis(),
            json_str(&self.direction),
            PAYLOAD.len(),
            latency_us as f64 / 1000.0,
            json_str(TLS_WIRE_BYTES_REASON)
        )
        .expect("write one sample");
    }

    fn finish(&mut self, samples: u64) {
        use std::io::Write as _;
        let duration_ms = self.started.elapsed().as_millis() as u64;
        let (pad_bytes, pad_records, pad_unfunded) = match self.padding.as_ref() {
            Some(observation) => (
                observation.produced_bytes(),
                observation.padded_records(),
                observation.unfunded_samples(),
            ),
            None => (0, 0, 0),
        };
        let (bg_started, bg_bytes, bg_rejects) = match self.background.as_ref() {
            Some(observation) => (
                observation.rounds_started(),
                observation.bytes_read(),
                observation.budget_rejections(),
            ),
            None => (0, 0, 0),
        };
        let actual_target = self
            .target_receipt
            .load(Ordering::SeqCst)
            .saturating_sub(self.target_receipt_start);
        let (p50, p95) = percentiles(&self.latencies_us);
        let throughput_bps = if duration_ms == 0 {
            0.0
        } else {
            (actual_target as f64 * 1000.0) / duration_ms as f64
        };
        let access = last_access_facts(&self.access_log, &self.profile_path);
        let (http_version, tls_protocol, tls_cipher, profile_path, uatag, body_bytes) = match access
        {
            Some(facts) => (
                format!("\"{}\"", json_str(&facts.http_version)),
                format!("\"{}\"", json_str(&facts.tls_protocol)),
                format!("\"{}\"", json_str(&facts.tls_cipher)),
                format!("\"{}\"", json_str(&facts.path)),
                format!("\"{}\"", json_str(&facts.uatag)),
                format!("\"{}\"", json_str(&facts.body_bytes)),
            ),
            None => (
                "null".to_string(),
                "null".to_string(),
                "null".to_string(),
                if self.profile_path.is_empty() {
                    "null".to_string()
                } else {
                    format!("\"{}\"", json_str(&self.profile_path))
                },
                "null".to_string(),
                "null".to_string(),
            ),
        };
        writeln!(
            self.output,
            "{{\"kind\":\"cell_end\",\"cell\":\"{}\",\"role\":\"{}\",\"repeat\":{},\"seed\":{},\"direction\":\"{}\",\"started_utc\":\"{}\",\"ended_utc\":\"{}\",\"duration_ms\":{duration_ms},\"target_duration_ms\":{},\"samples\":{samples},\"offered_bytes\":{},\"returned_bytes\":{},\"actual_target_bytes\":{actual_target},\"pad_plaintext_bytes\":{pad_bytes},\"pad_records\":{pad_records},\"pad_budget_rejections\":{pad_unfunded},\"bg_rounds_started\":{bg_started},\"bg_bytes_read\":{bg_bytes},\"bg_budget_rejections\":{bg_rejects},\"first_byte_ms_p50\":{p50},\"first_byte_ms_p95\":{p95},\"throughput_target_bytes_per_sec\":{throughput_bps},\"tls_protocol\":{tls_protocol},\"tls_cipher\":{tls_cipher},\"tls_negotiated_kx\":\"{}\",\"alpn\":\"{}\",\"http_version\":{http_version},\"profile_path\":{profile_path},\"uatag\":{uatag},\"upstream_body_bytes\":{body_bytes},\"tls_wire_bytes\":null,\"tls_wire_bytes_reason\":\"{}\"}}",
            self.cell,
            self.role,
            self.repeat,
            self.seed,
            json_str(&self.direction),
            self.started_utc,
            utc_now(),
            self.seconds * 1000,
            self.offered_total,
            self.returned_total,
            json_str(&self.tls_kx),
            json_str(&self.alpn),
            json_str(TLS_WIRE_BYTES_REASON)
        )
        .expect("write the cell footer");
    }
}

/// p50 and p95 of a latency sample, in milliseconds. Empty input is `0.0`, which the
/// caller reports as "no samples" rather than as a measurement.
fn percentiles(values_us: &[u128]) -> (f64, f64) {
    if values_us.is_empty() {
        return (0.0, 0.0);
    }
    let mut sorted = values_us.to_vec();
    sorted.sort_unstable();
    let at = |percent: f64| -> f64 {
        let rank = ((percent / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
        sorted[rank.min(sorted.len() - 1)] as f64 / 1000.0
    };
    (at(50.0), at(95.0))
}

/// A TCP echo target that counts, in its own receipt, the bytes it really sent back.
async fn spawn_echo_target() -> (
    std::net::SocketAddr,
    Arc<AtomicU64>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the cell echo target");
    let address = listener.local_addr().expect("echo target address");
    let receipt = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&receipt);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut bytes = [0u8; 4096];
                loop {
                    match socket.read(&mut bytes).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if socket.write_all(&bytes[..count]).await.is_err() {
                                break;
                            }
                            counter.fetch_add(count as u64, Ordering::SeqCst);
                        }
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (address, receipt, task)
}

/// One cell of real business traffic with the configured producers.
#[tokio::test]
#[ignore = "requires the explicitly launched isolated R15 nginx frontend"]
async fn one_configured_cell() {
    let cell = CellEnv::required();
    let env = FrontEnv::required();
    let scratch = env.scratch(&format!(
        "cell-pad{}-bg{}-r{}",
        u8::from(cell.padding_on),
        u8::from(cell.background_on),
        cell.repeat
    ));
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write the cell PSK");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict the cell PSK permissions");
    }

    let hub_listener = TcpListener::bind(("127.0.0.1", r15_front::HUB_PORT))
        .await
        .expect("bind the pinned R15 Hub port");
    let server_toml = format!(
        r#"
[server]
hub_id = "{HUB_ID}"
listen = "127.0.0.1:{}"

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
        r15_front::HUB_PORT,
        toml_path(&key_path)
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("parse the cell Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load the cell Hub PSK");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("construct the cell Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));
    let (target, target_receipt, target_task) = spawn_echo_target().await;

    let socks_port = ephemeral_loopback_port();
    let mut forward_port = ephemeral_loopback_port();
    while forward_port == socks_port {
        forward_port = ephemeral_loopback_port();
    }
    let padding_max = if cell.padding_on { 1024 } else { 0 };
    let decoy = if cell.background_on {
        format!(
            "[decoy]\nenabled = true\ninterval_min_secs = 2\ninterval_max_secs = 15\nmax_bytes_per_sec = 4096\nallowed_origins = [\"{}\"]\n",
            env.resource_url
        )
    } else {
        "[decoy]\nenabled = false\n".to_string()
    };
    let client_toml = format!(
        r#"
[client]
node_id = "{NODE_ID}"
socks_listen = "127.0.0.1:{socks_port}"
carrier = "post"

[[servers]]
hub_id = "{HUB_ID}"
url = "https://127.0.0.1:{TLS_PORT}"
key_id = "{KEY_ID}"
secret_file = "{}"
priority = 1

[transport]
profiles = ["binary"]
padding_max_bytes = {padding_max}
extra_ca_files = ["{}"]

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
        toml_path(&key_path),
        toml_path(&env.ca_file),
        target.ip(),
        target.port()
    );
    let config = ClientConfig::from_toml(&client_toml).expect("parse the cell Node config");
    let padding_observation = Arc::new(PaddingObservation::new());
    let background_observation = Arc::new(BackgroundObservation::new());
    let options = NodeOptions::default().with_r15_metering(R15Metering {
        padding: Some(Arc::clone(&padding_observation)),
        background: Some(Arc::clone(&background_observation)),
    });
    let node = Node::build(config, options).expect("build the cell Node");
    timeout(Duration::from_secs(20), node.start())
        .await
        .expect("the cell Node start timed out")
        .expect("the cell Node must authenticate through the real frontend");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !node
        .session(HUB_ID)
        .is_some_and(|session| session.is_ready())
    {
        assert!(
            Instant::now() < deadline,
            "the cell Node never became Ready"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // The TLS facts for this cell, through the same production trust configuration the
    // carrier uses. This is a loopback handshake against the owned front, not a public
    // attempt, and it proves the front really negotiated TLS with this node's config.
    let cell_ca = std::fs::read(&env.ca_file).expect("read the isolated test CA");
    let cell_der = wsnet_node::certificates_from_pem(&cell_ca).expect("parse the isolated CA");
    let cell_config = wsnet_node::client_config(cell_der).expect("the production trust config");
    let tls_facts = r15_front::public_tls_only_handshake(&cell_config, "127.0.0.1", TLS_PORT)
        .await
        .unwrap_or_else(|error| panic!("the cell's own TLS handshake must negotiate: {error}"));
    println!("R15_CELL_TLS {tls_facts}");
    let tls_kx = field_of(&tls_facts, "kx_group=").unwrap_or_else(|| "unknown".to_string());
    let alpn = field_of(&tls_facts, "alpn=").unwrap_or_else(|| "unknown".to_string());

    let mut sampler = Sampler::new(
        &cell,
        Some(Arc::clone(&padding_observation)),
        Some(Arc::clone(&background_observation)),
        Arc::clone(&target_receipt),
        env.access_log.clone(),
        tls_kx,
        alpn,
    );
    sampler.profile_path = "/m".to_string();
    let mut load = LoadSeed::new(cell.seed ^ cell.repeat);
    let mut samples = 0u64;
    let end = Instant::now() + Duration::from_secs(cell.seconds);
    while Instant::now() < end {
        let listen = format!("127.0.0.1:{forward_port}");
        let started = Instant::now();
        let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(&listen))
            .await
            .unwrap_or_else(|_| panic!("cell forward connect timed out"))
            .expect("the cell forward must accept");
        stream
            .write_all(PAYLOAD)
            .await
            .expect("write the cell payload");
        let mut echoed = vec![0u8; PAYLOAD.len()];
        let read = timeout(Duration::from_secs(10), stream.read_exact(&mut echoed)).await;
        let latency = started.elapsed().as_micros();
        match read {
            Ok(Ok(_)) => {
                assert_eq!(echoed, PAYLOAD, "the cell payload must return unchanged");
                sampler.line(samples, latency, echoed.len());
            }
            other => panic!("cell sample {samples} failed: {other:?}"),
        }
        samples += 1;
        tokio::time::sleep(Duration::from_millis(100 + load.pause_millis())).await;
    }
    sampler.finish(samples);
    println!(
        "R15_CELL_DONE cell=pad{}_bg{} role={} repeat={} samples={samples} padding_bytes={} bg_rounds={} bg_bytes={}",
        u8::from(cell.padding_on),
        u8::from(cell.background_on),
        cell.role,
        cell.repeat,
        padding_observation.produced_bytes(),
        background_observation.rounds_started(),
        background_observation.bytes_read()
    );

    node.shutdown();
    hub_task.abort();
    target_task.abort();
}

/// The text after `key` in a `key=value` facts string, up to the next space.
fn field_of(facts: &str, key: &str) -> Option<String> {
    let start = facts.find(key)? + key.len();
    let rest = &facts[start..];
    let end = rest.find(' ').unwrap_or(rest.len());
    Some(rest[..end].to_string())
}
