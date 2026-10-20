//! R17: UDP head-of-line (HOL) measurement on the **real** loopback chain.
//!
//! The chain under measurement is the shipped one, with no stub in it:
//!
//! ```text
//! SOCKS5 UDP ASSOCIATE client
//!   -> real Node (carrier = "post", udp_enabled = true, a configured udp_queue_ttl_ms)
//!   -> a test-local HTTP proxy that forwards every request to the real Hub
//!   -> real in-process Hub (authenticated session, UDP exit dialling the target)
//!   -> real loopback UDP target that counts/validates every datagram it receives
//! and, in the same session and the same time window, one concurrent SOCKS5 CONNECT
//! TCP stream to a real loopback TCP sink that validates every byte and answers a
//! 32-byte digest after the client's FIN.
//! ```
//!
//! The only test-owned element between the Node and the Hub is a per-request HTTP
//! proxy written **in this file** (the shared `tests/support/proxy.rs` is not
//! touched). Its fault is a real wire delay: a data-sized POST (`Content-Length >=
//! 4096`) that arrives while armed is read whole, held for 1500 ms, then forwarded;
//! control POSTs and the SSE stream pass through immediately. The arm/disarm window
//! is `t0 + 1000 ms` / `t0 + 2500 ms`. This is an application/HTTP data-lane
//! delay — **not** TCP packet loss, not an RTO injection, and not a Resume path.
//!
//! What the observations are allowed to claim:
//!
//! * **Queueing**: sampled queue gauges (`UdpRouteStats::queued`/`peak_queued`, the
//!   engine's `QueueResidency`, the POST lanes' parked depth) plus the one cumulative
//!   entry count the producer really has (the client's own send successes and
//!   `SocksStats::UdpRelayed`).
//! * **Latency**: the interval from just before the client's `send_to` to the real
//!   target's `recv_from`, both on this process's monotonic clock. The product has
//!   no per-datagram enqueue/dequeue timestamp, so no hop is attributed.
//! * **Drops**: per-queue counters, kept separate. `UdpQueueOverflowDropped` and
//!   `UdpTtlExpiredDropped` each count events from two queues (the SOCKS relay queue
//!   and the node's route queue); the route sub-view is subtracted from the shared
//!   counter to derive the relay view. They are **never added** as if independent.
//! * **Residual**: `offered - target_distinct_received - counted_drops`, reported as
//!   an unattributed remainder. A successful local `send` is not delivery: the exit
//!   and Hub `socket.send` paths have no failure counters, and kernel/peer drops are
//!   invisible. The residual is not a claim about any one of those causes.
//! * **TCP**: complete bytes + pattern + digest + EOF, or an explicit
//!   `reset`/`timeout`/`error` classification that is a failure. A silently short
//!   read is never reported as complete.
//!
//! No loss-rate, latency or zero-loss threshold is asserted. Every `R17_RAW` line is
//! a measurement of one case/run; the structural assertions only cover identities,
//! frozen queue bounds, byte completeness, task exit and the *premise* of the case
//! (the injected hold really happened, and for the HOL TTL cases data was really
//! late relative to the configured queue TTL).
//!
//! `R17_PKT` lines carry the per-datagram offer/receive/latency figures, and the
//! `R17_RAW` line the rest. Both are the raw evidence the runner preserves.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{HubSession, Node, NodeOptions};
use wsnet_socks::{encode_target, encode_udp_datagram, Command, Counter, ReplyCode, SocksTarget};

/// The R17 seed. The payload tag carries its low 32 bits (`u32` field); the full
/// 48-bit value is reported in `R17_RAW` and used for pacing jitter.
const SEED: u64 = 0x5217_2026_1017;
/// The low 32 bits of [`SEED`], which is what the 8-byte payload tag can carry.
const SEED_LOW: u32 = (SEED & 0xffff_ffff) as u32;
/// The fixed UDP payload size for the six 1 KiB cases.
const UDP_PAYLOAD: usize = 1024;
/// The fixed 16 KiB payload size of the byte-cap burst case (C5b).
const UDP_PAYLOAD_BIG: usize = 16 * 1024;
/// The fixed UDP rate of the paced cases.
const UDP_RATE_HZ: u64 = 200;
/// The fixed TCP piece size of the concurrent sink stream.
const TCP_CHUNK: usize = 16 * 1024;
/// The fixed pacing interval of a paced TCP stream (~200 KiB/s with 16 KiB pieces).
const TCP_WRITE_INTERVAL: Duration = Duration::from_millis(80);
/// A request body at least this large is a data batch to the fault proxy.
const DATA_BODY_THRESHOLD: usize = 4096;
/// The largest request body the relay reassembles (the shipped whole-batch cap plus
/// framing slack); anything larger is refused rather than buffered unboundedly.
const MAX_REQUEST_BODY: usize = 1024 * 1024;
/// The largest `Content-Length` response body the relay reassembles.
const MAX_RESPONSE_BODY: usize = 1024 * 1024;
/// How long a data-sized POST is held by the fault proxy.
const FAULT_HOLD: Duration = Duration::from_millis(1500);
/// `t0 + 1000 ms`: the fault proxy starts holding data-sized POSTs.
const FAULT_ARM_AFTER: Duration = Duration::from_millis(1000);
/// `t0 + 2500 ms`: the fault proxy stops holding data-sized POSTs.
const FAULT_DISARM_AFTER: Duration = Duration::from_millis(2500);
/// The frozen §7.4 per-route datagram queue bound, which a measurement may bound
/// but must never change.
const MAX_QUEUED_DATAGRAMS: i64 = 32;
/// The R17 settle cap (Root batch: `settle <= 5 s`).
const SETTLE_CAP: Duration = Duration::from_millis(5000);
/// How long the case waits for every owner (route/tasks/streams) to exit.
const TEARDOWN_CAP: Duration = Duration::from_millis(3000);
/// The internal hang detector for one case, measured from `t0`. The runner's
/// per-run wall limit is 20 s including process start; this bound turns a hang into
/// a natural failure with the raw data printed instead of a runner timeout.
const CASE_BUDGET: Duration = Duration::from_secs(16);
/// A settle is "quiet" after this long without a new target arrival.
const QUIET_WINDOW: Duration = Duration::from_millis(500);
/// The working-set sampling interval the runner uses (recorded for the report).
const RUNNER_WORKING_SET_SAMPLE_MS: u64 = 250;
/// FNV-1a 64-bit offset basis, used for the TCP byte digest.
const FNV_INIT: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// The shared secret both halves load from the same file.
const PSK: [u8; 32] = [0x6B; 32];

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

/// A per-test scratch directory for the key file both sides read.
fn scratch_dir(name: &str) -> PathBuf {
    let mut directory = std::env::temp_dir();
    directory.push(format!("wsnet-r17-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap_or_else(|error| {
        panic!(
            "cannot create the scratch directory {}: {error}",
            directory.display()
        )
    });
    directory
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn free_port() -> u16 {
    // `bind(127.0.0.1:0)` releases the chosen port the instant the listener drops, and
    // the OS may hand that same ephemeral port to the next bind — which this binary's
    // seven concurrently running cases can do, each taking a port for its own Node. Two
    // cases that receive the same number then race to bind it, and the loser fails at
    // `Node::start` with `AddrInUse`: a fixture collision, not a product failure.
    // Remembering every port this binary already handed out keeps the fixture's own
    // allocations distinct; it changes nothing the product does and weakens no case
    // (every case still binds a real loopback socket and every assertion is untouched).
    // Same in-process registry as `chain_ready.rs`.
    static TAKEN: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();
    loop {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        let fresh = TAKEN
            .get_or_init(|| Mutex::new(BTreeSet::new()))
            .lock()
            .expect("free port set")
            .insert(port);
        if fresh {
            return port;
        }
    }
}

async fn sleep_until_std(deadline: Instant) {
    let now = Instant::now();
    if deadline > now {
        tokio::time::sleep(deadline - now).await;
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// The deterministic UDP payload for one sequence number.
///
/// Layout: `seq u32 LE`, `seed_low u32 LE`, then 1008 pattern bytes
/// `(seq*31 + idx*17 + seed_low) & 0xff` for `idx` in `0..1008`.
fn udp_payload(seq: u32, payload_len: usize) -> Vec<u8> {
    let mut payload = vec![0u8; payload_len];
    payload[0..4].copy_from_slice(&seq.to_le_bytes());
    payload[4..8].copy_from_slice(&SEED_LOW.to_le_bytes());
    for (index, byte) in payload[8..].iter_mut().enumerate() {
        *byte = udp_pattern_byte(seq, index);
    }
    payload
}

fn udp_pattern_byte(seq: u32, index: usize) -> u8 {
    (seq.wrapping_mul(31)
        .wrapping_add((index as u32).wrapping_mul(17))
        .wrapping_add(SEED_LOW)) as u8
}

/// One byte of the concurrent TCP stream, as a function of its absolute offset.
fn tcp_pattern_byte(offset: u64) -> u8 {
    let value = offset
        .wrapping_mul(31)
        .wrapping_add(u64::from(SEED_LOW))
        .wrapping_add((offset >> 8) & 0xff);
    value as u8
}

/// The deterministic 0..2 ms pacing jitter of sequence number `seq`.
fn pacing_jitter_micros(seq: u32) -> u64 {
    let mut mixed = (SEED as u32) ^ seq.wrapping_mul(0x9E37_79B9);
    mixed ^= mixed << 13;
    mixed ^= mixed >> 17;
    mixed ^= mixed << 5;
    u64::from(mixed % 2000)
}

/// The percentile of an already sorted ascending sample, if any.
fn percentile(sorted: &[u64], percent: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let index = (sorted.len() * percent / 100).min(sorted.len() - 1);
    Some(sorted[index])
}

fn json_field(fields: &mut Vec<String>, name: &str, value: impl std::fmt::Display) {
    fields.push(format!("\"{name}\":{value}"));
}

fn json_field_str(fields: &mut Vec<String>, name: &str, value: &str) {
    fields.push(format!("\"{name}\":\"{}\"", json_escape(value)));
}

/// Escapes the small set of characters that can appear in the observation strings.
fn json_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

// ---------------------------------------------------------------------------
// Real loopback UDP target: counts, validates, records arrival instants.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct UdpTargetState {
    /// The arrival instant of each sequence number, `None` until it arrives.
    recv_at: Vec<Option<Instant>>,
    /// The largest sequence number admitted so far, for the arrival-order inversion
    /// count. UDP itself promises no order; this is an observation, not a threshold.
    max_seq: Option<u32>,
}

struct UdpTarget {
    addr: SocketAddr,
    payload_len: usize,
    expected_count: usize,
    received: AtomicUsize,
    distinct_received: AtomicUsize,
    other: AtomicUsize,
    other_first_len: AtomicUsize,
    other_first_dir: AtomicUsize,
    bad_pattern: AtomicUsize,
    tag_mismatch: AtomicUsize,
    duplicate: AtomicUsize,
    reorder: AtomicUsize,
    state: Mutex<UdpTargetState>,
    paused: AtomicBool,
    pause_actual_ms: AtomicU64,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl UdpTarget {
    /// One datagram entered this socket. Whole-datagram validation only: a torn or
    /// spliced payload shows up as `bad_pattern`/`other` rather than being counted.
    fn record(&self, datagram: &[u8]) {
        if datagram.len() != self.payload_len {
            // The first unexpected length and the direction that produced it are kept
            // so a failure can name the size instead of only saying "unexpected".
            let _ = self.other_first_len.compare_exchange(
                0,
                datagram.len(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            self.other.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let seq = u32::from_le_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        let seed_low = u32::from_le_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
        if seed_low != SEED_LOW {
            self.tag_mismatch.fetch_add(1, Ordering::SeqCst);
            return;
        }
        if seq as usize >= self.expected_count {
            self.other_first_dir.store(1, Ordering::SeqCst);
            self.other.fetch_add(1, Ordering::SeqCst);
            return;
        }
        for (index, byte) in datagram[8..].iter().enumerate() {
            if *byte != udp_pattern_byte(seq, index) {
                self.bad_pattern.fetch_add(1, Ordering::SeqCst);
                return;
            }
        }
        let now = Instant::now();
        self.received.fetch_add(1, Ordering::SeqCst);
        let mut state = self.state.lock().expect("udp target state");
        if state.recv_at[seq as usize].is_some() {
            drop(state);
            self.duplicate.fetch_add(1, Ordering::SeqCst);
            return;
        }
        if let Some(max) = state.max_seq {
            if seq < max {
                self.reorder.fetch_add(1, Ordering::SeqCst);
            }
        }
        state.max_seq = Some(state.max_seq.map_or(seq, |max| max.max(seq)));
        state.recv_at[seq as usize] = Some(now);
        drop(state);
        self.distinct_received.fetch_add(1, Ordering::SeqCst);
    }

    fn arrivals(&self) -> Vec<Option<Instant>> {
        self.state.lock().expect("udp target state").recv_at.clone()
    }
}

async fn spawn_udp_target(
    expected_count: usize,
    payload_len: usize,
    initially_paused: bool,
) -> Arc<UdpTarget> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind the UDP target");
    let addr = socket.local_addr().expect("udp target addr");
    let target = Arc::new(UdpTarget {
        addr,
        payload_len,
        expected_count,
        received: AtomicUsize::new(0),
        distinct_received: AtomicUsize::new(0),
        other: AtomicUsize::new(0),
        other_first_len: AtomicUsize::new(0),
        other_first_dir: AtomicUsize::new(0),
        bad_pattern: AtomicUsize::new(0),
        tag_mismatch: AtomicUsize::new(0),
        duplicate: AtomicUsize::new(0),
        reorder: AtomicUsize::new(0),
        state: Mutex::new(UdpTargetState {
            recv_at: vec![None; expected_count],
            max_seq: None,
        }),
        paused: AtomicBool::new(initially_paused),
        pause_actual_ms: AtomicU64::new(0),
        task: Mutex::new(None),
    });
    let task_target = Arc::clone(&target);
    let handle = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            if task_target.paused.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            match timeout(Duration::from_millis(100), socket.recv_from(&mut buffer)).await {
                Ok(Ok((len, _source))) => task_target.record(&buffer[..len]),
                Ok(Err(_)) => break,
                // The 100 ms poll re-checks the pause flag; it is not a deadline.
                Err(_) => {}
            }
        }
    });
    target.task.lock().expect("udp target task").replace(handle);
    target
}

impl UdpTarget {
    fn stop(&self) {
        if let Some(handle) = self.task.lock().expect("udp target task").take() {
            handle.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Real loopback TCP sink: validates the whole byte pattern, answers a digest.
// ---------------------------------------------------------------------------

struct TcpSink {
    addr: SocketAddr,
    accepts: AtomicUsize,
    received: AtomicU64,
    pattern_ok: AtomicBool,
    eof: AtomicBool,
    finished: AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
}

async fn spawn_tcp_sink() -> Arc<TcpSink> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the TCP sink");
    let addr = listener.local_addr().expect("tcp sink addr");
    let sink = Arc::new(TcpSink {
        addr,
        accepts: AtomicUsize::new(0),
        received: AtomicU64::new(0),
        pattern_ok: AtomicBool::new(true),
        eof: AtomicBool::new(false),
        finished: AtomicBool::new(false),
        task: Mutex::new(None),
    });
    let task_sink = Arc::clone(&sink);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            task_sink.accepts.fetch_add(1, Ordering::SeqCst);
            let connection_sink = Arc::clone(&task_sink);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
                let mut count: u64 = 0;
                let mut sum: u64 = 0;
                let mut fnv: u64 = FNV_INIT;
                let mut pattern_ok = true;
                let mut eof = false;
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(read) => {
                            for byte in &buffer[..read] {
                                if *byte != tcp_pattern_byte(count) {
                                    pattern_ok = false;
                                }
                                sum = sum.wrapping_add(u64::from(*byte));
                                fnv = (fnv ^ u64::from(*byte)).wrapping_mul(FNV_PRIME);
                                count += 1;
                            }
                        }
                        Err(_) => break,
                    }
                }
                connection_sink.received.fetch_max(count, Ordering::SeqCst);
                connection_sink.eof.store(eof, Ordering::SeqCst);
                connection_sink
                    .pattern_ok
                    .fetch_and(pattern_ok, Ordering::SeqCst);
                let mut summary = [0u8; 32];
                summary[0..8].copy_from_slice(&count.to_le_bytes());
                summary[8..16].copy_from_slice(&sum.to_le_bytes());
                summary[16..24].copy_from_slice(&fnv.to_le_bytes());
                summary[24] = u8::from(pattern_ok);
                let _ = socket.write_all(&summary).await;
                let _ = socket.flush().await;
                let _ = socket.shutdown().await;
                connection_sink.finished.store(true, Ordering::SeqCst);
            });
        }
    });
    sink.task.lock().expect("tcp sink task").replace(handle);
    sink
}

impl TcpSink {
    fn stop(&self) {
        if let Some(handle) = self.task.lock().expect("tcp sink task").take() {
            handle.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Test-local HTTP delay proxy: a real per-request loopback forwarder.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct HoldRecord {
    hit: Instant,
    released: Instant,
}

#[derive(Default)]
struct ProxyObservation {
    connections: AtomicUsize,
    post_requests: AtomicUsize,
    chunked_posts: AtomicUsize,
    data_size_posts: AtomicUsize,
    held_bytes: AtomicUsize,
    forward_errors: AtomicUsize,
    holds: Mutex<Vec<HoldRecord>>,
}

/// Starts the per-request proxy in front of `hub`, holding data-sized POSTs while
/// `armed` is set. Everything is forwarded; nothing is dropped or answered locally.
///
/// The shipped carrier sends its accounted data batches as a `reqwest::Body` wrapped
/// owned body, which goes on the wire **chunked** (no `Content-Length`). A fault rule
/// keyed on `Content-Length` would therefore miss the real data lane and silently
/// measure the control lane instead, so this proxy reads and reassembles either
/// request framing before deciding. The hold delays the *forwarding of the whole
/// body* by 1500 ms: the Hub sees exactly the same bytes, 1500 ms later.
async fn start_delay_proxy(
    hub: SocketAddr,
    armed: Arc<AtomicBool>,
    observation: Arc<ProxyObservation>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the delay proxy");
    let addr = listener.local_addr().expect("delay proxy addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let armed = Arc::clone(&armed);
            let observation = Arc::clone(&observation);
            tokio::spawn(async move {
                let Some(head) = read_head(&mut client).await else {
                    return;
                };
                observation.connections.fetch_add(1, Ordering::SeqCst);
                let is_post = String::from_utf8_lossy(&head).starts_with("POST ");
                if is_post {
                    observation.post_requests.fetch_add(1, Ordering::SeqCst);
                }
                // The request body, already reassembled into the exact bytes to
                // forward: `Content-Length`-framed, chunked (wire bytes kept verbatim)
                // or absent.
                let body = match request_body(&head) {
                    BodyFraming::Length(length) => {
                        if length > MAX_REQUEST_BODY {
                            observation.forward_errors.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let mut body = vec![0u8; length];
                        if client.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        body
                    }
                    BodyFraming::Chunked => {
                        observation.chunked_posts.fetch_add(1, Ordering::SeqCst);
                        match read_chunked_wire(&mut client, MAX_REQUEST_BODY).await {
                            Some(body) => body,
                            None => {
                                observation.forward_errors.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                        }
                    }
                    BodyFraming::None => Vec::new(),
                };
                let data_sized = body.len() >= DATA_BODY_THRESHOLD;
                if is_post && data_sized {
                    observation.data_size_posts.fetch_add(1, Ordering::SeqCst);
                }
                if data_sized && armed.load(Ordering::SeqCst) {
                    observation
                        .held_bytes
                        .fetch_add(body.len(), Ordering::SeqCst);
                    let hit = Instant::now();
                    tokio::time::sleep(FAULT_HOLD).await;
                    let released = Instant::now();
                    observation
                        .holds
                        .lock()
                        .expect("proxy holds")
                        .push(HoldRecord { hit, released });
                }
                let Ok(mut upstream) = TcpStream::connect(hub).await else {
                    observation.forward_errors.fetch_add(1, Ordering::SeqCst);
                    return;
                };
                if upstream.write_all(&head).await.is_err()
                    || upstream.write_all(&body).await.is_err()
                    || upstream.flush().await.is_err()
                {
                    observation.forward_errors.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                if relay_response(&mut upstream, &mut client).await.is_err() {
                    observation.forward_errors.fetch_add(1, Ordering::SeqCst);
                }
                let _ = client.shutdown().await;
            });
        }
    });
    addr
}

/// How one request declares its body.
#[derive(Clone, Copy)]
enum BodyFraming {
    /// `Content-Length: n`.
    Length(usize),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// No body.
    None,
}

/// The request body framing a head declares.
fn request_body(head: &[u8]) -> BodyFraming {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            return BodyFraming::Chunked;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if let Ok(length) = value.trim().parse() {
                return BodyFraming::Length(length);
            }
        }
    }
    BodyFraming::None
}

/// Reads a chunked request body, returning the exact wire bytes to forward.
///
/// `None` means the framing was malformed, the peer went away, or the decoded size
/// exceeded `limit`; the caller drops the connection rather than guessing.
async fn read_chunked_wire(stream: &mut TcpStream, limit: usize) -> Option<Vec<u8>> {
    let mut wire = Vec::new();
    let mut decoded = 0usize;
    loop {
        let size_line = read_line(stream).await?;
        let size_text = String::from_utf8_lossy(&size_line);
        let size_token = size_text.trim().split(';').next()?.trim().to_string();
        let size = usize::from_str_radix(&size_token, 16).ok()?;
        wire.extend_from_slice(&size_line);
        if size == 0 {
            // Trailer section, terminated by an empty line; forward it verbatim.
            loop {
                let trailer = read_line(stream).await?;
                wire.extend_from_slice(&trailer);
                if trailer == b"\r\n" {
                    return Some(wire);
                }
            }
        }
        decoded = decoded.checked_add(size)?;
        if decoded > limit {
            return None;
        }
        let mut chunk = vec![0u8; size + 2];
        stream.read_exact(&mut chunk).await.ok()?;
        wire.extend_from_slice(&chunk);
    }
}

/// Reads one CRLF-terminated line, including the terminator.
async fn read_line(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => line.push(byte[0]),
        }
        if line.ends_with(b"\r\n") {
            return Some(line);
        }
        if line.len() > 8 * 1024 {
            return None;
        }
    }
}

/// Relays one HTTP response from `upstream` to `client`.
///
/// The head is sent with `Connection: close`, so one connection carries exactly one
/// request and every per-request decision stays observable. The body is relayed
/// according to its own framing.
async fn relay_response(upstream: &mut TcpStream, client: &mut TcpStream) -> std::io::Result<()> {
    let Some(head) = read_head(upstream).await else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the upstream sent no response head",
        ));
    };
    client.write_all(&with_connection_close(&head)).await?;
    match response_body(&head) {
        BodyFraming::Length(length) => {
            if length > MAX_RESPONSE_BODY {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the response body exceeded the relay bound",
                ));
            }
            let mut body = vec![0u8; length];
            upstream.read_exact(&mut body).await?;
            client.write_all(&body).await?;
            client.flush().await?;
        }
        BodyFraming::Chunked => {
            // Relay the chunk framing verbatim until the terminal chunk and trailers.
            loop {
                let size_line = read_line(upstream).await.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the chunked response ended before its terminal chunk",
                    )
                })?;
                let size_text = String::from_utf8_lossy(&size_line);
                let size_token = size_text
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let size = usize::from_str_radix(&size_token, 16).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "the chunked response declared an invalid chunk size",
                    )
                })?;
                client.write_all(&size_line).await?;
                if size == 0 {
                    loop {
                        let trailer = read_line(upstream).await.ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "the chunked response ended inside its trailer",
                            )
                        })?;
                        client.write_all(&trailer).await?;
                        if trailer == b"\r\n" {
                            client.flush().await?;
                            return Ok(());
                        }
                    }
                }
                let mut chunk = vec![0u8; size + 2];
                upstream.read_exact(&mut chunk).await?;
                client.write_all(&chunk).await?;
                client.flush().await?;
            }
        }
        BodyFraming::None => {
            // No length and no chunking: the body runs to the end of the connection,
            // which is the SSE downlink's shape.
            client.flush().await?;
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                match upstream.read(&mut buffer).await {
                    Ok(0) => return Ok(()),
                    Ok(read) => {
                        client.write_all(&buffer[..read]).await?;
                        client.flush().await?;
                    }
                    Err(error) => {
                        if error.kind() == std::io::ErrorKind::ConnectionReset {
                            return Ok(());
                        }
                        return Err(error);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The response body framing a head declares.
fn response_body(head: &[u8]) -> BodyFraming {
    request_body(head)
}

/// Reads up to and including the blank line that ends a message head.
async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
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

// ---------------------------------------------------------------------------
// SOCKS5 helpers.
// ---------------------------------------------------------------------------

/// A SOCKS5 `CONNECT` that returns the established stream.
async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the node did not accept no-auth",
        ));
    }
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
            format!("the CONNECT was refused with code {:#04x}", reply[1]),
        ));
    }
    Ok(stream)
}

/// The RFC 1928 `UDP ASSOCIATE` handshake: the controlling stream and the relay.
async fn udp_associate(addr: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .expect("connect timed out")
        .expect("connect");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x00], "the node must accept no-auth");
    let mut request = vec![0x05, Command::UdpAssociate.as_u8(), 0x00];
    encode_target(
        &SocksTarget::Ip("127.0.0.1".parse().expect("loopback")),
        &mut request,
    )
    .expect("encode target");
    request.extend_from_slice(&0u16.to_be_bytes());
    stream.write_all(&request).await.expect("request");
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[0], 0x05);
    assert_eq!(
        ReplyCode::from_u8(head[1]),
        Some(ReplyCode::Succeeded),
        "datagram inbound is enabled, so the association must succeed"
    );
    let mut body = [0u8; 6];
    stream.read_exact(&mut body).await.expect("reply body");
    assert_eq!(head[3], 0x01, "the node advertises an IPv4 relay address");
    let bind = SocketAddr::new(
        IpAddr::from([body[0], body[1], body[2], body[3]]),
        u16::from_be_bytes([body[4], body[5]]),
    );
    (stream, bind)
}

fn udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(payload.len() + 16);
    encode_udp_datagram(
        &SocksTarget::Ip(target.ip()),
        target.port(),
        payload,
        &mut wire,
    )
    .expect("encode the UDP datagram");
    wire
}

// ---------------------------------------------------------------------------
// The Real Node/Hub harness, behind the delay proxy.
// ---------------------------------------------------------------------------

struct Harness {
    node: Arc<Node>,
    hub: Arc<Hub>,
    hub_task: JoinHandle<std::io::Result<()>>,
    scratch: PathBuf,
    key_path: PathBuf,
    armed: Arc<AtomicBool>,
    proxy: Arc<ProxyObservation>,
}

impl Harness {
    /// Stops the node, then observes the Hub's own background-task retirement.
    ///
    /// The node's session close is what ends the Hub's per-session owners, so this is
    /// the one place the Hub's task counters can be read after the session is gone.
    /// It is a bounded observation, not a deadline: whatever has not retired inside
    /// the cap is reported as still live.
    async fn shutdown_and_observe(self) -> (usize, wsnet_hub::HubTaskCounts) {
        self.node.shutdown();
        let deadline = Instant::now() + TEARDOWN_CAP;
        loop {
            let counts = self.hub.task_counts();
            if self.hub.session_count() == 0
                && counts.stream_tasks == 0
                && counts.recovery_supervisors == 0
                && counts.carrier_grace_timers == 0
            {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let sessions_after = self.hub.session_count();
        let counts_after = self.hub.task_counts();
        self.hub_task.abort();
        let _ = std::fs::remove_file(&self.key_path);
        let _ = std::fs::remove_dir(&self.scratch);
        (sessions_after, counts_after)
    }

    fn session(&self) -> Arc<HubSession> {
        self.node.session("hub-a").expect("the session is live")
    }
}

/// Starts one real Hub and one real Node behind the test-local delay proxy.
async fn start_harness(ttl_ms: u64) -> Harness {
    let scratch = scratch_dir("hol");
    let key_path = scratch.join("client-a.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");
    let key = toml_path(&key_path);

    let hub_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the Hub");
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
"#
    );
    let server_config =
        ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
    let secrets =
        NodeSecrets::from_server_config(&server_config).expect("the node secrets must load");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let hub_addr: SocketAddr = format!("127.0.0.1:{hub_port}").parse().expect("hub addr");
    let armed = Arc::new(AtomicBool::new(false));
    let proxy = Arc::new(ProxyObservation::default());
    let proxy_addr = start_delay_proxy(hub_addr, Arc::clone(&armed), Arc::clone(&proxy)).await;

    let socks_port = free_port().await;
    let client_toml = format!(
        r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:{socks_port}"
udp_enabled = true
udp_queue_ttl_ms = {ttl_ms}
carrier = "post"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{proxy_port}"
key_id = "a-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#,
        proxy_port = proxy_addr.port()
    );
    let client_config =
        ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
    let node = Node::build(client_config, NodeOptions::default()).expect("the node must build");
    node.start().await.expect("the node must start");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if node
            .session("hub-a")
            .is_some_and(|session| session.is_ready())
        {
            break;
        }
        assert!(Instant::now() < deadline, "the node never reached Ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Harness {
        node,
        hub,
        hub_task,
        scratch,
        key_path,
        armed,
        proxy,
    }
}

// ---------------------------------------------------------------------------
// Load generators.
// ---------------------------------------------------------------------------

struct UdpSendResult {
    attempts: usize,
    sent: usize,
    failures: usize,
    sent_at: Vec<Option<Instant>>,
}

/// Offers every datagram of the fixed load, paced at 200/s with the seeded jitter,
/// or unpaced for the burst cases. `sent_at[seq]` is the instant *just before* the
/// client's `send_to`; the target's arrival instant on the same clock gives the
/// end-to-end latency including that local hand-off.
async fn run_udp_sender(
    socket: Arc<UdpSocket>,
    relay: SocketAddr,
    target: SocketAddr,
    count: u32,
    payload_len: usize,
    paced: bool,
    t0: Instant,
) -> UdpSendResult {
    let mut result = UdpSendResult {
        attempts: 0,
        sent: 0,
        failures: 0,
        sent_at: vec![None; count as usize],
    };
    for seq in 0..count {
        if paced {
            let offset = u64::from(seq) * (1_000_000 / UDP_RATE_HZ) + pacing_jitter_micros(seq);
            sleep_until_std(t0 + Duration::from_micros(offset)).await;
        }
        let payload = udp_payload(seq, payload_len);
        let wire = udp_datagram(target, &payload);
        let offered_at = Instant::now();
        match socket.send_to(&wire, relay).await {
            Ok(_) => {
                result.sent += 1;
                result.sent_at[seq as usize] = Some(offered_at);
            }
            Err(_) => result.failures += 1,
        }
        result.attempts += 1;
    }
    result
}

struct TcpLoadResult {
    offered: usize,
    written: usize,
    write_error: Option<String>,
    summary_ok: bool,
    summary_count: u64,
    summary_sum: u64,
    summary_fnv: u64,
    summary_pattern_ok: bool,
    expected_sum: u64,
    expected_fnv: u64,
    eof: bool,
    stray_after_summary: usize,
    read_error: Option<String>,
    reset: bool,
    result: &'static str,
}

/// Writes the fixed TCP byte stream and verifies the sink's digest and EOF.
async fn run_tcp_load(
    stream: TcpStream,
    bytes: usize,
    paced: bool,
    t0: Instant,
    deadline: Instant,
) -> TcpLoadResult {
    let (mut reader, mut writer) = stream.into_split();
    let written_shared = Arc::new(AtomicUsize::new(0));
    let writer_written = Arc::clone(&written_shared);
    let writer_future = async move {
        let mut written = 0usize;
        let mut sum: u64 = 0;
        let mut fnv: u64 = FNV_INIT;
        let mut error: Option<String> = None;
        let mut chunk_index = 0usize;
        let mut offset = 0usize;
        while offset < bytes {
            if paced {
                let due = t0 + TCP_WRITE_INTERVAL * (chunk_index as u32);
                sleep_until_std(due).await;
            }
            let take = (bytes - offset).min(TCP_CHUNK);
            let mut chunk = vec![0u8; take];
            for (index, byte) in chunk.iter_mut().enumerate() {
                let position = (offset + index) as u64;
                let value = tcp_pattern_byte(position);
                *byte = value;
                sum = sum.wrapping_add(u64::from(value));
                fnv = (fnv ^ u64::from(value)).wrapping_mul(FNV_PRIME);
            }
            match writer.write_all(&chunk).await {
                Ok(()) => {
                    written += take;
                    offset += take;
                    chunk_index += 1;
                    writer_written.store(written, Ordering::SeqCst);
                }
                Err(failure) => {
                    error = Some(format!("{failure}"));
                    break;
                }
            }
        }
        if error.is_none() {
            let _ = writer.shutdown().await;
        }
        (written, sum, fnv, error)
    };
    let reader_future = async move {
        let mut summary = [0u8; 32];
        let mut summary_ok = false;
        let mut read_error: Option<String> = None;
        let mut reset = false;
        match reader.read_exact(&mut summary).await {
            Ok(_) => summary_ok = true,
            Err(failure) => {
                reset = failure.kind() == std::io::ErrorKind::ConnectionReset;
                read_error = Some(format!("{failure}"));
            }
        }
        let mut eof = false;
        let mut stray = 0usize;
        if summary_ok {
            let mut buffer = vec![0u8; 4096];
            loop {
                match reader.read(&mut buffer).await {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(read) => stray += read,
                    Err(failure) => {
                        reset = failure.kind() == std::io::ErrorKind::ConnectionReset;
                        read_error = Some(format!("{failure}"));
                        break;
                    }
                }
            }
        }
        (summary, summary_ok, eof, stray, read_error, reset)
    };
    let joined = timeout(remaining(deadline), async {
        tokio::join!(writer_future, reader_future)
    })
    .await;
    match joined {
        Ok((
            (written, sum, fnv, write_error),
            (summary, summary_ok, eof, stray, read_error, reset),
        )) => {
            let summary_count = u64::from_le_bytes(summary[0..8].try_into().expect("digest"));
            let summary_sum = u64::from_le_bytes(summary[8..16].try_into().expect("digest"));
            let summary_fnv = u64::from_le_bytes(summary[16..24].try_into().expect("digest"));
            let summary_pattern_ok = summary[24] != 0;
            let digest_ok = summary_ok
                && summary_count == bytes as u64
                && summary_sum == sum
                && summary_fnv == fnv
                && summary_pattern_ok;
            let result = if digest_ok
                && eof
                && stray == 0
                && write_error.is_none()
                && read_error.is_none()
                && written == bytes
            {
                "complete"
            } else if reset {
                "reset"
            } else {
                "error"
            };
            TcpLoadResult {
                offered: bytes,
                written,
                write_error,
                summary_ok,
                summary_count,
                summary_sum,
                summary_fnv,
                summary_pattern_ok,
                expected_sum: sum,
                expected_fnv: fnv,
                eof,
                stray_after_summary: stray,
                read_error,
                reset,
                result,
            }
        }
        Err(_) => TcpLoadResult {
            offered: bytes,
            written: written_shared.load(Ordering::SeqCst),
            write_error: None,
            summary_ok: false,
            summary_count: 0,
            summary_sum: 0,
            summary_fnv: 0,
            summary_pattern_ok: false,
            expected_sum: 0,
            expected_fnv: 0,
            eof: false,
            stray_after_summary: 0,
            read_error: None,
            reset: false,
            result: "timeout",
        },
    }
}

// ---------------------------------------------------------------------------
// Internal ~10 ms queue sampling.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PeakSampler {
    data_queued: AtomicU64,
    control_queued: AtomicU64,
    route_queued: AtomicI64,
    post_parked: AtomicU64,
    inbound_in_flight: AtomicU64,
    inbound_staged: AtomicU64,
    hub_data_queued: AtomicU64,
    samples: AtomicUsize,
    stop: AtomicBool,
}

async fn run_sampler(
    session: Arc<HubSession>,
    node: Arc<Node>,
    hub: Arc<Hub>,
    sampler: Arc<PeakSampler>,
) {
    while !sampler.stop.load(Ordering::SeqCst) {
        let residency = session.residency_snapshot();
        sampler
            .data_queued
            .fetch_max(residency.data_queued_bytes, Ordering::SeqCst);
        sampler
            .control_queued
            .fetch_max(residency.control_queued_bytes, Ordering::SeqCst);
        let route = node.udp_route_stats();
        sampler
            .route_queued
            .fetch_max(route.queued, Ordering::SeqCst);
        let post = session.post_lane_counts();
        sampler.post_parked.fetch_max(
            post.control_parked_depth.max(post.data_parked_depth) as u64,
            Ordering::SeqCst,
        );
        let inbound = session.inbound_residency();
        sampler
            .inbound_in_flight
            .fetch_max(inbound.in_flight_bytes as u64, Ordering::SeqCst);
        sampler
            .inbound_staged
            .fetch_max(inbound.staged_bytes as u64, Ordering::SeqCst);
        if let Some(hub_residency) = hub.residency_snapshot("client-a") {
            sampler
                .hub_data_queued
                .fetch_max(hub_residency.engine.data_queued_bytes, Ordering::SeqCst);
        }
        sampler.samples.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// The case matrix.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct CaseSpec {
    case: &'static str,
    ttl_ms: u64,
    carrier_fault: bool,
    udp_count: u32,
    udp_payload: usize,
    udp_paced: bool,
    tcp_bytes: usize,
    tcp_paced: bool,
    target_pause_ms: u64,
    late_over_ttl_expected: bool,
}

/// The one matrix row for a case id.
fn spec_for(case: &str) -> CaseSpec {
    case_specs()
        .into_iter()
        .find(|spec| spec.case == case)
        .unwrap_or_else(|| panic!("unknown case {case}"))
}

fn case_specs() -> [CaseSpec; 7] {
    [
        CaseSpec {
            case: "C1",
            ttl_ms: 1000,
            carrier_fault: false,
            udp_count: 600,
            udp_payload: UDP_PAYLOAD,
            udp_paced: true,
            tcp_bytes: 614_400,
            tcp_paced: true,
            target_pause_ms: 0,
            late_over_ttl_expected: false,
        },
        CaseSpec {
            case: "C2",
            ttl_ms: 1000,
            carrier_fault: true,
            udp_count: 600,
            udp_payload: UDP_PAYLOAD,
            udp_paced: true,
            tcp_bytes: 614_400,
            tcp_paced: true,
            target_pause_ms: 0,
            late_over_ttl_expected: true,
        },
        CaseSpec {
            case: "C3",
            ttl_ms: 100,
            carrier_fault: true,
            udp_count: 600,
            udp_payload: UDP_PAYLOAD,
            udp_paced: true,
            tcp_bytes: 614_400,
            tcp_paced: true,
            target_pause_ms: 0,
            late_over_ttl_expected: true,
        },
        CaseSpec {
            case: "C4",
            ttl_ms: 5000,
            carrier_fault: true,
            udp_count: 600,
            udp_payload: UDP_PAYLOAD,
            udp_paced: true,
            tcp_bytes: 614_400,
            tcp_paced: true,
            target_pause_ms: 0,
            late_over_ttl_expected: false,
        },
        CaseSpec {
            case: "C5a",
            ttl_ms: 1000,
            carrier_fault: false,
            udp_count: 200,
            udp_payload: UDP_PAYLOAD,
            udp_paced: false,
            tcp_bytes: 204_800,
            tcp_paced: false,
            target_pause_ms: 0,
            late_over_ttl_expected: false,
        },
        CaseSpec {
            case: "C5b",
            ttl_ms: 1000,
            carrier_fault: false,
            udp_count: 64,
            udp_payload: UDP_PAYLOAD_BIG,
            udp_paced: false,
            tcp_bytes: 1_048_576,
            tcp_paced: false,
            target_pause_ms: 0,
            late_over_ttl_expected: false,
        },
        CaseSpec {
            case: "C6",
            ttl_ms: 1000,
            carrier_fault: false,
            udp_count: 300,
            udp_payload: UDP_PAYLOAD,
            udp_paced: true,
            tcp_bytes: 307_200,
            tcp_paced: true,
            target_pause_ms: 1500,
            late_over_ttl_expected: false,
        },
    ]
}

// ---------------------------------------------------------------------------
// One complete measurement case.
// ---------------------------------------------------------------------------

fn repeat_index() -> usize {
    std::env::var("R17_REPEAT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
}

async fn run_case(spec: CaseSpec) {
    init_tracing();
    let repeat = repeat_index();
    let harness = start_harness(spec.ttl_ms).await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    let udp_target = spawn_udp_target(
        spec.udp_count as usize,
        spec.udp_payload,
        spec.target_pause_ms > 0,
    )
    .await;
    let tcp_target = spawn_tcp_sink().await;

    // Both real flows exist before the measurement window starts: the TCP stream is
    // established (the Hub really dialled the sink), and the UDP association is
    // admitted. Their session/route Open is then not part of the load window.
    let tcp_stream = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", tcp_target.addr.port()),
    )
    .await
    .expect("the TCP SOCKS CONNECT timed out")
    .expect("the TCP SOCKS CONNECT must succeed");
    let (control, relay) = timeout(Duration::from_secs(10), udp_associate(socks))
        .await
        .expect("the UDP ASSOCIATE timed out");

    let session = harness.session();
    let sampler = Arc::new(PeakSampler::default());
    let sampler_task = tokio::spawn(run_sampler(
        Arc::clone(&session),
        Arc::clone(&harness.node),
        Arc::clone(&harness.hub),
        Arc::clone(&sampler),
    ));

    let t0 = Instant::now();
    let deadline = t0 + CASE_BUDGET;

    if spec.target_pause_ms > 0 {
        let paused_target = Arc::clone(&udp_target);
        let pause = spec.target_pause_ms;
        tokio::spawn(async move {
            sleep_until_std(t0 + Duration::from_millis(pause)).await;
            let elapsed = t0.elapsed().as_millis() as u64;
            paused_target
                .pause_actual_ms
                .store(elapsed, Ordering::SeqCst);
            paused_target.paused.store(false, Ordering::SeqCst);
        });
    }
    if spec.carrier_fault {
        let armed = Arc::clone(&harness.armed);
        tokio::spawn(async move {
            sleep_until_std(t0 + FAULT_ARM_AFTER).await;
            armed.store(true, Ordering::SeqCst);
            sleep_until_std(t0 + FAULT_DISARM_AFTER).await;
            armed.store(false, Ordering::SeqCst);
        });
    }

    let client_socket = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind the UDP client"),
    );
    let udp_task = tokio::spawn(run_udp_sender(
        Arc::clone(&client_socket),
        relay,
        udp_target.addr,
        spec.udp_count,
        spec.udp_payload,
        spec.udp_paced,
        t0,
    ));
    let tcp_task = tokio::spawn(run_tcp_load(
        tcp_stream,
        spec.tcp_bytes,
        spec.tcp_paced,
        t0,
        deadline,
    ));

    let udp_result = match timeout(remaining(deadline), udp_task).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => panic!("the UDP sender task failed: {error}"),
        Err(_) => panic!("the UDP load exceeded the case budget"),
    };
    let tcp_result = match timeout(remaining(deadline), tcp_task).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => panic!("the TCP load task failed: {error}"),
        Err(_) => panic!("the TCP load exceeded the case budget"),
    };
    let load_ms = t0.elapsed().as_millis();

    // Settle: no *owned* route-queued datagram, no parked POST body, and no new
    // target arrival for 500 ms, bounded by the 5 s cap.
    //
    // `queued > 0` with `live_routes == 0` is not work that can still be served:
    // nothing owns the slot. That state is reported (`queued_final`), not waited on,
    // so a gauge residue cannot masquerade as an in-flight datagram or stall the cap.
    let settle_start = Instant::now();
    let mut last_arrivals = 0usize;
    let mut quiet_since: Option<Instant> = None;
    loop {
        let route = harness.node.udp_route_stats();
        let post = session.post_lane_counts();
        let arrivals = udp_target.distinct_received.load(Ordering::SeqCst);
        let queue_owned = route.queued > 0 && route.live_routes > 0;
        let quiet = !queue_owned
            && post.data_parked_depth == 0
            && post.control_parked_depth == 0
            && arrivals == last_arrivals;
        if quiet {
            let since = quiet_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= QUIET_WINDOW {
                break;
            }
        } else {
            quiet_since = None;
        }
        last_arrivals = arrivals;
        if settle_start.elapsed() >= SETTLE_CAP {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let settle_ms = settle_start.elapsed().as_millis();

    sampler.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let post_settled = session.post_lane_counts();
    let inbound_settled = session.inbound_residency();
    let hub_residency_settled = harness
        .hub
        .residency_snapshot("client-a")
        .expect("the Hub session residency");

    let arrivals = udp_target.arrivals();
    let target_received = udp_target.received.load(Ordering::SeqCst);
    let target_distinct = udp_target.distinct_received.load(Ordering::SeqCst);
    let target_other = udp_target.other.load(Ordering::SeqCst);
    let target_other_first_len = udp_target.other_first_len.load(Ordering::SeqCst);
    let target_other_first_dir = udp_target.other_first_dir.load(Ordering::SeqCst);
    let target_bad_pattern = udp_target.bad_pattern.load(Ordering::SeqCst);
    let target_tag_mismatch = udp_target.tag_mismatch.load(Ordering::SeqCst);
    let target_duplicate = udp_target.duplicate.load(Ordering::SeqCst);
    let target_reorder = udp_target.reorder.load(Ordering::SeqCst);
    let pause_actual_ms = udp_target.pause_actual_ms.load(Ordering::SeqCst);
    let tcp_target_received = tcp_target.received.load(Ordering::SeqCst);
    let tcp_target_pattern_ok = tcp_target.pattern_ok.load(Ordering::SeqCst);
    let tcp_target_eof = tcp_target.eof.load(Ordering::SeqCst);
    let tcp_sink_finished = tcp_target.finished.load(Ordering::SeqCst);
    let tcp_accepts = tcp_target.accepts.load(Ordering::SeqCst);

    // The UDP association is closed by the application (the controlling TCP goes
    // away), and the case waits for every owner to exit rather than assuming it.
    //
    // The wait covers the engine's two outbound lanes as well, because "every stream
    // owner exited" is *not* the same instant as "the lane is already empty": a
    // record the engine had already sealed and queued stays charged against the lane
    // budget (its `OwnedSemaphorePermit` lives inside the queued `Outbound`) until
    // the carrier's own writer takes it, which is the write that happens *after* the
    // owner dropped. Measured (R18P, 12 rounds): the residue is 89 B on the bulk lane
    // and it returns to 0 within 5–6 ms of the last owner exit; sampling the gauge at
    // the instant the owners are gone therefore reported the queue, not a leak. This
    // is the same bounded drain wait `r08_residency_fairness` uses before it asserts
    // the lane's baseline, and the assertion below still demands exactly zero — the
    // wait changes when the number is read, not what it must be.
    drop(control);
    drop(client_socket);
    let teardown_start = Instant::now();
    loop {
        let route = harness.node.udp_route_stats();
        let streams = session.stream_count();
        let hub_streams = harness.hub.active_stream_task_count();
        let lanes = session.residency_snapshot();
        if route.live_routes == 0
            && route.routes_opened == route.routes_exited
            && route.targets == 0
            && streams == 0
            && hub_streams == 0
            && lanes.data_queued_bytes == 0
            && lanes.control_queued_bytes == 0
        {
            break;
        }
        if teardown_start.elapsed() >= TEARDOWN_CAP {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let teardown_ms = teardown_start.elapsed().as_millis();

    let route_final = harness.node.udp_route_stats();
    let socks_final = harness.node.socks_stats().expect("the SOCKS5 stats");
    let residency_final = session.residency_snapshot();
    let inbound_final = session.inbound_residency();
    let node_streams_final = session.stream_count();
    let hub_stream_tasks_final = harness.hub.active_stream_task_count();
    let hub_tasks_final = harness.hub.task_counts();
    let hub_auth_final = harness.hub.auth_open_counts();
    let hub_session_count = harness.hub.session_count();
    let wall_ms = t0.elapsed().as_millis();

    // Latency from the client's local offer to the real target's arrival.
    let mut latencies_us: Vec<u64> = Vec::new();
    let mut late_over_ttl = 0usize;
    let ttl_us = spec.ttl_ms * 1000;
    for (seq, arrival) in arrivals.iter().enumerate() {
        if let (Some(sent), Some(arrival)) = (udp_result.sent_at[seq], *arrival) {
            let latency = arrival.saturating_duration_since(sent).as_micros() as u64;
            latencies_us.push(latency);
            if latency > ttl_us {
                late_over_ttl += 1;
            }
        }
    }
    latencies_us.sort_unstable();
    let p50 = percentile(&latencies_us, 50);
    let p90 = percentile(&latencies_us, 90);
    let max_latency = latencies_us.last().copied();

    // Drop taxonomy. The shared counters count two queues each; subtracting the
    // route sub-view leaves the relay-queue contribution. The two views are never
    // summed as independent events.
    let socks_overflow = socks_final.get(Counter::UdpQueueOverflowDropped);
    let socks_ttl = socks_final.get(Counter::UdpTtlExpiredDropped);
    let route_overflow = route_final.queue_overflow_dropped;
    let route_ttl = route_final.ttl_expired;
    let relay_overflow = socks_overflow.saturating_sub(route_overflow);
    let relay_ttl = socks_ttl.saturating_sub(route_ttl);
    let counter_view_consistent = socks_overflow >= route_overflow && socks_ttl >= route_ttl;
    let counted_drops = relay_overflow
        .saturating_add(relay_ttl)
        .saturating_add(route_overflow)
        .saturating_add(route_ttl)
        .saturating_add(route_final.route_closed_dropped);
    let offered = udp_result.sent as u64;
    let residual = offered as i64 - target_distinct as i64 - counted_drops as i64;
    // How many datagrams each frozen §7.4 queue bound can hold at this payload size.
    // The relay queue enforces BOTH a count (32) and a byte bound (256 KiB); at
    // 16 KiB payloads the byte bound (16 items) is the tighter one. The node route
    // queue is count-bounded only (mpsc capacity 32).
    let route_count_bound_items = MAX_QUEUED_DATAGRAMS as u64;
    let relay_byte_bound_items =
        (wsnet_limits::MAX_QUEUED_DATAGRAM_BYTES as u64) / (spec.udp_payload as u64).max(1);
    // A route that returns keeps its mapping dropped, so the next datagram for the
    // target opens a fresh route. `routes_opened - 1` is therefore the number of
    // route-send failures that happened (each one costs one uncounted datagram: no
    // product counter records the datagram whose send was refused — G4).
    let route_open_churn = route_final.routes_opened.saturating_sub(1);
    let cap_attribution = {
        let mut parts: Vec<&str> = Vec::new();
        if route_final.queue_overflow_dropped > 0 {
            parts.push("route_count_cap");
        }
        if relay_overflow > 0 && relay_byte_bound_items < route_count_bound_items {
            // The relay queue's byte bound is the tighter one at this payload size,
            // so an overflow there cannot have been its count bound.
            parts.push("relay_byte_cap");
        } else if relay_overflow > 0 {
            parts.push("relay_queue_overflow_bound_not_isolated");
        }
        if route_final.ttl_expired > 0 || relay_ttl > 0 {
            parts.push("ttl_expiry");
        }
        if route_open_churn > 0 {
            parts.push("route_send_refused_uncounted");
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(",")
        }
    };
    let holds = harness.proxy.holds.lock().expect("proxy holds").clone();
    let hold_max_ms = holds
        .iter()
        .map(|record| {
            record
                .released
                .saturating_duration_since(record.hit)
                .as_millis() as u64
        })
        .max()
        .unwrap_or(0);
    let first_hit_ms = holds
        .first()
        .map(|record| record.hit.saturating_duration_since(t0).as_millis() as u64)
        .unwrap_or(0);
    let first_release_ms = holds
        .first()
        .map(|record| record.released.saturating_duration_since(t0).as_millis() as u64)
        .unwrap_or(0);
    let last_release_ms = holds
        .last()
        .map(|record| record.released.saturating_duration_since(t0).as_millis() as u64)
        .unwrap_or(0);
    // The proxy's own counters, read before the harness is consumed.
    let proxy_data_size_posts = harness.proxy.data_size_posts.load(Ordering::SeqCst);
    let proxy_post_requests = harness.proxy.post_requests.load(Ordering::SeqCst);
    let proxy_chunked_posts = harness.proxy.chunked_posts.load(Ordering::SeqCst);
    let proxy_held_bytes = harness.proxy.held_bytes.load(Ordering::SeqCst);
    let proxy_connections = harness.proxy.connections.load(Ordering::SeqCst);
    let proxy_forward_errors = harness.proxy.forward_errors.load(Ordering::SeqCst);

    // The node is stopped here, and the Hub's own task retirement is observed after
    // the session is gone. Everything above is already copied into local figures.
    let (hub_sessions_after_shutdown, hub_tasks_after_shutdown) =
        harness.shutdown_and_observe().await;
    udp_target.stop();
    tcp_target.stop();
    sampler_task.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Per-datagram raw evidence first: the runner preserves it even if an assertion
    // below fails.
    for (seq, offered_at) in udp_result.sent_at.iter().enumerate() {
        let arrival = arrivals[seq];
        let latency = match (offered_at, arrival) {
            (Some(sent), Some(arrival)) => {
                format!("{}", arrival.saturating_duration_since(*sent).as_micros())
            }
            _ => "-1".to_string(),
        };
        println!(
            "R17_PKT {{\"case\":\"{}\",\"repeat\":{},\"seq\":{},\"attempted\":true,\"sent\":{},\"recv\":{},\"lat_us\":{}}}",
            spec.case,
            repeat,
            seq,
            offered_at.is_some(),
            arrival.is_some(),
            latency
        );
    }

    let mut fields: Vec<String> = Vec::new();
    json_field_str(&mut fields, "schema", "wsnet-r17-raw/1");
    json_field_str(&mut fields, "case", spec.case);
    json_field(&mut fields, "repeat", repeat);
    json_field_str(&mut fields, "seed", &format!("0x{SEED:012x}"));
    json_field(&mut fields, "seed_low", SEED_LOW);
    json_field(&mut fields, "ttl_ms", spec.ttl_ms);
    json_field(&mut fields, "payload_bytes", spec.udp_payload);
    json_field(&mut fields, "rate_hz", UDP_RATE_HZ);
    json_field(&mut fields, "udp_paced", spec.udp_paced);
    json_field(&mut fields, "carrier_fault", spec.carrier_fault);
    json_field(&mut fields, "target_pause_ms", spec.target_pause_ms);
    json_field(&mut fields, "pause_actual_ms", pause_actual_ms);
    json_field(&mut fields, "udp_attempts", udp_result.attempts);
    json_field(&mut fields, "udp_sent", udp_result.sent);
    json_field(&mut fields, "udp_send_failures", udp_result.failures);
    json_field(&mut fields, "offered", offered);
    json_field(&mut fields, "target_received", target_received);
    json_field(&mut fields, "target_distinct", target_distinct);
    json_field(&mut fields, "target_other", target_other);
    json_field(
        &mut fields,
        "target_other_first_len",
        target_other_first_len,
    );
    json_field(
        &mut fields,
        "target_other_first_dir",
        target_other_first_dir,
    );
    json_field(&mut fields, "target_bad_pattern", target_bad_pattern);
    json_field(&mut fields, "target_tag_mismatch", target_tag_mismatch);
    json_field(&mut fields, "target_dup", target_duplicate);
    json_field(&mut fields, "target_reorder", target_reorder);
    json_field(
        &mut fields,
        "lat_p50_us",
        p50.map(|value| value as i64).unwrap_or(-1),
    );
    json_field(
        &mut fields,
        "lat_p90_us",
        p90.map(|value| value as i64).unwrap_or(-1),
    );
    json_field(
        &mut fields,
        "lat_max_us",
        max_latency.map(|value| value as i64).unwrap_or(-1),
    );
    json_field(&mut fields, "lat_sample_count", latencies_us.len());
    json_field(&mut fields, "late_over_ttl", late_over_ttl);
    json_field(
        &mut fields,
        "late_over_ttl_expected",
        spec.late_over_ttl_expected,
    );
    json_field(
        &mut fields,
        "socks_udp_relayed",
        socks_final.get(Counter::UdpRelayed),
    );
    json_field(
        &mut fields,
        "socks_udp_replies_sent",
        socks_final.get(Counter::UdpRepliesSent),
    );
    json_field(
        &mut fields,
        "socks_udp_queue_overflow_dropped",
        socks_overflow,
    );
    json_field(&mut fields, "socks_udp_ttl_expired_dropped", socks_ttl);
    json_field(
        &mut fields,
        "socks_udp_target_limit_dropped",
        socks_final.get(Counter::UdpTargetLimitDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_frag_dropped",
        socks_final.get(Counter::UdpFragDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_oversized_dropped",
        socks_final.get(Counter::UdpOversizedDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_malformed_dropped",
        socks_final.get(Counter::UdpMalformedDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_source_mismatch_dropped",
        socks_final.get(Counter::UdpSourceMismatchDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_source_drift_dropped",
        socks_final.get(Counter::UdpSourceDriftDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_unmapped_reply_dropped",
        socks_final.get(Counter::UdpUnmappedReplyDropped),
    );
    json_field(
        &mut fields,
        "socks_udp_unexpected_source_dropped",
        socks_final.get(Counter::UdpUnexpectedSourceDropped),
    );
    json_field(&mut fields, "route_queue_overflow_dropped", route_overflow);
    json_field(&mut fields, "route_ttl_expired", route_ttl);
    json_field(
        &mut fields,
        "route_closed_dropped",
        route_final.route_closed_dropped,
    );
    json_field(&mut fields, "relay_queue_overflow_derived", relay_overflow);
    json_field(&mut fields, "relay_ttl_derived", relay_ttl);
    json_field(
        &mut fields,
        "counter_view_consistent",
        counter_view_consistent,
    );
    json_field(&mut fields, "counted_drops", counted_drops);
    json_field(&mut fields, "residual", residual);
    json_field_str(&mut fields, "cap_attribution", &cap_attribution);
    json_field(&mut fields, "route_open_churn", route_open_churn);
    json_field(
        &mut fields,
        "route_count_bound_items",
        route_count_bound_items,
    );
    json_field(
        &mut fields,
        "relay_byte_bound_items",
        relay_byte_bound_items,
    );
    json_field(&mut fields, "routes_opened", route_final.routes_opened);
    json_field(&mut fields, "routes_exited", route_final.routes_exited);
    json_field(&mut fields, "routes_failed", route_final.routes_failed);
    json_field(
        &mut fields,
        "associations_started",
        route_final.associations_started,
    );
    json_field(&mut fields, "hub_pinned", route_final.hub_pinned);
    json_field(&mut fields, "live_routes_final", route_final.live_routes);
    json_field(&mut fields, "targets_final", route_final.targets);
    json_field(&mut fields, "queued_final", route_final.queued);
    json_field(&mut fields, "peak_queued", route_final.peak_queued);
    json_field(
        &mut fields,
        "route_queued_sampled_peak",
        sampler.route_queued.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "engine_data_queued_peak_bytes",
        sampler.data_queued.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "engine_control_queued_peak_bytes",
        sampler.control_queued.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "engine_data_queued_final_bytes",
        residency_final.data_queued_bytes,
    );
    json_field(
        &mut fields,
        "engine_control_queued_final_bytes",
        residency_final.control_queued_bytes,
    );
    json_field(
        &mut fields,
        "post_data_requests",
        post_settled.data_requests,
    );
    json_field(
        &mut fields,
        "post_control_requests",
        post_settled.control_requests,
    );
    json_field(&mut fields, "post_data_retries", post_settled.data_retries);
    json_field(
        &mut fields,
        "post_control_retries",
        post_settled.control_retries,
    );
    json_field(
        &mut fields,
        "post_data_send_errors",
        post_settled.data_send_errors,
    );
    json_field(
        &mut fields,
        "post_control_send_errors",
        post_settled.control_send_errors,
    );
    json_field(
        &mut fields,
        "post_data_budget_waits",
        post_settled.data_budget_waits,
    );
    json_field(
        &mut fields,
        "post_control_budget_waits",
        post_settled.control_budget_waits,
    );
    json_field(
        &mut fields,
        "post_data_parked_peak",
        post_settled.data_parked_peak,
    );
    json_field(
        &mut fields,
        "post_control_parked_peak",
        post_settled.control_parked_peak,
    );
    json_field(
        &mut fields,
        "post_data_fatal_stops",
        post_settled.data_fatal_stops,
    );
    json_field(
        &mut fields,
        "post_control_fatal_stops",
        post_settled.control_fatal_stops,
    );
    json_field(
        &mut fields,
        "post_sampled_parked_peak",
        sampler.post_parked.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "inbound_in_flight_peak_bytes",
        sampler.inbound_in_flight.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "inbound_staged_peak_bytes",
        sampler.inbound_staged.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "inbound_in_flight_final_bytes",
        inbound_settled.in_flight_bytes,
    );
    json_field(
        &mut fields,
        "inbound_staged_final_bytes",
        inbound_final.staged_bytes,
    );
    json_field(
        &mut fields,
        "hub_engine_data_queued_peak_bytes",
        sampler.hub_data_queued.load(Ordering::SeqCst),
    );
    json_field(
        &mut fields,
        "hub_engine_data_queued_final_bytes",
        hub_residency_settled.engine.data_queued_bytes,
    );
    json_field(&mut fields, "tcp_offered", tcp_result.offered);
    json_field(&mut fields, "tcp_written", tcp_result.written);
    json_field(&mut fields, "tcp_target_received", tcp_target_received);
    json_field(&mut fields, "tcp_summary_count", tcp_result.summary_count);
    json_field(
        &mut fields,
        "tcp_summary_pattern_ok",
        tcp_result.summary_pattern_ok,
    );
    json_field(
        &mut fields,
        "tcp_digest_ok",
        tcp_result.summary_ok
            && tcp_result.summary_count == spec.tcp_bytes as u64
            && tcp_result.summary_sum == tcp_result.expected_sum
            && tcp_result.summary_fnv == tcp_result.expected_fnv
            && tcp_result.summary_pattern_ok,
    );
    json_field(&mut fields, "tcp_target_pattern_ok", tcp_target_pattern_ok);
    json_field(&mut fields, "tcp_target_eof", tcp_target_eof);
    json_field(&mut fields, "tcp_sink_finished", tcp_sink_finished);
    json_field(&mut fields, "tcp_eof", tcp_result.eof);
    json_field(
        &mut fields,
        "tcp_stray_after_summary",
        tcp_result.stray_after_summary,
    );
    json_field(&mut fields, "tcp_accepts", tcp_accepts);
    json_field_str(&mut fields, "tcp_result", tcp_result.result);
    json_field(&mut fields, "tcp_reset", tcp_result.reset);
    json_field_str(
        &mut fields,
        "tcp_write_error",
        tcp_result.write_error.as_deref().unwrap_or(""),
    );
    json_field_str(
        &mut fields,
        "tcp_read_error",
        tcp_result.read_error.as_deref().unwrap_or(""),
    );
    json_field(&mut fields, "fault_armed", spec.carrier_fault);
    json_field(&mut fields, "fault_hits", holds.len());
    json_field(&mut fields, "fault_hold_max_ms", hold_max_ms);
    json_field(&mut fields, "fault_first_hit_ms", first_hit_ms);
    json_field(&mut fields, "fault_first_release_ms", first_release_ms);
    json_field(&mut fields, "fault_last_release_ms", last_release_ms);
    json_field(&mut fields, "fault_data_size_posts", proxy_data_size_posts);
    json_field(&mut fields, "fault_post_requests", proxy_post_requests);
    json_field(&mut fields, "fault_chunked_posts", proxy_chunked_posts);
    json_field(&mut fields, "fault_held_bytes", proxy_held_bytes);
    json_field(&mut fields, "fault_proxy_connections", proxy_connections);
    json_field(
        &mut fields,
        "fault_proxy_forward_errors",
        proxy_forward_errors,
    );
    json_field(
        &mut fields,
        "hub_auth_attempts",
        hub_auth_final.auth_attempts,
    );
    json_field(
        &mut fields,
        "hub_opens_received",
        hub_auth_final.opens_received,
    );
    json_field(&mut fields, "hub_session_count", hub_session_count);
    json_field(
        &mut fields,
        "hub_stream_tasks_final",
        hub_stream_tasks_final,
    );
    json_field(
        &mut fields,
        "hub_task_stream_tasks",
        hub_tasks_final.stream_tasks,
    );
    json_field(
        &mut fields,
        "hub_task_recovery_supervisors",
        hub_tasks_final.recovery_supervisors,
    );
    json_field(
        &mut fields,
        "hub_task_carrier_grace_timers",
        hub_tasks_final.carrier_grace_timers,
    );
    json_field(
        &mut fields,
        "hub_sessions_after_shutdown",
        hub_sessions_after_shutdown,
    );
    json_field(
        &mut fields,
        "hub_task_stream_tasks_after_shutdown",
        hub_tasks_after_shutdown.stream_tasks,
    );
    json_field(
        &mut fields,
        "hub_task_recovery_supervisors_after_shutdown",
        hub_tasks_after_shutdown.recovery_supervisors,
    );
    json_field(
        &mut fields,
        "hub_task_carrier_grace_timers_after_shutdown",
        hub_tasks_after_shutdown.carrier_grace_timers,
    );
    json_field(&mut fields, "node_streams_final", node_streams_final);
    json_field(
        &mut fields,
        "sample_count",
        sampler.samples.load(Ordering::SeqCst),
    );
    json_field(&mut fields, "load_ms", load_ms);
    json_field(&mut fields, "settle_ms", settle_ms);
    json_field(&mut fields, "teardown_ms", teardown_ms);
    json_field(&mut fields, "wall_ms", wall_ms);
    json_field(
        &mut fields,
        "case_budget_ms",
        CASE_BUDGET.as_millis() as u64,
    );
    json_field(&mut fields, "settle_cap_ms", SETTLE_CAP.as_millis() as u64);
    json_field(
        &mut fields,
        "working_set_sample_ms",
        RUNNER_WORKING_SET_SAMPLE_MS,
    );
    let raw_line = format!("R17_RAW {{{}}}", fields.join(","));
    println!("{raw_line}");

    // ------------------------------------------------------------------
    // Structural assertions. No loss-rate, latency or zero-loss threshold.
    // ------------------------------------------------------------------
    let case = spec.case;
    assert_eq!(
        udp_result.attempts, spec.udp_count as usize,
        "{case}: every configured datagram must be attempted"
    );
    assert_eq!(
        udp_result.sent, spec.udp_count as usize,
        "{case}: every client send must succeed (offered load)"
    );
    assert_eq!(
        target_other, 0,
        "{case}: no unexpected-size datagram may arrive"
    );
    assert_eq!(
        target_bad_pattern, 0,
        "{case}: no torn/spliced datagram may arrive (whole-datagram pattern)"
    );
    assert_eq!(
        target_tag_mismatch, 0,
        "{case}: no datagram with a foreign seed tag may arrive"
    );
    assert_eq!(
        target_received, target_distinct,
        "{case}: no duplicate was counted"
    );
    assert_eq!(
        target_duplicate, 0,
        "{case}: no duplicate delivery is allowed"
    );
    assert!(
        target_distinct <= udp_result.sent,
        "{case}: the target cannot receive more datagrams than the client offered"
    );
    let relayed = socks_final.get(Counter::UdpRelayed);
    assert!(
        relayed <= offered,
        "{case}: the SOCKS relay cannot accept more than the client sent"
    );
    assert!(
        target_distinct as u64 <= relayed,
        "{case}: a datagram that reached the target must have been relayed"
    );
    assert!(
        counter_view_consistent,
        "{case}: the shared overflow/TTL counter must cover its route sub-view"
    );
    assert!(
        residual >= 0,
        "{case}: the accounted drops must not exceed the offered load (residual={residual})"
    );
    assert_eq!(
        route_final.routes_opened, route_final.routes_exited,
        "{case}: every opened UDP route must have exited"
    );
    assert_eq!(
        route_final.live_routes, 0,
        "{case}: no live route may remain"
    );
    assert_eq!(
        route_final.targets, 0,
        "{case}: no mapped target may remain"
    );
    // The final gauge is REPORTED, not asserted to zero. A non-zero value with no
    // live route cannot be an in-flight datagram, and the raw `queued_final` field
    // carries the exact number (R17 G4-class gap: a datagram refused by a channel
    // that its receiver is closing is neither delivered nor counted). Asserting a
    // specific residue here would hide that gap behind a tolerance; asserting zero
    // would turn a known counter race into a flaky gate. The bounded-queue property
    // is asserted from `peak_queued` below.
    assert!(
        route_final.queued >= 0,
        "{case}: the route queue gauge cannot go negative"
    );
    assert_eq!(
        route_final.routes_failed, 0,
        "{case}: no route may have failed to open"
    );
    assert!(
        route_final.peak_queued <= MAX_QUEUED_DATAGRAMS as u64,
        "{case}: the sampled route queue peak must respect the frozen 32-datagram bound"
    );
    assert!(
        sampler.route_queued.load(Ordering::SeqCst) <= MAX_QUEUED_DATAGRAMS,
        "{case}: the 10 ms route queue gauge must respect the frozen bound"
    );
    assert_eq!(
        node_streams_final, 0,
        "{case}: all node session streams must have closed"
    );
    assert_eq!(
        hub_stream_tasks_final, 0,
        "{case}: all Hub data-plane stream tasks must have exited"
    );
    assert_eq!(
        residency_final.data_queued_bytes, 0,
        "{case}: the engine data lane must be empty after the streams closed"
    );
    assert_eq!(
        post_settled.data_retries, 0,
        "{case}: the injected fault must not cause a data POST retry"
    );
    assert_eq!(
        post_settled.control_retries, 0,
        "{case}: the injected fault must not cause a control POST retry"
    );
    assert_eq!(
        post_settled.data_send_errors, 0,
        "{case}: no data POST may fail"
    );
    assert_eq!(
        post_settled.control_send_errors, 0,
        "{case}: no control POST may fail"
    );
    assert_eq!(
        post_settled.data_fatal_stops, 0,
        "{case}: the data POST lane must not have stopped"
    );
    assert_eq!(
        post_settled.control_fatal_stops, 0,
        "{case}: the control POST lane must not have stopped"
    );
    assert_eq!(
        hub_auth_final.auth_attempts, 1,
        "{case}: exactly one authentication is expected for the whole case"
    );
    assert_eq!(
        hub_auth_final.opens_received as u64,
        1 + route_final.routes_opened,
        "{case}: the Hub must have dispatched exactly one TCP Open plus one per UDP route open"
    );
    assert_eq!(
        hub_session_count, 1,
        "{case}: the node session must still be live"
    );
    assert_eq!(
        socks_final.get(Counter::UdpRepliesSent),
        0,
        "{case}: the fixture sends no downlink replies"
    );
    for (name, value) in [
        ("UdpFragDropped", socks_final.get(Counter::UdpFragDropped)),
        (
            "UdpMalformedDropped",
            socks_final.get(Counter::UdpMalformedDropped),
        ),
        (
            "UdpOversizedDropped",
            socks_final.get(Counter::UdpOversizedDropped),
        ),
        (
            "UdpSourceMismatchDropped",
            socks_final.get(Counter::UdpSourceMismatchDropped),
        ),
        (
            "UdpSourceDriftDropped",
            socks_final.get(Counter::UdpSourceDriftDropped),
        ),
        (
            "UdpTargetLimitDropped",
            socks_final.get(Counter::UdpTargetLimitDropped),
        ),
        (
            "UdpUnmappedReplyDropped",
            socks_final.get(Counter::UdpUnmappedReplyDropped),
        ),
        (
            "UdpUnexpectedSourceDropped",
            socks_final.get(Counter::UdpUnexpectedSourceDropped),
        ),
    ] {
        assert_eq!(value, 0, "{case}: the fixture must not trigger {name}");
    }
    assert_eq!(
        tcp_result.offered, spec.tcp_bytes,
        "{case}: the TCP load must offer the configured byte count"
    );
    assert_eq!(
        tcp_accepts, 1,
        "{case}: the TCP sink must be dialled exactly once"
    );
    // TCP same-load, same-window: a complete byte stream, or an explicit failure.
    //
    // The R17 contract is "the concurrent TCP stream does not silently lose bytes; an
    // explicit Reset/error/timeout is a FAILURE, never a pass". So a non-complete TCP
    // outcome fails this test on purpose: the raw row still records exactly how it
    // failed (`tcp_result`, `tcp_reset`, `tcp_write_error`, `tcp_read_error`), and the
    // runner classifies the run `natural_fail`. Counting it as green would be the
    // false pass the contract forbids.
    assert_eq!(
        tcp_result.result, "complete",
        "{case}: the concurrent TCP stream must deliver complete bytes and EOF (got {:?}; reset={}, write_error={:?}, read_error={:?})",
        tcp_result.result, tcp_result.reset, tcp_result.write_error, tcp_result.read_error
    );
    assert_eq!(
        tcp_result.written, spec.tcp_bytes,
        "{case}: every TCP byte must be written"
    );
    assert_eq!(
        tcp_result.summary_count, spec.tcp_bytes as u64,
        "{case}: the TCP sink must have received every byte"
    );
    assert_eq!(
        tcp_target_received, spec.tcp_bytes as u64,
        "{case}: the TCP sink's own count must match the offered load"
    );
    assert_eq!(
        tcp_result.summary_sum, tcp_result.expected_sum,
        "{case}: the TCP byte sum must match"
    );
    assert_eq!(
        tcp_result.summary_fnv, tcp_result.expected_fnv,
        "{case}: the TCP byte digest must match"
    );
    assert!(
        tcp_result.summary_pattern_ok && tcp_target_pattern_ok,
        "{case}: the TCP byte pattern must be intact"
    );
    assert!(tcp_result.eof, "{case}: the TCP client must observe EOF");
    assert!(
        tcp_target_eof && tcp_sink_finished,
        "{case}: the TCP sink must observe EOF and finish the connection"
    );
    assert_eq!(
        tcp_result.stray_after_summary, 0,
        "{case}: no bytes may follow the TCP digest"
    );
    if spec.carrier_fault {
        assert!(
            !holds.is_empty(),
            "{case}: the injected data-POST hold must really have happened"
        );
        assert!(
            hold_max_ms >= FAULT_HOLD.as_millis() as u64,
            "{case}: the held request must have been delayed by the configured 1500 ms"
        );
        assert!(
            (900..=2600).contains(&first_hit_ms),
            "{case}: the first hold must start inside the armed window (first_hit_ms={first_hit_ms})"
        );
        assert!(
            first_release_ms >= first_hit_ms + 1400,
            "{case}: the hold must be released after the configured delay"
        );
        assert_eq!(
            proxy_forward_errors, 0,
            "{case}: the delay proxy must forward every request"
        );
        // The HOL premise is that the stall really queued business in the session
        // data lane. This is a premise, not a threshold: it asserts only that the
        // measured queue peak is a non-zero number taken from the engine.
        assert!(
            sampler.data_queued.load(Ordering::SeqCst) > 0,
            "{case}: the held data lane must really have queued engine business"
        );
    } else {
        assert!(
            holds.is_empty(),
            "{case}: no hold may happen outside the fault cases"
        );
    }
    // `late_over_ttl` is recorded for every case and is deliberately NOT asserted:
    // whether the held data lane produces late delivery or refusal/drop is a
    // measurement outcome (see `late_over_ttl_expected`, reported in the raw row).
    // C5 deliberately probes the frozen §7.4 queue bounds. Whether a bound was
    // really hit is read from the counters, never inferred from the input shape.
    if spec.case == "C5a" {
        // 200 unpaced 1 KiB datagrams against a 32-datagram route queue must trip the
        // route's count cap; the counter for that is the route sub-view.
        assert!(
            route_final.queue_overflow_dropped > 0,
            "C5a: the 32-datagram route queue count cap must really have refused datagrams"
        );
        assert_eq!(
            route_final.peak_queued, route_count_bound_items,
            "C5a: the route queue peak must have reached its frozen count bound"
        );
    }
    if spec.case == "C5b" {
        // 64 unpaced 16 KiB datagrams. Every byte that did arrive must be whole; the
        // identity `offered = received + counted + residual` is asserted above.
        assert_eq!(
            target_bad_pattern, 0,
            "C5b: no torn 16 KiB datagram may arrive (whole-datagram pattern)"
        );
        assert_eq!(
            target_other, 0,
            "C5b: every datagram the target receives must be a whole 16 KiB payload"
        );
        assert_eq!(
            relay_byte_bound_items,
            (wsnet_limits::MAX_QUEUED_DATAGRAM_BYTES / spec.udp_payload) as u64,
            "C5b: the relay queue's byte-bound item count must come from the shipped constants"
        );
    }
    if spec.target_pause_ms > 0 {
        assert!(
            pause_actual_ms >= spec.target_pause_ms.saturating_sub(100),
            "{case}: the target read pause must have lasted the configured interval"
        );
    }
    assert_eq!(
        hub_sessions_after_shutdown, 0,
        "{case}: the Hub session must be gone after the node shut down"
    );
    assert_eq!(
        hub_tasks_after_shutdown.stream_tasks, 0,
        "{case}: no Hub data-plane stream task may remain after shutdown"
    );
}

// ---------------------------------------------------------------------------
// The seven cases, as seven independently runnable test functions.
//
// The runner executes each one through its own process (`--exact`), so a case is
// one run, and a run is one measurement row.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c1_baseline_ttl1000() {
    run_case(spec_for("C1")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c2_hol_ttl1000() {
    run_case(spec_for("C2")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c3_hol_ttl100() {
    run_case(spec_for("C3")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c4_hol_ttl5000() {
    run_case(spec_for("C4")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c5a_count_cap_burst() {
    run_case(spec_for("C5a")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c5b_byte_cap_burst() {
    run_case(spec_for("C5b")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_c6_target_pause() {
    run_case(spec_for("C6")).await;
}
