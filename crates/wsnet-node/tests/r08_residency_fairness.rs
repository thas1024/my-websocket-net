//! R08 vertical evidence: residence, fairness, the ≤100 ms control deadline, and
//! release back to baseline on the **real** Node/Hub/TCP path.
//!
//! Every seam here is production code: the Hub serves `POST /m` and `GET /api/stream` on a
//! real loopback listener, the node authenticates and reaches `Ready` through its
//! shipped HTTP carrier (a separate control `POST` lane, a bulk data `POST` lane and
//! the SSE downlink), and the bytes are echoed by real TCP targets that the *Hub*
//! dialled. The only test-owned element in the middle is the shipped loopback fault
//! proxy (`tests/support/proxy.rs`), used to hold a data-sized request — the same
//! premise `post_lanes` uses — because the deadline question ("can control still go
//! out while bulk data is stuck") only exists when data really is stuck.
//!
//! What is asserted, and where each figure comes from:
//!
//! * **Control deadline (DESIGN §7.5, P04).** `Ping`→`Pong` round trips are timed
//!   with `std::time::Instant` while both data lanes are saturated, while a real
//!   target is not reading, and while a data `POST` is held with no answer. A
//!   `Pong` exists only if the peer decoded the control record and answered, so the
//!   sample is peer-observed rather than a local enqueue, a flush or an HTTP 200.
//!   The bound is the original 100 ms; no clock is paused, no timestamp is filled in
//!   after a sleep, and nothing is asserted about a transport that cannot be written.
//! * **No starvation, real bytes and order (DESIGN §6.8, §7.5).** Two application
//!   streams saturate one session (16 KiB chunks and 1 KiB chunks) while a third
//!   stream's consumer never reads. Both saturated streams must keep making byte
//!   progress, neither may be served an order of magnitude more than the other, and
//!   the target must read exactly what the application wrote. The exact byte-weight
//!   rule — one byte quantum per pass, so a per-envelope rotation fails and a
//!   per-byte one passes — is pinned deterministically at the dequeue path by
//!   `wsnet-session`'s
//!   `the_payload_lane_serves_a_whole_quantum_before_the_next_streams_turn` and
//!   `a_stream_larger_than_one_quantum_is_served_in_bounded_passes`; loopback
//!   coalescing makes an end-to-end *ratio* a weaker discriminant than the
//!   scheduler's own, so it is used here as an order-of-magnitude guard only.
//! * **Residence and release (R08 E1/E4).** The node's engine pools and the Hub's
//!   own record owners are read through the additive read-only snapshots before,
//!   during and after the burst. The byte pools must return to their baseline once
//!   the streams are closed and drained; the baseline is *not* "all zero" — a live
//!   session legitimately keeps its lifetime budget, its history and its current
//!   owners.

#[path = "support/proxy.rs"]
mod proxy;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use proxy::{
    scripted_proxy, websocket_cutoff_proxy, CarrierRequests, PostBodySampler, ProxyAction,
    ShortWriteObservation,
};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions, WsTransportFactory};
use wsnet_socks::{encode_target, encode_udp_datagram, Command, ReplyCode, SocksTarget, UdpHeader};

/// Installs the tracing subscriber the *shipped* code logs through, so a run with
/// `RUST_LOG` set exposes the real engine/carrier verdicts instead of silence.
///
/// Idempotent: several tests in this binary may call it, and only one subscriber
/// can be installed per process.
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

/// The shared secret both sides load from the same file.
const PSK: [u8; 32] = [0x5A; 32];

/// A body at least this large is a data batch to the fault proxy; control records,
/// `Auth`, `Hello`, `Open` and the health probe are far smaller.
const DATA_BODY_THRESHOLD: usize = 4 * 1024;

/// How much business the application of the two real carrier-fault cases hands over
/// before it goes away (R08 R-5 repair-13).
///
/// It is deliberately **below** the 256 KiB flow window the engine grants a fresh
/// stream, and below the engine's 256 KiB per-stream retention floor. If the
/// application fills the window, the SOCKS relay's `copy_bidirectional` is left with
/// its local→session write `Pending` on credit, so it never polls the local socket
/// again and a close from the application — even an abortive one — is never observed:
/// the stream then stays open until some other owner releases it, which is exactly the
/// non-cancel release the dropped-request case must not accept. Staying inside the
/// credit keeps the relay reading, so the abortive close below is a real I/O
/// cancellation, while 128 KiB of unacknowledged business bytes keep the release
/// contract (retained recovery blocks, flow window, slot, baseline) meaningful.
const APP_WRITE_BUDGET: usize = 128 * 1024;

/// The engine's own per-stream figures for every stream it currently owns (R08 F1).
///
/// Read-only: the ids come from the engine's live stream set and each reading is one
/// snapshot taken under its lock. This is what lets a fault case say *which* stream is
/// stalled and by how many bytes — send offsets, the peer's acknowledged offset, the
/// receive/consume/limit figures and the two per-stream holds — instead of inferring it
/// from a session-wide total.
fn live_stream_numbers(session: &wsnet_node::HubSession) -> Vec<wsnet_session::StreamNumbers> {
    session
        .stream_ids()
        .into_iter()
        .filter_map(|stream_id| session.stream_numbers(stream_id))
        .collect()
}

/// The original P04/DESIGN control deadline. Not to be relaxed.
const CONTROL_DEADLINE: Duration = Duration::from_millis(100);

/// One control round trip, as two honest figures on the same monotonic clock.
#[derive(Debug, Clone, Copy)]
struct ControlSample {
    /// Engine control-lane enqueue → peer-decoded `Pong`. This is the §7.5 deadline.
    enqueue_to_peer: Duration,
    /// The caller's command → the same `Pong`, i.e. the same round trip including
    /// the node's own driver wake-up. Reported, never used to hide the first figure.
    command_to_peer: Duration,
}

impl ControlSample {
    fn worst(self, other: ControlSample) -> ControlSample {
        ControlSample {
            enqueue_to_peer: self.enqueue_to_peer.max(other.enqueue_to_peer),
            command_to_peer: self.command_to_peer.max(other.command_to_peer),
        }
    }
}

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A per-harness scratch directory for the key file both sides read.
///
/// The thirteen cases of this binary run concurrently in one process, and every
/// harness instance needs its *own* directory and key file: a path derived only from
/// the process id and a constant suffix is shared by all of them, so the first case
/// that finishes deletes the key file — or the whole directory — a still-starting
/// case is about to write or read (`std::fs::write` then fails with
/// `Os { code: 3, kind: NotFound }`, and `Node::start` reports
/// `Secret { .. os error 3 }`). A per-instance serial keeps the fixture's own paths
/// distinct; it changes nothing the product does and no case's deadline or assertion
/// moves. Same in-process uniqueness idea as `chain_ready.rs`'s `free_port` registry.
fn scratch_dir(name: &str) -> PathBuf {
    static NEXT_SERIAL: AtomicUsize = AtomicUsize::new(0);
    let serial = NEXT_SERIAL.fetch_add(1, Ordering::Relaxed);
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-r08-{}-{name}-{serial}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
        panic!(
            "cannot create the scratch directory {}: {error}",
            dir.display()
        )
    });
    dir
}

/// A path in the form TOML needs on Windows.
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
async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> std::io::Result<TcpStream> {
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

/// Whether the product's own Hub-selection gate currently admits a new flow.
///
/// `select_hub` hands out only a session that is `Ready` **and** whose health
/// tracker is healthy, and since R18K the proof clock is part of health: a carrier
/// episode can legitimately keep a session `Degraded` through its bounded due /
/// expiry window even after the control lane answers a `Pong` again. A case whose
/// subject is *bytes on an established flow* must wait for that observable admission
/// state before opening one; opening into the window is refused by the product with
/// SOCKS reply `0x01`, which is a fixture racing the product's own gate rather than
/// a fact about the flow under test.
fn new_flow_admitted(session: &wsnet_node::HubSession) -> bool {
    session.is_ready() && session.health().is_healthy()
}

/// Waits (bounded) for the product's new-flow admission state, and says why it gave
/// up. Not a retry of a flow and not a relaxed deadline: it only decides *when* the
/// case opens the flow it asserts about.
async fn wait_for_new_flow_admission(
    session: &wsnet_node::HubSession,
    label: &str,
) -> std::time::Instant {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if new_flow_admitted(session) {
            return std::time::Instant::now();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the {label} session never returned to the product's new-flow admission state \
             (state={:?}, health={:?})",
            session.state(),
            session.health()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Opens one SOCKS flow that the product must be willing to carry.
///
/// Two fixture races are handled here, and nothing else:
///
/// * the product's own §5.5 selection gate (`select_hub`) only hands out a session
///   that is `Ready` **and** healthy. R18K made the proof clock part of health, so
///   under load a session can legitimately sit outside that state for a moment; this
///   waits for the observable state first.
/// * a CONNECT can still be refused with SOCKS `0x01` because health flipped between
///   the check above and the request (three consecutive probe failures are enough).
///   That is a transient *admission* refusal — the Hub never received an `Open` for
///   it — so it is retried a bounded number of times, exactly as R18L's accepted
///   `r06_256_real` fixture does for the same product behaviour. Every other failure
///   (an I/O error, a timeout, or a refusal that outlasts the bounded budget) still
///   fails the case; no assertion, deadline or byte budget moves.
async fn socks_connect_when_admitted(
    session: &wsnet_node::HubSession,
    socks: SocketAddr,
    host: &str,
    port: u16,
    label: &str,
) -> TcpStream {
    const ATTEMPTS: usize = 4;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut last_refusal = None;
    for attempt in 1..=ATTEMPTS {
        let waited = wait_for_new_flow_admission(session, label).await;
        let connected = timeout(Duration::from_secs(15), socks_connect(socks, host, port))
            .await
            .expect("connect timed out");
        match connected {
            Ok(stream) => {
                if attempt > 1 {
                    eprintln!(
                        "R08 ADMISSION {label}: flow opened on attempt {attempt}/{ATTEMPTS} \
                         after waiting {:?} for the product's new-flow gate",
                        waited.elapsed()
                    );
                }
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                eprintln!(
                    "R08 ADMISSION {label}: attempt {attempt}/{ATTEMPTS} refused by the \
                     product's admission window ({error}); retrying after backoff"
                );
                last_refusal = Some(error);
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the {label} flow was never admitted inside the bounded budget: {last_refusal:?}"
                );
                tokio::time::sleep(Duration::from_millis(200 * attempt as u64)).await;
            }
            Err(error) => panic!("the {label} flow must be openable: {error:?}"),
        }
    }
    panic!("the {label} flow was still refused after {ATTEMPTS} bounded attempts: {last_refusal:?}")
}

/// A real TCP target that echoes every byte it reads and counts what it read.
async fn spawn_counting_echo_target() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("target addr");
    let received = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            counter.fetch_add(read, Ordering::SeqCst);
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, received)
}

/// A real TCP target that accepts and then **never reads**, so the Hub's egress
/// write blocks and the stream's credit stops being consumed.
///
/// The returned flag drops every held socket, which is how the test ends this
/// premise: a target that exits must be what drives the stream's release, not a
/// timer in the test.
async fn spawn_slow_target() -> (SocketAddr, Arc<AtomicBool>) {
    let (addr, release, _accepts) = spawn_slow_target_counting().await;
    (addr, release)
}

/// The same target, plus a read-only count of how many connections it accepted.
///
/// R08 F1: the count is the one fact the release assertions cannot see — whether the
/// Hub dialled this target exactly once (one stream) or a re-bind dialled it again.
/// It changes no target behaviour; [`spawn_slow_target`] delegates here so every
/// existing caller keeps its exact behaviour and signature.
async fn spawn_slow_target_counting() -> (SocketAddr, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let (addr, release, accepts, _closed) = spawn_slow_target_observed().await;
    (addr, release, accepts)
}

/// The same target, plus an **observed** confirmation that the held sockets are
/// actually gone rather than only requested to go.
///
/// R08 F1: `target_released` in an earlier trace was the test's own input flag — it
/// said the test had asked, not that the owner had exited. `sockets_closed` is set by
/// the target task itself, after it has dropped every held connection, so
/// "the stream's release was driven by its owner" is a measured fact and not a
/// restatement of the request. It changes no target behaviour.
async fn spawn_slow_target_observed() -> (
    SocketAddr,
    Arc<AtomicBool>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("slow target addr");
    let release = Arc::new(AtomicBool::new(false));
    let accepts = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&release);
    let accepted = Arc::clone(&accepts);
    let observed_closed = Arc::clone(&closed);
    tokio::spawn(async move {
        let mut held: Vec<TcpStream> = Vec::new();
        loop {
            tokio::select! {
                accepted_conn = listener.accept() => {
                    match accepted_conn {
                        Ok((socket, _)) => {
                            accepted.fetch_add(1, Ordering::SeqCst);
                            held.push(socket);
                        }
                        Err(_) => break,
                    }
                }
                _ = async {
                    while !flag.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } => {
                    // The target goes away: every held connection closes, which is
                    // what releases the Hub's blocked egress leg.
                    held.clear();
                    observed_closed.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }
    });
    (addr, release, accepts, closed)
}

/// The never-reading target's own handles, each one a read-only observation.
///
/// A named value rather than a tuple of six: every field is part of the release case's
/// premise, and a caller that confuses `closed` with `eof` would be asserting the
/// test's request instead of the owner's exit.
struct ObservedTarget {
    /// Where the Hub dials it.
    addr: SocketAddr,
    /// Asks the target to exit and drop every held socket (test input).
    release: Arc<AtomicBool>,
    /// How many connections the target accepted (read-only).
    accepts: Arc<AtomicUsize>,
    /// Set by the target task itself after it dropped every held socket.
    closed: Arc<AtomicBool>,
    /// Set by the target task only after a clean `Ok(0)` on a held socket.
    eof: Arc<AtomicBool>,
    /// Set by the target task when a read on a held socket failed at the peer side
    /// (reset/abort) with nothing on this side having closed or shut it down.
    ///
    /// A blocked egress leg destroyed with records still unread by the target ends as
    /// a reset rather than a clean FIN, and both are the peer's own end of the
    /// connection. They are recorded separately so a case can print which one it
    /// observed instead of calling a reset an EOF.
    reset: Arc<AtomicBool>,
    /// Enables the end-of-stream observation (test input); it closes nothing.
    drain: Arc<AtomicBool>,
}

/// The never-reading target, plus a read-only **end-of-connection observer** for the
/// same sockets.
///
/// R08 repair-11: "the Hub really closed its egress leg when the node cancelled the
/// stream" cannot be read from any node-side counter, and the existing `release`
/// flag only proves the *test* asked the target to go away. This variant keeps the
/// exact never-reading premise (the backpressure the case needs) and adds a `drain`
/// input: when it is set, the target reads each held socket and records a clean
/// `Ok(0)` or a peer-side error. Setting `drain` enables the *observation*; it never
/// closes, shuts down or writes a socket, so neither flag can be manufactured by the
/// test. Reads are drained in 64 KiB pieces so a clean end behind the Hub's buffered
/// records becomes visible within the case's bounded wait.
async fn spawn_slow_target_eof_observed() -> ObservedTarget {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("slow target addr");
    let release = Arc::new(AtomicBool::new(false));
    let drain = Arc::new(AtomicBool::new(false));
    let accepts = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicBool::new(false));
    let eof = Arc::new(AtomicBool::new(false));
    let reset = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&release);
    let drain_flag = Arc::clone(&drain);
    let accepted = Arc::clone(&accepts);
    let observed_closed = Arc::clone(&closed);
    let observed_eof = Arc::clone(&eof);
    let observed_reset = Arc::clone(&reset);
    tokio::spawn(async move {
        let mut held: Vec<TcpStream> = Vec::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            tokio::select! {
                accepted_conn = listener.accept() => {
                    match accepted_conn {
                        Ok((socket, _)) => {
                            accepted.fetch_add(1, Ordering::SeqCst);
                            held.push(socket);
                        }
                        Err(_) => break,
                    }
                }
                _ = async {
                    while !flag.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } => {
                    held.clear();
                    observed_closed.store(true, Ordering::SeqCst);
                    break;
                }
                () = async {
                    while !drain_flag.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } => {
                    // Observation only: no read happens until the test asks, and the
                    // poll below never writes, closes or shuts anything down.
                    while !observed_eof.load(Ordering::SeqCst)
                        && !observed_reset.load(Ordering::SeqCst)
                        && !flag.load(Ordering::SeqCst)
                    {
                        for socket in &held {
                            match socket.try_read(&mut buffer) {
                                // The peer's clean end of stream.
                                Ok(0) => {
                                    observed_eof.store(true, Ordering::SeqCst);
                                    break;
                                }
                                // Drained a record: keep reading until the end.
                                Ok(_) => {}
                                Err(error)
                                    if error.kind() == std::io::ErrorKind::WouldBlock => {}
                                // No local close or shutdown exists here, so a read
                                // error is the peer's own teardown (reset/abort).
                                Err(_) => {
                                    observed_reset.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    });
    ObservedTarget {
        addr,
        release,
        accepts,
        closed,
        eof,
        reset,
        drain,
    }
}

/// Writes `chunk`-sized pieces until `stop` is set, counting what it wrote.
///
/// A blocked write is a premise, not a failure: when the peer's window is spent the
/// local socket applies backpressure and this loop simply waits for it to clear. It
/// never fabricates progress — `written` counts only completed writes.
async fn write_until(mut writer: OwnedWriteHalf, chunk: usize, stop: Arc<AtomicBool>) -> usize {
    let payload = vec![0x41u8; chunk];
    let mut written = 0usize;
    while !stop.load(Ordering::SeqCst) {
        match timeout(Duration::from_millis(50), writer.write(&payload)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => written += n,
            // The peer closed: nothing more can be sent.
            Ok(Err(error)) => {
                if std::env::var("R08_TRACE").is_ok() {
                    eprintln!("R08 TRACE writer stopped after {written} bytes: {error:?}");
                }
                break;
            }
            // Blocked by flow control: keep the stream open and wait.
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }
    let _ = writer.shutdown().await;
    written
}

/// Hands over a bounded amount of business and then parks, **without** half-closing.
///
/// R08 R-5 repair-13: this is the application of the real carrier-fault cases, and it
/// exists because the two obvious ways to end such an application are both wrong here.
/// `write_until` owns an `OwnedWriteHalf`, and dropping one shuts the write half down:
/// aborting that task sends a clean `FIN`, so the relay sees an orderly end of stream
/// instead of a cancellation and the stream ends in §7.2's legitimate half-close wait.
/// And an application that keeps writing until the flow window is full leaves the
/// relay's local→session direction blocked on credit, so it never polls the local
/// socket and cannot observe the close at all.
///
/// This helper therefore owns the **whole** `TcpStream` (the caller has already armed
/// zero linger), writes at most `budget` bytes — below the window, so the relay drains
/// them and returns to reading — and then parks forever. The owner aborts this task,
/// which drops the whole socket at once: an abortive close with no prior `FIN`, which
/// is the real reset a killed application produces. Nothing here closes, shuts down,
/// half-closes or re-arms anything, and no timer is involved.
async fn write_budget_then_park(
    mut stream: TcpStream,
    budget: usize,
    stop: Arc<AtomicBool>,
) -> usize {
    let payload = vec![0x41u8; 16 * 1024];
    let mut written = 0usize;
    while written < budget && !stop.load(Ordering::SeqCst) {
        let take = (budget - written).min(payload.len());
        match timeout(Duration::from_millis(50), stream.write(&payload[..take])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => written += n,
            // The peer closed: nothing more can be sent.
            Ok(Err(error)) => {
                if std::env::var("R08_TRACE").is_ok() {
                    eprintln!("R08 TRACE writer stopped after {written} bytes: {error:?}");
                }
                break;
            }
            // Blocked by flow control: keep the stream open and wait.
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }
    // Hold the socket open, un-shut-down, until the owner aborts this task.
    std::future::pending::<()>().await;
    written
}

/// Writes whole `chunk`-sized pieces while keeping at most `max_in_flight` bytes
/// un-acknowledged by the peer, and counts what it wrote.
///
/// This is the shipped credit model expressed at the application: §7.5 grants
/// `limit_offset` and expects the producer to stay inside it, and an application
/// that keeps a bounded amount of un-answered data in flight is the ordinary case
/// (a proxy forwarding one buffer at a time, a request/response client). It is what
/// keeps the *unstarted* prepared-instance count small, which the frozen submission
/// core bounds at `MAX_STAGED_INSTANCES` (64) regardless of the byte budget — an
/// earlier version of this fixture wrote at line rate without any in-flight bound
/// and was torn down with `submission: prepared instance cache is full`, which is a
/// pre-existing core limit rather than an R08 property (see `target/r08-code.md`).
///
/// `echoed` is the peer's echo counter for the same stream: it is the acknowledgement
/// this pacing uses, so nothing here invents a clock or a sleep-based deadline.
#[derive(Debug, Default)]
struct PacedWriteStats {
    written: usize,
    partial_writes: usize,
    timeouts: usize,
    window_waits: usize,
    peak_in_flight: usize,
}

async fn write_paced<W: tokio::io::AsyncWrite + Unpin>(
    mut writer: W,
    echoed: Arc<AtomicUsize>,
    chunk: usize,
    max_in_flight: usize,
    stop: Arc<AtomicBool>,
) -> PacedWriteStats {
    let payload = vec![0x41u8; chunk];
    let mut stats = PacedWriteStats::default();
    let mut offset = 0;
    while !stop.load(Ordering::SeqCst) {
        let in_flight = stats.written.saturating_sub(echoed.load(Ordering::SeqCst));
        if in_flight >= max_in_flight {
            stats.window_waits += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
            continue;
        }
        let take = (chunk - offset).min(max_in_flight - in_flight);
        // write_all is not cancellation-safe: after a timeout a prefix may
        // already be in the socket. Count every committed write and retain its
        // chunk cursor instead of silently resending/unaccounting that prefix.
        match timeout(
            Duration::from_millis(50),
            writer.write(&payload[offset..offset + take]),
        )
        .await
        {
            Ok(Ok(0)) => panic!("paced writer stalled after {} bytes", stats.written),
            Ok(Ok(n)) => {
                stats.written += n;
                stats.peak_in_flight = stats
                    .peak_in_flight
                    .max(stats.written.saturating_sub(echoed.load(Ordering::SeqCst)));
                stats.partial_writes += usize::from(n < take);
                offset = (offset + n) % chunk;
            }
            Ok(Err(error)) => panic!("paced writer failed after {} bytes: {error}", stats.written),
            Err(_) => {
                stats.timeouts += 1;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    }
    writer.shutdown().await.expect("paced writer half-close");
    stats
}

/// A real bounded writer proves that a cancelled partial write still counts.
#[tokio::test]
async fn paced_writer_counts_committed_prefix_when_a_later_write_times_out() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;
    use tokio::sync::Notify;

    struct Probe {
        stream: tokio::io::DuplexStream,
        blocked: Arc<Notify>,
    }
    impl AsyncWrite for Probe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
            if result.is_pending() {
                self.blocked.notify_one();
            }
            result
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }
    let (stream, mut peer) = tokio::io::duplex(3);
    let blocked = Arc::new(Notify::new());
    let stop = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(write_paced(
        Probe {
            stream,
            blocked: Arc::clone(&blocked),
        },
        Arc::new(AtomicUsize::new(0)),
        7,
        7,
        Arc::clone(&stop),
    ));
    timeout(Duration::from_secs(1), blocked.notified())
        .await
        .expect("the real bounded socket writer blocks");
    stop.store(true, Ordering::SeqCst);
    let stats = timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, vec![0x41; 3]);
    assert_eq!(
        stats.written,
        bytes.len(),
        "a committed prefix is never lost from pacing accounting"
    );
    assert_eq!(stats.partial_writes, 1);
    assert_eq!(stats.timeouts, 1);
    assert_eq!(stats.peak_in_flight, 3);
}

/// A real UDP socket that echoes every datagram back to its sender.
async fn spawn_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("udp echo bind");
    let addr = socket.local_addr().expect("udp echo addr");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..len], from).await;
        }
    });
    addr
}

/// Numeric hop counters of the test-owned UDP echo target (R08 G1 diagnosis).
///
/// The target is the one hop this test itself owns, so these counts are what make an
/// all-zero client reading attributable: they separate "no offered datagram ever
/// reached the target" from "it reached the target and the answer never came back to
/// the client". Only counts and the two payload sizes are kept — no payload bytes,
/// keys, nonces, addresses or signatures — and the storage is a fixed set of counters
/// rather than an unbounded `Vec`.
struct UdpEchoCounters {
    payload_a: usize,
    payload_b: usize,
    received_a: AtomicUsize,
    received_b: AtomicUsize,
    received_other: AtomicUsize,
    replied_a: AtomicUsize,
    replied_b: AtomicUsize,
}

impl UdpEchoCounters {
    fn new(payload_a: usize, payload_b: usize) -> Self {
        Self {
            payload_a,
            payload_b,
            received_a: AtomicUsize::new(0),
            received_b: AtomicUsize::new(0),
            received_other: AtomicUsize::new(0),
            replied_a: AtomicUsize::new(0),
            replied_b: AtomicUsize::new(0),
        }
    }

    /// One datagram entered the target's socket; classified by payload size.
    fn record_received(&self, len: usize) {
        if len == self.payload_a {
            self.received_a.fetch_add(1, Ordering::SeqCst);
        } else if len == self.payload_b {
            self.received_b.fetch_add(1, Ordering::SeqCst);
        } else {
            self.received_other.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The target handed the same datagram back to the socket it came from. Only the
    /// two expected sizes are counted: an unexpected size is already visible as
    /// [`Self::other`] on the receive side.
    fn record_replied(&self, len: usize) {
        if len == self.payload_a {
            self.replied_a.fetch_add(1, Ordering::SeqCst);
        } else if len == self.payload_b {
            self.replied_b.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// `(received, replied, other)` for one flow's payload size.
    fn hops(&self, payload_len: usize) -> (usize, usize, usize) {
        if payload_len == self.payload_a {
            (
                self.received_a.load(Ordering::SeqCst),
                self.replied_a.load(Ordering::SeqCst),
                self.received_other.load(Ordering::SeqCst),
            )
        } else {
            (
                self.received_b.load(Ordering::SeqCst),
                self.replied_b.load(Ordering::SeqCst),
                self.received_other.load(Ordering::SeqCst),
            )
        }
    }

    /// Datagrams of neither expected size: a mixed or spliced payload shows up here.
    fn other(&self) -> usize {
        self.received_other.load(Ordering::SeqCst)
    }
}

/// A real UDP echo socket that also counts the two hops it owns, keyed by the two
/// payload sizes the multi-flow case sends.
///
/// Same behaviour as [`spawn_udp_echo`] — every datagram is echoed back to its sender
/// — with the counts the multi-flow diagnosis needs to be unambiguous next time.
async fn spawn_counted_udp_echo(
    payload_a: usize,
    payload_b: usize,
) -> (SocketAddr, Arc<UdpEchoCounters>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("udp echo bind");
    let addr = socket.local_addr().expect("udp echo addr");
    let counters = Arc::new(UdpEchoCounters::new(payload_a, payload_b));
    let task_counters = Arc::clone(&counters);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            task_counters.record_received(len);
            if socket.send_to(&buffer[..len], from).await.is_ok() {
                task_counters.record_replied(len);
            }
        }
    });
    (addr, counters)
}

/// The per-association inputs of one priming round trip (R08 G1).
///
/// A struct rather than a long positional argument list, so the readiness barrier
/// reads as one association's identity plus the shared observers.
struct UdpPrime<'a> {
    client: &'a UdpSocket,
    relay: SocketAddr,
    target: &'a SocksTarget,
    port: u16,
    payload: &'a [u8],
    label: &'a str,
}

/// Offers exactly one datagram for one association and waits for that same datagram to
/// come back from the real echo target, so "this association's route is serviceable" is
/// a completed datagram round trip rather than a control `Pong` or an assumption.
///
/// This is the readiness barrier the old fixture lacked. `UdpAssociation::dispatch`
/// hands the first datagram for a target to a route whose `Open` is still running, and
/// that hand-off queue is 32 deep with a 1000 ms client-side TTL
/// ([`wsnet_limits::MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION`] /
/// `UDP_QUEUE_TTL_DEFAULT_MS`): an unpaced burst can therefore overflow it and expire
/// the survivors before the route exists. Priming one probe first makes the sustained
/// phase run against routes that are already serving.
///
/// The probe is warm-up and is reported as such: it is consumed here, before either
/// drain starts, so it cannot enter the fairness figures. A route that cannot complete
/// the round trip inside the shared absolute collection window fails here, with the
/// per-hop counters, instead of surfacing later as a bare `A=0`.
async fn prime_udp_flow(
    prime: UdpPrime<'_>,
    echo: &UdpEchoCounters,
    deadline: Instant,
    harness: &Harness,
) -> Duration {
    let started = Instant::now();
    let probe = datagram(prime.target, prime.port, prime.payload);
    prime
        .client
        .send_to(&probe, prime.relay)
        .await
        .expect("the priming probe must be offered");
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            let (received, replied, other) = echo.hops(prime.payload.len());
            let node = harness.node_residency();
            let hub = harness.hub_residency();
            let ingress = harness.node_ingress();
            panic!(
                "flow {}: the priming target round trip never completed inside the shared \
                 10 s collection window, so this association's route never became \
                 serviceable. offered=1 client_served=0 target_received={received} \
                 target_replied={replied} target_other={other} hub_stream_slots={} \
                 hub_downlink_records={} node_streams={} node_data_queued={}B \
                 node_sealed={}B ingress={ingress:?}",
                prime.label,
                hub.session.stream_slots,
                hub.session.downlink_records,
                node.streams,
                node.data_queued_bytes,
                node.sealed_bytes_upper_bound(),
            );
        }
        match timeout(
            Duration::from_millis(250),
            prime.client.recv_from(&mut buffer),
        )
        .await
        {
            Ok(Ok((len, _from))) => {
                let (header, offset) = UdpHeader::parse(&buffer[..len]).expect("valid header");
                assert_eq!(header.frag, 0);
                assert_eq!(&header.target, prime.target);
                assert_eq!(header.port, prime.port);
                assert_eq!(
                    &buffer[offset..len],
                    prime.payload,
                    "flow {} priming answer was torn",
                    prime.label
                );
                return started.elapsed();
            }
            Ok(Err(error)) => panic!("flow {}: priming socket failed: {error}", prime.label),
            // 250 ms window re-armed; the shared absolute deadline bounds the wait.
            Err(_) => {}
        }
    }
}

/// The RFC 1928 UDP ASSOCIATE handshake, returning the controlling TCP connection
/// and the relay address the node advertised for datagrams.
async fn udp_associate(addr: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = timeout(Duration::from_secs(20), TcpStream::connect(addr))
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
    assert_eq!(head[2], 0x00);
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

/// One client datagram, SOCKS5 UDP header included.
fn datagram(target: &SocksTarget, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_udp_datagram(target, port, payload, &mut out).expect("encode datagram");
    out
}

/// Drains the echo stream to EOF, counting every byte the peer returned.
async fn read_until_eof_counting(mut reader: OwnedReadHalf, counter: Arc<AtomicUsize>) -> usize {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => break,
            Err(error) => panic!("echo read failed after {total} bytes: {error}"),
            Ok(read) => {
                total += read;
                counter.fetch_add(read, Ordering::SeqCst);
            }
        }
    }
    total
}

async fn read_until_eof(mut reader: OwnedReadHalf) -> usize {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => total += read,
        }
    }
    total
}

/// How a started harness injects wire faults, if at all.
///
/// A policy rather than a bare `Option<bool>` so a test can choose a real per-request
/// action (R08 E4's short write) without a second copy of the harness setup.
enum ProxyPlan {
    /// Hold data-sized POSTs and count them, the original fault premise.
    HoldData {
        /// Whether the hold is armed.
        hold: bool,
        /// How many data-sized requests were held.
        counter: Arc<AtomicUsize>,
    },
    /// A caller-supplied decision per request, from its `Content-Length`.
    Script(Arc<dyn Fn(Option<usize>) -> ProxyAction + Send + Sync>),
}

/// One real Node/Hub pair, reached either directly or through the fault proxy.
struct Harness {
    node: Arc<Node>,
    hub: Arc<Hub>,
    hub_task: tokio::task::JoinHandle<std::io::Result<()>>,
    scratch: PathBuf,
    key_path: PathBuf,
}

impl Harness {
    /// Starts a real Hub and a real node. `proxy_fault` is `None` for a direct
    /// connection and `Some(false)`/`Some(true)` for the shipped proxy without and
    /// with the data-sized hold. `udp_enabled` is the node's section 7.4 switch.
    async fn start(
        hold_data_posts: Option<bool>,
        udp_enabled: bool,
    ) -> (Harness, Arc<AtomicUsize>) {
        Harness::start_with("post", hold_data_posts, udp_enabled).await
    }

    /// The same, with the node's carrier family made explicit.
    ///
    /// The raw-ingress bound is a property of the *producer*, and the two shipped
    /// families produce differently: `post` reads POST response bodies and SSE
    /// events, `ws` reads one unsplit socket. Both are exercised by the same
    /// harness so neither can be left to the unit tests alone.
    async fn start_with(
        carrier: &str,
        hold_data_posts: Option<bool>,
        udp_enabled: bool,
    ) -> (Harness, Arc<AtomicUsize>) {
        let stalled = Arc::new(AtomicUsize::new(0));
        let plan = hold_data_posts.map(|hold| ProxyPlan::HoldData {
            hold,
            counter: Arc::clone(&stalled),
        });
        Harness::start_planned(carrier, plan, stalled, udp_enabled, false).await
    }

    /// The same, with a caller-supplied per-request proxy decision (R08 E4): a real
    /// wire fault chosen from the request's `Content-Length` rather than a fixed hold.
    ///
    /// The proxy is the shipped loopback fault injector, so the fault is a genuine
    /// short write / dropped request on the socket, not a stub the node never sees.
    async fn start_proxied<F>(
        carrier: &str,
        udp_enabled: bool,
        decide: F,
    ) -> (Harness, Arc<AtomicUsize>)
    where
        F: Fn(Option<usize>) -> ProxyAction + Send + Sync + 'static,
    {
        let stalled = Arc::new(AtomicUsize::new(0));
        Harness::start_planned(
            carrier,
            Some(ProxyPlan::Script(Arc::new(decide))),
            Arc::clone(&stalled),
            udp_enabled,
            false,
        )
        .await
    }

    async fn start_planned(
        carrier: &str,
        plan: Option<ProxyPlan>,
        stalled: Arc<AtomicUsize>,
        udp_enabled: bool,
        grouped: bool,
    ) -> (Harness, Arc<AtomicUsize>) {
        let scratch = scratch_dir("vertical");
        let key_path = scratch.join("client-a.key");
        std::fs::write(&key_path, psk_hex()).expect("write the shared key");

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
        let mut server_config =
            ServerConfig::from_toml(&server_toml).expect("the server configuration must parse");
        if grouped {
            server_config.server.length_privacy = Some(wsnet_config::DownlinkPrivacy {
                max_padding_bytes: 512,
                max_bytes_per_sec: 4096,
            });
        }
        let secrets =
            NodeSecrets::from_server_config(&server_config).expect("the node secrets must load");
        let hub = Arc::new(Hub::new(server_config, secrets).expect("the Hub must start"));
        let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

        let hub_addr: SocketAddr = format!("127.0.0.1:{hub_port}").parse().expect("hub addr");
        let url = match plan {
            None => format!("http://127.0.0.1:{hub_port}"),
            Some(ProxyPlan::HoldData { hold, counter }) => {
                let proxy_addr = scripted_proxy(hub_addr, move |length| {
                    let is_data = length.is_some_and(|length| length >= DATA_BODY_THRESHOLD);
                    if hold && is_data {
                        counter.fetch_add(1, Ordering::SeqCst);
                        ProxyAction::Stall
                    } else {
                        ProxyAction::Forward
                    }
                })
                .await;
                format!("http://127.0.0.1:{}", proxy_addr.port())
            }
            Some(ProxyPlan::Script(decide)) => {
                let proxy_addr = scripted_proxy(hub_addr, move |length| (*decide)(length)).await;
                format!("http://127.0.0.1:{}", proxy_addr.port())
            }
        };

        let socks_port = free_port().await;
        let client_toml = format!(
            r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:{socks_port}"
udp_enabled = {udp_enabled}
carrier = "{carrier}"

[[servers]]
hub_id = "hub-a"
url = "{url}"
key_id = "a-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

# The proxies these rigs sit behind count the `/m` POST pair, so the carrier is
# pinned rather than inherited from the shipped default.
[transport]
profiles = ["binary"]
"#,
            key = toml_path(&key_path)
        );
        let mut client_config =
            ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
        if grouped {
            client_config.transport.padding_shape = wsnet_config::PaddingShapeName::Grouped;
        }
        let node = Node::build(client_config, NodeOptions::default()).expect("the node must build");
        node.start().await.expect("the node must start");
        wait_until_ready(&node, "hub-a").await;

        (
            Harness {
                node,
                hub,
                hub_task,
                scratch,
                key_path,
            },
            stalled,
        )
    }

    /// The same real pair on the **WebSocket** carrier, behind the shipped
    /// physical-cut proxy (R08 R-3).
    ///
    /// The primary carrier is the WS factory, so the proxy's own byte pipe really
    /// carries the session; signalling `cut` drops every live WS tunnel on the wire
    /// (a real TCP close of the carrier owner, not a `Pong` heuristic and not a
    /// counter), which is the owner-side death this case needs. `POST /m` and
    /// `GET /api/stream` keep being forwarded to the real Hub, so the shipped §5.3 re-bind has
    /// a working Hub to install its next generation against.
    async fn start_ws_with_physical_cut(
        cut: tokio::sync::watch::Receiver<bool>,
        sse_down: tokio::sync::watch::Receiver<bool>,
    ) -> (Harness, Arc<CarrierRequests>) {
        let scratch = scratch_dir("vertical");
        let key_path = scratch.join("client-a.key");
        std::fs::write(&key_path, psk_hex()).expect("write the shared key");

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

        let hub_addr: SocketAddr = format!("127.0.0.1:{hub_port}").parse().expect("hub addr");
        let requests = Arc::new(CarrierRequests::default());
        let proxy_addr =
            websocket_cutoff_proxy(hub_addr, cut, sse_down, Arc::clone(&requests)).await;

        let socks_port = free_port().await;
        let client_toml = format!(
            r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:{socks_port}"
udp_enabled = false
carrier = "ws"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{proxy_port}"
key_id = "a-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

# The cutoff proxy counts the `/m` POST pair, so the carrier is pinned rather
# than inherited from the shipped default.
[transport]
profiles = ["binary"]
"#,
            proxy_port = proxy_addr.port(),
            key = toml_path(&key_path)
        );
        let client_config =
            ClientConfig::from_toml(&client_toml).expect("the client configuration must parse");
        let options = NodeOptions::default().with_transport(Arc::new(WsTransportFactory::new()));
        let node = Node::build(client_config, options).expect("the node must build");
        node.start().await.expect("the node must start");
        wait_until_ready(&node, "hub-a").await;

        (
            Harness {
                node,
                hub,
                hub_task,
                scratch,
                key_path,
            },
            requests,
        )
    }

    /// The node's own view of its engine pools.
    fn node_residency(&self) -> wsnet_session::QueueResidency {
        self.node
            .session("hub-a")
            .expect("the session is live")
            .residency_snapshot()
    }

    /// The node's bounded inbound ledger, from the socket down to the consumer.
    fn node_ingress(&self) -> wsnet_node::InboundResidency {
        self.node
            .session("hub-a")
            .expect("the session is live")
            .inbound_residency()
    }

    /// The Hub's view of the same session, engine pools included.
    fn hub_residency(&self) -> wsnet_hub::HubResidency {
        self.hub
            .residency_snapshot("client-a")
            .expect("the Hub has this session")
    }

    /// Measures one real control round trip: `Ping` out on the control lane, and
    /// the peer's authenticated `Pong` back.
    ///
    /// The returned figure is `peer_observed − engine_enqueue` on the same process
    /// monotonic clock — the engine records the instant the control lane accepted
    /// the record, and the peer cannot answer a record it did not decode. The
    /// caller-side wake-up delay is reported separately so nothing is hidden by the
    /// choice of start point.
    async fn control_round_trip(&self) -> ControlSample {
        let session = self.node.session("hub-a").expect("the session is live");
        let enqueued_before = session.control_enqueued_at();
        let observed_before = session.control_observed_at();
        let command_sent = Instant::now();
        session.ping().expect("the driver accepts the keepalive");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let enqueued = session.control_enqueued_at();
            let observed = session.control_observed_at();
            if enqueued != enqueued_before {
                if let (Some(enqueued), Some(observed)) = (enqueued, observed) {
                    if Some(observed) != observed_before && observed >= enqueued {
                        return ControlSample {
                            enqueue_to_peer: observed.saturating_duration_since(enqueued),
                            command_to_peer: observed.saturating_duration_since(command_sent),
                        };
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "the control Ping was never answered by the peer"
            );
            tokio::time::sleep(Duration::from_micros(500)).await;
        }
    }

    async fn shutdown(self) {
        self.node.shutdown();
        self.hub_task.abort();
        let _ = std::fs::remove_file(&self.key_path);
        let _ = std::fs::remove_dir(&self.scratch);
    }
}

/// No starvation, the control deadline under saturation with a slow consumer, and
/// release back to the baseline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline() {
    init_tracing();
    let (harness, _stalled) = Harness::start(None, false).await;
    check_saturation(harness).await;
}

#[cfg(feature = "length-privacy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grouped_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline() {
    init_tracing();
    let (harness, _) =
        Harness::start_planned("post", None, Arc::new(AtomicUsize::new(0)), false, true).await;
    check_saturation(harness).await;
}

async fn check_saturation(harness: Harness) {
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");

    let baseline = harness.node_residency();
    assert_eq!(baseline.streams, 0, "no stream is open yet");
    assert_eq!(baseline.data_queued_bytes, 0);
    assert_eq!(baseline.flow_granted_bytes, 0);

    // Three real targets: a 16 KiB writer, a 1 KiB writer, and a target that never
    // reads (the slow consumer whose window must not stall the others).
    let (target_big, received_big) = spawn_counting_echo_target().await;
    let (target_small, received_small) = spawn_counting_echo_target().await;
    let (slow_target, slow_release) = spawn_slow_target().await;

    let big = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", target_big.port()),
    )
    .await
    .expect("connect A timed out")
    .expect("connect A must succeed");
    let small = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", target_small.port()),
    )
    .await
    .expect("connect B timed out")
    .expect("connect B must succeed");
    if std::env::var("R08_TRACE").is_ok() {
        let session = harness.node.session("hub-a").expect("live");
        eprintln!(
            "R08 TRACE after B stream_count={} residency={:?} auth_open={:?} owners={:?}",
            session.stream_count(),
            session.residency_snapshot(),
            harness.hub.auth_open_counts(),
            harness.hub.carrier_owner_counts()
        );
    }
    let slow = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", slow_target.port()),
    )
    .await
    .expect("connect S timed out")
    .expect("connect S must succeed");

    // The slow stream stays *open* and blocked on its spent window for the whole
    // measurement window; `write_until` waits for backpressure rather than closing.
    let (slow_reader, slow_writer) = slow.into_split();
    drop(slow_reader);
    let stop_slow = Arc::new(AtomicBool::new(false));
    let slow_task = tokio::spawn(write_until(slow_writer, 16 * 1024, Arc::clone(&stop_slow)));

    let stop = Arc::new(AtomicBool::new(false));
    let (big_reader, big_writer) = big.into_split();
    let (small_reader, small_writer) = small.into_split();
    // The echo counters are the acknowledgement the writers pace against, so each
    // stream keeps a bounded amount of un-answered data in flight exactly as §7.5's
    // credit model prescribes. The byte weights still differ by 16×.
    let echoed_big = Arc::new(AtomicUsize::new(0));
    let echoed_small = Arc::new(AtomicUsize::new(0));
    let transfer_start = Instant::now();
    let big_writer = tokio::spawn(write_paced(
        big_writer,
        Arc::clone(&echoed_big),
        16 * 1024,
        128 * 1024,
        Arc::clone(&stop),
    ));
    let small_writer = tokio::spawn(write_paced(
        small_writer,
        Arc::clone(&echoed_small),
        1024,
        // Match A's offered window, increasing B's pressure rather than reducing
        // A. A one-quantum 16KiB source spends most turns waiting on its own echo;
        // the former 128/16 window ratio equalled the asserted 8x ceiling and
        // made ordinary finite-window/teardown phase differences look unfair.
        128 * 1024,
        Arc::clone(&stop),
    ));
    let big_reader = tokio::spawn(read_until_eof_counting(big_reader, Arc::clone(&echoed_big)));
    let small_reader = tokio::spawn(read_until_eof_counting(
        small_reader,
        Arc::clone(&echoed_small),
    ));

    // Control must stay inside the original deadline while both data lanes are
    // saturated and a real consumer is stalled.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut worst = ControlSample {
        enqueue_to_peer: Duration::ZERO,
        command_to_peer: Duration::ZERO,
    };
    let mut samples = Vec::new();
    for _ in 0..3 {
        let sample = harness.control_round_trip().await;
        samples.push(sample);
        worst = worst.worst(sample);
        if std::env::var("R08_TRACE").is_ok() {
            let session = harness.node.session("hub-a").expect("live");
            eprintln!(
                "R08 TRACE saturated stream_count={} residency={:?} hub={:?} writers_finished=({}, {}, {})",
                session.stream_count(),
                session.residency_snapshot(),
                harness.hub_residency().session,
                big_writer.is_finished(),
                small_writer.is_finished(),
                slow_task.is_finished()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        worst.enqueue_to_peer <= CONTROL_DEADLINE,
        "control enqueue→peer took {:?} while data was saturated (samples {samples:?}); \
         the original {CONTROL_DEADLINE:?} deadline is not relaxed",
        worst.enqueue_to_peer
    );
    eprintln!("R08 CONTROL saturated samples={samples:?}");

    // Peak residence while all three streams are live.
    let peak = harness.node_residency();
    if std::env::var("R08_TRACE").is_ok() {
        let session = harness.node.session("hub-a").expect("live");
        eprintln!(
            "R08 TRACE peak={peak:?} stream_count={} ready={} state={:?}",
            session.stream_count(),
            session.is_ready(),
            session.state()
        );
    }
    assert!(peak.streams >= 3, "three streams are live: {peak:?}");
    assert!(
        peak.flow_granted_bytes > 0,
        "the live flows hold granted windows: {peak:?}"
    );
    assert!(
        peak.flow_granted_bytes <= wsnet_limits::SESSION_WINDOW_BYTES,
        "granted windows may never exceed the session ledger: {peak:?}"
    );
    // The E1 total: the four byte pools that really own sealed bytes. It is a bound on
    // engine-owned memory, not on RSS, and it deliberately excludes the granted credit
    // that `flow_granted_bytes` (a much larger number) reports.
    assert!(
        peak.sealed_bytes_upper_bound() <= wsnet_limits::SESSION_WINDOW_BYTES,
        "the engine's sealed-byte bound must stay inside the session's own window: {peak:?}"
    );
    assert!(
        peak.control_queued_bytes <= wsnet_limits::CONTROL_QUEUE_BYTES as u64,
        "control stays inside its independent 64 KiB reserve: {peak:?}"
    );
    let hub_peak = harness.hub_residency();
    assert!(
        hub_peak.session.stream_slots >= 1,
        "the Hub tracks the stream tasks: {hub_peak:?}"
    );
    assert!(
        hub_peak.session.backlog_wire_bytes <= wsnet_limits::SESSION_WINDOW_BYTES as usize,
        "the Hub backlog stays inside the frozen window: {hub_peak:?}"
    );

    // A fixed real service window, then stop the writers.
    tokio::time::sleep(Duration::from_millis(900)).await;
    stop.store(true, Ordering::SeqCst);
    let big_stats = big_writer.await.expect("writer A");
    let small_stats = small_writer.await.expect("writer B");
    let echoed_big = timeout(Duration::from_secs(10), big_reader)
        .await
        .expect("reader A timed out")
        .expect("reader A");
    let echoed_small = timeout(Duration::from_secs(10), small_reader)
        .await
        .expect("reader B timed out")
        .expect("reader B");
    let transfer_elapsed = transfer_start.elapsed();
    stop_slow.store(true, Ordering::SeqCst);
    let _ = slow_task.await.expect("the slow writer task");

    let read_big = received_big.load(Ordering::SeqCst);
    let read_small = received_small.load(Ordering::SeqCst);
    eprintln!("R08 PACING A={big_stats:?} B={small_stats:?}");
    eprintln!("R08 BYTES A written={} target={read_big} echoed={echoed_big} B written={} target={read_small} echoed={echoed_small}", big_stats.written, small_stats.written);
    assert!(big_stats.peak_in_flight >= 2 * wsnet_limits::MAX_TCP_PAYLOAD
        && small_stats.peak_in_flight >= 2 * wsnet_limits::MAX_TCP_PAYLOAD,
        "both producers must offer more than one data quantum, not just wait on their own echo: A={big_stats:?} B={small_stats:?}");
    assert_eq!(
        read_big, big_stats.written,
        "A target must receive exactly the actual committed bytes"
    );
    assert_eq!(
        read_small, small_stats.written,
        "B target must receive exactly the actual committed bytes"
    );
    assert!(
        read_big > 0 && read_small > 0,
        "both application streams must make progress: A={read_big} B={read_small}"
    );
    // Both readers have now observed EOF. No outstanding tail can arrive later.
    assert_eq!(echoed_big, read_big, "A must echo every byte before EOF");
    assert_eq!(
        echoed_small, read_small,
        "B must echo every byte before EOF"
    );
    // No starvation: the saturated flows must be within one order of magnitude of
    // each other. (The exact byte-quantum rule is pinned at the dequeue path; this
    // is the end-to-end guard.)
    let (larger, smaller) = if read_big >= read_small {
        (read_big, read_small)
    } else {
        (read_small, read_big)
    };
    assert!(
        larger <= smaller.saturating_mul(8),
        "one saturated stream may not be starved by another: A={read_big} B={read_small}"
    );

    // Release: the application half-closes, and the slow target — which never read
    // a byte — goes away. Both are real owner-side events; no timer in this test
    // releases a stream by itself. The byte pools must then return to the live
    // session's baseline. That baseline is not "everything zero": a live session
    // keeps its lifetime budget and its history, so the comparison is against the
    // recorded baseline, field by field, after a bounded drain wait.
    slow_release.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut drained = harness.node_residency();
    while Instant::now() < deadline {
        drained = harness.node_residency();
        if drained.streams == 0
            && drained.data_queued_bytes == 0
            && drained.flow_granted_bytes == 0
            && drained.retransmit_bytes == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let hub_drained = harness.hub_residency();
    assert_eq!(drained.streams, 0, "every stream left: {drained:?}");
    assert_eq!(
        drained.flow_granted_bytes, 0,
        "every granted flow window was returned to the session ledger: {drained:?}"
    );
    assert_eq!(
        drained.retransmit_bytes, 0,
        "retained recovery blocks were released: {drained:?}"
    );
    assert_eq!(
        drained.reorder_bytes, 0,
        "reorder buffers were released: {drained:?}"
    );
    assert_eq!(
        drained.data_queued_bytes, 0,
        "the bulk lane returned to its baseline: {drained:?}"
    );
    // The E1 total, asserted at the release point: with every stream gone the engine
    // owns no sealed bytes at all, so the bound is exactly zero. A bound that only
    // looked small during the burst would not be a release contract.
    assert_eq!(
        drained.sealed_bytes_upper_bound(),
        0,
        "the engine holds no sealed bytes once every stream is released: {drained:?}"
    );
    assert!(
        hub_drained.session.backlog_items == 0,
        "the Hub's single-owner backlog drained: {hub_drained:?}"
    );
    assert!(
        hub_drained.session.post_pending_items == 0,
        "the response-only queue drained: {hub_drained:?}"
    );
    assert!(
        hub_drained.engine.flow_granted_bytes == 0,
        "the Hub session's flow ledger is back to baseline: {hub_drained:?}"
    );

    harness.shutdown().await;
    // Keep raw units. The interval includes draining both echo readers, not
    // setup or the separate resource-release wait. No throughput cutoff.
    let report = serde_json::json!({
        "enqueue_to_peer_ns": samples.iter().map(|s| s.enqueue_to_peer.as_nanos()).collect::<Vec<_>>(),
        "transfer_ns": transfer_elapsed.as_nanos(),
        "written_bytes": [big_stats.written, small_stats.written],
        "target_bytes": [read_big, read_small],
        "echoed_bytes": [echoed_big, echoed_small],
        "remaining_streams": drained.streams,
        "remaining_sealed_bytes": drained.sealed_bytes_upper_bound(),
    });
    eprintln!("WSNET_R08 {report}");
}

/// The control lane must still deliver while a data `POST` is physically held.
///
/// This is the `post_lanes` premise made quantitative: one bulk stream's batch is
/// held by the shipped fault proxy with no answer at all, and a `Ping` still has to
/// make the authenticated round trip inside the original deadline. The held data is
/// not asserted to arrive — the premise is a transport that cannot be written, and
/// the honest boundary is exactly that the control lane, with its own 64 KiB and
/// its own POST lane, keeps working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_control_round_trip_inside_100ms_while_a_data_post_is_blocked() {
    let (harness, stalled) = Harness::start(Some(true), false).await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");

    let (target, _received) = spawn_counting_echo_target().await;
    let bulk = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", target.port()),
    )
    .await
    .expect("connect timed out")
    .expect("connect must succeed");
    let (bulk_reader, bulk_writer) = bulk.into_split();
    let stop = Arc::new(AtomicBool::new(false));
    // 16 KiB chunks: each accepted POST batch is data-sized, so the proxy holds it.
    let bulk_task = tokio::spawn(write_until(bulk_writer, 16 * 1024, Arc::clone(&stop)));
    let bulk_reader = tokio::spawn(read_until_eof(bulk_reader));

    // Wait until the proxy has actually taken a data-sized request hostage, so the
    // control assertion below runs against a genuinely blocked data lane.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while stalled.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the proxy never saw a data-sized POST, so no data lane was blocked"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Control must still make the full authenticated round trip inside 100 ms.
    let mut worst = ControlSample {
        enqueue_to_peer: Duration::ZERO,
        command_to_peer: Duration::ZERO,
    };
    let mut samples = Vec::new();
    for _ in 0..3 {
        let sample = harness.control_round_trip().await;
        samples.push(sample);
        worst = worst.worst(sample);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        worst.enqueue_to_peer <= CONTROL_DEADLINE,
        "control enqueue→peer took {:?} while a data POST was held (samples {samples:?}); \
         the original {CONTROL_DEADLINE:?} deadline is not relaxed",
        worst.enqueue_to_peer
    );
    eprintln!("R08 CONTROL blocked-post samples={samples:?}");

    // Residence while the data lane is backed up behind the held POST.
    let peak = harness.node_residency();
    assert!(
        peak.data_queued_bytes > 0,
        "the held data POST must leave sealed bytes on the bulk lane: {peak:?}"
    );
    assert!(
        peak.control_queued_bytes <= wsnet_limits::CONTROL_QUEUE_BYTES as u64,
        "control stays inside its 64 KiB reserve: {peak:?}"
    );
    assert!(
        peak.data_queued_bytes <= wsnet_limits::SESSION_WINDOW_BYTES,
        "the bulk lane stays inside the session window: {peak:?}"
    );

    // Stop the writer and end the test; the held data POST is the premise and is
    // deliberately not asserted to complete (the transport cannot be written).
    stop.store(true, Ordering::SeqCst);
    let _ = bulk_task.await.expect("the bulk writer task");
    bulk_reader.abort();
    harness.shutdown().await;
}

/// R08 E3, UDP half: a real datagram flood must not push control past the original
/// deadline, and an overloaded association may only refuse **whole** datagrams.
///
/// The path is shipped code end to end — RFC 1928 `UDP ASSOCIATE` on the node's real
/// SOCKS5 listener, the node's datagram plumbing, a `Proto::Udp` tunnel stream, the
/// Hub's real UDP egress and a real UDP echo socket. Nothing here is stubbed, and the
/// control figure is the same `Ping` → peer-`Pong` measurement the TCP tests use, so
/// the two halves of E3 are comparable rather than merely both present.
///
/// The "whole packet" half is the important one for §7.4: a datagram is indivisible,
/// so an association under pressure must not deliver a truncated payload, and it must
/// not grow without bound either. What it may do — and does — is refuse packets it
/// cannot afford, which is why the assertion is that every payload that *did* arrive
/// is byte-identical to what was sent, and that the residence stayed inside its
/// capacities, instead of that every sent datagram came back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_udp_datagram_flood_refuses_whole_packets_and_keeps_control_under_100ms() {
    init_tracing();
    let (harness, _stalled) = Harness::start(None, true).await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    let echo = spawn_udp_echo().await;
    let (_control, relay) = udp_associate(socks).await;
    assert_ne!(relay.port(), 0, "the advertised relay port must be real");

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    let target = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    // The flood is bounded and finite: 512 KiB of single datagrams is what a caller
    // can actually push, and the point is what the node does with it.
    const FLOOD_DATAGRAMS: usize = 512;
    const PAYLOAD_BYTES: usize = 1024;
    let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|index| index as u8).collect();

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sent = 0usize;
    for _ in 0..FLOOD_DATAGRAMS {
        match client
            .send_to(&datagram(&target, echo.port(), &payload), relay)
            .await
        {
            Ok(_) => sent += 1,
            // A locally refused send is the honest end of what this host can push:
            // recorded by the counter rather than turned into a failure.
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    assert!(sent > 0, "no datagram could be sent at all");

    // Control, measured while that flood is in flight.
    let mut worst = ControlSample {
        enqueue_to_peer: Duration::ZERO,
        command_to_peer: Duration::ZERO,
    };
    let mut samples = Vec::new();
    for _ in 0..3 {
        let sample = harness.control_round_trip().await;
        samples.push(sample);
        worst = worst.worst(sample);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        worst.enqueue_to_peer <= CONTROL_DEADLINE,
        "control enqueue→peer took {:?} while datagrams were flooding (samples \
         {samples:?}); the original {CONTROL_DEADLINE:?} deadline is not relaxed",
        worst.enqueue_to_peer
    );
    eprintln!("R08 CONTROL udp-flood samples={samples:?} sent={sent}");

    // Residence: the datagram path must stay inside its own bounds.
    let residency = harness.node_residency();
    assert!(
        residency.data_queued_bytes <= wsnet_limits::SESSION_WINDOW_BYTES,
        "the payload lane stays inside the session window: {residency:?}"
    );
    assert!(
        residency.control_queued_bytes <= wsnet_limits::CONTROL_QUEUE_BYTES as u64,
        "control stays inside its 64 KiB reserve: {residency:?}"
    );
    let inbound = harness
        .node
        .session("hub-a")
        .expect("the session is live")
        .inbound_residency();
    assert!(
        inbound.in_flight_bytes <= inbound.capacity_bytes,
        "the bounded inbound ledger exceeded its byte budget: {inbound:?}"
    );
    assert!(
        inbound.in_flight_records <= inbound.capacity_records,
        "the bounded inbound ledger exceeded its record budget: {inbound:?}"
    );

    // Drain what comes back, and hold the path to its contract: every received
    // payload is the whole, unaltered datagram — never a torn prefix.
    let mut buffer = vec![0u8; 64 * 1024];
    let mut delivered = 0usize;
    let drain_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match timeout(Duration::from_millis(500), client.recv_from(&mut buffer)).await {
            Ok(Ok((len, from))) => {
                assert_eq!(from, relay, "an answer must come from the relay socket");
                let (header, offset) = UdpHeader::parse(&buffer[..len]).expect("valid header");
                assert_eq!(header.frag, 0);
                assert_eq!(header.target, target);
                assert_eq!(header.port, echo.port());
                assert_eq!(
                    &buffer[offset..len],
                    &payload[..],
                    "a datagram arrived torn: {} payload bytes for {} sent",
                    len - offset,
                    PAYLOAD_BYTES
                );
                delivered += 1;
            }
            // A quiet window means the flood has drained (or was refused): either way
            // the assertion above is what the contract says, not a delivery count.
            Ok(Err(_)) | Err(_) => break,
        }
        if delivered >= sent || Instant::now() >= drain_deadline {
            break;
        }
    }
    assert!(
        delivered > 0,
        "the UDP path delivered nothing at all; the premise of this measurement is a \
         working tunnel ({sent} datagrams sent)"
    );
    eprintln!("R08 UDP flood sent={sent} delivered={delivered} (whole packets)");

    harness.shutdown().await;
}

/// A real TCP target that writes `total` bytes of a `seed`-patterned payload and then
/// holds the connection open, counting every byte it completed writing.
///
/// Holding the socket open is deliberate: it is what keeps the *Hub's* egress leg a
/// live reader for the whole measurement, so the bytes the node must absorb really
/// come from a peer's socket rather than from a bounded fixture that ran out.
async fn spawn_pattern_target(seed: u8, total: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("pattern target addr");
    let written = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&written);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let chunk = vec![seed; 32 * 1024];
                loop {
                    let done = counter.load(Ordering::SeqCst);
                    if done >= total {
                        break;
                    }
                    let slice = &chunk[..(total - done).min(chunk.len())];
                    if socket.write_all(slice).await.is_err() {
                        return;
                    }
                    counter.fetch_add(slice.len(), Ordering::SeqCst);
                }
                // The rendezvous: no more writes, but the connection stays open, so
                // the Hub keeps a real reader on this stream until the test is over.
                std::future::pending::<()>().await;
            });
        }
    });
    (addr, written)
}

/// How one application-side drain ended (read-only diagnosis).
///
/// It records *why* the loop stopped so a short total can be attributed: a complete
/// read, a peer EOF/close, a genuine I/O error, or the per-read timeout. The caller's
/// assertion still compares the exact total; nothing here is a verdict and no
/// deadline is relaxed.
#[derive(Debug, Clone)]
struct DrainEvidence {
    total: usize,
    wrong: usize,
    stop: &'static str,
    reads: usize,
    elapsed: Duration,
    max_gap: Duration,
    last_error: Option<String>,
}

/// Reads until `want` bytes arrived (or the connection ended), counting how many
/// bytes did **not** match the stream's pattern.
///
/// The pattern is the discriminant: a copy that lost, duplicated, reordered or
/// spliced a record cannot leave every byte equal to its own flow's seed.
async fn read_pattern_until(
    reader: &mut OwnedReadHalf,
    seed: u8,
    want: usize,
    per_read: Duration,
) -> DrainEvidence {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    let mut wrong = 0usize;
    let mut reads = 0usize;
    let mut max_gap = Duration::ZERO;
    let started = Instant::now();
    let mut last_progress = started;
    let mut stop = "complete";
    let mut last_error = None;
    while total < want {
        match timeout(per_read, reader.read(&mut buffer)).await {
            Ok(Ok(0)) => {
                stop = "eof";
                break;
            }
            Ok(Err(error)) => {
                stop = "io_error";
                last_error = Some(format!("{error:?}"));
                break;
            }
            Err(_) => {
                stop = "read_timeout";
                break;
            }
            Ok(Ok(read)) => {
                let gap = last_progress.elapsed();
                max_gap = max_gap.max(gap);
                last_progress = Instant::now();
                wrong += buffer[..read].iter().filter(|byte| **byte != seed).count();
                total += read;
                reads += 1;
            }
        }
    }
    DrainEvidence {
        total,
        wrong,
        stop,
        reads,
        elapsed: started.elapsed(),
        max_gap,
        last_error,
    }
}

/// Prints both engines' per-stream numbers and every ledger when a drain came up
/// short, so a short total is attributed from numbers rather than guessed.
///
/// Read-only by construction: every value is an existing snapshot getter, nothing is
/// asserted from it, and it runs only on an already-failing path.
fn dump_peer_flood_state(
    harness: &Harness,
    carrier: &str,
    targets: &[(u8, SocketAddr, Arc<AtomicUsize>)],
    drains: &[DrainEvidence],
) {
    let session = harness.node.session("hub-a").expect("the session is live");
    let ids: Vec<u64> = session.stream_ids();
    let node_numbers: Vec<_> = ids
        .iter()
        .map(|id| (*id, session.stream_numbers(*id)))
        .collect();
    let hub_numbers: Vec<_> = ids
        .iter()
        .map(|id| (*id, harness.hub.stream_numbers("client-a", *id)))
        .collect();
    eprintln!("R08 PEERFLOOD-STATE carrier={carrier} drains={drains:?} ids={ids:?}");
    eprintln!("R08 PEERFLOOD-STATE node_numbers={node_numbers:?} hub_numbers={hub_numbers:?}");
    eprintln!(
        "R08 PEERFLOOD-STATE node_ingress={:?} node_queue={:?} targets_written={:?}",
        session.inbound_residency(),
        session.residency_snapshot(),
        targets
            .iter()
            .map(|(seed, _, written)| (*seed, written.load(Ordering::SeqCst)))
            .collect::<Vec<_>>()
    );
    // The node engine's own bounded phase trace names *why* a stream ended (the
    // `ResetSent` reason and the call site that requested it), which is the fact that
    // separates "the peer's stream was reset" from "the local consumer stopped".
    eprintln!(
        "R08 PEERFLOOD-STATE node_phase_trace={:?} node_lifecycle={:?}",
        session.stream_phase_trace(),
        session.stream_lifecycle_counts()
    );
    match harness.hub.residency_snapshot("client-a") {
        Some(res) => eprintln!(
            "R08 PEERFLOOD-STATE hub_engine={:?} hub_session={:?} hub_tasks={:?} ws_owners={} sse_owners={}",
            res.engine, res.session, res.tasks, res.websocket_owners, res.sse_owners
        ),
        None => eprintln!("R08 PEERFLOOD-STATE the Hub has no session for client-a"),
    }
    eprintln!(
        "R08 PEERFLOOD-STATE hub_owners={:?}",
        harness.hub.carrier_owner_counts()
    );
}

/// R08 E2: a peer-driven raw ingress flood with **paused consumers** must be bounded
/// at the producer, and must still deliver every byte.
///
/// Three real flows are opened through the shipped SOCKS path to targets that each
/// write 512 KiB, and the application never reads any of them for the whole flood.
/// Because credit follows consumption (DESIGN §7.5), the Hub is allowed to keep
/// `FLOW_WINDOW_BYTES` in flight per flow — 3 × 256 KiB is 768 KiB, twice the
/// session's whole inbound ledger — so the ledger, not the peer, is what has to bind.
///
/// What this pins, and how the *old* downstream-only version fails it:
///
/// * the ledger is charged by the **producer** before a record is queued, so
///   `in_flight_bytes` may never exceed `capacity_bytes` even though the peer has
///   twice that much authorised to send. The earlier design admitted at the driver
///   (`hub.rs`); the socket reader in front of it kept queueing unaccounted envelopes,
///   which is exactly what this measurement reads as an overflow.
/// * the ledger must actually *bind* (reach within one record of full and stay
///   there). A version that reports a bound it never reaches would pass a
///   "never exceeded" assertion vacuously, so the near-full samples are asserted too.
/// * control stays inside the original 100 ms while the producer is parked, which is
///   the property a producer that blocks its own owner loop on ingress capacity would
///   destroy.
/// * draining the application sockets returns every charge and delivers **exactly**
///   512 KiB per flow, byte-for-byte on that flow's own pattern — backpressure, never
///   a discard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_peer_flood_with_paused_consumers_is_bounded_at_the_producer_and_loses_nothing() {
    peer_flood_case("post").await;
}

/// The same measurement over the **WebSocket** producer.
///
/// The two shipped carrier families produce differently: the HTTP family reads
/// response bodies (and an SSE reader reads a stream), while the WS pump owns one
/// unsplit socket. Both must charge before queueing and neither may await ingress
/// capacity in a way that stops answering control, so the property is checked on
/// both rather than argued from one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_peer_flood_is_bounded_at_the_websocket_producer_and_loses_nothing() {
    peer_flood_case("ws").await;
}

async fn peer_flood_case(carrier: &str) {
    init_tracing();
    let (harness, _stalled) = Harness::start_with(carrier, None, false).await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");

    // The ledger's live capacity, read before any flow exists: the flood below has to
    // respect this number, not a value inferred from the shipped constants.
    let idle = harness.node_ingress();
    assert_eq!(
        idle.in_flight_bytes, 0,
        "nothing is queued before the first stream exists: {idle:?}"
    );
    assert_eq!(idle.capacity_bytes, wsnet_node::SESSION_INBOUND_BYTES);
    assert_eq!(idle.capacity_records, wsnet_node::SESSION_INBOUND_RECORDS);

    const PER_FLOW: usize = 512 * 1024;
    const FLOWS: usize = 3;

    let mut targets = Vec::new();
    for index in 0..FLOWS {
        let seed = 0x30 + index as u8;
        let (addr, written) = spawn_pattern_target(seed, PER_FLOW).await;
        targets.push((seed, addr, written));
    }

    // Every flow is opened and its application half is then left untouched.
    let session = harness.node.session("hub-a").expect("the session is live");
    let mut sockets = Vec::new();
    for (index, (_, addr, _)) in targets.iter().enumerate() {
        let stream = socks_connect_when_admitted(
            &session,
            socks,
            "127.0.0.1",
            addr.port(),
            &format!("peer-flood flow {index}"),
        )
        .await;
        sockets.push(stream);
    }

    // Once the flows exist and the application has read nothing, the peer's targets
    // are already pushing: this is the state the ledger has to hold.
    let after_open = harness.node_ingress();
    assert!(
        after_open.in_flight_bytes <= after_open.spendable_bytes,
        "a paused consumer already overflowed the ledger: {after_open:?}"
    );
    assert_eq!(
        idle.reserved_bytes,
        wsnet_limits::CONTROL_QUEUE_BYTES,
        "the reserve must be exactly §7.5's control budget"
    );
    assert!(
        idle.spendable_bytes >= wsnet_node::MAX_ENVELOPE_BYTES,
        "one whole legal envelope must always fit the spendable ledger: {idle:?}"
    );
    // The whole amount a compliant peer is authorised to keep in flight fits the
    // ledger's spendable part. That is why this stage can never be the constraint a
    // live deployment feels, and why a legitimate record is never parked or dropped
    // here: the bound is a backstop against a peer that ignores its credit, not a
    // throttle on one that honours it.
    let authorised = FLOWS * wsnet_limits::FLOW_WINDOW_BYTES as usize;
    assert!(
        idle.spendable_bytes >= authorised,
        "the ledger's spendable part ({}) must cover the peer's whole authorised \
         in-flight window ({authorised}): {idle:?}",
        idle.spendable_bytes
    );

    // Sample the ledger while the peer floods it.
    let mut peak = 0usize;
    let mut peak_records = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let now = harness.node_ingress();
        assert!(
            now.in_flight_bytes <= now.spendable_bytes,
            "a carrier producer exceeded the spendable ledger: {now:?}"
        );
        assert!(
            now.in_flight_bytes + now.reserved_bytes <= now.capacity_bytes,
            "the ledger exceeded its own byte capacity: {now:?}"
        );
        assert!(
            now.in_flight_records <= now.capacity_records,
            "the bounded inbound ledger exceeded its record budget: {now:?}"
        );
        peak = peak.max(now.in_flight_bytes);
        peak_records = peak_records.max(now.in_flight_records);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        peak > 0,
        "the flood never reached the node's own carrier stage, so this measurement \
         proves nothing about it"
    );

    // Control while the producers are parked. The consumer pause deliberately spans
    // this measurement, so nothing but the ingress ledger is between the peer's
    // records and this node's session.
    let mut worst = ControlSample {
        enqueue_to_peer: Duration::ZERO,
        command_to_peer: Duration::ZERO,
    };
    let mut samples = Vec::new();
    for _ in 0..3 {
        let sample = harness.control_round_trip().await;
        samples.push(sample);
        worst = worst.worst(sample);
        let now = harness.node_ingress();
        assert!(
            now.in_flight_bytes <= now.spendable_bytes,
            "the ledger overflowed while control was measured: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        worst.enqueue_to_peer <= CONTROL_DEADLINE,
        "control enqueue→peer took {:?} while three real flows flooded a paused \
         consumer (samples {samples:?}); the original {CONTROL_DEADLINE:?} deadline is \
         not relaxed",
        worst.enqueue_to_peer
    );
    eprintln!(
        "R08 INGRESS flood peak_bytes={peak} peak_records={peak_records} spendable={} \
         capacity_bytes={} capacity_records={} samples={samples:?}",
        idle.spendable_bytes, idle.capacity_bytes, idle.capacity_records
    );

    // Drain every application socket and hold the path to its contract.
    assert_eq!(sockets.len(), FLOWS);
    let mut readers = Vec::new();
    for (index, socket) in sockets.into_iter().enumerate() {
        let seed = targets[index].0;
        let (reader, writer) = socket.into_split();
        drop(writer);
        readers.push((seed, reader));
    }
    let mut totals = Vec::new();
    let mut drains: Vec<DrainEvidence> = Vec::new();
    let mut extensions: Vec<Option<DrainEvidence>> = Vec::new();
    for (seed, mut reader) in readers {
        let drain = read_pattern_until(&mut reader, seed, PER_FLOW, Duration::from_secs(10)).await;
        eprintln!(
            "R08 PEERFLOOD-DRAIN carrier={carrier} flow=0x{seed:02x} total={} wrong={} stop={} \
             reads={} elapsed_ms={} max_gap_ms={} last_error={:?}",
            drain.total,
            drain.wrong,
            drain.stop,
            drain.reads,
            drain.elapsed.as_millis(),
            drain.max_gap.as_millis(),
            drain.last_error
        );
        assert_eq!(
            drain.wrong, 0,
            "flow 0x{seed:02x} delivered {} bytes that do not belong to it",
            drain.wrong
        );
        // Failure-only diagnosis: if the 10 s drain came up short, keep reading for a bounded
        // 30 s per read purely to learn whether the remaining bytes are *still in
        // flight* (product backpressure/stall) or were discarded (real loss). The
        // assertion below is unchanged and still uses the first total only.
        let extension = if drain.total != PER_FLOW {
            let rest = PER_FLOW - drain.total;
            eprintln!(
                "R08 PEERFLOOD-EXTEND-BEGIN carrier={carrier} flow=0x{seed:02x} remaining={rest} \
                 after_stop={}",
                drain.stop
            );
            let extra = read_pattern_until(&mut reader, seed, rest, Duration::from_secs(30)).await;
            eprintln!(
                "R08 PEERFLOOD-EXTEND-END carrier={carrier} flow=0x{seed:02x} extra_total={} \
                 extra_wrong={} stop={} reads={} elapsed_ms={} last_error={:?}",
                extra.total,
                extra.wrong,
                extra.stop,
                extra.reads,
                extra.elapsed.as_millis(),
                extra.last_error
            );
            Some(extra)
        } else {
            None
        };
        totals.push(drain.total);
        drains.push(drain);
        extensions.push(extension);
    }
    if totals.iter().any(|total| *total != PER_FLOW) {
        eprintln!("R08 PEERFLOOD-SHORT totals={totals:?} extensions={extensions:?}");
        dump_peer_flood_state(&harness, carrier, &targets, &drains);
    }
    for (index, total) in totals.iter().enumerate() {
        assert_eq!(
            *total, PER_FLOW,
            "flow {index} lost or duplicated bytes: {total} of {PER_FLOW} after a full \
             drain ({totals:?}); ingress backpressure must never discard"
        );
    }
    for (_, _, written) in &targets {
        assert_eq!(
            written.load(Ordering::SeqCst),
            PER_FLOW,
            "the target's own counter disagrees with what the tunnel carried"
        );
    }

    // Every charge is returned once the application has taken the bytes.
    let release_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let now = harness.node_ingress();
        if now.in_flight_bytes == 0 && now.in_flight_records == 0 {
            break;
        }
        assert!(
            Instant::now() < release_deadline,
            "the ledger never returned to its baseline: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    eprintln!("R08 INGRESS drained totals={totals:?} and the ledger returned to zero");

    harness.shutdown().await;
}

/// R08 E1: the Hub's own fan-out residence has a **finite numeric** upper bound, and
/// the bound is printed from live numbers rather than asserted from a constant alone.
///
/// The independent review's objection to the first wave was exact: a 256-record ring
/// is a *count*, and a count is not a byte bound. The closure is the product of the
/// ring's record cap and the largest envelope the protocol can produce
/// (`MAX_CARRIER_RECORD = 96 KiB plaintext + 25-byte header + 16-byte tag = 98_345`),
/// multiplied by the **enforced** subscriber admission bound. Each factor is read from
/// shipped code or a shipped constant:
///
/// | owner | form | cap |
/// | --- | --- | --- |
/// | engine sealed lanes | `data_budget_bytes` + `control_queue_bytes` | session window − control reserve, + 64 KiB |
/// | engine per-stream recovery | `max_streams × RETRANSMIT_BUFFER_BYTES` | 256 × 256 KiB |
/// | engine per-stream reorder | `max_streams × REORDER_BUFFER_BYTES` | 256 × 256 KiB |
/// | engine EventFifo payload | `event_slots_capacity × MAX_CARRIER_RECORD` | slots × 98_345 (allowance, not a measurement) |
/// | Hub downlink ring | `downlink_capacity × MAX_CARRIER_RECORD` | 256 × 98_345 |
/// | ring subscriber copies | **`downlink_subscriber_capacity` × ring bytes** | (7 data POST + 8 control) × ring |
/// | response-only queue | `post_pending_bytes` | service window |
/// | accounted backlog | `backlog_wire_bytes` | service window |
/// | node inbound ledger | `capacity_bytes` | session window |
/// | node producer staging + POST body | `2 × (staging cap + one response allowance) + 1 envelope`, `2 × STAGED_RESPONSE_BYTES` | shipped constants |
/// | node HTTP **response** buffer | `MAX_RESPONSE_BODY_BYTES` × `DATA_POST_SUBSCRIBER_SLOTS` | 7 × 1 MiB, one bounded read per shipped POST owner (2 sets × (2 lanes + 1 acceptance probe) + 1 supervisor probe) |
/// | Core prepared instances / frozen batch | `(business + control staged caps) × MAX_CARRIER_RECORD`, `MAX_POST_BATCH_BYTES` | conservative alias + real frozen copy |
/// | WS decode holding | `2 × CONTROL_SUBSCRIBER_SLOTS × MAX_POST_BATCH_BYTES` | both ends; Hub admitted decoders + Node native owners ≤ `CONTROL_SUBSCRIBER_SLOTS`, explicit `max_message_size`/`max_frame_size` |
/// | Core history | `history_byte_capacity()` | 4096 × `size_of::<Sample>()` |
/// | request-phase HTTP bodies | `data POST slots × MAX_HTTP_BODY`, per-source pre-auth bound | shipped constants |
///
/// The subscriber factor is finite because admission is enforced: every
/// `downlink.subscribe()` on a carrier path holds a `DownlinkSubscriberPermit`, and a
/// carrier that cannot get one is closed. The test asserts the observed receiver
/// count sits **inside** that admission bound; it no longer uses the live count as
/// if it were itself the bound, which was the review's finding.
///
/// Kernel socket buffers, TLS records and allocator overhead are outside all of these
/// and are excluded explicitly rather than estimated: the total is what *this
/// process* accounts for, and it is finite and printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_hub_fanout_residence_has_a_finite_numeric_byte_bound() {
    init_tracing();
    let (harness, _stalled) = Harness::start(None, false).await;

    // Real traffic, so the numbers below are read over live owners rather than an
    // idle session.
    let (target, received) = spawn_counting_echo_target().await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    let stream = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", target.port()),
    )
    .await
    .expect("connect timed out")
    .expect("connect must succeed");
    let (reader, mut writer) = stream.into_split();
    let payload = vec![0x6Bu8; 32 * 1024];
    for _ in 0..4 {
        writer
            .write_all(&payload)
            .await
            .expect("a real business byte stream");
    }
    let _ = writer.shutdown().await;
    let echoed = timeout(Duration::from_secs(10), read_until_eof(reader))
        .await
        .expect("the echo must not hang");
    assert!(echoed > 0, "the flow really carried bytes");

    let hub = harness.hub_residency();
    let node = harness.node_residency();
    let ingress = harness.node_ingress();

    // The Hub's own factors, as exact numbers from shipped constants and counters.
    let max_envelope = wsnet_limits::MAX_CARRIER_RECORD as u64;
    let ring_records = hub.session.downlink_capacity as u64;
    assert_eq!(
        ring_records, 256,
        "the fan-out ring's record bound is the fixed 256 the design states"
    );
    let ring_bytes = ring_records * max_envelope;
    assert_eq!(
        hub.session.downlink_max_record_bytes as u64, max_envelope,
        "the Hub must report the shipped MAX_CARRIER_RECORD, not an assumed size"
    );
    // The subscriber factor is the **enforced admission bound**, not the live count:
    // every carrier path takes a `DownlinkSubscriberPermit` before it subscribes, so
    // `downlink_subscriber_capacity` is a real ceiling on the number of ring copies.
    // The observed count is asserted inside it below; using the count itself as the
    // factor was the review's finding.
    let subscriber_capacity = hub.session.downlink_subscriber_capacity as u64;
    assert!(
        subscriber_capacity > 0,
        "the admission bound must be enforced and non-zero: {hub:?}"
    );
    assert_eq!(
        subscriber_capacity,
        (wsnet_hub::DATA_POST_SUBSCRIBER_SLOTS + wsnet_hub::CONTROL_SUBSCRIBER_SLOTS) as u64,
        "the enforced capacity is the sum of the two independent admission classes"
    );
    assert_eq!(
        subscriber_capacity,
        wsnet_hub::DOWNLINK_SUBSCRIBER_CAPACITY as u64,
        "the snapshot reports the shipped constant, not a recomputed copy"
    );
    assert_eq!(
        wsnet_hub::DATA_POST_LANES_PER_SET,
        wsnet_limits::MAX_IN_FLIGHT_DATA_POSTS,
        "one carrier set's own §6.7 pair is the shipped constant"
    );
    assert_eq!(
        wsnet_hub::DATA_POST_SUBSCRIBER_SLOTS,
        wsnet_hub::DATA_POST_CARRIER_SETS
            * (wsnet_hub::DATA_POST_LANES_PER_SET + wsnet_hub::DATA_POST_PROBES_PER_SET)
            + wsnet_hub::DATA_POST_SUPERVISOR_PROBES,
        "the data class is the named sum of §6.7 lanes, §5.3 set overlap and §5.5 probes"
    );
    assert_eq!(
        wsnet_hub::CONTROL_SUBSCRIBER_SLOTS,
        2 * wsnet_hub::CONTROL_OWNER_GENERATIONS + wsnet_hub::CONTROL_LIVENESS_PROBES
    );
    assert!(
        (wsnet_hub::DATA_POST_LANES_PER_SET + wsnet_hub::DATA_POST_PROBES_PER_SET) as u64
            <= wsnet_hub::DATA_POST_SUBSCRIBER_SLOTS as u64,
        "the shipped node's own carrier set plus its acceptance probe always fit"
    );
    assert!(
        (hub.session.data_post_subscribers + hub.session.control_subscribers) as u64
            <= subscriber_capacity,
        "the admitted slots must sit inside the enforced bound: {hub:?}"
    );
    assert!(
        (hub.session.downlink_receivers as u64) <= subscriber_capacity,
        "the observed receiver count must sit inside the enforced admission bound: {hub:?}"
    );
    let subscriber_bytes = ring_bytes.saturating_mul(subscriber_capacity);
    let hub_window = wsnet_limits::SESSION_WINDOW_BYTES;
    let node_ledger = ingress.capacity_bytes as u64;
    // R08 E1: the producers' fixed staging bound. Two POST lanes gate their own
    // residue against the shared staging budget and the WS pump parks at most one
    // envelope, so the worst case is `2 × (capacity + one response allowance) + 1
    // envelope` bytes — every factor from a shipped constant or a counter.
    let node_staging_bound = (2
        * (ingress.staging_capacity_bytes as u64 + wsnet_node::STAGED_RESPONSE_BYTES as u64))
        .saturating_add(max_envelope);
    let node_staging_records = (2
        * (ingress.staging_capacity_records as u64 + wsnet_node::STAGED_RESPONSE_RECORDS as u64))
        .saturating_add(1);
    // R08 E1: the frozen submission core's own caps, read from the core rather than
    // from a copy of its constants. A prepared instance's ciphertext is a `Bytes`
    // alias of the queued envelope (reported once, in the engine pools), so the
    // instance term below is a **conservative allowance** — it is included so the
    // bound never depends on that aliasing holding. A frozen POST body is a real
    // copy of the signed bytes, and its byte cap is counted as one. The recovery
    // history is a real, non-reallocating copy (`History::try_new` reserves exactly),
    // so its byte capacity is a real ownership figure rather than an estimate.
    let session = harness.node.session("hub-a").expect("the session is live");
    let core = session.submission();
    let core_instance_capacity =
        (core.staged_business_capacity() + core.staged_control_capacity()) as u64;
    let core_batch_bytes = core.frozen_batch_byte_capacity() as u64;
    let core_history_bytes = core.history_byte_capacity() as u64;
    let _core_batch_records = core.frozen_batch_record_capacity() as u64;
    // R08 E1: the engine's own capacity terms, so the engine half of the bound is a
    // sum of caps rather than of whatever happened to be queued at the sample.
    //
    // * the two sealed lanes are bounded by the session window minus the control
    //   reserve, plus the reserve itself, which is exactly the session window;
    // * each live stream retains up to `RETRANSMIT_BUFFER_BYTES` for recovery and may
    //   hold up to `REORDER_BUFFER_BYTES` out of order, and `open()` refuses past
    //   `max_streams`, so both pools are `max_streams × per-stream cap`;
    // * the bounded EventFifo's payload is an explicit conservative allowance:
    //   `event_slots_capacity × MAX_CARRIER_RECORD`. It is **not** a measurement —
    //   the engine keeps no per-slot byte counter — and it is no longer silently
    //   excluded from the total.
    let engine_lane_capacity = wsnet_limits::SESSION_WINDOW_BYTES;
    let engine_retransmit_capacity = node.retransmit_capacity_bytes;
    let engine_reorder_capacity = node.reorder_capacity_bytes;
    let engine_event_capacity = (node.event_slots_capacity as u64).saturating_mul(max_envelope);
    assert_eq!(
        engine_retransmit_capacity,
        node.max_streams as u64 * wsnet_limits::REORDER_BUFFER_BYTES as u64,
        "the per-stream §7.3 hold (256 KiB, the same shipped value as the reorder total) \
         times the configured stream cap"
    );
    assert_eq!(
        node.retransmit_capacity_bytes,
        node.max_streams as u64 * wsnet_limits::REORDER_BUFFER_BYTES as u64
    );
    assert_eq!(
        node.reorder_capacity_bytes,
        node.max_streams as u64 * wsnet_limits::REORDER_BUFFER_BYTES as u64
    );
    assert!(
        node.streams as u64 <= node.max_streams as u64,
        "the live stream count must sit inside the configured cap"
    );
    // R08 E1: the two node-side pools that carry a real copy but have no read-only
    // gauge yet, so the bound must carry them explicitly rather than omit them.
    //
    // * the encoded POST body of each lane (`PostBody`) — one copy of the signed
    //   batch, capped by the same `MAX_POST_BATCH_BYTES` the batch admission uses;
    // * each live stream's pre-sealing write buffer, capped per stream by
    //   `STREAM_MAX_CREDIT`; `max_streams` is the engine's own admission cap, so it
    //   is the same owner bound the two per-stream recovery pools use.
    // R08 F1: the POST lane's own bounded holds. One shipped lane loop owns one
    // in-flight body and may keep `MAX_PARKED_POST_BATCHES` refused bodies for a later
    // attempt plus the one body a fresh probe parks when that queue is full
    // (`MAX_PARKED_PROBE_BATCHES`, repair-11), so the body cap is per *lane owner*, not
    // one per data lane. The lane also retains at most `MAX_RETAINED_POST_RECORDS + 1`
    // records (the carry plus the single oldest record not yet in a batch) whose
    // rotation entry a held body covers; those records are the `Outbound` values the
    // engine already budgets, and this term is the conservative byte allowance for
    // their sealed envelopes. A third term names the `PostBody::Accounted` provenance
    // copy: each held body carries a `Vec<BusinessRecord>` clone, one pointer-sized
    // `Arc` alias per record, bounded per body by `MAX_POST_BATCH_RECORDS`. The record's
    // payload and its cached ciphertext are **aliases** owned once by the engine/Core
    // pools and counted there, so this term is the alias's own footprint and is never
    // added twice. All factors are shipped constants and all are counted, so parking
    // cannot become an unbounded side queue behind the ledger.
    // A collapsed cap would hide the pool it is meant to bound, so the shipped
    // numbers are asserted as compile-time constants (R08 R-1): the comparison runs
    // during compilation and cannot be optimised away or read as a runtime claim,
    // which is also what keeps it out of `clippy::assertions_on_constants`.
    const _: () = assert!(
        wsnet_node::MAX_PARKED_POST_BATCHES > 0
            && wsnet_node::MAX_PARKED_PROBE_BATCHES > 0
            && wsnet_node::MAX_RETAINED_POST_RECORDS > 0
    );
    let node_post_lane_owners =
        (wsnet_hub::DATA_POST_CARRIER_SETS * wsnet_hub::DATA_POST_LANES_PER_SET) as u64;
    // Bodies one lane may hold: the one in flight plus every refused slot.
    let node_lane_bodies = 1
        + wsnet_node::MAX_PARKED_POST_BATCHES as u64
        + wsnet_node::MAX_PARKED_PROBE_BATCHES as u64;
    let node_body_bound = node_post_lane_owners
        .saturating_mul(node_lane_bodies)
        .saturating_mul(wsnet_node::STAGED_RESPONSE_BYTES as u64);
    let node_record_carry_bound = node_post_lane_owners
        .saturating_mul(wsnet_node::MAX_RETAINED_POST_RECORDS as u64 + 1)
        .saturating_mul(max_envelope);
    let node_provenance_bound = node_post_lane_owners
        .saturating_mul(node_lane_bodies)
        .saturating_mul(wsnet_limits::MAX_POST_BATCH_RECORDS as u64)
        .saturating_mul(std::mem::size_of::<wsnet_session::BusinessRecord>() as u64);
    let stream_capacity = node.max_streams as u64;
    let node_stream_buffer_bound = stream_capacity.saturating_mul(wsnet_limits::STREAM_MAX_CREDIT);
    // R08 E1: the WebSocket decoder's pre-decode holding. The shipped WS carriers now
    // set `max_message_size = max_frame_size = MAX_POST_BATCH_BYTES` on BOTH ends
    // (axum's `WebSocketUpgrade` and `connect_async_with_config`), instead of
    // inheriting tungstenite's 64 MiB/16 MiB defaults. A hostile message is therefore
    // refused by the decoder at a shipped bound, and the allowance for one such hold
    // per owner is counted rather than excluded.
    //
    // Both ends are named from shipped code rather than one number reused without an
    // owner:
    // * the Hub end admits at most `CONTROL_SUBSCRIBER_SLOTS` control-class decoders per
    //   session, each through its RAII permit, so at most that many can hold a message;
    // * the Node end owns the WS socket set of the same session: `authenticate` holds
    //   the bootstrap upgrade socket until `bind` presents its proof,
    //   `WsTransport::bind` spawns exactly one `pump_socket`, and §5.3's re-bind can
    //   leave the superseded generation draining -- the owner shape the Hub names
    //   `CONTROL_OWNER_GENERATIONS` -- plus the transient `WsTransport::health` bound
    //   probe, the Hub's `CONTROL_LIVENESS_PROBES`. The compile-time assertion below
    //   shows that Node-side set is inside the Hub's admitted-decoder bound, so using
    //   `CONTROL_SUBSCRIBER_SLOTS` for each end is a sourced conservative sum.
    const _: () = assert!(
        wsnet_hub::CONTROL_OWNER_GENERATIONS + wsnet_hub::CONTROL_LIVENESS_PROBES
            <= wsnet_hub::CONTROL_SUBSCRIBER_SLOTS
    );
    let ws_decode_allowance = (2 * wsnet_hub::CONTROL_SUBSCRIBER_SLOTS as u64)
        .saturating_mul(wsnet_limits::MAX_POST_BATCH_BYTES as u64);
    // R08 E1: the HTTP request-phase bodies. A body is read (up to `MAX_HTTP_BODY`)
    // before the binding proof can be verified, so the request it belongs to is not
    // yet attached to the session: the authenticated term is bounded by the enforced
    // data-POST subscriber admission, and the pre-authentication term is the shipped
    // §9.2 per-source bound. The cross-source aggregate of concurrent pre-auth bodies
    // is R13's stated scope (source-bucket cardinality/lifetime) and is named here
    // rather than silently excluded from the account.
    let request_body_bound = hub.session.post_request_body_capacity_bytes as u64
        + hub.session.preauth_request_body_per_source_bytes as u64;
    // R08 E1: the **response** side of the node's own HTTP handling. `reqwest` has no
    // local bound, so every response read now goes through the shipped
    // `read_bounded_response` cap (`MAX_RESPONSE_BODY_BYTES`, equal to `MAX_HTTP_BODY`),
    // and the node's own POST carrier is what performs those reads. The owner count is
    // the shipped POST owner sum, not a single lane: `spawn_post_carrier` runs
    // `DATA_POST_LANES_PER_SET` loops per set, `HttpTransport::bind` performs one
    // set-acceptance probe before those lanes exist, §5.3's re-bind can keep
    // `DATA_POST_CARRIER_SETS` sets overlapping (the superseded set still draining),
    // and the supervisor's `health` runs one more probe. That sum is exactly
    // `DATA_POST_SUBSCRIBER_SLOTS`, asserted equal below so the multiplier has a real
    // source rather than one lane. This pool used to be excluded as "framework memory";
    // it is application-owned and is counted here.
    let node_post_response_owners = wsnet_hub::DATA_POST_CARRIER_SETS
        * (wsnet_hub::DATA_POST_LANES_PER_SET + wsnet_hub::DATA_POST_PROBES_PER_SET)
        + wsnet_hub::DATA_POST_SUPERVISOR_PROBES;
    assert_eq!(
        node_post_response_owners,
        wsnet_hub::DATA_POST_SUBSCRIBER_SLOTS,
        "the node's response-read owners are the shipped POST owner sum the Hub admits"
    );
    let node_response_bound = (wsnet_node::MAX_RESPONSE_BODY_BYTES as u64)
        .saturating_mul(node_post_response_owners as u64);
    assert_eq!(
        wsnet_node::MAX_RESPONSE_BODY_BYTES,
        wsnet_limits::MAX_HTTP_BODY,
        "the response read cap is the shipped one, and it admits every decodable batch"
    );
    // Both sides are shipped constants, so state the containment at compile time: it is
    // exactly as strong as the old runtime `assert!` and there is no run-time assertion
    // on constants.
    const _: () = assert!(
        wsnet_node::MAX_RESPONSE_BODY_BYTES > wsnet_limits::MAX_POST_BATCH_BYTES,
        "the read cap must not be tighter than the batch the transport can decode"
    );
    // No term of the formula may be silently zero: a cap that collapsed to 0 would
    // make the sum look finite while hiding the pool it was meant to carry.
    assert!(engine_lane_capacity > 0, "the engine's sealed lanes");
    assert!(
        engine_retransmit_capacity > 0,
        "the per-stream recovery cap"
    );
    assert!(engine_reorder_capacity > 0, "the per-stream reorder cap");
    assert!(engine_event_capacity > 0, "the EventFifo byte allowance");
    assert!(core_instance_capacity > 0, "the Core staged-instance caps");
    assert!(core_batch_bytes > 0, "the frozen POST batch cap");
    assert!(core_history_bytes > 0, "the recovery history's real copy");
    assert!(node_body_bound > 0, "the node's encoded POST bodies");
    assert!(
        node_record_carry_bound > 0,
        "the lane's bounded record carry"
    );
    assert!(
        node_provenance_bound > 0,
        "the held POST bodies' provenance alias footprint"
    );
    assert!(node_post_lane_owners > 0, "the shipped POST lane owners");
    assert!(node_stream_buffer_bound > 0, "the per-stream write buffers");
    assert!(node_response_bound > 0, "the bounded HTTP response reads");
    assert!(ws_decode_allowance > 0, "the two-ended WS decode holding");
    assert!(request_body_bound > 0, "the request-phase HTTP bodies");
    assert!(node_staging_bound > 0, "the producer staging bound");
    assert!(
        subscriber_bytes > 0,
        "the ring's admitted subscriber copies"
    );

    // The live sample, from the same instant as the assertions below. Every term is
    // an observed owner figure, and the engine's EventFifo term is an allowance over
    // the slots observed at this instant. The bounded HTTP **response** read has no
    // gauge, so it is carried by the formula's cap only and is never reported as if
    // it had been measured.
    let observed = node
        .observed_resident_bytes_upper_bound()
        .saturating_add(hub.session.post_pending_bytes as u64)
        .saturating_add(hub.session.backlog_wire_bytes as u64)
        .saturating_add((hub.session.downlink_records as u64).saturating_mul(max_envelope))
        .saturating_add(ingress.in_flight_bytes as u64)
        .saturating_add(ingress.staged_bytes as u64);

    // Every observed figure must sit inside its own cap, and the total inside the sum
    // of the caps — a finite number, not "bounded by 256 records".
    assert!(
        node.resident_bytes_upper_bound()
            <= engine_lane_capacity
                + engine_retransmit_capacity
                + engine_reorder_capacity
                + engine_event_capacity,
        "the engine's owned figure stays inside the sum of its own caps: {node:?}"
    );
    assert!(
        node.retransmit_bytes <= engine_retransmit_capacity,
        "per-stream recovery holds stay inside their capacity: {node:?}"
    );
    assert!(
        node.reorder_bytes <= engine_reorder_capacity,
        "per-stream reorder holds stay inside their capacity: {node:?}"
    );
    assert!(
        (hub.session.post_pending_bytes as u64) <= hub_window,
        "the response-only queue stays inside the service window: {hub:?}"
    );
    assert!(
        (hub.session.backlog_wire_bytes as u64) <= hub_window,
        "the accounted backlog stays inside the service window: {hub:?}"
    );
    assert!(
        (hub.session.downlink_records as u64) <= ring_records,
        "the ring holds no more records than its cap: {hub:?}"
    );
    assert!(
        (hub.session.downlink_records as u64) * max_envelope <= ring_bytes,
        "the ring's resident bytes are inside the product of its caps: {hub:?}"
    );
    assert!(
        (ingress.staged_bytes as u64) <= node_staging_bound,
        "producer staging stays inside its fixed bound: {ingress:?}"
    );
    assert!(
        (ingress.staged_records as u64) <= node_staging_records,
        "producer staging record count stays inside its fixed bound: {ingress:?}"
    );
    assert!(
        (ingress.in_flight_records as u64) <= ingress.capacity_records as u64,
        "the node ledger's records stay inside its own capacity: {ingress:?}"
    );
    // The bound is the sum of the documented caps only: there is no unknown `N` in
    // it and no term pushed to a later task. Every factor below is a shipped
    // constant or a counter read at this instant.
    let bound = engine_lane_capacity
        .saturating_add(engine_retransmit_capacity)
        .saturating_add(engine_reorder_capacity)
        .saturating_add(engine_event_capacity)
        .saturating_add(hub_window)
        .saturating_add(hub_window)
        .saturating_add(ring_bytes)
        .saturating_add(subscriber_bytes)
        .saturating_add(node_ledger)
        .saturating_add(node_staging_bound)
        .saturating_add(core_instance_capacity.saturating_mul(max_envelope))
        .saturating_add(core_batch_bytes)
        .saturating_add(core_history_bytes)
        .saturating_add(node_body_bound)
        .saturating_add(node_record_carry_bound)
        .saturating_add(node_provenance_bound)
        .saturating_add(node_stream_buffer_bound)
        .saturating_add(node_response_bound)
        .saturating_add(ws_decode_allowance)
        .saturating_add(request_body_bound);
    assert!(
        observed <= bound,
        "the observed residence ({observed}B) must sit inside the formula's bound \
         ({bound}B)"
    );
    assert_eq!(
        bound,
        engine_lane_capacity
            + engine_retransmit_capacity
            + engine_reorder_capacity
            + engine_event_capacity
            + hub_window * 2
            + ring_bytes
            + subscriber_bytes
            + node_ledger
            + node_staging_bound
            + core_instance_capacity * max_envelope
            + core_batch_bytes
            + core_history_bytes
            + node_body_bound
            + node_record_carry_bound
            + node_provenance_bound
            + node_stream_buffer_bound
            + node_response_bound
            + ws_decode_allowance
            + request_body_bound,
        "the bound must be exactly the sum of the documented caps"
    );
    eprintln!(
        "R08 E1 owners: max_envelope={max_envelope}B ring_records={ring_records} \
         ring_bytes={ring_bytes}B live_receivers={} subscriber_capacity={subscriber_capacity} \
         subscriber_bytes={subscriber_bytes}B engine_sealed={}B engine_event_allowance={engine_event_capacity}B \
         post_pending={}B backlog={}B node_ledger={node_ledger}B node_staging={}B staging_bound={node_staging_bound}B \
         core_instances={core_instance_capacity} core_batch_bytes={core_batch_bytes}B \
         core_history_bytes={core_history_bytes}B \
         node_body_bound={node_body_bound}B streams={stream_capacity} \
         stream_buffer_bound={node_stream_buffer_bound}B response_bound={node_response_bound}B \
         lane_owners={node_post_lane_owners} lane_bodies={node_lane_bodies} \
         record_carry_bound={node_record_carry_bound}B provenance_bound={node_provenance_bound}B \
         ws_decode_allowance={ws_decode_allowance}B \
         staging_records={} request_body_bound={request_body_bound}B \
         observed={observed}B bound={bound}B received={}",
        hub.session.downlink_receivers,
        node.sealed_bytes_upper_bound(),
        hub.session.post_pending_bytes,
        hub.session.backlog_wire_bytes,
        ingress.staged_bytes,
        node_staging_records,
        received.load(Ordering::SeqCst)
    );

    harness.shutdown().await;
}

/// R08 E3, multi-flow half: two real UDP associations with **different payload
/// sizes** must both carry their own bytes, and the fairness figures are printed from
/// the same instant as the assertions.
///
/// The single-flow flood above answers "is control safe while datagrams are in
/// flight". This answers the other half the review asked for: with more than one live
/// association — the case byte fairness actually governs — each flow's own bytes must
/// arrive intact and neither may be starved of the service it is eligible for. The
/// payloads differ per flow so a mixed payload cannot be mistaken for the other's, and
/// the counts are exact per flow rather than a merged total.
///
/// No 100 % delivery is asserted: §7.4 gives datagrams no delivery promise, and a
/// local UDP queue may legitimately drop. What is asserted is that every byte that
/// *did* arrive belongs to the flow that sent it, that both flows progressed, and
/// that neither flow is served an order of magnitude more than the other.
///
/// R08 repair-15 source cause and counterexamples. The repair-14 fixture still
/// reported `A=0 B=0` under one independent run while the same identity reported
/// `49000/7040` and `51800/7040` under others. Repair-14 only changed *when* a read
/// gap was allowed to end a drain; it left the traffic shape alone, and the shape is
/// what the numbers follow. `UdpAssociation::dispatch` (node `udp.rs`) hands a
/// target's first datagram to a route whose `Open` is still running in another task,
/// through a 32-deep bounded queue (`MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION`) whose
/// client-side TTL is 1000 ms (`udp_queue_ttl_ms` / `UDP_QUEUE_TTL_DEFAULT_MS`). The
/// old fixture offered all 240 datagrams per association in one unpaced loop *before
/// any route existed*, so the burst overflowed the node's per-route queue, the relay's
/// hand-off channel and the relay's bounded fallback queue, and every survivor then had
/// to reach the target inside the 1 s TTL. A loaded run can therefore report zero on
/// both flows while a lucky one reports roughly the queue depth (37 and 32 payloads) —
/// the closeness of both delivered counts to 32 is what says the fixture was measuring
/// a queue race rather than the path.
///
/// The 8x guard, the whole-packet/size/id assertions, the 250 ms quiet window, the
/// shared absolute 10 s collection window, the two 15 s joins and the 100 ms control
/// deadline are unchanged and are not weakened. What changed is the traffic shape and
/// the observation: a real per-association *target* round trip before any pressure (not
/// a `Pong`, which only proves the control lane), a bounded in-flight pacing window
/// measured by the client-served count instead of one unpaced burst, warm-up reported
/// as warm-up, and hop counters that make an all-zero reading attributable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_udp_multiflow_mixed_payloads_are_fair_and_never_spliced() {
    init_tracing();
    let (harness, _stalled) = Harness::start(None, true).await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    let target = SocksTarget::Ip("127.0.0.1".parse().expect("loopback"));

    // Two real associations, each with its own relay socket and its own payload size.
    let (_control_a, relay_a) = udp_associate(socks).await;
    let (_control_b, relay_b) = udp_associate(socks).await;
    assert_ne!(
        relay_a, relay_b,
        "each association gets its own relay socket"
    );
    let client_a = UdpSocket::bind("127.0.0.1:0").await.expect("client A bind");
    let client_b = UdpSocket::bind("127.0.0.1:0").await.expect("client B bind");

    const SENT_PER_FLOW: usize = 240;
    const PAYLOAD_A: usize = 1400;
    const PAYLOAD_B: usize = 220;
    /// Bounded outstanding datagrams per flow: far below the 32-deep per-target queue
    /// the product documents (`MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION`), so the paced
    /// pressure cannot overflow a queue and measure the OS instead of the path.
    const IN_FLIGHT_WINDOW: usize = 8;
    let payload_a: Vec<u8> = (0..PAYLOAD_A).map(|index| (index % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..PAYLOAD_B).map(|index| (index % 241) as u8).collect();

    // The echo target is the one hop this test owns, so its counters are what make an
    // all-zero client reading attributable: "nothing reached the target" versus "it
    // reached the target and the answer never came back".
    let (echo, echo_counts) = spawn_counted_udp_echo(PAYLOAD_A, PAYLOAD_B).await;
    let echo_port = echo.port();

    // The one absolute collection window, shared by both priming barriers, both drains
    // and the paced offer below. Unchanged: the original 10 s.
    let collection_deadline = Instant::now() + Duration::from_secs(10);

    // (1) Real readiness barrier. One probe per association must complete a genuine
    // client→relay→tunnel→target→tunnel→relay→client datagram round trip before any
    // sustained pressure starts. `UdpAssociation::dispatch` hands a target's first
    // datagram to a route whose `Open` is still running in another task, and that
    // hand-off queue is 32 deep with a 1000 ms client-side TTL, so the old unpaced
    // 240-packet burst could overflow it and expire its survivors before the route
    // existed — which is what the shared window with `A=0 B=0` was reading. A `Pong`
    // would not prove any of this: it says the control lane is alive, not that the Hub
    // installed and answered a `Proto::Udp` route for this association's target.
    let prime_a = prime_udp_flow(
        UdpPrime {
            client: &client_a,
            relay: relay_a,
            target: &target,
            port: echo_port,
            payload: &payload_a,
            label: "A",
        },
        &echo_counts,
        collection_deadline,
        &harness,
    )
    .await;
    let prime_b = prime_udp_flow(
        UdpPrime {
            client: &client_b,
            relay: relay_b,
            target: &target,
            port: echo_port,
            payload: &payload_b,
            label: "B",
        },
        &echo_counts,
        collection_deadline,
        &harness,
    )
    .await;
    eprintln!("R08 E3 UDP multiflow priming: a={prime_a:?} b={prime_b:?}");

    // (2) Drain both flows **while they are being fed**. A sender that is only drained
    // afterwards would overflow the client socket's own receive buffer on a loopback
    // burst and measure the OS queue rather than the tunnel; reading concurrently is
    // what makes the delivered figure the path's own.
    //
    // A gap ends a flow only once the producer is done **and** that flow has answered
    // at least once; the 250 ms window and the shared absolute 10 s collection deadline
    // are unchanged. Both priming probes were consumed by the barrier above, so these
    // drains can only ever see sustained-phase datagrams.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum FlowPhase {
        /// Nothing has been offered to the tunnel in the sustained phase yet.
        Preparing,
        /// Sustained datagrams are being offered right now.
        Sending,
        /// The producer issued its final datagram and the pacing window closed.
        ProducerDone,
    }
    type FlowCounts = (usize, usize);
    let (phase_tx, phase_rx) = tokio::sync::watch::channel(FlowPhase::Preparing);
    // How many drains have entered their read loop: the producer waits for both, so
    // "a flow received nothing" can never mean "nobody was reading yet".
    let (reading_tx, reading_rx) = tokio::sync::watch::channel(0usize);
    let client_a = Arc::new(client_a);
    let client_b = Arc::new(client_b);
    let target_a = target.clone();
    let target_b = target.clone();
    let payload_a_drain = payload_a.clone();
    let payload_b_drain = payload_b.clone();
    let client_a_drain = Arc::clone(&client_a);
    let client_b_drain = Arc::clone(&client_b);
    // Sustained bytes each flow's client socket has actually served, read by the pacer
    // below. Measured at the *client* end, so nothing offered is ever mistaken for
    // something served.
    let served_a = Arc::new(AtomicUsize::new(0));
    let served_b = Arc::new(AtomicUsize::new(0));
    let served_a_drain = Arc::clone(&served_a);
    let served_b_drain = Arc::clone(&served_b);
    let phase_a = phase_rx.clone();
    let phase_b = phase_rx.clone();
    let reading_a = reading_tx.clone();
    let reading_b = reading_tx.clone();
    let drain_a = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let (mut bytes, mut count) = (0usize, 0usize);
        reading_a.send_modify(|readers| *readers += 1);
        while Instant::now() < collection_deadline {
            match timeout(
                Duration::from_millis(250),
                client_a_drain.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((len, _))) => {
                    let (header, offset) = UdpHeader::parse(&buf[..len]).expect("valid header");
                    assert_eq!(header.frag, 0);
                    assert_eq!(header.target, target_a);
                    assert_eq!(header.port, echo_port);
                    assert_eq!(
                        &buf[offset..len],
                        &payload_a_drain[..],
                        "flow A received a payload that is not its own: {} bytes",
                        len - offset
                    );
                    bytes += len - offset;
                    count += 1;
                    served_a_drain.store(bytes, Ordering::SeqCst);
                }
                // The socket itself failed: that is the flow's own end, not a gap.
                Ok(Err(_)) => break,
                // A gap ends this flow only once the producer has issued its last
                // datagram **and** this flow has answered at least once; before that
                // the window is re-armed and the shared absolute deadline still
                // bounds the wait. This is what keeps a scheduler-induced silence
                // before the first datagram from being read as "flow finished".
                Err(_) => {
                    if *phase_a.borrow() == FlowPhase::ProducerDone && count > 0 {
                        break;
                    }
                }
            }
        }
        (bytes, count)
    });
    let drain_b = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let (mut bytes, mut count) = (0usize, 0usize);
        reading_b.send_modify(|readers| *readers += 1);
        while Instant::now() < collection_deadline {
            match timeout(
                Duration::from_millis(250),
                client_b_drain.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((len, _))) => {
                    let (header, offset) = UdpHeader::parse(&buf[..len]).expect("valid header");
                    assert_eq!(header.frag, 0);
                    assert_eq!(header.target, target_b);
                    assert_eq!(header.port, echo_port);
                    assert_eq!(
                        &buf[offset..len],
                        &payload_b_drain[..],
                        "flow B received a payload that is not its own: {} bytes",
                        len - offset
                    );
                    bytes += len - offset;
                    count += 1;
                    served_b_drain.store(bytes, Ordering::SeqCst);
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if *phase_b.borrow() == FlowPhase::ProducerDone && count > 0 {
                        break;
                    }
                }
            }
        }
        (bytes, count)
    });

    // Both readers are live before the first datagram is offered — a real
    // synchronisation on the drains' own start rather than a sleep, and bounded by
    // the same absolute collection deadline.
    {
        let mut reading_rx = reading_rx.clone();
        loop {
            if *reading_rx.borrow() >= 2 {
                break;
            }
            assert!(
                Instant::now() < collection_deadline,
                "the two association drains never entered their read loops"
            );
            let _ = timeout(Duration::from_millis(10), reading_rx.changed()).await;
        }
    }
    phase_tx
        .send(FlowPhase::Sending)
        .expect("both drains observe the producer's phase");

    // (3) Sustained, interleaved offer under a bounded in-flight window. The window is
    // measured end to end — a slot frees when the *client* has been served — so both
    // real routes are kept serviceable instead of being raced against their own `Open`,
    // while up to `IN_FLIGHT_WINDOW` datagrams per flow are genuinely outstanding in
    // the pipeline. That is real queue pressure under the same legal budget: no queue
    // is ever asked to hold more than the product documents.
    //
    // The priming probe counts as an offer but is warm-up, not sustained service, so
    // the fairness figure starts from the second datagram of each flow.
    let mut sent_a = 1usize;
    let mut sent_b = 1usize;
    let mut max_in_flight_a = 0usize;
    let mut max_in_flight_b = 0usize;
    let mut paced_rounds = 0usize;
    let mut stalled_rounds = 0usize;
    while sent_a < SENT_PER_FLOW || sent_b < SENT_PER_FLOW {
        if Instant::now() >= collection_deadline {
            break;
        }
        let served_count_a = served_a.load(Ordering::SeqCst) / PAYLOAD_A;
        let served_count_b = served_b.load(Ordering::SeqCst) / PAYLOAD_B;
        let in_flight_a = (sent_a - 1).saturating_sub(served_count_a);
        let in_flight_b = (sent_b - 1).saturating_sub(served_count_b);
        max_in_flight_a = max_in_flight_a.max(in_flight_a);
        max_in_flight_b = max_in_flight_b.max(in_flight_b);
        let mut progressed = false;
        if sent_a < SENT_PER_FLOW && in_flight_a < IN_FLIGHT_WINDOW {
            if client_a
                .send_to(&datagram(&target, echo_port, &payload_a), relay_a)
                .await
                .is_ok()
            {
                sent_a += 1;
            }
            progressed = true;
        }
        if sent_b < SENT_PER_FLOW && in_flight_b < IN_FLIGHT_WINDOW {
            if client_b
                .send_to(&datagram(&target, echo_port, &payload_b), relay_b)
                .await
                .is_ok()
            {
                sent_b += 1;
            }
            progressed = true;
        }
        paced_rounds += 1;
        if progressed {
            // Let the node/Hub tasks run between offers: scheduling, not a fabricated
            // timestamp.
            tokio::task::yield_now().await;
        } else {
            stalled_rounds += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    assert!(sent_a > 0 && sent_b > 0, "both flows offered datagrams");
    // A real tail, so late answers still have the whole window to arrive, and then the
    // drains are told the producer is done. The drains wait for a whole 250 ms quiet
    // window after that, so nothing offered is cut off by the join.
    tokio::time::sleep(Duration::from_millis(400)).await;
    phase_tx
        .send(FlowPhase::ProducerDone)
        .expect("both drains observe the producer's completion");
    let (bytes_a, count_a): FlowCounts = timeout(Duration::from_secs(15), drain_a)
        .await
        .expect("flow A drain must end")
        .expect("flow A drain must not panic");
    let (bytes_b, count_b): FlowCounts = timeout(Duration::from_secs(15), drain_b)
        .await
        .expect("flow B drain must end")
        .expect("flow B drain must not panic");

    // The figure and its assertion come from the same instant: this snapshot is taken
    // right here, not reconstructed from a later summary.
    let node = harness.node_residency();
    let hub = harness.hub_residency();
    let ingress = harness.node_ingress();
    // The drains can only have counted sustained-phase datagrams (both priming answers
    // were consumed by the barrier above), so this proves the warm-up really is
    // excluded from the fairness figures rather than silently folded into them.
    assert!(
        count_a < SENT_PER_FLOW && count_b < SENT_PER_FLOW,
        "the drains can only count sustained-phase datagrams: A={count_a} B={count_b} \
         for at most {} offered each",
        SENT_PER_FLOW - 1
    );
    let (received_a, replied_a, _) = echo_counts.hops(PAYLOAD_A);
    let (received_b, replied_b, _) = echo_counts.hops(PAYLOAD_B);
    // Printed before the judgement, so an all-zero reading is attributable from the raw
    // log alone: the echo counters say whether the datagrams reached the real target,
    // the Hub counters say whether the route was ever installed, and the paced figures
    // say whether each flow stayed eligible for the whole phase.
    eprintln!(
        "R08 E3 UDP multiflow: sent_a={sent_a} prime_a={prime_a:?} bytes_a={bytes_a} \
         count_a={count_a} target_received_a={received_a} target_replied_a={replied_a} \
         sent_b={sent_b} prime_b={prime_b:?} bytes_b={bytes_b} count_b={count_b} \
         target_received_b={received_b} target_replied_b={replied_b} \
         target_other={} paced_rounds={paced_rounds} stalled_rounds={stalled_rounds} \
         max_in_flight_a={max_in_flight_a} max_in_flight_b={max_in_flight_b} \
         node_data_queued={} ingress={ingress:?} hub_downlink_records={} \
         hub_stream_slots={}",
        echo_counts.other(),
        node.data_queued_bytes,
        hub.session.downlink_records,
        hub.session.stream_slots
    );
    assert!(
        bytes_a > 0 && bytes_b > 0,
        "both live associations must carry bytes: A={bytes_a} B={bytes_b} \
         target_received_a={received_a} target_replied_a={replied_a} \
         target_received_b={received_b} target_replied_b={replied_b} \
         offered_a={sent_a} offered_b={sent_b} stalled_rounds={stalled_rounds}"
    );
    assert!(
        bytes_a % PAYLOAD_A == 0 && bytes_b % PAYLOAD_B == 0,
        "every delivered payload is whole and untorn: A={bytes_a}/{PAYLOAD_A} \
         B={bytes_b}/{PAYLOAD_B}"
    );
    assert_eq!(count_a * PAYLOAD_A, bytes_a);
    assert_eq!(count_b * PAYLOAD_B, bytes_b);
    let (larger, smaller) = if bytes_a >= bytes_b {
        (bytes_a, bytes_b)
    } else {
        (bytes_b, bytes_a)
    };
    assert!(
        larger <= smaller.saturating_mul(8),
        "one association may not be starved by another: A={bytes_a} B={bytes_b}"
    );
    assert!(
        node.data_queued_bytes <= wsnet_limits::SESSION_WINDOW_BYTES,
        "the datagram lane stays inside the session window: {node:?}"
    );
    assert!(
        ingress.in_flight_bytes <= ingress.spendable_bytes,
        "the inbound ledger stayed inside its spendable budget: {ingress:?}"
    );
    assert!(
        (hub.session.downlink_records as u64) <= hub.session.downlink_capacity as u64,
        "the Hub fan-out stayed inside its record cap: {hub:?}"
    );

    harness.shutdown().await;
}

/// R08 E4, real carrier half: a genuine HTTP **short write** on a data `POST` must
/// fail that physical attempt, the session must keep carrying control, and every
/// byte/record the failed generation held must return to the baseline.
///
/// The fault is on the wire, not in the node: the shipped loopback proxy forwards the
/// request head plus 512 body bytes to the real Hub and then drops both sockets,
/// leaving the node mid-`write_all` on a request the Hub can never have committed.
/// Every later request is forwarded, so the shipped re-bind path has a working Hub to
/// come back to — the "carrier generation 换代" half of the exit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_real_http_short_write_fails_one_generation_and_every_charge_returns() {
    init_tracing();
    let armed = Arc::new(AtomicBool::new(false));
    let faults = Arc::new(AtomicUsize::new(0));
    let observed = ShortWriteObservation::default();
    let (armed_closure, faults_closure) = (Arc::clone(&armed), Arc::clone(&faults));
    let observed_closure = observed.clone();
    carrier_fault_release_case(
        "short-write",
        true,
        armed,
        faults,
        Some(observed),
        move |length| {
            let body = length.unwrap_or(0);
            if armed_closure.load(Ordering::SeqCst) && body > 0 {
                if body >= DATA_BODY_THRESHOLD {
                    faults_closure.fetch_add(1, Ordering::SeqCst);
                }
                ProxyAction::ShortWrite {
                    prefix: 512,
                    observed: observed_closure.clone(),
                }
            } else {
                ProxyAction::Forward
            }
        },
    )
    .await;
}

/// The same real release contract for a request the peer answers `200` to while the
/// Hub never saw it (R08 E4 "drop"): the physical attempt is lost rather than
/// delivered, and nothing the node held for it may outlive the stream.
///
/// R08 F1 makes the failing half precise: the stalled stream's send side is wedged
/// with unacknowledged bytes, so its half-close has no `Progress` to wait for. Section
/// 7.2 forbids a `Fin` that would skip those bytes, so the local half-close stays
/// pending. The repair-6 "no acknowledged progress for 10 s ⇒ `Reset`" policy was
/// withdrawn by GATE-1 (its trigger/start/refresh/terminal semantics are not an existing
/// deadline's, and a healthy peer under legal backpressure would have been reset), so
/// this case is expected to stay red until the release gap is diagnosed from new
/// information. This case adds no local deadline, and the 15 s drain deadline below is
/// unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_real_http_dropped_request_releases_every_charge_to_baseline() {
    init_tracing();
    let armed = Arc::new(AtomicBool::new(false));
    let faults = Arc::new(AtomicUsize::new(0));
    let (armed_closure, faults_closure) = (Arc::clone(&armed), Arc::clone(&faults));
    carrier_fault_release_case("dropped-200", false, armed, faults, None, move |length| {
        let body = length.unwrap_or(0);
        if armed_closure.load(Ordering::SeqCst) && body > 0 {
            if body >= DATA_BODY_THRESHOLD {
                faults_closure.fetch_add(1, Ordering::SeqCst);
            }
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await;
}

/// Waits for a **real complete liability proof round** and for the session to be in
/// the contract's admissible state.
///
/// DESIGN §5.3/§308 make a complete independent proof round the fact that restores
/// `Ready`: a round that has not completed inside its 2 s due point puts the session in
/// `Degraded`, and §5.5's `select_hub` offers only a `Ready` session (the driver's
/// `begin_open_or_refuse` applies the same rule to an `Open`). A single `Pong` is not
/// that fact: it ends the carrier-receipt probe but does not complete a proof round, so
/// "some control record was observed" must not be read as "recovered". This wait
/// therefore names the contract's own observation — the engine's complete-round counter
/// plus the session's lifecycle state — instead of inferring recovery from any control
/// traffic.
///
/// Returns the complete-round count that satisfied the wait. The wait is bounded by
/// `deadline`; every figure is an existing read-only counter and reading it grants
/// nothing.
async fn wait_for_complete_proof_round(
    session: &wsnet_node::HubSession,
    observed_completed: u64,
    label: &str,
    deadline: Instant,
) -> u64 {
    loop {
        let counters = session.liability_counters();
        if counters.completed_rounds > observed_completed
            && session.is_ready()
            && !session.liability_blocks_new_open()
        {
            return counters.completed_rounds;
        }
        assert!(
            Instant::now() < deadline,
            "the {label} fault never completed a fresh independent proof round within the \
             bounded wait: completed_rounds {observed_completed} -> {} ready={} \
             blocks_new_open={} counters={counters:?}",
            counters.completed_rounds,
            session.is_ready(),
            session.liability_blocks_new_open(),
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The shared body of the two real carrier-fault cases above.
///
/// What is asserted, and from which owner:
///
/// * the proxy really applied the fault to a real **business-carrying** request: the
///   fault counter only advances for a body of at least [`DATA_BODY_THRESHOLD`] bytes,
///   which a control record cannot produce, so the discriminant is the node's own
///   admitted business bytes rather than any POST at all;
/// * when the fault kills the uplink (`queue_stalls`), the node's bulk lane holds bytes
///   afterwards — a peak from the real producer, read at the same instant the
///   assertions run — and even that peak stays inside the session window;
/// * after the fault window closes, the session completes a **fresh independent
///   liability proof round** and returns to the contract's admissible state
///   (§5.3/§308: the 2 s due point; §5.5: only `Ready` takes a new stream). That is
///   the recovery fact this case waits for — a decoded `Pong` ends the carrier-receipt
///   probe and is *not* a completed proof round, so it is only printed. A truncated
///   **request** is not a dead **lane**: the short-write case reads the lane's own
///   `data_fatal_stops` (zero) and the fresh echo flow to show the shipped retry/park
///   path kept serving business on the same session, while the driver's attachment
///   counter is asserted monotone rather than demanded to grow (R08 R-3). A
///   *replaced* generation is proven separately, by the physical-carrier-exit case
///   below;
/// * the peer really received a **strict prefix**: the short-write proxy records the
///   body bytes it actually wrote to the Hub, so the test asserts
///   `0 < forwarded < declared` instead of inferring the truncation from the
///   requested `prefix`. The Hub can only ever have seen that prefix;
/// * the Hub's own typed classification of the failed generation is observed from the
///   residence snapshot (`physical_starts_*`, `unstarted_bodies_requeued`), which is
///   the actual `StartOutcome` the frozen contract produced — never a JSON flag;
/// * once the application stops and the stalled target drops its socket, the engine's
///   sealed pools, the retained recovery blocks and the inbound ledger/staging return
///   to zero. The baseline is **not** "all history zero": a live session keeps its
///   lifetime allowance and its history, which this case does not touch;
/// * the release is also asserted as an **edge**, not only as a snapshot: the session's
///   `close_stream_calls` counter — the one place the flow window, the retained blocks
///   and the slot are returned — must have advanced by the time the pools read zero.
///   The two terminal events (`Fin`/`Reset`) are printed next to it, because a stream
///   may legitimately leave through either and this case must not predetermine which.
/// * R08 F1 lane observation: the read-only POST-lane decision counts are printed at
///   every stage. They exist to tell "the bulk lane is waiting for the submission
///   allowance" (`data_budget_waits` rising while `data_requests` stays flat) from "the
///   bulk lane stopped for good" (`data_fatal_stops` rising) and from "the lane is
///   merely retrying a slow peer" — three states a byte snapshot cannot distinguish.
///   Nothing here is asserted from them yet: they are the discriminator the next run
///   needs before any product change to the lane is authorized.
async fn carrier_fault_release_case<F>(
    label: &str,
    queue_stalls: bool,
    armed: Arc<AtomicBool>,
    faults: Arc<AtomicUsize>,
    short_write: Option<ShortWriteObservation>,
    decide: F,
) where
    F: Fn(Option<usize>) -> ProxyAction + Send + Sync + 'static,
{
    let (harness, _stalled) = Harness::start_proxied("post", false, decide).await;

    let baseline = harness.node_residency();
    let ingress_baseline = harness.node_ingress();
    assert_eq!(baseline.streams, 0, "no stream is open yet");
    assert_eq!(ingress_baseline.in_flight_bytes, 0);
    assert_eq!(ingress_baseline.staged_bytes, 0);
    // R08 E4: the node's own submission core is observed through its read-only
    // figures. `live_instances` counts prepared instances still held (by the engine
    // queue, a frozen POST batch or a live attempt); it must return to this baseline
    // after the failed generation is gone, which is the staging-release half of the
    // exit. The POST carrier family charges at the frozen batch's first DATA handoff
    // (not through `SubmissionCore::start`), so `attempts` is only asserted monotone
    // here and never asserted to advance — claiming otherwise would be a false
    // observation of a path this transport does not take.
    let session = harness.node.session("hub-a").expect("the session is live");
    let core_attempts_baseline = session.submission().attempts();
    let core_live_baseline = session.submission().live_instances();
    let core_live_capacity = session.submission().staged_business_capacity()
        + session.submission().staged_control_capacity();
    let mut peak_live_instances = core_live_baseline;
    // R08 E4: the Hub's own typed start classification is observed from its residence
    // snapshot — the counters are incremented by the real adapters from the core's
    // actual `StartOutcome` (`Accepted`/`Uncertain`/`NotStarted`/`TransportPending`),
    // so they are the peer-side half of the same observation. The assertions below are
    // **per type**: a single monotone total cannot show that a real, typed verdict was
    // recorded, and replacing the typed evidence with one cumulative counter is exactly
    // what this exit forbids.
    let hub_baseline = harness.hub_residency();
    let hub_typed = |residency: &wsnet_hub::HubResidency| {
        [
            ("accepted", residency.session.physical_starts_accepted),
            ("uncertain", residency.session.physical_starts_uncertain),
            ("not_started", residency.session.physical_starts_not_started),
            (
                "transport_pending",
                residency.session.physical_starts_transport_pending,
            ),
        ]
    };
    let hub_starts = |residency: &wsnet_hub::HubResidency| {
        hub_typed(residency)
            .iter()
            .map(|(_, count)| *count)
            .sum::<u64>()
    };
    assert_eq!(
        core_live_baseline, 0,
        "no prepared instance exists before the flow starts"
    );

    // A real target that accepts and then never reads: the premise that makes the
    // node's bulk lane hold bytes for a physical attempt that cannot complete.
    // The accept counter is read-only and is the F1 fact the release assertions
    // cannot see: one dial for one stream, or a re-bind dialling the target again.
    let (target, release, target_accepts, target_closed) = spawn_slow_target_observed().await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    // Establish the flow on the healthy carrier FIRST. The SOCKS open is completed by
    // the node's own Open/OpenResult POST round trip, so arming the proxy before this
    // point truncates/drops the very request that creates the stream: the flow then
    // cannot exist and the "connect first, fail mid-stream" premise contradicts itself.
    // That contradiction is exactly the earlier `connect timed out` at this `expect`.
    let stream = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", target.port()),
    )
    .await
    .expect("connect timed out")
    .expect("connect must succeed");
    // R08 R-5 fixture correction (repair-13): this application goes away without ever
    // half-closing, so the close must be **abortive** (a real reset, not a clean FIN)
    // *and* the relay must actually be able to observe it.
    //
    // Two independent facts decide that, and the earlier `set_zero_linger` alone
    // supplied neither. (1) The producer below owns the whole `TcpStream`: aborting a
    // task that owns an `OwnedWriteHalf` drops it, and tokio shuts the write half down
    // on drop, so the peer saw an orderly `FIN` and the stream ended in §7.2's
    // legitimate half-close wait instead of a cancel. (2) The producer stops at
    // [`APP_WRITE_BUDGET`], below the flow window: an application that fills the window
    // leaves the relay's local→session write `Pending` on credit, so the bidirectional
    // copy never polls the local socket again and the close is unobservable no matter
    // how abortive it is. With the budget respected the relay drains the bytes, returns
    // to reading the local socket, and the zero-linger close of the whole socket is the
    // real I/O cancellation a killed application produces. Nothing on the node side is
    // touched and no deadline moves.
    stream
        .set_zero_linger()
        .expect("arm the abortive close of the application's local socket");
    eprintln!(
        "R08 R-5 {label} local socket linger after arming: {:?}",
        stream.linger()
    );
    // Confirm the real target connection before any fault: a successful SOCKS reply is
    // the Hub's OpenResult for this flow, and the node's own live stream count is the
    // owner-side observation of the same event.
    assert_eq!(
        harness.node_residency().streams,
        1,
        "the target connection must be established before the fault is armed"
    );
    // Now arm the fault: from here the established mid-stream business batches — the
    // slow target makes them grow to the maximum legal POST batch — are what the proxy
    // truncates/drops. Never move this back before `socks_connect`.
    // R08 F1 read-only trace: the state the faulted generation starts from. Every
    // value is an existing snapshot/gauge; nothing here grants, reserves or changes
    // behaviour, and no assertion or deadline moves.
    eprintln!(
        "R08 F1 TRACE {label} P0 pre-arm: node={:?} ingress={:?} hub={:?} owners={:?} auth={:?} target_accepts={} lanes={:?} native_attachments={} lifecycle={:?}",
        harness.node_residency(),
        harness.node_ingress(),
        harness.hub.residency_snapshot("client-a").map(|r| r.session),
        harness.hub.carrier_owner_counts(),
        harness.hub.auth_open_counts(),
        target_accepts.load(Ordering::SeqCst),
        session.post_lane_counts(),
        session.native_carrier_attachments(),
        session.stream_lifecycle_counts()
    );
    // R08 F1 repair-11: the driver's own attachment counter at the instant the fault
    // arms. A later increase is the fact that the failed carrier generation was
    // *replaced* by a new attachment, not merely that some carrier answered again.
    let native_attachments_p0 = session.native_carrier_attachments();
    // R08 R-3: the lane's own verdicts at the same instant. A physically failed
    // request and the logical lane dying are different facts: the short-write fault
    // truncates individual POSTs, and whether the lane kept serving afterwards is
    // read from `data_fatal_stops` (zero means it never gave up) rather than from the
    // attachment count, which only says a carrier generation exists.
    let lanes_p0 = session.post_lane_counts();
    armed.store(true, Ordering::SeqCst);
    // The application: a bounded producer that owns the one socket and parks after its
    // budget instead of half-closing (R08 R-5 repair-13). Aborting this task at the
    // release point below drops the whole socket at once.
    let stop = Arc::new(AtomicBool::new(false));
    let writer_task = {
        let stop = Arc::clone(&stop);
        tokio::spawn(write_budget_then_park(stream, APP_WRITE_BUDGET, stop))
    };

    // Sample the real peak while the faulted generation is dying.
    let fault_deadline = Instant::now() + Duration::from_secs(20);
    let mut peak_queued = 0u64;
    let mut peak_ingress_records = 0usize;
    while Instant::now() < fault_deadline && faults.load(Ordering::SeqCst) == 0 {
        let node = harness.node_residency();
        let ingress = harness.node_ingress();
        peak_queued = peak_queued.max(node.data_queued_bytes);
        peak_ingress_records = peak_ingress_records.max(ingress.in_flight_records);
        peak_live_instances = peak_live_instances.max(session.submission().live_instances());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        faults.load(Ordering::SeqCst) > 0,
        "the proxy never applied the {label} fault to a body-carrying POST"
    );
    // For the short-write case the peer's own figure proves the request was truncated
    // on the wire: at least one request declared more body than the Hub received, the
    // prefix was non-empty, and the totals show strictly fewer bytes reached the peer
    // than were declared. The Hub therefore cannot have committed those batches.
    //
    // R18O observation timing: [`ProxyAction::ShortWrite`] counts the *decision* before
    // it connects upstream, writes the head and records the prefix it really forwarded.
    // Reading the record in the same instant as the decision is therefore a race against
    // the proxy's own next few syscalls, and on a loaded parallel test binary that
    // window can be missed by several milliseconds — which produced the observed
    // `truncated=0` runs even though the fault was applied. The wait below is for the
    // proxy's *recorded* observation with a bounded deadline, so the assertions still
    // demand exactly the same facts (a strict prefix reached the peer) and still fail
    // with the same message when those facts never happen.
    if let Some(observed) = short_write.as_ref() {
        let recorded_deadline = Instant::now() + Duration::from_secs(10);
        while observed.truncated() == 0 && Instant::now() < recorded_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let truncated = observed.truncated();
        let forwarded = observed.forwarded();
        let declared = observed.declared();
        assert!(
            truncated > 0,
            "the short write must really cut at least one declared body short: {label} \
             (waited {recorded_deadline:?} for the proxy's own recorded prefix: \
             forwarded={forwarded} declared={declared} faults={})",
            faults.load(Ordering::SeqCst)
        );
        assert!(
            forwarded > 0,
            "the short write must still deliver a prefix to the peer: {label}"
        );
        assert!(
            forwarded < declared,
            "the peer must receive a strict prefix, not the whole body: forwarded={forwarded} \
             declared={declared} over {truncated} truncated requests ({label})"
        );
    }
    // Keep sampling while the failed generation's bytes are still owned and the
    // shipped re-bind runs.
    let sample_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < sample_deadline {
        let node = harness.node_residency();
        let ingress = harness.node_ingress();
        peak_queued = peak_queued.max(node.data_queued_bytes);
        peak_ingress_records = peak_ingress_records.max(ingress.in_flight_records);
        peak_live_instances = peak_live_instances.max(session.submission().live_instances());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        peak_live_instances <= core_live_capacity,
        "the staging count never exceeds its own two bounded pools: \
         peak={peak_live_instances} capacity={core_live_capacity}"
    );
    // R08 F1 repair-11: the lane's own held-body gauge must stay inside the shipped
    // bound (retry park + fresh-probe slot). The figure is read from the same
    // read-only snapshot the byte peaks use, and a full retry queue with a fresh
    // probe is `MAX_PARKED_POST_BATCHES + MAX_PARKED_PROBE_BATCHES`.
    let lanes_after_fault = session.post_lane_counts();
    let lane_body_cap = wsnet_node::MAX_PARKED_POST_BATCHES + wsnet_node::MAX_PARKED_PROBE_BATCHES;
    assert!(
        lanes_after_fault.control_parked_depth <= lane_body_cap
            && lanes_after_fault.data_parked_depth <= lane_body_cap
            && lanes_after_fault.control_parked_peak <= lane_body_cap
            && lanes_after_fault.data_parked_peak <= lane_body_cap,
        "the held refused bodies stay inside the shipped park/probe cap: {lanes_after_fault:?}"
    );
    // R08 E4: the Hub's typed classification is asserted **per type**, not as one
    // cumulative total. A failed generation may produce no start at all (the peer never
    // saw a complete body) or a `NotStarted`/`Uncertain` one, and neither this test nor
    // the deployment may predetermine which; what must hold is that every real
    // classification counter is numeric, never goes backwards, and stays inside the
    // typed total read from the same snapshot.
    let hub_after_fault = harness.hub_residency();
    for ((label, before), (_, after)) in hub_typed(&hub_baseline)
        .into_iter()
        .zip(hub_typed(&hub_after_fault))
    {
        assert!(
            after >= before,
            "the Hub's `{label}` start count must not go backwards: {before} -> {after}"
        );
        assert!(
            after <= hub_starts(&hub_after_fault),
            "the Hub's `{label}` count cannot exceed its typed total"
        );
    }
    assert!(
        hub_starts(&hub_after_fault) >= hub_starts(&hub_baseline),
        "the Hub's typed start total is monotone: {} -> {}",
        hub_starts(&hub_baseline),
        hub_starts(&hub_after_fault)
    );
    assert!(
        hub_after_fault.session.unstarted_bodies_requeued
            >= hub_baseline.session.unstarted_bodies_requeued,
        "the Hub's unstarted hand-back count is monotone"
    );
    assert!(
        peak_queued > 0 || !queue_stalls,
        "the bulk lane must hold bytes for the attempt the {label} fault destroyed"
    );
    assert!(
        peak_queued <= wsnet_limits::SESSION_WINDOW_BYTES,
        "even at the peak the bulk lane stays inside the session window"
    );

    // R08 F1 read-only trace: the instant the fault window closes, before the
    // re-bind has run. The Hub half is read from its own snapshot (Option, so a
    // session that already went away shows as `None` instead of panicking) and the
    // node half from the same read-only residency the assertions use.
    eprintln!(
        "R08 F1 TRACE {label} P1 post-fault: faults={} node={:?} ingress={:?} hub={:?} owners={:?} target_accepts={} lanes={:?} native_attachments={} lifecycle={:?} stream_numbers={:?}",
        faults.load(Ordering::SeqCst),
        harness.node_residency(),
        harness.node_ingress(),
        harness.hub.residency_snapshot("client-a").map(|r| r.session),
        harness.hub.carrier_owner_counts(),
        target_accepts.load(Ordering::SeqCst),
        session.post_lane_counts(),
        session.native_carrier_attachments(),
        session.stream_lifecycle_counts(),
        live_stream_numbers(&session)
    );
    if let Some(observed) = short_write.as_ref() {
        eprintln!(
            "R08 F1 TRACE {label} P1 short-write: truncated={} forwarded={} declared={}",
            observed.truncated(),
            observed.forwarded(),
            observed.declared()
        );
    }

    // Stop faulting: from here the shipped re-bind path has a working Hub to come back
    // to, which is the "carrier generation 换代" half of the exit.
    armed.store(false, Ordering::SeqCst);

    // Recovery, measured from the contract's own admission fact: a **complete
    // independent liability proof round** inside its 2 s due point, after which the
    // session is `Ready` again (§5.3/§308) and §5.5's `select_hub` offers it. A `Pong`
    // is only the carrier-receipt probe — it is printed, never used as the recovery
    // judgement — because it does not complete a proof round.
    let control_observed_before = session.control_observed_at();
    let completed_before = session.liability_counters().completed_rounds;
    let recovered_deadline = Instant::now() + Duration::from_secs(30);
    let completed_after =
        wait_for_complete_proof_round(&session, completed_before, label, recovered_deadline).await;
    // R18O / R08 F1 read-only trace: this prints what the recovery wait actually
    // observed. `control_observed_at` may or may not have moved (the driver keeps its
    // own control traffic going) and is *not* the recovery criterion; the complete
    // proof round above is.
    eprintln!(
        "R18O TRACE {label} P2 proof-round: completed_rounds {completed_before} -> \
         {completed_after} ready={} blocks_new_open={} control_observed_moved={} counters={:?}",
        session.is_ready(),
        session.liability_blocks_new_open(),
        session
            .control_observed_at()
            .is_some_and(|observed| Some(observed) != control_observed_before),
        session.liability_counters()
    );
    // R08 F1 read-only trace: the proof round above says the session is admissible
    // again, not that the uplink carrier generation was replaced. The owner/generation
    // gauges are the real discriminator and are recorded here before a new flow is
    // opened.
    let native_attachments_p2 = session.native_carrier_attachments();
    // R08 R-3: the proof round alone (or the two attachments the session started with)
    // does not prove a generation was replaced — and a failed *request* does not prove
    // one was either. The earlier assertion here demanded that the short-write case show
    // a new native attachment, which the observed run refuted (`native_attachments
    // 2 -> 2`) while the lane stayed alive (`data_fatal_stops=0`,
    // `data_parked_peak=1`). The fault truncates a physical POST; the shipped
    // `retry`/`park` path then retries the same immutable body, so the logical data
    // lane keeps serving on the same generation. The correct discriminator is the
    // lane's own verdict, and the fresh 64 KiB echo flow below is the separate proof
    // that the surviving lane still carries business bytes.
    assert!(
        native_attachments_p2 >= native_attachments_p0,
        "the driver's attachment counter is monotone: {native_attachments_p0} -> \
         {native_attachments_p2}"
    );
    let lanes_p2 = session.post_lane_counts();
    // R08 R-5 repair-13 premise: the dropped-request application is still parked at
    // this instant and has never half-closed its stream. That is what makes the release
    // below a question about a **cancel**: no `Fin` was sent, so a stream that ends
    // after the application goes away cannot be a legitimate half-close that merely
    // waited for credit and finished later. (The echo flow is opened only after this
    // reading, so its own `Fin` cannot be confused with the stalled stream's.)
    let lifecycle_p2 = session.stream_lifecycle_counts();
    if !queue_stalls {
        assert_eq!(
            lifecycle_p2.fins_sent, 0,
            "the abandoned application must not have half-closed before it went away, or \
             the release below would be a legitimate FIN wait: {lifecycle_p2:?}"
        );
        assert_eq!(
            lifecycle_p2.owner_cancels, 0,
            "the stalled stream was already cancelled before the application went away: \
             {lifecycle_p2:?}"
        );
    }
    if short_write.is_some() {
        assert_eq!(
            lanes_p2.data_fatal_stops, lanes_p0.data_fatal_stops,
            "the short write must fail a physical request, not the logical data lane: \
             fatal stops {} -> {} ({lanes_p2:?})",
            lanes_p0.data_fatal_stops, lanes_p2.data_fatal_stops
        );
        assert!(
            lanes_p2.data_requests >= lanes_p0.data_requests,
            "the surviving data lane must keep issuing requests: {} -> {}",
            lanes_p0.data_requests,
            lanes_p2.data_requests
        );
        assert!(
            lanes_p2.data_parked_peak <= lane_body_cap,
            "the retried bodies stay inside the shipped park/probe cap: {} <= {}",
            lanes_p2.data_parked_peak,
            lane_body_cap
        );
    }
    eprintln!(
        "R08 F1 TRACE {label} P2 recovered: node={:?} hub={:?} owners={:?} auth={:?} target_accepts={} lanes={:?} native_attachments={} lifecycle={:?}",
        harness.node_residency(),
        harness.hub.residency_snapshot("client-a").map(|r| r.session),
        harness.hub.carrier_owner_counts(),
        harness.hub.auth_open_counts(),
        target_accepts.load(Ordering::SeqCst),
        session.post_lane_counts(),
        session.native_carrier_attachments(),
        lifecycle_p2
    );

    // The replacement generation must really carry *business*: a brand-new echo flow
    // through the same session has to write and read its bytes back. A session whose
    // data lane never came back would keep answering control and fail exactly here.
    //
    // §5.3/§308 make a **complete proof round** the admission fact, so the Open is
    // attempted only while the session is admissible and the next proof round is not
    // past its 2 s due point. If a round goes due between the admissible observation
    // and the Open, the driver refuses it at once (`begin_open_or_refuse`) — that is the
    // contract working, not a missing recovery — so the wait above is re-run for the
    // next complete round inside the **same** bounded deadline. The final requirement
    // is unchanged and unstretched: the new flow must connect, carry its bytes back and
    // leave every charge at baseline; only the *timing* of the attempt now follows the
    // contract's own observation instead of a `Pong`.
    let (echo_target, echoed) = spawn_counting_echo_target().await;
    let connect_deadline = Instant::now() + Duration::from_secs(20);
    let mut completed = completed_after;
    let mut refused = Vec::new();
    let echo = loop {
        match timeout(
            Duration::from_secs(5),
            socks_connect(socks, "127.0.0.1", echo_target.port()),
        )
        .await
        {
            Ok(Ok(stream)) => break stream,
            Ok(Err(error)) => {
                refused.push(format!("{error}"));
                assert!(
                    Instant::now() < connect_deadline,
                    "the replacement carrier never accepted a new flow within the bounded \
                     wait after {completed} complete proof round(s): last error {error}, \
                     earlier {refused:?}"
                );
            }
            Err(elapsed) => {
                refused.push(format!("connect timeout after {elapsed:?}"));
                assert!(
                    Instant::now() < connect_deadline,
                    "the replacement carrier never answered the new flow's Open within the \
                     bounded wait after {completed} complete proof round(s): earlier \
                     {refused:?}"
                );
            }
        }
        // The attempt was refused or timed out: wait for the next **complete** proof
        // round and for the session to be admissible again, then retry inside the same
        // bounded deadline.
        completed =
            wait_for_complete_proof_round(&session, completed, label, connect_deadline).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let (echo_reader, mut echo_writer) = echo.into_split();
    let payload = vec![0x5Cu8; 64 * 1024];
    echo_writer
        .write_all(&payload)
        .await
        .expect("the replacement generation must carry business bytes");
    // Half-close so the echo target sees EOF, closes, and the stream really ends:
    // otherwise the flow would stay open and the release assertion below would be
    // measuring this test's own socket rather than the session's.
    let _ = echo_writer.shutdown().await;
    drop(echo_writer);
    // R08 F1 read-only trace: `read_until_eof` only ever returns at EOF, so the old
    // `Elapsed(())` panic proved neither "no bytes came back" nor "the bytes came back
    // but the flow never closed". `read_until_eof_counting` records the partial count
    // as it reads, so the diagnostic reports both figures while the 20 s deadline and
    // the panic text stay exactly as they were.
    let echo_downlink = Arc::new(AtomicUsize::new(0));
    let returned = match timeout(
        Duration::from_secs(20),
        read_until_eof_counting(echo_reader, Arc::clone(&echo_downlink)),
    )
    .await
    {
        Ok(returned) => returned,
        Err(error) => {
            eprintln!(
                "R08 F1 TRACE {label} echo-timeout: downlink_bytes={} target_read={} target_accepts={} node={:?} ingress={:?} hub_session={:?} hub_engine={:?} owners={:?} lanes={:?} native_attachments={} lifecycle={:?}",
                echo_downlink.load(Ordering::SeqCst),
                echoed.load(Ordering::SeqCst),
                target_accepts.load(Ordering::SeqCst),
                harness.node_residency(),
                harness.node_ingress(),
                harness.hub.residency_snapshot("client-a").map(|r| r.session),
                harness.hub.residency_snapshot("client-a").map(|r| r.engine),
                harness.hub.carrier_owner_counts(),
                session.post_lane_counts(),
                session.native_carrier_attachments(),
                session.stream_lifecycle_counts()
            );
            panic!("the echoed bytes must arrive: {error:?}");
        }
    };
    eprintln!(
        "R08 F1 TRACE {label} echo-ok: downlink_bytes={} target_read={} target_accepts={}",
        returned,
        echoed.load(Ordering::SeqCst),
        target_accepts.load(Ordering::SeqCst)
    );
    assert_eq!(
        returned,
        payload.len(),
        "the replacement carrier generation must carry exactly the bytes written"
    );
    assert!(
        echoed.load(Ordering::SeqCst) >= payload.len(),
        "the target must have read the whole payload"
    );

    // Release: the application goes away as a whole and the stalled target drops its
    // socket. Both are real owner-side events; no timer in this test releases a stream
    // by itself.
    //
    // R08 R-5 repair-13: the application owns one whole socket, so aborting this task
    // drops both halves at once **with no prior `FIN`** — with the zero linger armed
    // above, that close is a genuine abortive close. It is the real I/O error the SOCKS
    // relay observes and turns into the `SessionStream` owner going away, which is the
    // cancellation the `owner_cancels` assertion below is about. (Previously a split
    // `OwnedWriteHalf` was aborted, which tokio shuts down on drop: the peer saw a clean
    // `FIN`, so the release could be a legitimate half-close wait rather than a cancel.)
    //
    // R08 F1: the release edge is sampled BEFORE the owner-side events, so the
    // assertion below cannot be satisfied by whatever happened while the echo flow
    // was running.
    let lifecycle_before = session.stream_lifecycle_counts();
    // The application goes first, and the abort is awaited so the whole socket is
    // really dropped before the target is asked to go away: the relay then observes the
    // abortive close as this stream's own cancellation rather than seeing the peer's
    // release of the blocked egress leg first (a peer `Reset` would end the stream with
    // its one terminal event and the local teardown would rightly be a plain close).
    stop.store(true, Ordering::SeqCst);
    writer_task.abort();
    let _ = writer_task.await;
    release.store(true, Ordering::SeqCst);

    // R08 F1 read-only trace: the owner-side state the release measurement starts
    // from. `target_release_requested`/`target_sockets_closed` say whether the
    // never-reading target was asked to go away and whether its task really dropped
    // every held socket (the earlier `target_released` was only the request flag), and
    // the Hub half shows whether the peer still owns anything for the stream at all.
    eprintln!(
        "R08 F1 TRACE {label} P4 pre-drain: node={:?} ingress={:?} hub={:?} owners={:?} target_accepts={} target_release_requested={} target_sockets_closed={} lanes={:?} native_attachments={} lifecycle={:?}",
        harness.node_residency(),
        harness.node_ingress(),
        harness.hub.residency_snapshot("client-a").map(|r| r.session),
        harness.hub.carrier_owner_counts(),
        target_accepts.load(Ordering::SeqCst),
        release.load(Ordering::SeqCst),
        target_closed.load(Ordering::SeqCst),
        session.post_lane_counts(),
        session.native_carrier_attachments(),
        lifecycle_before
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut drained = harness.node_residency();
    let mut drained_ingress = harness.node_ingress();
    while Instant::now() < deadline {
        drained = harness.node_residency();
        drained_ingress = harness.node_ingress();
        // R08 E4: the frozen contract's own prepared-instance count is part of the
        // release observation, so a staging permit that outlived its stream cannot
        // hide behind the engine pool being empty. Sampled under the same bounded
        // deadline as the pools, because a control instance can be transiently live.
        let live_now = session.submission().live_instances();
        if drained.streams == 0
            && drained.data_queued_bytes == 0
            && drained.flow_granted_bytes == 0
            && drained.retransmit_bytes == 0
            && drained.sealed_bytes_upper_bound() == 0
            && drained_ingress.in_flight_bytes == 0
            && drained_ingress.staged_bytes == 0
            && live_now <= core_live_baseline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // R08 F1 premise check: the release below is only meaningful if the owner-side
    // events really happened. `target_sockets_closed` is written by the target task
    // itself after it dropped every held socket, so this is a measurement of the
    // target's exit rather than the test's own request flag.
    assert!(
        target_closed.load(Ordering::SeqCst),
        "the never-reading target never observed its own socket drop, so the release \
         deadline measured the test's request rather than the owner's exit"
    );
    // R08 F1 release exit: `stream_lifecycle_counts` is read-only numeric data, so the
    // snapshot the release-edge assertion below uses is taken here — after the drain
    // loop and its owner-side premise check, and **before** the observer handle goes
    // away. `session` is this test's own `Arc<HubSession>` (`NodeRuntime::hub` clones
    // the map's `Arc`), so `drop(session)` releases only the test's observer handle:
    // the runtime map and the driver still own the session. It is therefore not a
    // Session drop, and this snapshot is an observation-time value, never an
    // "after drop" measurement.
    let lifecycle_after = session.stream_lifecycle_counts();
    // R08 F1 read-only trace: the exact figures the release assertions are about to
    // read, plus the Hub's own engine/session for the same stream and the two
    // lifecycle counters. Printed before the assertions so a passing run yields the
    // numbers too, and nothing here moves.
    eprintln!(
        "R08 F1 TRACE {label} P4 post-drain: node={:?} ingress={:?} hub_session={:?} hub_engine={:?} owners={:?} target_accepts={} target_sockets_closed={} lanes={:?} native_attachments={} lifecycle={:?} lifecycle_before={:?} stream_numbers={:?}",
        drained,
        drained_ingress,
        harness.hub.residency_snapshot("client-a").map(|r| r.session),
        harness.hub.residency_snapshot("client-a").map(|r| r.engine),
        harness.hub.carrier_owner_counts(),
        target_accepts.load(Ordering::SeqCst),
        target_closed.load(Ordering::SeqCst),
        session.post_lane_counts(),
        session.native_carrier_attachments(),
        lifecycle_after,
        lifecycle_before,
        live_stream_numbers(&session)
    );
    let core_attempts_after = session.submission().attempts();
    let core_live_after = session.submission().live_instances();
    drop(session);
    assert!(
        core_live_after <= core_live_baseline,
        "no prepared instance outlives the failed generation: the staging is bounded \
         and released (baseline {core_live_baseline}, observed {core_live_after})"
    );
    assert!(
        core_attempts_after >= core_attempts_baseline,
        "the attempt counter is monotone: {core_attempts_baseline} -> {core_attempts_after}"
    );
    assert_eq!(drained.streams, 0, "every stream left: {drained:?}");
    // R08 F1 release exit: the zero-byte snapshots alone cannot tell "the stream was
    // released" from "the stream never existed". `close_stream` is the edge that
    // returns the flow window, the retained recovery blocks and the slot, so it is
    // asserted to have run, next to the byte assertions rather than instead of them.
    // `lifecycle_after` is the numeric snapshot taken above, before the observer
    // handle was released — not a read of a dropped session. The two terminal events
    // are printed, not asserted: a stream may legitimately leave through `Fin` or
    // through `Reset`, and this case is only about the release edge.
    assert!(
        lifecycle_after.close_stream_calls > lifecycle_before.close_stream_calls,
        "the drain reported zero streams, but the release edge never ran: \
         {lifecycle_before:?} -> {lifecycle_after:?}"
    );
    // R08 R-5: this application never half-closed. The release above must therefore be
    // a **real cancellation of the abandoned stream**, not a healthy half-close that
    // merely waited for credit and ended later. `owner_cancels` is incremented only
    // where the owner's own drop publishes the section 7.2 `Reset`, so an advancing
    // figure is that fact; `fins_sent` is printed next to it for contrast.
    //
    // The demand is made exactly where it is decidable. In the dropped-request case
    // the session keeps its generation (`queue_stalls == false`), so nothing but the
    // owner's own abandonment can end the stream and the counter must advance. In the
    // short-write case the same fault also kills the generation, and section 5.3's
    // grace deadline legitimately ends the stream first: the counter is then only
    // asserted monotone, because a deadline path is not an owner cancel.
    if queue_stalls {
        assert!(
            lifecycle_after.owner_cancels >= lifecycle_before.owner_cancels,
            "the owner-cancel counter is monotone: \
             {lifecycle_before:?} -> {lifecycle_after:?}"
        );
    } else {
        assert!(
            lifecycle_after.owner_cancels > lifecycle_before.owner_cancels,
            "the abandoned stream was not cancelled by its real owner: \
             {lifecycle_before:?} -> {lifecycle_after:?}"
        );
    }
    assert_eq!(
        drained.data_queued_bytes, 0,
        "the bulk lane returned to its baseline: {drained:?}"
    );
    assert_eq!(
        drained.retransmit_bytes, 0,
        "retained recovery blocks were released: {drained:?}"
    );
    assert_eq!(
        drained.reorder_bytes, 0,
        "reorder buffers were released: {drained:?}"
    );
    assert_eq!(
        drained.sealed_bytes_upper_bound(),
        0,
        "no sealed byte outlives its owner after the failed generation: {drained:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_bytes, 0,
        "the inbound ledger returned every charge: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_records, 0,
        "the inbound ledger returned every record slot: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.staged_bytes, 0,
        "producer staging released its bytes: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.staged_records, 0,
        "producer staging released its records: {drained_ingress:?}"
    );
    assert!(
        drained_ingress.staged_bytes <= drained_ingress.staging_capacity_bytes,
        "producer staging stayed inside its fixed bound: {drained_ingress:?}"
    );
    // R08 E4: the Hub owns the other half of the same failed generation. Its
    // response-only queue and accounted backlog are the pools the failed route could
    // have retained bytes in, so they must return to the level they had before the
    // stream existed. The shared fan-out ring is deliberately not asserted zero: a
    // broadcast ring keeps its records until they are overwritten, and that retention
    // is already carried by `ring_bytes` in the E1 formula.
    let hub_deadline = Instant::now() + Duration::from_secs(15);
    let mut hub_released = harness.hub_residency();
    while Instant::now() < hub_deadline {
        hub_released = harness.hub_residency();
        if hub_released.session.post_pending_bytes <= hub_baseline.session.post_pending_bytes
            && hub_released.session.backlog_wire_bytes <= hub_baseline.session.backlog_wire_bytes
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        hub_released.session.post_pending_bytes <= hub_baseline.session.post_pending_bytes,
        "the Hub's response-only queue kept bytes for the failed generation: \
         baseline={} observed={}",
        hub_baseline.session.post_pending_bytes,
        hub_released.session.post_pending_bytes
    );
    assert!(
        hub_released.session.backlog_wire_bytes <= hub_baseline.session.backlog_wire_bytes,
        "the Hub's accounted backlog kept bytes for the failed generation: \
         baseline={} observed={}",
        hub_baseline.session.backlog_wire_bytes,
        hub_released.session.backlog_wire_bytes
    );
    assert!(
        hub_released.session.downlink_receivers
            <= hub_released.session.downlink_subscriber_capacity,
        "the Hub's live receivers stay inside the enforced admission bound: {hub_released:?}"
    );
    eprintln!(
        "R08 E4 {label}: peak_data_queued={peak_queued}B \
         peak_ingress_records={peak_ingress_records} \
         peak_live_instances={peak_live_instances} \
         live_instances_baseline={core_live_baseline} \
         live_instances_after={core_live_after} \
         attempts={core_attempts_baseline}->{core_attempts_after} \
         hub_post_pending={}B hub_backlog={}B hub_receivers={}/{} \
         drained={drained:?} ingress={drained_ingress:?}",
        hub_released.session.post_pending_bytes,
        hub_released.session.backlog_wire_bytes,
        hub_released.session.downlink_receivers,
        hub_released.session.downlink_subscriber_capacity
    );

    harness.shutdown().await;
}

/// R08 R-3, real generation-exit half: the **physical** carrier owner dies on the
/// wire and the shipped §5.3 re-bind installs a new carrier generation on the same
/// authenticated session.
///
/// This is the exit the short-write case cannot stand in for. A truncated request is
/// a failed physical attempt, and the shipped retry/park path keeps the *logical*
/// lane alive on the same generation (`data_fatal_stops == 0`), which is exactly what
/// the R11 self-check observed (`native_attachments 2 -> 2`). Here the WS tunnel
/// itself is closed by the shipped fault proxy — a real TCP close of the carrier
/// owner, not a `Pong`, a timeout or a counter — so the old generation really ends.
/// The witness is the driver's own generation counter (`native_carrier_attachments`),
/// read next to the Hub's owner/session/task counts and the peer's request counters
/// (old owners retired, one Auth for the whole run, one Hub session), and the proof
/// that the replacement carries business is a fresh 64 KiB echo flow with exact bytes
/// and a clean end. Waiting for the whole transition is bounded by the same 20 s
/// magnitude the other real fault cases use; the Node- and Hub-side releases share
/// that single bound rather than being asserted at a fixed instant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_real_ws_carrier_exit_installs_a_new_generation_on_the_same_session() {
    init_tracing();
    let (cut_tx, cut_rx) = tokio::sync::watch::channel(false);
    let (sse_tx, sse_rx) = tokio::sync::watch::channel(false);
    let (harness, requests) = Harness::start_ws_with_physical_cut(cut_rx, sse_rx).await;
    // The SSE sender stays alive for the whole case: dropping it would make the
    // proxy's `changed()` arm fire at once and close the downlink for a reason this
    // test never chose.
    let _sse_never_cut = sse_tx;

    let session = harness.node.session("hub-a").expect("the session is live");
    assert!(session.is_ready(), "the WS carrier reached Ready");
    let hub_baseline = harness.hub_residency();
    let core_live_baseline = session.submission().live_instances();
    let auth_baseline = harness.hub.auth_open_counts();
    assert_eq!(
        auth_baseline.auth_attempts, 1,
        "one Auth for this node so far: {auth_baseline:?}"
    );
    // The generation the session starts on, from the driver's own counter. At least
    // one real attachment exists as soon as the session is Ready on a carrier.
    let generation_before = session.native_carrier_attachments();
    assert!(
        generation_before >= 1,
        "the session is Ready on a real carrier generation"
    );
    assert!(
        requests.websocket_active.load(Ordering::SeqCst) >= 1,
        "the WS tunnels are really open before the cut"
    );

    // Business on the initial generation: a real echo flow, exact bytes and a clean
    // end, so the generation that later dies is one that really carried data.
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    let (echo_target, echoed) = spawn_counting_echo_target().await;
    let first = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", echo_target.port()),
    )
    .await
    .expect("the initial WS generation must accept a flow")
    .expect("the initial flow must connect");
    let (first_reader, mut first_writer) = first.into_split();
    let payload = vec![0x3Cu8; 64 * 1024];
    first_writer
        .write_all(&payload)
        .await
        .expect("write on the initial generation");
    first_writer
        .shutdown()
        .await
        .expect("half-close the initial flow");
    drop(first_writer);
    let returned = timeout(Duration::from_secs(20), read_until_eof(first_reader))
        .await
        .expect("the initial generation must return its bytes");
    assert_eq!(
        returned,
        payload.len(),
        "the initial generation carried exactly the bytes written"
    );
    assert!(echoed.load(Ordering::SeqCst) >= payload.len());
    let flow_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < flow_deadline && harness.hub.active_stream_task_count() != 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        harness.hub.active_stream_task_count(),
        0,
        "the Hub's stream task for the closed flow must retire before the generation is cut"
    );

    // The real owner-side death: on the wire, the proxy drops every live WS tunnel,
    // so the node's carrier generation is gone rather than merely quiet.
    cut_tx.send(true).expect("signal the physical WS cut");
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut generation_after = generation_before;
    let mut owners_after = harness.hub.carrier_owner_counts();
    while Instant::now() < deadline {
        generation_after = session.native_carrier_attachments();
        owners_after = harness.hub.carrier_owner_counts();
        if generation_after > generation_before
            && session.is_ready()
            && requests.websocket_active.load(Ordering::SeqCst) == 0
            && owners_after.websocket == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let core_live_after = session.submission().live_instances();
    eprintln!(
        "R08 R-3 generation exit: generation={generation_before}->{generation_after} \
         ready={} ws_active={} hub_websocket_owners={} hub_sse_owners={} auth={:?} tasks={:?} \
         node={:?} core_live={core_live_baseline}->{core_live_after}",
        session.is_ready(),
        requests.websocket_active.load(Ordering::SeqCst),
        owners_after.websocket,
        owners_after.sse,
        harness.hub.auth_open_counts(),
        harness.hub.task_counts(),
        harness.node_residency()
    );
    assert!(
        generation_after > generation_before,
        "the physical carrier exit must install a new generation: {generation_before} -> \
         {generation_after}"
    );
    assert!(
        session.is_ready(),
        "the same session must be Ready again on the replacement generation"
    );
    assert_eq!(
        requests.websocket_active.load(Ordering::SeqCst),
        0,
        "the cut WS owner retired; the replacement generation is not that tunnel"
    );
    assert_eq!(
        harness.hub.carrier_owner_counts().websocket,
        0,
        "the Hub must have retired the cut WebSocket owner"
    );
    assert_eq!(
        harness.hub.auth_open_counts().auth_attempts,
        auth_baseline.auth_attempts,
        "the replacement is a new carrier generation of the SAME authenticated session, \
         not a re-auth: {auth_baseline:?} -> {:?}",
        harness.hub.auth_open_counts()
    );
    assert_eq!(
        harness.hub.session_count(),
        1,
        "one session, the same one, across the generation change"
    );
    assert!(
        core_live_after <= core_live_baseline,
        "no prepared instance outlived the retired generation: baseline={core_live_baseline} \
         observed={core_live_after}"
    );
    assert_eq!(
        harness.hub_residency().session.stream_slots,
        hub_baseline.session.stream_slots,
        "the Hub holds no stream slot for the retired flow"
    );

    // Fresh business on the replacement generation: a brand-new echo flow must carry
    // exactly its bytes and end cleanly. A session whose data lane never came back
    // would keep answering control and fail exactly here.
    let (echo_target_2, echoed_2) = spawn_counting_echo_target().await;
    let second = timeout(
        Duration::from_secs(20),
        socks_connect(socks, "127.0.0.1", echo_target_2.port()),
    )
    .await
    .expect("the replacement generation must accept a new flow")
    .expect("the replacement flow must connect");
    let (second_reader, mut second_writer) = second.into_split();
    let payload_2 = vec![0x69u8; 64 * 1024];
    second_writer
        .write_all(&payload_2)
        .await
        .expect("write on the replacement generation");
    second_writer
        .shutdown()
        .await
        .expect("half-close the replacement flow");
    drop(second_writer);
    let returned_2 = timeout(Duration::from_secs(20), read_until_eof(second_reader))
        .await
        .expect("the replacement generation must return its bytes");
    assert_eq!(
        returned_2,
        payload_2.len(),
        "the replacement generation must carry exactly the bytes written"
    );
    assert!(echoed_2.load(Ordering::SeqCst) >= payload_2.len());
    eprintln!(
        "R08 R-3 replacement delivery: generation={generation_after} bytes={returned_2} \
         target_read={}",
        echoed_2.load(Ordering::SeqCst)
    );
    harness.shutdown().await;
}

/// R08 E4, cancel/drop half: when the application **drops** a saturated stream — no
/// graceful half-close, no read drain — every byte and record the session held for it
/// must come back.
///
/// The premise is real and asymmetric: the Hub's egress is blocked by a target that
/// never reads, so the node's bulk lane is holding bytes and the inbound ledger is
/// holding charges at the moment of the drop. The drop itself is the cancellation this
/// exit is about: the SOCKS stream (both halves) is dropped and the writer task is
/// aborted, which is what a killed application looks like from the session's side.
///
/// The release point is measured, not assumed: the test samples peak (must be non-zero,
/// or the claim would be vacuous) and then waits, with a bounded deadline, for the
/// engine pools, the retained recovery blocks, the reorder buffer and the whole inbound
/// ledger — in-flight **and** producer staging — to return to their recorded baseline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_client_drop_cancels_a_stalled_stream_and_returns_every_charge() {
    init_tracing();
    let (harness, _stalled) = Harness::start(None, false).await;

    let baseline = harness.node_residency();
    let ingress_baseline = harness.node_ingress();
    // R08 E4: the Hub owns the other half of the same session, so its own baseline is
    // recorded here and checked against the release below — a cancelled stream that
    // returns every Node charge but retains Hub-side backlog would still be a leak.
    let hub_baseline = harness.hub_residency();
    assert_eq!(baseline.streams, 0, "no stream is open yet");
    assert_eq!(ingress_baseline.in_flight_bytes, 0);
    assert_eq!(ingress_baseline.staged_bytes, 0);

    let (target, release) = spawn_slow_target().await;
    let socks = harness.node.socks_addr().expect("the SOCKS5 listener");
    let stream = timeout(
        Duration::from_secs(15),
        socks_connect(socks, "127.0.0.1", target.port()),
    )
    .await
    .expect("connect timed out")
    .expect("connect must succeed");
    let (reader, writer) = stream.into_split();
    let stop = Arc::new(AtomicBool::new(false));
    let writer_task = {
        let stop = Arc::clone(&stop);
        tokio::spawn(async move { write_until(writer, 16 * 1024, stop).await })
    };

    // Peak: the session really is holding payload for this stream before it is dropped.
    let peak_deadline = Instant::now() + Duration::from_secs(20);
    let mut peak_queued = 0u64;
    while Instant::now() < peak_deadline {
        let node = harness.node_residency();
        peak_queued = peak_queued.max(node.data_queued_bytes);
        if peak_queued > 0 && node.streams > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        peak_queued > 0,
        "the streams must be holding payload before the drop, or the release claim is \
         vacuous"
    );

    // The cancellation: the application goes away without reading or half-closing.
    stop.store(true, Ordering::SeqCst);
    drop(reader);
    writer_task.abort();
    let _ = writer_task.await;
    // The target that never read also goes away, so the Hub's blocked egress leg is
    // released by its own owner rather than by a timer in this test.
    release.store(true, Ordering::SeqCst);

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut drained = harness.node_residency();
    let mut drained_ingress = harness.node_ingress();
    while Instant::now() < deadline {
        drained = harness.node_residency();
        drained_ingress = harness.node_ingress();
        if drained.streams == 0
            && drained.data_queued_bytes == 0
            && drained.flow_granted_bytes == 0
            && drained.retransmit_bytes == 0
            && drained.reorder_bytes == 0
            && drained.sealed_bytes_upper_bound() == 0
            && drained_ingress.in_flight_bytes == 0
            && drained_ingress.in_flight_records == 0
            && drained_ingress.staged_bytes == 0
            && drained_ingress.staged_records == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(drained.streams, 0, "the dropped stream left: {drained:?}");
    assert_eq!(
        drained.data_queued_bytes, 0,
        "the bulk lane returned to its baseline: {drained:?}"
    );
    assert_eq!(
        drained.flow_granted_bytes, 0,
        "the dropped stream's flow window was returned: {drained:?}"
    );
    assert_eq!(
        drained.retransmit_bytes, 0,
        "retained recovery blocks were released: {drained:?}"
    );
    assert_eq!(
        drained.reorder_bytes, 0,
        "reorder buffers were released: {drained:?}"
    );
    assert_eq!(
        drained.sealed_bytes_upper_bound(),
        0,
        "no sealed byte outlives the cancelled stream: {drained:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_bytes, 0,
        "the inbound ledger returned every charge: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_records, 0,
        "the inbound ledger returned every record slot: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.staged_bytes, 0,
        "producer staging released its bytes: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.staged_records, 0,
        "producer staging released its records: {drained_ingress:?}"
    );
    // R08 E4: the Hub half of the same cancel. Its response-only queue and accounted
    // backlog must return to the level they had before the stream existed, and the
    // live receiver count must stay inside the enforced admission bound. The shared
    // broadcast ring is not asserted zero: it retains records until they are
    // overwritten, which is a fixed `ring_bytes` term in the E1 formula rather than a
    // leak.
    let hub_deadline = Instant::now() + Duration::from_secs(15);
    let mut hub_released = harness.hub_residency();
    while Instant::now() < hub_deadline {
        hub_released = harness.hub_residency();
        if hub_released.session.post_pending_bytes <= hub_baseline.session.post_pending_bytes
            && hub_released.session.backlog_wire_bytes <= hub_baseline.session.backlog_wire_bytes
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        hub_released.session.post_pending_bytes <= hub_baseline.session.post_pending_bytes,
        "the Hub's response-only queue kept bytes for the cancelled stream: \
         baseline={} observed={}",
        hub_baseline.session.post_pending_bytes,
        hub_released.session.post_pending_bytes
    );
    assert!(
        hub_released.session.backlog_wire_bytes <= hub_baseline.session.backlog_wire_bytes,
        "the Hub's accounted backlog kept bytes for the cancelled stream: \
         baseline={} observed={}",
        hub_baseline.session.backlog_wire_bytes,
        hub_released.session.backlog_wire_bytes
    );
    assert!(
        hub_released.session.downlink_receivers
            <= hub_released.session.downlink_subscriber_capacity,
        "the Hub's live receivers stay inside the enforced admission bound: {hub_released:?}"
    );
    eprintln!(
        "R08 E4 cancel/drop: peak_data_queued={peak_queued}B \
         baseline={baseline:?} drained={drained:?} ingress={drained_ingress:?} \
         hub_post_pending={}B hub_backlog={}B hub_receivers={}/{}",
        hub_released.session.post_pending_bytes,
        hub_released.session.backlog_wire_bytes,
        hub_released.session.downlink_receivers,
        hub_released.session.downlink_subscriber_capacity
    );

    harness.shutdown().await;
}

/// R08 E4 real cancel, direct-owner half: the owner of a `SessionStream` drops it
/// while the uplink carrier is faulted, and every per-stream charge must return.
///
/// The SOCKS-shaped cases can only observe a *relay* teardown: there the SOCKS server
/// owns the session half, so the local socket's fate reaches the stream through
/// `copy_bidirectional` and its shutdown path. This case removes that indirection on
/// purpose. The value dropped below is exactly what the node's own flow opener
/// returned — the object a relay, a forward or an application holds — so "the
/// application cancelled the stream" is an unambiguous owner-side event, and the
/// read-only figures are read from the engine that owns the stream rather than
/// inferred from a session-wide total.
///
/// Nothing here is faked: the fault really is on the wire (the shipped drop proxy
/// answers `200` to a request the Hub never saw), no pool is cleared by hand, no timer
/// converts a healthy half-close into a reset, and the 15 s/20 s/50 ms bounds are the
/// ones the other cases already use. What the case distinguishes is stated explicitly:
/// immediately before the drop the application half still holds uncredited bytes
/// (`write_buf_bytes > 0`) and has not sent its `Fin`, which is a *half-close waiting
/// for credit*, not a completed half-close; the drop is then a real cancellation, and
/// the engine's entry, its retained recovery bytes, its flow window and its slot must
/// all be gone afterwards.
///
/// Read-only observations used, all additive numeric accessors: the engine's per
/// stream `stream_ids`/`stream_numbers` and `stream_lifecycle_counts`, this half's
/// `write_buf_bytes`/`fin_sent`/`write_closed`/`delivered_bytes`, plus the existing
/// session and ingress residence snapshots.
///
/// R08 repair-11 widens the release account from the Node's own engine to every layer
/// the same cancellation has to unwind, each from its own owner:
///
/// * the **Node** engine/per-stream pools and the ingress ledger (already asserted);
/// * the **submission core**'s prepared-instance count, sampled at baseline, at its
///   peak during the premise, and after the drain (the permits a native body/cache
///   would hold);
/// * the **Hub**: its registered stream slot and the Hub engine's per-stream holds for
///   the same flow, plus its response-only queue and backlog held to the session's own
///   baseline rather than to zero;
/// * the **real target socket**: the never-reading target is allowed to read after the
///   cancellation, and only a clean `Ok(0)` or a peer-side read error counts as the
///   connection's own end (recorded and printed separately, since a blocked leg torn
///   down with unread records ends as a reset). The observation flag neither closes,
///   shuts down nor writes anything, so it cannot manufacture the end it reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_direct_owner_drop_cancels_a_stalled_flow_and_returns_every_charge() {
    init_tracing();
    use wsnet_routing::{Destination, Proto};

    let armed = Arc::new(AtomicBool::new(false));
    let faults = Arc::new(AtomicUsize::new(0));
    let (armed_closure, faults_closure) = (Arc::clone(&armed), Arc::clone(&faults));
    let (harness, _stalled) = Harness::start_proxied("post", false, move |length| {
        let body = length.unwrap_or(0);
        // Only a data-sized body is faulted: the control POSTs (health, `Progress`,
        // `Ping`) keep working, so the stream's release below is measured against a
        // live session and a live control lane rather than against a torn-down one.
        if armed_closure.load(Ordering::SeqCst) && body >= DATA_BODY_THRESHOLD {
            faults_closure.fetch_add(1, Ordering::SeqCst);
            ProxyAction::Drop
        } else {
            ProxyAction::Forward
        }
    })
    .await;

    let baseline = harness.node_residency();
    let ingress_baseline = harness.node_ingress();
    let hub_baseline = harness.hub_residency();
    assert_eq!(baseline.streams, 0, "no stream is open yet");
    assert_eq!(ingress_baseline.in_flight_bytes, 0);
    assert_eq!(
        hub_baseline.session.stream_slots, 0,
        "the Hub owns no stream slot yet: {hub_baseline:?}"
    );
    let session = harness.node.session("hub-a").expect("the session is live");
    let lifecycle_baseline = session.stream_lifecycle_counts();
    // R08 repair-11: the frozen core's own prepared-instance count is the last owner
    // layer in the release account (its permits are what a native body/cache holds),
    // so it is sampled at baseline, at its peak, and after the drain.
    let core_live_baseline = session.submission().live_instances();
    let mut peak_live_instances = core_live_baseline;
    assert!(
        session.stream_ids().is_empty(),
        "the engine owns no stream before the flow is opened"
    );

    // A real target that accepts and then never reads: the premise that makes this
    // flow's bytes resident in the engine when the fault hits. The extra handles are
    // read-only observations used by the release assertions below: how many
    // connections the Hub dialled, whether the target task itself dropped every
    // held socket, and whether it later sees a real `Ok(0)` EOF.
    let target = spawn_slow_target_eof_observed().await;
    let release = Arc::clone(&target.release);
    let target_accepts = Arc::clone(&target.accepts);
    let target_closed = Arc::clone(&target.closed);
    let target_eof = Arc::clone(&target.eof);
    let target_reset = Arc::clone(&target.reset);
    let target_drain = Arc::clone(&target.drain);
    // The real producer: the node's own opener returns the session half that a relay
    // would own. No SOCKS relay sits in between, so the drop below is the owner's own
    // cancellation rather than one half of a relay shutdown.
    let mut stream = timeout(
        Duration::from_secs(15),
        harness.node.open_flow(
            Destination::Address {
                host: "127.0.0.1".to_string(),
                port: target.addr.port(),
            },
            Proto::Tcp,
            Vec::new(),
        ),
    )
    .await
    .expect("the flow must open within the existing 15 s bound")
    .expect("the flow must open");
    let stream_id = stream.stream_id();
    assert_eq!(
        session.stream_ids(),
        vec![stream_id],
        "the engine must own exactly the flow that was just opened"
    );

    // Arm the wire fault only after the flow exists: the Open/OpenResult/Ready round
    // trip that creates it is small, and the premise is that an established
    // mid-stream business batch is what the peer never sees.
    armed.store(true, Ordering::SeqCst);

    // Fill the peer's window and push past it. `retransmit_bytes` is the engine's own
    // hold for the unacknowledged bytes and `write_buf_bytes` is this half's hold for
    // the bytes the credit never covered; both are read from their owner while the
    // stream is still live. The wait is bounded by the same 20 s premise style the
    // other fault cases use, and the stop condition is the two observed holds rather
    // than a timer.
    let chunk = vec![0x5Au8; 16 * 1024];
    let premise_deadline = Instant::now() + Duration::from_secs(20);
    let mut written = 0usize;
    let mut peak_retransmit = 0u64;
    let mut peak_write_buf = 0usize;
    while Instant::now() < premise_deadline {
        match timeout(Duration::from_millis(50), stream.write_all(&chunk)).await {
            Ok(Ok(())) => written += chunk.len(),
            // The peer is gone; nothing more can be written, and the premise is
            // whatever the reads below already observed.
            Ok(Err(_)) => break,
            // Backpressure: the session is holding the bytes, which is the premise.
            Err(_) => {}
        }
        if let Some(numbers) = session.stream_numbers(stream_id) {
            peak_retransmit = peak_retransmit.max(numbers.retransmit_bytes);
        }
        peak_write_buf = peak_write_buf.max(stream.write_buf_bytes());
        peak_live_instances = peak_live_instances.max(session.submission().live_instances());
        if peak_retransmit > 0 && peak_write_buf > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        faults.load(Ordering::SeqCst) > 0,
        "the proxy never applied the drop fault to a body-carrying POST"
    );
    assert!(
        peak_retransmit > 0,
        "the engine must retain the flow's unacknowledged bytes, or the release claim \
         is vacuous"
    );
    assert!(
        peak_write_buf > 0,
        "the application half must really be holding bytes for want of credit"
    );
    let before_drop = session
        .stream_numbers(stream_id)
        .expect("the stream is still owned when it is cancelled");
    assert!(
        !stream.fin_sent(),
        "the half-close cannot have been sent while the application half still holds \
         uncredited bytes"
    );
    // Printed, not asserted: `write_closed` is the *receive* half's own end-of-stream,
    // and this case does not need it to make the cancellation point — `fin_sent` plus
    // the held bytes already separate a pending half-close from a real cancel.
    eprintln!(
        "R08 E4 direct-owner drop: id={stream_id} written={written} numbers={before_drop:?} \
         write_buf={} fin_sent={} write_closed={} delivered={} lifecycle={:?}",
        stream.write_buf_bytes(),
        stream.fin_sent(),
        stream.write_closed(),
        stream.delivered_bytes(),
        session.stream_lifecycle_counts()
    );

    // Close the fault window first, exactly as the other cases do: the premise was the
    // lost batch, and the residual records still queued for this flow must be allowed
    // to reach a working peer rather than be measured behind the fault.
    armed.store(false, Ordering::SeqCst);

    // The cancellation: the owner of the session half goes away. This is the real edge
    // `SessionStream::drop` implements; nothing else in this test releases the stream,
    // and no timer turns a healthy half-close into a reset.
    let lifecycle_before = session.stream_lifecycle_counts();
    drop(stream);

    // R08 R-4: the cancellation has to propagate through the **whole** chain before
    // anything is asserted zero. Dropping the owner takes the Node engine out
    // immediately, but the peer only learns when its own carrier decodes the terminal
    // event, and it then has to retire the Hub stream slot, the Hub engine's
    // per-stream holds and the real target leg. One shared absolute 15 s deadline
    // covers all of it: every figure is sampled under the same deadline and the
    // assertions run on the last sample, so a Hub that merely lags the Node is not
    // reported as a leak and no extra deadline is added.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut drained = harness.node_residency();
    let mut drained_ingress = harness.node_ingress();
    let mut hub_released = harness.hub_residency();
    while Instant::now() < deadline {
        drained = harness.node_residency();
        drained_ingress = harness.node_ingress();
        hub_released = harness.hub_residency();
        if drained.streams == 0
            && drained.data_queued_bytes == 0
            && drained.flow_granted_bytes == 0
            && drained.retransmit_bytes == 0
            && drained.reorder_bytes == 0
            && drained.sealed_bytes_upper_bound() == 0
            && drained_ingress.in_flight_bytes == 0
            && drained_ingress.in_flight_records == 0
            && drained_ingress.staged_bytes == 0
            && drained_ingress.staged_records == 0
            && hub_released.session.stream_slots == 0
            && hub_released.engine.streams == 0
            && hub_released.engine.retransmit_bytes == 0
            && hub_released.engine.reorder_bytes == 0
            && session.submission().live_instances() <= core_live_baseline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let lifecycle_after = session.stream_lifecycle_counts();
    assert!(
        session.stream_numbers(stream_id).is_none(),
        "the cancelled stream's engine entry must be gone, not merely idle"
    );
    assert!(
        !session.stream_ids().contains(&stream_id),
        "the engine must not still own the cancelled stream"
    );
    assert_eq!(
        drained.streams, 0,
        "the cancelled stream must leave the engine: {drained:?}"
    );
    assert_eq!(
        drained.flow_granted_bytes, 0,
        "the flow window returned: {drained:?}"
    );
    assert_eq!(
        drained.retransmit_bytes, 0,
        "retained recovery blocks were released: {drained:?}"
    );
    assert_eq!(
        drained.reorder_bytes, 0,
        "reorder buffers were released: {drained:?}"
    );
    assert_eq!(
        drained.data_queued_bytes, 0,
        "the bulk lane returned to its baseline: {drained:?}"
    );
    assert_eq!(
        drained.sealed_bytes_upper_bound(),
        0,
        "no sealed byte outlives its owner: {drained:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_bytes, 0,
        "the inbound ledger returned every charge: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_records, 0,
        "the inbound ledger returned every record slot: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.staged_bytes, 0,
        "producer staging released its bytes: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.staged_records, 0,
        "producer staging released its records: {drained_ingress:?}"
    );
    assert!(
        lifecycle_after.close_stream_calls > lifecycle_before.close_stream_calls,
        "the drain reported zero streams, but the release edge never ran: \
         {lifecycle_before:?} -> {lifecycle_after:?}"
    );
    assert!(
        lifecycle_after.close_stream_calls > lifecycle_baseline.close_stream_calls,
        "the cancellation must be visible as a real release edge, not as a stream that \
         never existed"
    );
    // R08 R-4: the value dropped below is the opener's own `SessionStream`, so the
    // release must be the **owner-side cancellation** — a `Reset` published because
    // that owner went away — and not a plain close of a stream that had already
    // ended. The read-only counter is incremented exactly on that path.
    assert!(
        lifecycle_after.owner_cancels > lifecycle_before.owner_cancels,
        "the dropped session half must cancel its stream as a real owner: \
         {lifecycle_before:?} -> {lifecycle_after:?}"
    );
    // R08 repair-11: the Node-local pools returning to zero is only one layer. The
    // release has to be visible on the **Hub** as well: its own stream slot for this
    // flow, and the Hub engine's pools for it, must be gone too. `stream_slots` is
    // the Hub's registered event sink, which exists only while a real target task is
    // running for the flow, so it is the Hub-side owner of the same release. The
    // figure is the last sample of the shared 15 s wait above, not an immediate read
    // after the Node-side loop: the peer has to decode the terminal event and retire
    // the leg, and asserting before that propagation would report a lag as a leak.
    assert!(
        target_accepts.load(Ordering::SeqCst) >= 1,
        "the Hub must have dialled this target at least once"
    );
    assert_eq!(
        hub_released.session.stream_slots, 0,
        "the Hub's stream slot for the cancelled flow must be released: {hub_released:?}"
    );
    assert_eq!(
        hub_released.engine.streams, 0,
        "the Hub engine must not own the cancelled stream either: {hub_released:?}"
    );
    assert_eq!(
        hub_released.engine.retransmit_bytes, 0,
        "the Hub's own per-stream recovery hold must be released: {hub_released:?}"
    );
    assert_eq!(
        hub_released.engine.reorder_bytes, 0,
        "the Hub's own reorder hold must be released: {hub_released:?}"
    );
    // The Hub's response-only queue and accounted backlog are held to the same
    // baseline semantics the shared fault cases use: at or below what the session
    // held before this flow, not necessarily zero (the ring's retention is a
    // legitimate shared pool, per the E1 account).
    assert!(
        hub_released.session.post_pending_bytes <= hub_baseline.session.post_pending_bytes,
        "the Hub's response-only queue kept bytes for the cancelled flow: baseline={} \
         observed={}",
        hub_baseline.session.post_pending_bytes,
        hub_released.session.post_pending_bytes
    );
    assert!(
        hub_released.session.backlog_wire_bytes <= hub_baseline.session.backlog_wire_bytes,
        "the Hub's accounted backlog kept bytes for the cancelled flow: baseline={} \
         observed={}",
        hub_baseline.session.backlog_wire_bytes,
        hub_released.session.backlog_wire_bytes
    );
    // The submission core is the last layer: its prepared instances (and the permits
    // they hold) must not outlive the cancelled flow either.
    let core_live_after = session.submission().live_instances();
    assert!(
        core_live_after <= core_live_baseline,
        "a prepared instance outlived the cancelled flow: baseline={core_live_baseline} \
         peak={peak_live_instances} observed={core_live_after}"
    );
    // The physical end of the release, observed at the far end: the never-reading
    // target is now allowed to *read* (nothing else changed), and a clean `Ok(0)` or a
    // peer-side read error on a held socket is the connection's own end. The flag below
    // only enables the observation; it closes, shuts down and writes nothing, so
    // neither end-of-connection fact can be manufactured by the test. Both outcomes are
    // printed: a blocked egress leg torn down with unread records ends as a reset, and
    // this case must not call that an EOF.
    target_drain.store(true, Ordering::SeqCst);
    let eof_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < eof_deadline
        && !target_eof.load(Ordering::SeqCst)
        && !target_reset.load(Ordering::SeqCst)
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let saw_eof = target_eof.load(Ordering::SeqCst);
    let saw_reset = target_reset.load(Ordering::SeqCst);
    assert!(
        saw_eof || saw_reset,
        "the real target socket never observed the Hub's end of the connection after the \
         owner cancelled the flow"
    );
    eprintln!(
        "R08 E4 direct-owner drop released: baseline={baseline:?} drained={drained:?} \
         ingress={drained_ingress:?} hub_released={hub_released:?} target_accepts={} \
         target_eof={saw_eof} target_reset={saw_reset} lifecycle={lifecycle_after:?} \
         core_live_baseline={core_live_baseline} core_live_peak={peak_live_instances} \
         core_live_after={core_live_after}",
        target_accepts.load(Ordering::SeqCst)
    );

    // The never-reading target also goes away, so the Hub's blocked egress leg is
    // released by its own owner rather than by a timer in this test. `target_closed`
    // is written by the target task itself after it dropped every held socket, so it
    // is the target's own exit rather than this test's request flag.
    release.store(true, Ordering::SeqCst);
    let closed_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < closed_deadline && !target_closed.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        target_closed.load(Ordering::SeqCst),
        "the target task never dropped its held sockets, so this test's own release \
         request was measured instead of the owner's exit"
    );
    harness.shutdown().await;
}

/// A real TCP target that reads and discards every byte, recording what arrived and
/// whether the connection ended (a clean `Ok(0)` or a peer-side error).
///
/// R08 G2's receiving half: it never writes, so the downlink direction cannot
/// interfere with the uplink measurement, and both figures are the far end's own
/// reading rather than this test's request.
async fn spawn_discard_target() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicBool>) {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("discard target addr");
    let received = Arc::new(AtomicUsize::new(0));
    let ended = Arc::new(AtomicBool::new(false));
    let counter = Arc::clone(&received);
    let saw_end = Arc::clone(&ended);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            let saw_end = Arc::clone(&saw_end);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            counter.fetch_add(read, Ordering::SeqCst);
                        }
                    }
                }
                saw_end.store(true, Ordering::SeqCst);
            });
        }
    });
    (addr, received, ended)
}

/// R08 E4/G2: the **largest legal business record** and a **cap-maximal carrier
/// batch**, stated in numbers taken from the real HTTP wire.
///
/// The other E4 cases measure release; this one supplies the physical size row the
/// independent tester found missing. A real `Node` opens a real flow to a real
/// loopback target through the shipped HTTP carrier, the shipped loopback proxy in
/// front of a real `Hub`, and the producer hands over exactly one carrier byte cap
/// ([`wsnet_limits::MAX_POST_BATCH_BYTES`]) in the encoder's own
/// [`wsnet_limits::MAX_TCP_PAYLOAD`] chunks. Every figure below is read from the wire
/// by the proxy's read-only sampler — declared body bytes, record count, largest
/// record, the bytes the Hub really received and when the first body byte reached it
/// — or from the session's own read-only snapshot (`send_offset`) and the far
/// target's counter.
///
/// Two facts make the row physical rather than inferred:
///
/// * `send_data_inner` seals, reserves and queues every chunk **synchronously inside
///   one `poll_write`**, and this case runs on a current-thread runtime, so no other
///   task can interleave: the POST lane's first batch is built from the whole offered
///   window instead of whatever happened to be queued at a scheduler boundary. That
///   is a fixture choice about scheduling, not a change to the product path.
/// * the maximal batch is proven maximal against the shipped cap: either it filled
///   [`wsnet_limits::MAX_POST_BATCH_RECORDS`], or adding the very record that had to
///   go into the next request — observed with its real, full-chunk envelope length —
///   would exceed the byte cap. A magic "the application wrote a lot" number is not
///   used and no decoder-limit ([`wsnet_limits::MAX_CARRIER_RECORD`]) frame is
///   fabricated: the largest record is what the 16 KiB encoder really produced.
///
/// The tail repeats the E4 release contract on the same real path: the application
/// half goes away, the stream must be cancelled by its real owner, and the node's
/// pools, the inbound ledger, the Hub's stream slot and the submission core's
/// prepared instances must all return to the baseline inside the original 15 s
/// absolute deadline.
#[tokio::test(flavor = "current_thread")]
async fn r08_real_http_largest_business_record_and_cap_maximal_batch_on_the_wire() {
    init_tracing();
    use wsnet_routing::{Destination, Proto};

    let sampler = PostBodySampler::new();
    let sampler_closure = sampler.clone();
    let decide = move |_length: Option<usize>| ProxyAction::ForwardSampled {
        sampler: sampler_closure.clone(),
    };
    let (harness, _stalled) = Harness::start_proxied("post", false, decide).await;

    let baseline = harness.node_residency();
    let ingress_baseline = harness.node_ingress();
    let hub_baseline = harness.hub_residency();
    assert_eq!(baseline.streams, 0, "no stream is open yet");
    assert_eq!(ingress_baseline.in_flight_bytes, 0);
    assert_eq!(hub_baseline.session.stream_slots, 0);
    let session = harness.node.session("hub-a").expect("the session is live");
    let core_live_baseline = session.submission().live_instances();
    let lifecycle_baseline = session.stream_lifecycle_counts();

    let (target, target_received, target_ended) = spawn_discard_target().await;
    let mut stream = timeout(
        Duration::from_secs(15),
        harness.node.open_flow(
            Destination::Address {
                host: "127.0.0.1".to_string(),
                port: target.port(),
            },
            Proto::Tcp,
            Vec::new(),
        ),
    )
    .await
    .expect("the flow must open within the existing 15 s bound")
    .expect("the flow must open");
    let stream_id = stream.stream_id();
    assert_eq!(
        session.stream_ids(),
        vec![stream_id],
        "the engine must own exactly the flow that was just opened"
    );

    // One window, the encoder's own chunks: the byte cap is a whole number of
    // `MAX_TCP_PAYLOAD` chunks, and the last of them is what a single batch cannot
    // hold. One `write_all` call means the engine's commit loop runs to completion
    // before the POST lane is scheduled.
    let cap = wsnet_limits::MAX_POST_BATCH_BYTES;
    let chunk = wsnet_limits::MAX_TCP_PAYLOAD;
    assert_eq!(
        cap % chunk,
        0,
        "the carrier byte cap must be a whole number of encoder chunks"
    );
    let offered_records = cap / chunk;
    // Premise, not a relaxation: the default flow window is exactly this cap, so the
    // whole window must be grantable before it is offered. A different default would
    // fail here with its own number instead of silently producing a smaller row.
    let credit = session
        .stream_numbers(stream_id)
        .expect("the stream is live")
        .send_limit;
    assert_eq!(
        credit, cap as u64,
        "the offered window must be the shipped flow window, not a smaller grant"
    );
    let payload = vec![0x5Au8; cap];
    timeout(Duration::from_secs(15), stream.write_all(&payload))
        .await
        .expect("the whole window must be handed over within the existing 15 s bound")
        .expect("the flow must accept the window");
    assert_eq!(
        stream.write_buf_bytes(),
        0,
        "the producer's own half must hold nothing: every offered byte is in the engine"
    );
    let queued = session
        .stream_numbers(stream_id)
        .expect("the stream is still owned");
    assert_eq!(
        queued.send_offset, cap as u64,
        "the engine's own send offset must show the whole window committed: {queued:?}"
    );
    eprintln!(
        "R08 G2 window: offered_records={offered_records} send_offset={} send_limit={} \
         retransmit={} write_buf={} target_received={}",
        queued.send_offset,
        queued.send_limit,
        queued.retransmit_bytes,
        stream.write_buf_bytes(),
        target_received.load(Ordering::SeqCst)
    );

    // The wire's own numbers, sampled by the shipped proxy: the whole window must
    // reach the real Hub in full-chunk records, and the real target must read every
    // business byte. Both are far-end observations, not this test's own bookkeeping.
    let wire_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let records = sampler.records_at_least(chunk);
        let received = target_received.load(Ordering::SeqCst);
        if records >= offered_records && received >= cap {
            break;
        }
        assert!(
            Instant::now() < wire_deadline,
            "the physical size row never materialised: records_at_least={records} \
             target_received={received} samples={:?}",
            sampler.samples()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let samples = sampler.samples();
    let largest_index = samples
        .iter()
        .enumerate()
        .max_by_key(|(_, sample)| sample.declared)
        .map(|(index, _)| index)
        .expect("at least one body must have reached the Hub");
    let largest = &samples[largest_index];
    let next = samples[largest_index + 1..]
        .iter()
        .filter(|sample| sample.records > 0)
        .max_by_key(|sample| sample.max_envelope)
        .expect("the record the maximal batch could not fit must arrive in a later request");
    let full_chunks_in_largest = largest
        .sizes
        .iter()
        .filter(|size| **size as usize >= chunk)
        .count();

    assert!(
        largest.records >= 2,
        "a single record is not a batch: {largest:?}"
    );
    assert!(
        largest.records <= wsnet_limits::MAX_POST_BATCH_RECORDS,
        "the record count cap was exceeded: {largest:?}"
    );
    assert!(
        largest.declared <= cap,
        "the byte cap was exceeded: {largest:?}"
    );
    assert_eq!(
        largest.forwarded, largest.declared,
        "the whole maximal body must have reached the real Hub: {largest:?}"
    );
    assert!(
        largest.first_write_millis >= largest.arrival_millis,
        "the first body byte cannot reach the Hub before its head: {largest:?}"
    );
    assert!(
        largest.max_envelope >= chunk,
        "the largest business record must really carry a full {chunk}-byte encoder chunk: \
         {largest:?}"
    );
    assert!(
        largest.max_envelope < wsnet_limits::MAX_CARRIER_RECORD,
        "the record must be the encoder's own, not a frame built to the decoder's limit: \
         {largest:?}"
    );
    assert!(
        full_chunks_in_largest >= 2,
        "the maximal batch must really carry full-chunk business records: {largest:?}"
    );
    assert!(
        largest.total_envelope >= full_chunks_in_largest * chunk,
        "every counted record must have carried at least a whole encoder chunk: {largest:?}"
    );
    assert!(
        next.max_envelope >= chunk,
        "the record that did not fit must itself be a legal full-chunk record: {next:?}"
    );
    assert!(
        largest.records == wsnet_limits::MAX_POST_BATCH_RECORDS
            || largest.declared + 4 + next.max_envelope > cap,
        "the maximal batch is not cap-maximal: {largest:?} plus one legal {}-byte record \
         would still fit in {cap} bytes",
        next.max_envelope
    );
    assert_eq!(
        sampler.records_at_least(chunk),
        offered_records,
        "every offered chunk must reach the real Hub exactly once: {:?}",
        sampler.samples()
    );
    eprintln!(
        "R08 G2 wire: largest_declared={} largest_records={} full_chunks={} max_envelope={} \
         min_envelope={} total_envelope={} next_declared={} next_records={} next_max_envelope={} \
         cap={cap} count_cap={} arrival_ms={} first_write_ms={} target_received={}",
        largest.declared,
        largest.records,
        full_chunks_in_largest,
        largest.max_envelope,
        largest.min_envelope,
        largest.total_envelope,
        next.declared,
        next.records,
        next.max_envelope,
        wsnet_limits::MAX_POST_BATCH_RECORDS,
        largest.arrival_millis,
        largest.first_write_millis,
        target_received.load(Ordering::SeqCst)
    );

    // Release: the application half goes away. This is the real owner-side
    // cancellation `SessionStream::drop` implements, and every pool must return to
    // the baseline inside the original 15 s absolute deadline.
    let lifecycle_before = session.stream_lifecycle_counts();
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut drained = harness.node_residency();
    let mut drained_ingress = harness.node_ingress();
    let mut hub_released = harness.hub_residency();
    while Instant::now() < deadline {
        drained = harness.node_residency();
        drained_ingress = harness.node_ingress();
        hub_released = harness.hub_residency();
        if drained.streams == 0
            && drained.data_queued_bytes == 0
            && drained.retransmit_bytes == 0
            && drained.reorder_bytes == 0
            && drained.sealed_bytes_upper_bound() == 0
            && drained_ingress.in_flight_bytes == 0
            && drained_ingress.in_flight_records == 0
            && hub_released.session.stream_slots == 0
            && session.submission().live_instances() <= core_live_baseline
            && target_ended.load(Ordering::SeqCst)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let lifecycle_after = session.stream_lifecycle_counts();
    assert!(
        session.stream_numbers(stream_id).is_none(),
        "the cancelled stream's engine entry must be gone, not merely idle"
    );
    assert_eq!(
        drained.streams, 0,
        "the cancelled stream must leave the engine: {drained:?}"
    );
    assert_eq!(
        drained.data_queued_bytes, 0,
        "the bulk lane returned to its baseline: {drained:?}"
    );
    assert_eq!(
        drained.retransmit_bytes, 0,
        "retained recovery blocks were released: {drained:?}"
    );
    assert_eq!(
        drained.reorder_bytes, 0,
        "reorder buffers were released: {drained:?}"
    );
    assert_eq!(
        drained.sealed_bytes_upper_bound(),
        0,
        "no sealed byte outlives its owner: {drained:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_bytes, 0,
        "the inbound ledger returned every charge: {drained_ingress:?}"
    );
    assert_eq!(
        drained_ingress.in_flight_records, 0,
        "the inbound ledger returned every record slot: {drained_ingress:?}"
    );
    assert_eq!(
        hub_released.session.stream_slots, 0,
        "the Hub's stream slot for the cancelled flow must be released: {hub_released:?}"
    );
    assert!(
        lifecycle_after.owner_cancels > lifecycle_before.owner_cancels,
        "the dropped session half must cancel its stream as a real owner: \
         {lifecycle_before:?} -> {lifecycle_after:?}"
    );
    assert!(
        lifecycle_after.close_stream_calls > lifecycle_baseline.close_stream_calls,
        "the cancellation must be visible as a real release edge: \
         {lifecycle_baseline:?} -> {lifecycle_after:?}"
    );
    assert!(
        target_ended.load(Ordering::SeqCst),
        "the real target socket never observed the Hub's end of the connection"
    );
    assert_eq!(
        target_received.load(Ordering::SeqCst),
        cap,
        "the real peer must have received every business byte exactly once"
    );
    assert!(
        session.submission().live_instances() <= core_live_baseline,
        "a prepared instance outlived the cancelled flow: baseline={core_live_baseline} \
         observed={}",
        session.submission().live_instances()
    );
    eprintln!(
        "R08 G2 released: drained={drained:?} ingress={drained_ingress:?} \
         hub_released={hub_released:?} lifecycle={lifecycle_after:?}"
    );
    harness.shutdown().await;
}
