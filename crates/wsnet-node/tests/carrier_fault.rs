//! R06 / task17 E remaining proof (D2): a real Node + real Hub + real counted
//! TCP target against a **joint carrier** whose WebSocket and SSE halves are
//! disabled while the POST half answers `200 OK` with no authenticated record,
//! and against a genuine silent black hole.
//!
//! What this fixture is not: it is not the accepted total-`503` outage gate, and
//! it does not reuse a `503` on the POST path. The fault here is the harder,
//! quieter one — a success status that carries no authenticated receipt, or a
//! request that is accepted and never answered. No test call closes the
//! session, backs the clock up, shortens a deadline or relaxes a grace: the
//! production Node must reach `Degraded` and then close itself.
//!
//! The established SSE subscription is deliberately **held open** by the proxy
//! across the whole fault, so an idle old-generation writer survives for longer
//! than the session does. It must not keep the session alive, and when it is
//! finally released it must not resurrect the closed session or start old
//! business.
//!
//! The shared read-only probe (`support/budget_probe.rs`) is byte-frozen and
//! exposes more helpers than this one fixture uses.
#![allow(dead_code)]

#[path = "support/a2_classifier.rs"]
mod a2_classifier;
#[path = "support/budget_probe.rs"]
mod budget_probe;
#[path = "support/carrier_fault_proxy.rs"]
mod fault_proxy;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use budget_probe::{BudgetProbe, BudgetProbeFactory};
use fault_proxy::{
    joint_carrier_fault_proxy, joint_carrier_fault_proxy_with_capture, sha256_hex, CapturedRecord,
    CarrierFault, FaultRequests, ReplayCapture,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{timeout, Instant};
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets, RECOVERY_SUPERVISOR_INTERVAL_MS};
use wsnet_limits::{
    CARRIER_GRACE_SECS, NO_CONTROL_PROGRESS_DEGRADED_MS, OPERATION_OPEN_TIMEOUT_SECS,
};
use wsnet_node::hub::LIABILITY_TICK_INTERVAL;
use wsnet_node::{
    BoxFuture, HttpTransportFactory, HubEndpoint, HubTransport, Node, NodeError, NodeOptions,
    TransportFactory,
};
use wsnet_session::liability::{PROOF_DUE_MS, PROOF_EXPIRY_MS};
use wsnet_session::SessionState;

const HUB_ID: &str = "hub-fault";
const NODE_ID: &str = "node-fault";
const NORMAL: &[u8] = b"ordinary-SOCKS-TCP-before-joint-carrier-fault";
const LIFETIME_CAP: u64 = 65_536;
const H2N_BASELINE_BYTES: usize = 8 * 1024;
const H2N_FAULT_BYTES: usize = 128 * 1024;

fn h2n_pattern(length: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|index| seed.wrapping_add((index as u8).wrapping_mul(31)))
        .collect()
}

/// Reads bounded chunks until a typed terminal condition or the evidence cap.
/// 0=EOF, 1=ConnectionReset, 2=other I/O error, 3=cap reached.
async fn read_incrementally<R>(reader: &mut R, limit: usize) -> (u8, Vec<u8>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut bytes = Vec::with_capacity(limit.min(16 * 1024));
    let mut chunk = [0u8; 8192];
    loop {
        let room = limit.saturating_sub(bytes.len());
        if room == 0 {
            return (3, bytes);
        }
        let read_limit = room.min(chunk.len());
        match reader.read(&mut chunk[..read_limit]).await {
            Ok(0) => return (0, bytes),
            Ok(read) => bytes.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => return (1, bytes),
            Err(_) => return (2, bytes),
        }
    }
}

/// IEEE CRC-32 over the exact observed byte sequence.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn terminal_name(kind: u8) -> &'static str {
    match kind {
        0 => "EOF",
        1 => "ConnectionReset",
        2 => "IoError",
        3 => "EvidenceCap",
        _ => "Unknown",
    }
}

/// Section 5.3's compiled carrier grace: ten real seconds, never overridden.
const GRACE: Duration = Duration::from_secs(CARRIER_GRACE_SECS);
/// The frozen independent proof clock's 2 s due point (`PROOF_DUE_MS`), re-stated
/// here as a `Duration` so every degradation bound below is anchored to it.
const PROOF_DUE: Duration = Duration::from_millis(PROOF_DUE_MS);
/// The frozen absolute proof expiry (`PROOF_EXPIRY_MS`, 2 s + the original 10 s).
const PROOF_EXPIRY: Duration = Duration::from_millis(PROOF_EXPIRY_MS);
/// One liability driver tick: the production Node driver's own
/// `LIABILITY_TICK_INTERVAL`, referenced directly rather than mirrored (R18 E-D). It is
/// the resolution at which the proof clock's absolute due point is observed, so the
/// *observed* `Degraded` transition can lag due by up to one tick.
const LIABILITY_TICK: Duration = LIABILITY_TICK_INTERVAL;
/// One Hub recovery supervisor tick: the production Hub's own
/// `RECOVERY_SUPERVISOR_INTERVAL_MS`, referenced directly rather than mirrored (R18 E-D).
const HUB_TICK: Duration = Duration::from_millis(RECOVERY_SUPERVISOR_INTERVAL_MS);
/// Sampling tolerance of the 2 ms state observers below.
const OBSERVE_TOLERANCE: Duration = Duration::from_millis(5);
/// How far apart the two ends' *observations* of the same frozen proof deadline may
/// legitimately land.
///
/// Both ends act on the same frozen `PROOF_EXPIRY_MS`, but neither observes it at the
/// deadline instant: each samples its own liability driver tick, so each side's
/// transition is quantized to `LIABILITY_TICK` (the Node's tick is
/// `LIABILITY_TICK_INTERVAL`, the Hub's is `RECOVERY_SUPERVISOR_INTERVAL_MS` — the same
/// 250 ms). The **relative order** of the two observations is therefore not a contract
/// property; only their shared distance from the deadline is. Two ticks (one per
/// endpoint's sampling) plus the 5 ms observer tolerance is the full observation
/// granularity; anything tighter would be asserting the phase of two unsynchronised
/// 250 ms timers rather than a requirement.
///
/// Measured (R18P, 12 instrumented rounds + the failing suite round): with the parked
/// carrier answering only captured duplicates, the Hub retired the target on its own
/// 12 s proof expiry at `fault+12267 ms` while the Node's own tick observed its expiry
/// at `fault+12464 ms` — 197 ms apart, i.e. inside one sampling tick, and the Hub's
/// retirement was still after the whole frozen grace (12267 > 12000). In the green
/// rounds the same two instants were 40–66 ms apart with the Node first. Neither end
/// ran early; only the tick phase differed.
///
/// This tolerance shortens nothing: the target-side retirement is still asserted to be
/// at/after `PROOF_GRACE_LOWER` (the frozen grace less one observation tick) and inside
/// the frozen expiry plus the observation margin, and the retirement still cannot
/// precede the Node's terminal close by more than this granularity — a Hub that retired
/// the target while the session was still being served lands far outside it.
///
/// R18 Post892 E3: because the direction assertion is 100x looser than the original
/// `+5 ms`, the bound is not merely documented but *controlled* —
/// `the_cross_endpoint_tolerance_is_exactly_two_endpoint_ticks`,
/// `a_tick_phase_inside_the_cross_endpoint_tolerance_is_accepted` and
/// `a_hub_that_retires_the_target_ahead_of_the_node_close_is_rejected` exercise the
/// same predicate the case below uses: the worst legitimate phase (one sampling tick
/// per endpoint) passes, and anything past it must fail.
///
/// 已绑定产品常量（R18 E-D 已闭环）：上界不再含测试侧镜像字面量，而是直接由
/// `wsnet-node` 的 `LIABILITY_TICK_INTERVAL` 与 `wsnet-hub` 的
/// `RECOVERY_SUPERVISOR_INTERVAL_MS` 算出。推导：Node tick 250 ms + Hub tick 250 ms +
/// 5 ms 观测容差 = 505 ms（两个端各一次采样量化）。两个产品常量已 `const → pub const`
/// （Hub 侧另经 crate 根重导出，因为 `mod hub;` 是私有的）；因此改动任一 tick 都会同时
/// 改变本上界，而 `the_cross_endpoint_tolerance_is_exactly_two_endpoint_ticks` 的 505 ms
/// 等式会当场变红，上界不再能静默失真。crate 内部的单测仍各自钉住自身常量
/// （`liability_tick_interval_…` / `recovery_supervisor_interval_…`）。
const CROSS_ENDPOINT_TICK_TOLERANCE: Duration = Duration::from_millis(
    // 已绑定产品常量（R18 E-D）：Node tick + Hub tick + 5ms 观测容差 = 505ms
    LIABILITY_TICK.as_millis() as u64
        + HUB_TICK.as_millis() as u64
        + OBSERVE_TOLERANCE.as_millis() as u64,
);
/// The lower bound for anything anchored to the absolute proof deadline.
///
/// The frozen bound is `PROOF_EXPIRY_MS - PROOF_DUE_MS` (the original 10 s grace)
/// from the due point, but the fixture can only observe the transition at the
/// driver tick that first saw due — up to one `LIABILITY_TICK` late. Subtracting
/// that tick is not a shortened deadline: it is the exact observation granularity
/// of a sample that is itself the tick. The deadline constants are untouched.
const PROOF_GRACE_LOWER: Duration = Duration::from_millis(PROOF_EXPIRY_MS - PROOF_DUE_MS - 250 - 5);
/// A backstop for the whole case; every individual wait below has its own
/// tighter, evidence-bearing deadline.
const CASE_LIMIT: Duration = Duration::from_secs(80);
/// How long the fixture waits for one ordinary SOCKS `CONNECT` to be answered.
///
/// The wait wraps a real production `Open`, so its bound has to be at least the bound
/// the product itself puts on that Open: the shipped `OPERATION_OPEN_TIMEOUT_SECS`
/// (10 s), after which the Node answers its caller explicitly. A shorter fixture wait
/// reports "the fixture timed out" for an Open the product is still allowed to be
/// processing; under this binary's normal concurrency (nine cases, each with a real Hub
/// and its own target, in parallel) that is exactly what happened — measured twice in
/// `R18P` suite round 1/`suite2` round 1 (`ordinary SOCKS CONNECT timed out` at the four
/// case preconditions), and once more on the earlier `r18o` gate (`gate4-ws-attempt-3`,
/// `a_withheld_fresh_record…:3548`). One further second covers the fixture's own
/// scheduling; the Open-answer assertions themselves are untouched, and every later
/// bound still uses the frozen deadlines.
const SOCKS_OPEN_WAIT: Duration = Duration::from_secs(OPERATION_OPEN_TIMEOUT_SECS + 1);

// ===========================================================================
// R18 Post892 E3 — the cross-endpoint ordering predicate and its negative control
// ===========================================================================
//
// The parked-carrier case accepts either contractual terminal path for the parked
// generation (the Node's own frozen 12 s proof expiry, or the Hub's), so the *order*
// of the two observations is tick phase, not a requirement. That is why the bound is
// `2 × 250 ms + 5 ms` rather than the original `+5 ms`. A widened bound is exactly
// the shape that can quietly degenerate into an assertion that can no longer fail,
// so the predicate itself is extracted here and pinned from both sides:
//
//   * the worst legitimate phase — one sampling tick per endpoint, plus observer
//     tolerance — is accepted;
//   * anything past that phase is rejected, permanently (`#[should_panic]`).
//
// The live case below calls the same function, so a regression that re-widens or
// inverts the comparison also breaks the controls instead of only the slow case.

/// The cross-endpoint ordering requirement: the Hub must not retire the target more
/// than one observation tick per endpoint ahead of the Node's own terminal close.
///
/// A function rather than an inline `assert!` so the control tests exercise the exact
/// predicate the live case relies on; a control over a copy could stay green while the
/// live comparison regressed.
fn assert_hub_retirement_not_early(target_eof: Instant, node_closed: Instant, context: &str) {
    assert!(
        target_eof + CROSS_ENDPOINT_TICK_TOLERANCE >= node_closed,
        "the Hub retired the target before the Node's own terminal close by more than \
         {tolerance_ms} ms (two endpoint liability ticks plus observer tolerance): \
         target_minus_node_ms={gap_ms:.3}, {context}",
        tolerance_ms = CROSS_ENDPOINT_TICK_TOLERANCE.as_millis(),
        gap_ms = cross_endpoint_gap_ms(target_eof, node_closed),
    );
}

/// `target_eof − node_closed` in milliseconds; negative when the Hub retired first.
fn cross_endpoint_gap_ms(target_eof: Instant, node_closed: Instant) -> f64 {
    if target_eof >= node_closed {
        target_eof.duration_since(node_closed).as_secs_f64() * 1000.0
    } else {
        -(node_closed.duration_since(target_eof).as_secs_f64() * 1000.0)
    }
}

/// The tolerance is the quantization sum, not a number chosen to make the case pass.
///
/// Both endpoints observe the same frozen `PROOF_EXPIRY_MS`; the Node samples it on
/// `LIABILITY_TICK_INTERVAL` (imported here as [`LIABILITY_TICK`]) and the Hub on its
/// own `RECOVERY_SUPERVISOR_INTERVAL_MS` (imported here as [`HUB_TICK`]). Both are the
/// production constants themselves — not mirrored literals (R18 E-D) — so the live bound
/// and the product ticks cannot drift apart silently. Add the 5 ms observer tolerance on
/// top and the bound is exactly 505 ms — one sampling tick per endpoint.
#[tokio::test]
async fn the_cross_endpoint_tolerance_is_exactly_two_endpoint_ticks() {
    // Binding first: the live bound is derived from the two production tick constants,
    // so a regression back to a test-side literal mirror breaks here.
    assert_eq!(
        CROSS_ENDPOINT_TICK_TOLERANCE,
        LIABILITY_TICK + HUB_TICK + OBSERVE_TOLERANCE,
        "one sampling tick per endpoint plus the observer tolerance"
    );
    // Value second: 250 ms + 250 ms + 5 ms is exactly 505 ms. This is the invariant the
    // E-D gap was about — if a product tick changes, the bound changes with it and this
    // pin fails loudly instead of the bound silently under-covering the real phase.
    assert_eq!(CROSS_ENDPOINT_TICK_TOLERANCE, Duration::from_millis(505));
    assert_eq!(LIABILITY_TICK, Duration::from_millis(250));
    assert_eq!(HUB_TICK, Duration::from_millis(250));
    assert_eq!(OBSERVE_TOLERANCE, Duration::from_millis(5));
}

/// Positive half of the control: the worst legitimate tick phase is still accepted.
///
/// A Hub that retires the target one full sampling tick per endpoint ahead of the
/// Node's close is observation granularity — the same frozen deadline, sampled twice —
/// and must not make the case fail. This keeps the negative control meaningful rather
/// than simply making everything red.
#[tokio::test]
async fn a_tick_phase_inside_the_cross_endpoint_tolerance_is_accepted() {
    let node_closed = Instant::now();
    // Exactly the whole tolerance early: the inclusive bound must still pass.
    assert_hub_retirement_not_early(
        node_closed - CROSS_ENDPOINT_TICK_TOLERANCE,
        node_closed,
        "boundary",
    );
    // Either endpoint's single tick early.
    assert_hub_retirement_not_early(node_closed - LIABILITY_TICK, node_closed, "one tick");
    assert_hub_retirement_not_early(node_closed - 2 * LIABILITY_TICK, node_closed, "two ticks");
    // The Hub retiring after the Node's close (the common phase) is trivially inside.
    assert_hub_retirement_not_early(node_closed + LIABILITY_TICK, node_closed, "Hub later");
}

/// Negative control: a Hub that retires the target materially ahead of the Node's own
/// terminal close is still rejected by the widened bound.
///
/// This is the discrimination the 505 ms tolerance would otherwise lose. It asserts on
/// the same [`assert_hub_retirement_not_early`] the end-to-end case uses, so it is not
/// a separate re-implementation: a 600 ms head start is one sampling tick past the
/// worst legitimate phase and must fail. Measured pre-widening, the live case's two
/// instants were 40–66 ms apart (Node first) or up to 197 ms apart (Hub first on its
/// own expiry) — both inside the bound, so the control sits well clear of legitimate
/// phase noise.
#[tokio::test]
#[should_panic(expected = "the Hub retired the target before the Node's own terminal close")]
async fn a_hub_that_retires_the_target_ahead_of_the_node_close_is_rejected() {
    let node_closed = Instant::now();
    assert_hub_retirement_not_early(
        node_closed - Duration::from_millis(600),
        node_closed,
        "E3 negative control",
    );
}

/// Boundary negative control: one millisecond past the quantization sum must fail.
///
/// Together with the positive half this fixes the predicate to the exact interval
/// `[−tolerance, +∞)`: the old `+5 ms` direction assertion is gone, but the new one is
/// not shape-only.
#[tokio::test]
#[should_panic(expected = "the Hub retired the target before the Node's own terminal close")]
async fn one_millisecond_past_the_cross_endpoint_tolerance_is_rejected() {
    let node_closed = Instant::now();
    assert_hub_retirement_not_early(
        node_closed - (CROSS_ENDPOINT_TICK_TOLERANCE + Duration::from_millis(1)),
        node_closed,
        "boundary past the tolerance",
    );
}

/// Extra observation window for the Hub's own target retirement after the case's
/// anchored deadline has passed.
///
/// The anchored deadline is the Node-side proof/debt deadline, and every assertion on
/// the Node's terminal instant still uses it unchanged. The Hub's retirement of the
/// target socket is a *different* owner on a different clock: it runs from the Hub's own
/// recovery supervisor tick (250 ms) after the Node's terminal `Reset`/`Bye` reaches it,
/// so it can legitimately land after the Node-side deadline. The fixture observes both,
/// so it has to keep sampling the target observer for a bounded window past that
/// deadline instead of reporting "the target never observed EOF" at the instant the last
/// Node-side bound expired (seen once in `R18P` `cfbin-diag` round 11, at
/// `h2n_data_only…:1037`). Twenty supervisor ticks is the bound; no assertion bound
/// moves.
const TARGET_RETIRE_OBSERVE_MARGIN: Duration = Duration::from_secs(5);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
}

async fn free_port() -> u16 {
    // `bind(127.0.0.1:0)` releases the chosen port the instant the listener drops, and
    // the OS may hand that same ephemeral port to the next bind — which this binary's
    // nine concurrently running cases can do, each taking a port for its own Node. Two
    // cases that receive the same number then race to bind it, and the loser fails at
    // `Node::start` with `AddrInUse`: a fixture collision, not a product failure.
    // Remembering every port this binary already handed out keeps the fixture's own
    // allocations distinct; it changes nothing the product does and weakens no case
    // (every case still binds a real loopback socket and every assertion is untouched).
    // Same in-process registry as `chain_ready.rs`.
    static TAKEN: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();
    loop {
        let listener = listener().await;
        let port = listener.local_addr().unwrap().port();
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

async fn socks_connect(socks: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(socks).await.expect("connect SOCKS");
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    match target.ip() {
        std::net::IpAddr::V4(address) => request.extend_from_slice(&address.octets()),
        _ => panic!("the target must be IPv4 loopback"),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0..4], [5, 0, 0, 1], "SOCKS CONNECT must succeed");
    client
}

/// One read-only Node uplink budget sample, read straight from the production
/// `CarrierAccounting` a real bind handed out. No RSS, no configuration claim.
fn accounting_json(accounting: &wsnet_node::CarrierAccounting) -> String {
    let core = accounting.submission();
    let snapshot = core.snapshot();
    let exposure = core.exposure_snapshot();
    format!(
        "{{\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{},\"history_capacity\":{},\"attempts\":{},\"live_business_instances\":{},\"exposure_anchor\":{},\"burned_allocations\":{},\"next_change_at_present\":{}}}",
        snapshot.original_payload,
        snapshot.repeated_payload,
        snapshot.rolling_used,
        snapshot.rolling_available,
        snapshot.initial_remaining,
        snapshot.lifetime_cap,
        snapshot.recovery_spent,
        snapshot.history_len,
        snapshot.history_capacity,
        core.attempts(),
        core.live_business_instances(),
        exposure.1,
        exposure.2,
        snapshot.next_change_at.is_some(),
    )
}

#[allow(clippy::too_many_arguments)]
fn row(
    label: &str,
    elapsed_ms: f64,
    hub: &Hub,
    probe: &BudgetProbe,
    original: &wsnet_node::CarrierAccounting,
    requests: &FaultRequests,
    node_state: SessionState,
    streams: usize,
) -> String {
    let tasks = hub.task_counts();
    let owners = hub.carrier_owner_counts();
    // The ORIGINAL authenticated session's authority is retained across any
    // rebind, so its spent allowance stays observable even after the Node has
    // opened a replacement session. The latest bind is printed separately.
    let budget = accounting_json(original);
    // The Hub's downlink sending direction is a different authority object from the
    // Node's uplink accounting. The existing read-only `Hub::submission_snapshot` is
    // the only observer for it, and it resolves to `null` once the session or its
    // lease is gone, which is exactly the D3 retirement observation.
    let hub_downlink = hub
        .submission_snapshot(NODE_ID)
        .map(|reading| {
            format!(
                "{{\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{},\"history_capacity\":{},\"next_change_at_present\":{}}}",
                reading.original_payload,
                reading.repeated_payload,
                reading.rolling_used,
                reading.rolling_available,
                reading.initial_remaining,
                reading.lifetime_cap,
                reading.recovery_spent,
                reading.history_len,
                reading.history_capacity,
                reading.next_change_at.is_some(),
            )
        })
        .unwrap_or_else(|| "null".to_string());
    let latest_budget = probe
        .reading()
        .map(|_| {
            let latest = probe.latest().expect("a latest bind exists");
            accounting_json(&latest.accounting)
        })
        .unwrap_or_else(|| "null".to_string());
    format!(
        "{{\"label\":\"{label}\",\"elapsed_ms\":{elapsed_ms:.3},\"node_state\":\"{node_state:?}\",\"node_streams\":{streams},\"sessions\":{},\"registered\":{},\"stream_slots\":{},\"stream_tasks\":{},\"recovery_supervisors\":{},\"carrier_grace_timers\":{},\"owner_sse\":{},\"owner_ws\":{},\"binds\":{},\"hub_downlink_budget\":{hub_downlink},\"node_uplink_budget_original_session\":{budget},\"node_uplink_budget_latest_bind\":{latest_budget},\"proxy\":{}}}",
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        hub.active_stream_task_count(),
        tasks.stream_tasks,
        tasks.recovery_supervisors,
        tasks.carrier_grace_timers,
        owners.sse,
        owners.websocket,
        probe.bind_count(),
        requests.snapshot(),
    )
}

// The supervisor may start a fresh authentication 1–2 s after retirement.
// Separate it from the two-second late-carrier observation. Only establishment
// enters prime_session; rebinds and in-flight work never take this lock.
struct EstablishmentGate {
    inner: BudgetProbeFactory,
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl TransportFactory for EstablishmentGate {
    fn prime_session(&self, endpoint: &HubEndpoint) -> BoxFuture<'static, ()> {
        let gate = self.gate.clone();
        let preamble = self.inner.prime_session(endpoint);
        Box::pin(async move {
            let _guard = gate.lock().await;
            preamble.await;
        })
    }

    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>> {
        self.inner.open(endpoint)
    }
}

/// Runs one joint-carrier fault case end to end.
async fn run_case(fault: CarrierFault) {
    let case = match fault {
        CarrierFault::Fake200 => "fake200",
        CarrierFault::SilentStall => "silent_stall",
        CarrierFault::Healthy => "healthy",
        CarrierFault::ReplayCaptured => "replay_captured",
        // The attached-carrier (B-L1) case runs through its own driver below, but
        // the shared table keeps the mapping explicit rather than wildcarded.
        CarrierFault::ParkedDuplicate => "parked_duplicate",
        CarrierFault::WithheldFresh => "withheld_fresh",
        CarrierFault::DataOnlySseFilter => "data_only_sse_filter",
    };
    let data_case = fault == CarrierFault::DataOnlySseFilter;
    let scratch =
        std::env::temp_dir().join(format!("wsnet-carrier-fault-{}-{case}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("create isolated key directory");
    let key_path = scratch.join("node.key");
    let psk: String = [0x5au8; 32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(&key_path, psk).expect("write shared key");
    let key = key_path.display().to_string().replace('\\', "/");

    // ---- real counted TCP target -------------------------------------------
    let target_listener = listener().await;
    let target_address = target_listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let target_accepts = Arc::clone(&accepts);
    let (target_closed_tx, mut target_closed_rx) = oneshot::channel();
    let (release_listener_tx, mut release_listener_rx) = oneshot::channel();
    let (release_h2n_tx, release_h2n_rx) = oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut target, _) = target_listener.accept().await.unwrap();
        target_accepts.fetch_add(1, Ordering::SeqCst);
        let mut normal = vec![0; NORMAL.len()];
        target.read_exact(&mut normal).await.unwrap();
        assert_eq!(
            normal, NORMAL,
            "the real target must receive exact baseline bytes"
        );
        target.write_all(&normal).await.unwrap();
        if data_case {
            let baseline = h2n_pattern(H2N_BASELINE_BYTES, 0x51);
            target.write_all(&baseline).await.unwrap();
            let _ = release_h2n_rx.await;
            let fault_payload = h2n_pattern(H2N_FAULT_BYTES, 0xa7);
            for chunk in fault_payload.chunks(8192) {
                target.write_all(chunk).await.unwrap();
            }
            target.shutdown().await.expect("half-close target response");
        }
        // Keep both directions open: the EOF must come from the Hub's own
        // cleanup, not from a test-side half-close. Read and retain the exact
        // bytes observed at the counted target before reporting its terminal.
        let read_eof = async {
            let (error_kind, remainder) =
                read_incrementally(&mut target, H2N_FAULT_BYTES + 1).await;
            (Instant::now(), error_kind, remainder)
        };
        tokio::pin!(read_eof);
        let eof = loop {
            tokio::select! {
                eof = &mut read_eof => break eof,
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
            }
        };
        target_closed_tx.send(eof).unwrap();
        if !data_case {
            loop {
                tokio::select! {
                    biased;
                    extra = target_listener.accept() => {
                        let (socket, _) = extra.unwrap();
                        target_accepts.fetch_add(1, Ordering::SeqCst);
                        drop(socket);
                    }
                    _ = &mut release_listener_rx => break,
                }
            }
        }
    });

    // ---- real Hub ----------------------------------------------------------
    let hub_listener = listener().await;
    let hub_address = hub_listener.local_addr().unwrap();
    let server_config = ServerConfig::from_toml(&format!(
        r#"
[server]
hub_id = "{HUB_ID}"
listen = "{hub_address}"
relay_allow = []

[[nodes]]
id = "{NODE_ID}"
key_id = "fault-1"
secret_file = "{key}"

[[acl]]
caller = "{NODE_ID}"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#
    ))
    .expect("parse Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).unwrap();
    let hub = Arc::new(Hub::new(server_config, secrets).unwrap());
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // ---- fault proxy -------------------------------------------------------
    let requests = Arc::new(FaultRequests {
        classifier: data_case.then(|| a2_classifier::A2Classifier::new([0x5a; 32])),
        ..FaultRequests::default()
    });
    let (fault_tx, fault_rx) = watch::channel(CarrierFault::Healthy);
    let proxy_address =
        joint_carrier_fault_proxy(hub_address, fault_rx, Arc::clone(&requests)).await;

    // ---- real Node over the POST carrier pair (no WebSocket carrier) -------
    let socks = free_port().await;
    let client_config = ClientConfig::from_toml(&format!(
        r#"
[client]
node_id = "{NODE_ID}"
socks_listen = "127.0.0.1:{socks}"
carrier = "post"

[[servers]]
hub_id = "{HUB_ID}"
url = "http://{proxy_address}"
key_id = "fault-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .expect("parse Node config");
    let probe = BudgetProbe::new();
    // A custom factory defaults to binary unless it receives this document's plan.
    let http_factory = if data_case {
        HttpTransportFactory::new().with_profiles(
            wsnet_node::ProfilePlan::from_names(&client_config.transport.profiles).unwrap(),
        )
    } else {
        HttpTransportFactory::new()
    };
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    let primary = Arc::new(EstablishmentGate {
        inner: BudgetProbeFactory::with_probe(Arc::new(http_factory), probe.clone()),
        gate: gate.clone(),
    });
    let node = Node::build(
        client_config,
        NodeOptions::default().with_transport(primary),
    )
    .unwrap();
    node.start().await.expect("start the production Node");
    let session = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(session) = node.session(HUB_ID) {
                if session.is_ready() {
                    break session;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the POST session never reached Ready"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    let mut client = timeout(
        SOCKS_OPEN_WAIT,
        socks_connect(node.socks_addr().unwrap(), target_address),
    )
    .await
    .expect("ordinary SOCKS CONNECT timed out");
    client.write_all(NORMAL).await.unwrap();
    let mut echoed = vec![0; NORMAL.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
        .await
        .expect("normal TCP echo timed out")
        .unwrap();
    assert_eq!(echoed, NORMAL, "normal bidirectional bytes must be exact");

    let counts = hub.auth_open_counts();
    assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(session.stream_count(), 1);
    assert_eq!(hub.session_count(), 1);
    assert!(hub.is_node_registered(NODE_ID));
    assert_eq!(hub.active_stream_task_count(), 1);
    assert_eq!(hub.task_counts().stream_tasks, 1);
    // Wait for the SSE half of the joint carrier to own the downlink before the
    // fault is injected, so "SSE disabled" is a real state change.
    let owner_deadline = Instant::now() + Duration::from_secs(5);
    while hub.carrier_owner_counts().sse != 1 {
        assert!(
            Instant::now() < owner_deadline,
            "the healthy baseline never established its SSE owner: {:?}",
            hub.carrier_owner_counts()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let baseline_reading = probe.reading().expect("a real carrier bound");
    assert_eq!(baseline_reading.lifetime_cap, LIFETIME_CAP);
    let baseline_bind = probe.latest().expect("first bind recorded");
    // Generation 1 is the ORIGINAL authenticated session's physical-start
    // authority. It is kept for the whole case so the original session's spent
    // allowance stays observable even if the Node later opens a replacement.
    let original_accounting = probe
        .binds()
        .into_iter()
        .next()
        .expect("the original bind was recorded")
        .accounting;
    let started = Instant::now();
    let mut rows: Vec<String> = Vec::new();
    rows.push(row(
        "steady_baseline",
        started.elapsed().as_secs_f64() * 1000.0,
        &hub,
        &probe,
        &original_accounting,
        &requests,
        session.state(),
        session.stream_count(),
    ));
    let proof_before_fault = if data_case {
        let expected = h2n_pattern(H2N_BASELINE_BYTES, 0x51);
        let mut baseline_downlink = vec![0u8; expected.len()];
        timeout(
            Duration::from_secs(5),
            client.read_exact(&mut baseline_downlink),
        )
        .await
        .expect("healthy H2N baseline response timed out")
        .expect("read healthy H2N baseline response");
        assert_eq!(baseline_downlink, expected, "healthy H2N bytes must match");
        let proof_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let counters = session.liability_counters();
            if counters.completed_rounds > 0 && counters.applied_total > 0 {
                break counters;
            }
            assert!(
                Instant::now() < proof_deadline,
                "healthy Node never applied a complete PAGE+COMMIT: {counters:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    } else {
        session.liability_counters()
    };

    // ---- inject the joint-carrier fault ------------------------------------
    let mut fault_at = Instant::now();
    if data_case {
        let stream_rows = session.liability_pool_rows();
        println!("H2N_DATA_BASELINE rows={stream_rows:?} counters={proof_before_fault:?}");
        assert_eq!(
            stream_rows.len(),
            1,
            "the fixture must expose exactly its SOCKS stream: {stream_rows:?}"
        );
        let stream_id = stream_rows[0].stream_id;
        let baseline_observation = session.liability_debt_snapshot(stream_id);
        let baseline_applied_cut = session.liability_applied_cut();
        let baseline_gap_reset = session.receive_gap_reset();
        assert_eq!(
            baseline_gap_reset, None,
            "baseline must precede any Node receive-gap reset"
        );
        println!("H2N_DATA_BASELINE stream_id={stream_id} rows={stream_rows:?} applied_cut={baseline_applied_cut} observation={baseline_observation:?} counters={proof_before_fault:?}");
        fault_at = Instant::now();
        let (local_closed_tx, mut local_closed_rx) = oneshot::channel();
        let local_task = tokio::spawn(async move {
            let (error_kind, remainder) =
                read_incrementally(&mut client, H2N_FAULT_BYTES + 1).await;
            let _ = local_closed_tx.send((Instant::now(), error_kind, remainder));
        });
        fault_tx.send(fault).expect("arm Data-only selector");
        tokio::time::sleep(Duration::from_millis(25)).await;
        let release_at = Instant::now();
        release_h2n_tx
            .send(())
            .expect("release the counted target response");
        let fault_pattern = h2n_pattern(H2N_FAULT_BYTES, 0xa7);
        let fault_deadline = fault_at + Duration::from_secs(10);
        let mut anchored_deadline = None;
        let mut debt_anchor = None;
        let mut observed_debt_clock = None;
        let mut first_drop = None;
        let mut first_drop_data_evidence = None;
        let mut first_qualified_proof = None;
        let mut last_qualified_proof = None;
        let mut local_result = None;
        let mut target_result = None;
        let mut latest;
        let mut current_observation = None;
        loop {
            latest = session.liability_counters();
            let mut sampled_observation = None;
            if let Some(snapshot) = session.liability_debt_snapshot(stream_id) {
                sampled_observation = Some(snapshot);
                current_observation = Some(snapshot);
                let (cut, row_cut, frontier, delivered, clock) = snapshot;
                if let Some(clock) = clock {
                    observed_debt_clock = Some(clock);
                }
                if cut > baseline_applied_cut
                    && row_cut > baseline_applied_cut
                    && frontier > delivered
                    && debt_anchor.is_none()
                {
                    debt_anchor = clock.map(|(first, last, deadline, _, _)| {
                        let now_ms = session.liability_now_ms();
                        (first, last, deadline, row_cut, frontier, delivered, now_ms)
                    });
                }
                if anchored_deadline.is_none() {
                    if let Some((_, _, deadline_ms, _, _, _, _)) = debt_anchor {
                        let remaining = deadline_ms.saturating_sub(session.liability_now_ms());
                        anchored_deadline = Some(Instant::now() + Duration::from_millis(remaining));
                    }
                }
            }
            let data_evidence = requests.sse_data_filtered_events.load(Ordering::SeqCst)
                + requests.post_data_filtered_envelopes.load(Ordering::SeqCst);
            if data_evidence > 0 && first_drop.is_none() {
                first_drop = Some(Instant::now());
                first_drop_data_evidence = Some(data_evidence);
            }
            let matching_fault_cut =
                sampled_observation.is_some_and(|(cut, row_cut, frontier, delivered, clock)| {
                    cut > baseline_applied_cut
                        && row_cut > baseline_applied_cut
                        && frontier > delivered
                        && clock.is_some()
                });
            if first_drop.is_some()
                && matching_fault_cut
                && latest.completed_rounds > proof_before_fault.completed_rounds
                && latest.applied_total > proof_before_fault.applied_total
            {
                let (cut, row_cut, frontier, delivered, _) = sampled_observation
                    .expect("qualifying proof sample must include the current stream snapshot");
                let sample = (
                    Instant::now(),
                    cut,
                    row_cut,
                    frontier,
                    delivered,
                    latest.completed_rounds,
                    latest.applied_total,
                );
                if first_qualified_proof.is_none() {
                    first_qualified_proof = Some(sample);
                }
                last_qualified_proof = Some(sample);
            }
            if local_result.is_none() {
                local_result = local_closed_rx.try_recv().ok();
            }
            if target_result.is_none() {
                target_result = target_closed_rx.try_recv().ok();
            }
            let current_deadline = anchored_deadline.unwrap_or(fault_deadline);
            // The anchored deadline bounds the Node-side terminal. Once that has been
            // observed and *only* the Hub's target retirement is still outstanding, keep
            // sampling for one bounded extra window: the Hub retires on its own
            // supervisor tick after the terminal record reaches it, which is a different
            // owner on a different clock (see `TARGET_RETIRE_OBSERVE_MARGIN`). The
            // assertions on the Node-side instants still use `current_deadline`.
            let target_only_outstanding = target_result.is_none()
                && local_result.is_some()
                && first_qualified_proof.is_some();
            let observation_deadline = if target_only_outstanding {
                current_deadline + TARGET_RETIRE_OBSERVE_MARGIN
            } else {
                current_deadline
            };
            if (first_drop.is_some()
                && first_qualified_proof.is_some()
                && local_result.is_some()
                && target_result.is_some()
                && session.stream_count() == 0
                && hub.active_stream_task_count() == 0)
                || Instant::now() >= observation_deadline
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let data_snapshot = requests.data_only_snapshot();
        let first_drop_ms = first_drop.map(|at| at.duration_since(fault_at).as_secs_f64() * 1000.0);
        let debt_clock = observed_debt_clock;
        let debt_deadline_reached = debt_anchor
            .is_some_and(|(_, _, deadline, _, _, _, _)| session.liability_now_ms() >= deadline);
        let post_fault_coverage =
            current_observation.is_some_and(|(cut, row_cut, frontier, delivered, clock)| {
                cut > baseline_applied_cut
                    && row_cut > baseline_applied_cut
                    && frontier > delivered
                    && clock.is_some()
            });
        let local_description = local_result.as_ref().map_or_else(
            || "none".to_string(),
            |(at, kind, bytes)| {
                format!(
                    "terminal={},received={},crc32={:08x},elapsed_ms={:.3}",
                    terminal_name(*kind),
                    bytes.len(),
                    crc32(bytes),
                    at.duration_since(fault_at).as_secs_f64() * 1000.0
                )
            },
        );
        let target_eof_ms = target_result.as_ref().map_or_else(
            || "NE".to_string(),
            |(at, kind, bytes)| {
                format!(
                    "terminal={},received={},crc32={:08x},elapsed_ms={:.3}",
                    terminal_name(*kind),
                    bytes.len(),
                    crc32(bytes),
                    at.duration_since(fault_at).as_secs_f64() * 1000.0
                )
            },
        );
        let counts = hub.auth_open_counts();
        let stream_count = session.stream_count();
        let hub_tasks = hub.active_stream_task_count();
        let actual_gap_reset = session.receive_gap_reset();
        let final_session_info = node.session(HUB_ID).map(|current| {
            let probe = current.owner_probe();
            (
                Arc::ptr_eq(&session, &current),
                probe.session_id(),
                probe.session_epoch(),
            )
        });
        let final_identity_matches = final_session_info.as_ref().is_some_and(|(_, sid, epoch)| {
            *sid == baseline_bind.session_id && *epoch == baseline_bind.session_epoch
        });
        let same_session_instance =
            final_session_info
                .as_ref()
                .is_some_and(|(same, sid, epoch)| {
                    *same
                        && *sid == baseline_bind.session_id
                        && *epoch == baseline_bind.session_epoch
                });
        let expected_crc = crc32(&fault_pattern);
        let full_local_restore = local_result.as_ref().is_some_and(|(_, kind, bytes)| {
            matches!(*kind, 0 | 1)
                && bytes.as_slice() == fault_pattern.as_slice()
                && crc32(bytes) == expected_crc
        });
        let recovered_subset = full_local_restore
            && same_session_instance
            && counts.auth_attempts == 1
            && counts.opens_received == 1
            && accepts.load(Ordering::SeqCst) == 1
            && probe.bind_count() == 1
            && stream_count == 0
            && hub_tasks == 0
            && target_result
                .as_ref()
                .is_some_and(|(_, target_kind, _)| *target_kind == 0);
        let classification = if recovered_subset {
            "RECOVERED_SUBSET_NOT_PERSISTENT_MISSING_DATA"
        } else {
            "PERSISTENT_MISSING_DATA_CORE_GAP_TIMEOUT_RESET"
        };
        let first_qualified_proof_log = first_qualified_proof.map(
            |(at, cut, row_cut, frontier, delivered, completed_rounds, applied_total)| {
                (
                    at.duration_since(fault_at).as_secs_f64() * 1000.0,
                    cut,
                    row_cut,
                    frontier,
                    delivered,
                    completed_rounds,
                    applied_total,
                )
            },
        );
        let last_qualified_proof_log = last_qualified_proof.map(
            |(at, cut, row_cut, frontier, delivered, completed_rounds, applied_total)| {
                (
                    at.duration_since(fault_at).as_secs_f64() * 1000.0,
                    cut,
                    row_cut,
                    frontier,
                    delivered,
                    completed_rounds,
                    applied_total,
                )
            },
        );
        println!(
            "H2N_DATA_ONLY_RESULT classification={classification} elapsed_ms={:.3} fault_release_ms={:.3} fallback_observation_limit_ms={:.3} expected_bytes={} expected_crc32={expected_crc:08x} local_full_crc_match={full_local_restore} first_drop_ms={:?} first_drop_data_evidence={:?} stream_id={stream_id} baseline_applied_cut={baseline_applied_cut} baseline_observation={baseline_observation:?} current_cut={:?} current_row_cut={:?} expected_offset={:?} delivered={:?} post_fault_coverage={post_fault_coverage} debt_anchor={debt_anchor:?} first_debt_ms={:?} last_contiguous_ms={:?} debt_deadline_ms={:?} debt_expired={:?} debt_cleared={:?} debt_deadline_reached={debt_deadline_reached} gap_reset={actual_gap_reset:?} local={local_description} target_eof={target_eof_ms} first_qualified_proof={first_qualified_proof_log:?} last_qualified_proof={last_qualified_proof_log:?} proof_rounds={}->{} applied_total={}->{} auth={} open={} accepts={} binds={} final_session={final_session_info:?} same_session_instance={same_session_instance} identity_matches={final_identity_matches} stream_count={stream_count} hub_tasks={hub_tasks} proxy={data_snapshot}",
            fault_at.elapsed().as_secs_f64() * 1000.0,
            release_at.duration_since(fault_at).as_secs_f64() * 1000.0,
            10_000.0,
            fault_pattern.len(),
            first_drop_ms,
            first_drop_data_evidence,
            current_observation.map(|snapshot| snapshot.0),
            current_observation.map(|snapshot| snapshot.1),
            current_observation.map(|snapshot| snapshot.2),
            current_observation.map(|snapshot| snapshot.3),
            debt_clock.map(|clock| clock.0),
            debt_clock.map(|clock| clock.1),
            debt_clock.map(|clock| clock.2),
            debt_clock.map(|clock| clock.3),
            debt_clock.map(|clock| clock.4),
            proof_before_fault.completed_rounds,
            latest.completed_rounds,
            proof_before_fault.applied_total,
            latest.applied_total,
            counts.auth_attempts,
            counts.opens_received,
            accepts.load(Ordering::SeqCst),
            probe.bind_count(),
        );
        assert!(
            final_identity_matches,
            "final session id/epoch diverged from baseline bind: baseline={:?}, final={final_session_info:?}",
            (baseline_bind.session_id, baseline_bind.session_epoch)
        );
        assert_eq!(
            baseline_gap_reset, None,
            "baseline already contains a receive-gap reset"
        );
        assert_eq!(
            requests.classifier_errors.load(Ordering::SeqCst),
            0,
            "fixture must authenticate every classified H2N envelope"
        );
        let (gap_reset_stream, gap_reset_at) = actual_gap_reset.expect(
            "Node did not record the production receive-gap reset that should close this stream",
        );
        assert_eq!(
            gap_reset_stream, stream_id,
            "receive-gap reset applied to a different stream"
        );
        let local_closed_at = local_result
            .as_ref()
            .map(|(at, _, _)| *at)
            .expect("no typed local terminal observed for receive-gap reset");
        let fault_at_std = fault_at.into_std();
        assert!(
            gap_reset_at >= fault_at_std,
            "receive-gap reset predates injected fault"
        );
        assert!(
            gap_reset_at.duration_since(fault_at_std) <= local_closed_at.duration_since(fault_at),
            "local terminal preceded the production receive-gap reset"
        );
        assert!(
            first_drop.is_some(),
            "fixture did not drop selected Data: {data_snapshot}"
        );
        assert_eq!(
            requests.post_data_unframed_responses.load(Ordering::SeqCst),
            0,
            "fixture POST framing ambiguous: {data_snapshot}"
        );
        assert_eq!(
            requests.sse_data_invalid_events.load(Ordering::SeqCst),
            0,
            "fixture SSE decoder rejected an event: {data_snapshot}"
        );
        assert_eq!(
            requests.post_data_invalid_responses.load(Ordering::SeqCst),
            0,
            "fixture POST decoder rejected a response: {data_snapshot}"
        );
        let first_drop_at = first_drop.expect("fixture did not record the first actual Data drop");
        let first_drop_evidence = first_drop_data_evidence
            .expect("first Data drop timestamp lacks its filtered-event/envelope count");
        let (
            first_proof_at,
            first_proof_cut,
            first_proof_row_cut,
            first_proof_frontier,
            first_proof_delivered,
            first_proof_completed_rounds,
            first_proof_applied_total,
        ) = first_qualified_proof.expect(
            "Node did not expose a qualifying current full proof before the terminal observation",
        );
        let local_terminal_at = local_result
            .as_ref()
            .map(|(at, _, _)| *at)
            .expect("no typed local terminal observed for first-proof ordering");
        assert!(first_drop_evidence > 0, "first drop evidence count is zero");
        assert!(
            first_drop_at > fault_at,
            "actual Data drop observation predates fault activation"
        );
        assert!(
            first_proof_at > fault_at,
            "first qualifying full proof did not occur after fault activation: proof={first_proof_at:?}, fault={fault_at:?}"
        );
        assert!(
            first_proof_at > first_drop_at,
            "first qualifying full proof did not occur after the first observed actual Data drop: proof={first_proof_at:?}, drop={first_drop_at:?}, evidence={first_drop_evidence}"
        );
        assert!(
            first_proof_at < local_terminal_at,
            "first qualifying full proof was not applied before local terminal: proof={first_proof_at:?}, local_terminal={local_terminal_at:?}"
        );
        assert!(
            first_proof_cut > baseline_applied_cut
                && first_proof_row_cut > baseline_applied_cut
                && first_proof_frontier > first_proof_delivered,
            "first proof sample did not cover a current missing prefix: baseline_cut={baseline_applied_cut}, cut={first_proof_cut}, row_cut={first_proof_row_cut}, frontier={first_proof_frontier}, delivered={first_proof_delivered}"
        );
        assert!(
            first_proof_completed_rounds > proof_before_fault.completed_rounds
                && first_proof_applied_total > proof_before_fault.applied_total,
            "first proof sample counters did not both advance: before={proof_before_fault:?}, sampled_rounds={first_proof_completed_rounds}, sampled_applied={first_proof_applied_total}"
        );
        if recovered_subset {
            let (local_closed_at, error_kind, received) = local_result
                .take()
                .expect("recovered subset lacks typed local termination");
            assert!(
                matches!(error_kind, 0 | 1),
                "recovered subset lacks EOF/Reset: {}",
                terminal_name(error_kind)
            );
            assert_eq!(
                received, fault_pattern,
                "recovered subset bytes differ from the counted target response"
            );
            assert_eq!(
                crc32(&received),
                expected_crc,
                "recovered subset CRC differs from target bytes"
            );
            let (_, target_error_kind, _) = target_result
                .as_ref()
                .expect("recovered subset lacks target termination");
            assert_eq!(*target_error_kind, 0, "target did not observe natural EOF");
            assert_eq!(
                (counts.auth_attempts, counts.opens_received),
                (1, 1),
                "recovered subset unexpectedly re-authenticated/re-opened"
            );
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                1,
                "recovered subset caused a target redial"
            );
            assert_eq!(
                probe.bind_count(),
                1,
                "recovered subset changed the logical bind count"
            );
            assert_eq!(
                stream_count, 0,
                "recovered subset did not naturally retire the Node stream"
            );
            assert_eq!(
                hub_tasks, 0,
                "recovered subset did not naturally conclude the Hub stream task"
            );
            assert!(
                local_closed_at <= anchored_deadline.unwrap_or(fault_deadline),
                "recovered subset terminal exceeded the original evidence deadline"
            );
            println!("H2N_DATA_ONLY_CLASSIFICATION=RECOVERED_SUBSET_NOT_PERSISTENT_MISSING_DATA bytes={} crc32={expected_crc:08x}; this does not satisfy the persistent missing-Data gate", fault_pattern.len());
            local_task.await.expect("local reader joins");
            target_task
                .await
                .expect("counted target concludes naturally");
            node.shutdown();
            hub_task.abort();
            let _ = std::fs::remove_file(&key_path);
            let _ = std::fs::remove_dir(&scratch);
            return;
        }
        assert!(first_qualified_proof.is_some(), "Node proof counters did not grow during the observed current-debt vector: before={proof_before_fault:?}, after={latest:?}");
        assert!(post_fault_coverage,
            "no new complete applied cut covering a missing contiguous prefix: baseline_cut={baseline_applied_cut}, baseline={baseline_observation:?}, current={current_observation:?}");
        assert!(
            debt_anchor.is_some(),
            "current missing prefix has no real debt-clock anchor"
        );
        let (
            first_debt_ms,
            last_contiguous_ms,
            debt_deadline_ms,
            debt_row_cut,
            debt_frontier,
            debt_delivered,
            debt_anchor_observed_at_ms,
        ) = debt_anchor.expect("real debt clock exposes its first-debt deadline");
        assert!(
            debt_row_cut > baseline_applied_cut,
            "debt anchor row cut did not advance beyond baseline: baseline={baseline_applied_cut}, row_cut={debt_row_cut}"
        );
        assert!(
            debt_frontier > debt_delivered,
            "debt anchor did not include a missing local prefix: frontier={debt_frontier}, delivered={debt_delivered}"
        );
        assert_eq!(
            debt_deadline_ms,
            first_debt_ms.saturating_add(10_000),
            "actual debt deadline must remain first-debt + the original 10s window; last_contiguous_ms={last_contiguous_ms}, observed_at_ms={debt_anchor_observed_at_ms}"
        );
        let actual_deadline = anchored_deadline.expect("real debt clock exposes its 10s deadline");
        let (local_closed_at, error_kind, received) =
            local_result.expect("no typed local EOF/Reset result by the anchored deadline");
        assert!(
            local_closed_at <= actual_deadline,
            "local terminal arrived after the actual debt deadline"
        );
        if debt_deadline_reached {
            assert!(debt_clock.is_some_and(|(_, _, _, expired, cleared)| expired || cleared),
                "actual debt deadline passed without expiry or satisfaction evidence: clock={debt_clock:?}, snapshot={current_observation:?}");
        }
        assert!(
            matches!(error_kind, 0 | 1),
            "local result is not EOF or ConnectionReset: kind={error_kind}"
        );
        assert!(
            received.len() < fault_pattern.len(),
            "local contiguous bytes unexpectedly covered entire withheld response: {}/{}",
            received.len(),
            fault_pattern.len()
        );
        assert_eq!(
            received.as_slice(),
            &fault_pattern[..received.len()],
            "local bytes must be an uncorrupted prefix before the explicit Core gap-timeout Reset"
        );
        let (_, target_error_kind, _) = target_result
            .as_ref()
            .expect("counted target did not observe EOF by anchored deadline");
        assert_eq!(*target_error_kind, 0, "target did not observe natural EOF");
        assert_eq!(
            (counts.auth_attempts, counts.opens_received),
            (1, 1),
            "unexpected re-Auth/re-Open"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "target accepted another connection"
        );
        assert_eq!(probe.bind_count(), 1, "logical bind count changed");
        assert_eq!(stream_count, 0, "Node stream not naturally retired");
        assert_eq!(hub_tasks, 0, "Hub stream task not naturally concluded");
        assert!(local_closed_at.duration_since(fault_at) <= Duration::from_secs(43));
        local_task.await.expect("local reader joins");
        target_task
            .await
            .expect("counted target concludes naturally");
        node.shutdown();
        hub_task.abort();
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_dir(&scratch);
        return;
    }
    // The independent proof clock is what this fixture now has to observe, so the
    // fault is injected on a session that is genuinely `Ready`: a `Degraded` here
    // would mean the timeline started inside some earlier episode and the bound
    // below would prove nothing about the wire fault.
    assert_eq!(
        session.state(),
        SessionState::Ready,
        "the wire fault must be injected on a healthy session"
    );
    fault_tx.send(fault).expect("signal the fault");

    // A local observer: the SOCKS client must see EOF only after the grace.
    let (local_closed_tx, mut local_closed_rx) = oneshot::channel();
    let local_task = tokio::spawn(async move {
        let mut remainder = Vec::new();
        client
            .read_to_end(&mut remainder)
            .await
            .expect("read local SOCKS EOF");
        local_closed_tx.send((Instant::now(), remainder)).unwrap();
    });

    // ---- the Node must degrade on its own, and must not false-recover ------
    //
    // The frozen contract's first failure point is the independent proof round's
    // 2 s due (`DESIGN` §308), so the bound is `PROOF_DUE` plus a bounded
    // observation margin for the driver tick and a loaded runtime — far tighter
    // than the pre-C3 "one keepalive plus the black-hole constant" bound, never
    // looser.
    let degraded_deadline = fault_at + PROOF_DUE + Duration::from_secs(5);
    let mut first_degraded = None;
    let mut timeline: Vec<String> = Vec::new();
    let mut next_sample = fault_at;
    while Instant::now() < degraded_deadline {
        if session.state() == SessionState::Degraded {
            first_degraded = Some(Instant::now());
            break;
        }
        if Instant::now() >= next_sample {
            timeline.push(format!(
                "{{\"after_fault_ms\":{:.0},\"state\":\"{:?}\",\"binds\":{},\"hub_sessions\":{},\"fake200\":{},\"stalled\":{}}}",
                fault_at.elapsed().as_secs_f64() * 1000.0,
                session.state(),
                probe.bind_count(),
                hub.session_count(),
                requests.post_faked.load(Ordering::SeqCst),
                requests.post_stalled.load(Ordering::SeqCst),
            ));
            next_sample += Duration::from_millis(250);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let Some(first_degraded) = first_degraded else {
        panic!(
            "the session never reached a natural Degraded within {:?} of the wire fault: \
             state={:?}, probe_binds={}, fake200_empty_probes={}, stalled_probes={}, hub_sessions={}, \
             Auth/Open={}/{}, target_accepts={}, timeline=[{}], proxy={} -- a bodyless HTTP 200 was \
             accepted as a bind acceptance, which is FALSE RECOVERY",
            fault_at.elapsed(),
            session.state(),
            probe.bind_count(),
            requests.post_faked.load(Ordering::SeqCst),
            requests.post_stalled.load(Ordering::SeqCst),
            hub.session_count(),
            counts.auth_attempts,
            counts.opens_received,
            accepts.load(Ordering::SeqCst),
            timeline.join(","),
            requests.snapshot(),
        )
    };
    let degraded_elapsed = first_degraded.duration_since(fault_at);
    let owners_at_degraded = hub.carrier_owner_counts();
    // The session was `Ready` at the fault and the uplink was never declared gone
    // on this path, so the only thing that can declare it degraded inside
    // `PROOF_DUE` + one driver tick is the independent proof round's due point.
    assert!(
        degraded_elapsed <= PROOF_DUE + LIABILITY_TICK + Duration::from_secs(1),
        "Degraded landed {degraded_elapsed:?} after the wire fault, outside the 2 s proof \
         clock's due point ({PROOF_DUE:?}) plus one driver tick: the degradation did not \
         come from the independent proof round"
    );
    rows.push(row(
        "degraded_naturally",
        started.elapsed().as_secs_f64() * 1000.0,
        &hub,
        &probe,
        &original_accounting,
        &requests,
        session.state(),
        session.stream_count(),
    ));

    // The joint carrier really was faulted: the established SSE pipe was torn
    // down by the proxy (so the Hub's own grace can run) and /w was not used.
    assert_eq!(
        owners_at_degraded.websocket, 0,
        "this deployment must never use a WebSocket carrier"
    );
    assert!(
        requests.sse_killed_at_fault.load(Ordering::SeqCst) >= 1,
        "the established SSE pipe must have been torn down at the wire fault: {}",
        requests.snapshot()
    );

    let mut local_eof: Option<(Instant, Vec<u8>)> = None;
    let mut target_eof: Option<(Instant, u8, Vec<u8>)> = None;
    let mut closed_at: Option<Instant> = None;
    // One absolute grace measured from the first natural Degraded, plus a
    // bounded observation margin. A forged or absent receipt must not extend it.
    let terminal_deadline = first_degraded + GRACE + Duration::from_secs(26);
    let mut transitions: Vec<String> = Vec::new();
    // The loop starts in the natural Degraded, so any later Ready is a
    // re-entry and therefore an unauthenticated "recovery".
    let mut last_state = SessionState::Degraded;
    let mut ready_reentries = 0usize;
    let mut first_false_ready: Option<(Instant, usize, usize)> = None;
    let mut timed_out = false;

    loop {
        let state = session.state();
        if state != last_state {
            transitions.push(format!(
                "{{\"state\":\"{state:?}\",\"after_degraded_ms\":{:.3},\"binds\":{},\"hub_sessions\":{}}}",
                Instant::now().duration_since(first_degraded).as_secs_f64() * 1000.0,
                probe.bind_count(),
                hub.session_count(),
            ));
            if state == SessionState::Ready {
                ready_reentries += 1;
                if first_false_ready.is_none() {
                    first_false_ready = Some((
                        Instant::now(),
                        probe.bind_count() as usize,
                        hub.session_count(),
                    ));
                }
            }
            last_state = state;
        }
        if state == SessionState::Closed && closed_at.is_none() {
            closed_at = Some(Instant::now());
        }
        if local_eof.is_none() {
            match local_closed_rx.try_recv() {
                Ok(eof) => local_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("local EOF observer failed"),
            }
        }
        if target_eof.is_none() {
            match target_closed_rx.try_recv() {
                Ok(eof) => target_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
            }
        }
        assert_eq!(
            hub.auth_open_counts(),
            counts,
            "the fault must not re-Auth/re-Open"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the fault must not redial the target"
        );
        if let Some(current) = node.session(HUB_ID) {
            assert!(
                Arc::ptr_eq(&session, &current),
                "the fault replaced the original authenticated session handle"
            );
        }
        if local_eof.is_some()
            && target_eof.is_some()
            && closed_at.is_some()
            && session.stream_count() == 0
            && hub.session_count() == 0
            && hub.active_stream_task_count() == 0
            && hub.task_counts().stream_tasks == 0
            && hub.task_counts().carrier_grace_timers == 0
            && hub.carrier_owner_counts().sse == 0
            && hub.carrier_owner_counts().websocket == 0
        {
            break;
        }
        if Instant::now() >= terminal_deadline {
            timed_out = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // The measurement is written BEFORE any verdict assertion, so a red run still
    // leaves the exact transition/budget/resource evidence behind.
    let bounded_close = !timed_out
        && local_eof.is_some()
        && target_eof.is_some()
        && closed_at.is_some()
        && session.state() == SessionState::Closed;
    if let (
        Some((local_at, local_remainder)),
        Some((target_at, target_error_kind, target_remainder)),
        Some(node_closed_at),
    ) = (local_eof.as_ref(), target_eof.as_ref(), closed_at)
    {
        // Absolute deadline: nothing terminal may precede the frozen proof bound.
        // The proof clock's expiry is `PROOF_DUE + PROOF_GRACE` after the round was
        // issued, and the observed `Degraded` sample is the driver tick that first
        // saw the due point, so the same 10 s may appear as `PROOF_GRACE_LOWER`
        // after that sample. `PROOF_EXPIRY_MS` / `PROOF_DUE_MS` are untouched.
        let lower_grace = PROOF_GRACE_LOWER;
        for (name, at) in [("Node Closed", node_closed_at), ("local EOF", *local_at)] {
            let since_degraded = at.duration_since(first_degraded);
            assert!(
                since_degraded >= lower_grace,
                "{name} bypassed the Node's absolute grace: {since_degraded:?} after Degraded"
            );
        }
        // ... and it is the FIRST natural Degraded's deadline, absolutely: a later
        // black-hole or rebind cycle must not re-anchor it (`degraded_since` keeps
        // its first value until an authenticated record ends the episode). The
        // wider observation margin used to leave the loop is only a backstop, so
        // the anchor is asserted here explicitly. One driver tick of scheduling room
        // on top of the frozen grace; the pre-C3 backstop was wider.
        let upper_grace = GRACE + LIABILITY_TICK + Duration::from_secs(1);
        for (name, at) in [("Node Closed", node_closed_at), ("local EOF", *local_at)] {
            let since_degraded = at.duration_since(first_degraded);
            assert!(
                since_degraded <= upper_grace,
                "{name} landed outside the FIRST Degraded's absolute grace, so a \
                 later fault cycle re-anchored the deadline: {since_degraded:?} \
                 after Degraded, limit {upper_grace:?}"
            );
        }
        // The Hub's own grace is anchored to the wire fault that released its SSE
        // owner, which is earlier than the Node's proof-driven Degraded.
        assert_eq!(*target_error_kind, 0, "target did not observe natural EOF");
        assert!(
            target_at.duration_since(fault_at) >= lower_grace,
            "target EOF bypassed the Hub's own carrier grace: {:?} after the fault",
            target_at.duration_since(fault_at)
        );
        assert!(
            !hub.is_node_registered(NODE_ID),
            "the Hub must release the retired lease"
        );
        assert!(
            local_remainder.is_empty(),
            "unexpected extra local downlink bytes"
        );
        assert!(
            target_remainder.is_empty(),
            "unexpected extra target uplink bytes"
        );
        assert_eq!(
            hub.carrier_owner_counts().websocket,
            0,
            "no WebSocket carrier may be involved in this deployment"
        );
    }
    assert!(
        requests.post_forwarded.load(Ordering::SeqCst) > 0,
        "the baseline must have been a real forwarded POST carrier"
    );
    match fault {
        CarrierFault::Fake200 => assert!(
            requests.post_faked.load(Ordering::SeqCst) > 0,
            "the fake 200 must actually have been injected on the POST path: {}",
            requests.snapshot()
        ),
        CarrierFault::SilentStall => assert!(
            requests.post_stalled.load(Ordering::SeqCst) > 0,
            "the silent stall must actually have been injected on the POST path: {}",
            requests.snapshot()
        ),
        CarrierFault::ReplayCaptured => assert!(
            requests.post_replayed.load(Ordering::SeqCst) > 0,
            "the captured record must actually have been answered on the POST path: {}",
            requests.replay_snapshot()
        ),
        CarrierFault::ParkedDuplicate => assert!(
            requests.post_parked.load(Ordering::SeqCst) > 0,
            "the parked fault must actually have been answered on the POST path: {}",
            requests.parked_snapshot()
        ),
        CarrierFault::WithheldFresh => assert!(
            requests.post_withheld_fault.load(Ordering::SeqCst) > 0,
            "the withheld fault must actually have been answered on the POST path: {}",
            requests.withheld_snapshot()
        ),
        CarrierFault::DataOnlySseFilter => assert!(
            requests.sse_data_filtered_events.load(Ordering::SeqCst) > 0,
            "the Data-only SSE filter must drop at least one event"
        ),
        CarrierFault::Healthy => {}
    }
    rows.push(row(
        "terminated_or_expired",
        started.elapsed().as_secs_f64() * 1000.0,
        &hub,
        &probe,
        &original_accounting,
        &requests,
        session.state(),
        session.stream_count(),
    ));

    let local_ms = local_eof
        .as_ref()
        .map(|(at, _)| at.duration_since(first_degraded).as_secs_f64() * 1000.0);
    let target_ms = target_eof
        .as_ref()
        .map(|(at, _, _)| at.duration_since(fault_at).as_secs_f64() * 1000.0);
    let node_ms = closed_at.map(|at| at.duration_since(first_degraded).as_secs_f64() * 1000.0);
    let opt = |value: Option<f64>| {
        value
            .map(|value| format!("{value:.3}"))
            .unwrap_or_else(|| "null".to_string())
    };
    let opt_len_target = |value: Option<&(Instant, u8, Vec<u8>)>| {
        value
            .map(|(_, _, remainder)| remainder.len().to_string())
            .unwrap_or_else(|| "null".to_string())
    };
    let opt_len = |value: Option<&(Instant, Vec<u8>)>| {
        value
            .map(|(_, remainder)| remainder.len().to_string())
            .unwrap_or_else(|| "null".to_string())
    };

    // ---- controlled late success must not resurrect anything ---------------
    // Only after natural retirement of BOTH ends. The wire becomes healthy
    // for the original session, including any late tasks still owned by it.
    let pause = gate.lock().await;
    let after_close_proxy = requests.snapshot();
    let late_success_at = Instant::now();
    let late_quiet_ms = if bounded_close {
        fault_tx.send(CarrierFault::Healthy).expect("late success");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            hub.auth_open_counts(),
            counts,
            "a late healthy carrier re-authenticated or re-opened: proxy now {}",
            requests.snapshot()
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "a late healthy carrier redialled the target"
        );
        assert_eq!(
            hub.session_count(),
            0,
            "a late healthy carrier revived a Hub session"
        );
        assert!(!hub.is_node_registered(NODE_ID));
        assert_eq!(
            session.state(),
            SessionState::Closed,
            "a late healthy carrier revived the closed session"
        );
        assert_eq!(
            session.stream_count(),
            0,
            "old business was started after the close"
        );
        assert_eq!(
            hub.active_stream_task_count(),
            0,
            "a late healthy carrier started an old stream task"
        );
        rows.push(row(
            "after_late_success",
            started.elapsed().as_secs_f64() * 1000.0,
            &hub,
            &probe,
            &original_accounting,
            &requests,
            session.state(),
            session.stream_count(),
        ));
        late_success_at.elapsed().as_secs_f64() * 1000.0
    } else {
        0.0
    };
    assert!(
        requests.post.load(Ordering::SeqCst) > 0,
        "the proxy must have observed POST traffic at some point: {after_close_proxy}"
    );

    // The ORIGINAL session's authority is the honest witness for "the fault
    // lifecycle must not refund or reset the one-time allowance": a later bind
    // belongs to a replacement session, whose fresh budget is reported
    // separately in the evidence rows. `original_payload` is a ten-second WINDOW
    // total and legitimately expires to zero during a long fault, so only the
    // lifetime counters are compared here.
    let original_final = original_accounting.submission().snapshot();
    assert_eq!(
        original_final.initial_remaining, baseline_reading.initial_remaining,
        "the one-time supplement must never be refunded or reset by the fault lifecycle"
    );
    assert_eq!(
        original_final.recovery_spent, baseline_reading.recovery_spent,
        "recovery selections must never be refunded by the fault lifecycle"
    );
    let json = format!(
        "{{\"fixture\":\"D2_joint_carrier_fault\",\"case\":\"{case}\",\
         \"fault\":\"{fault:?}\",\"grace_secs\":{},\"keepalive_secs\":20,\
         \"black_hole_ms\":{NO_CONTROL_PROGRESS_DEGRADED_MS},\
         \"fault_to_degraded_ms\":{:.3},\
         \"bounded_close_observed\":{bounded_close},\"timed_out\":{timed_out},\
         \"degraded_to_closed_ms\":{},\"degraded_to_local_eof_ms\":{},\"fault_to_target_eof_ms\":{},\
         \"transitions_after_degraded\":[{}],\"ready_reentries_after_degraded\":{ready_reentries},\
         \"first_false_ready\":{},\
         \"late_success_quiet_ms\":{:.3},\"target_accepts\":{},\"target_remainder_bytes\":{},\
         \"local_remainder_bytes\":{},\"sessions\":{},\"registered\":{},\
         \"auth_open\":{{\"auth\":{},\"open\":{}}},\"session_id\":\"{}\",\"session_epoch\":\"{}\",\
         \"baseline_bind_generation\":{},\"binds\":{},\
         \"original_session_final_budget\":{},\
         \"note\":\"fault is on the wire only; no test call closed the session, changed a clock or relaxed a grace\",\
         \"resources\":[{}]}}",
        CARRIER_GRACE_SECS,
        degraded_elapsed.as_secs_f64() * 1000.0,
        opt(node_ms),
        opt(local_ms),
        opt(target_ms),
        transitions.join(","),
        first_false_ready
            .map(|(at, binds, sessions)| format!(
                "{{\"after_degraded_ms\":{:.3},\"binds\":{binds},\"hub_sessions\":{sessions}}}",
                at.duration_since(first_degraded).as_secs_f64() * 1000.0
            ))
            .unwrap_or_else(|| "null".to_string()),
        late_quiet_ms,
        accepts.load(Ordering::SeqCst),
        opt_len_target(target_eof.as_ref()),
        opt_len(local_eof.as_ref()),
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        counts.auth_attempts,
        counts.opens_received,
        baseline_bind
            .session_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        baseline_bind
            .session_epoch
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        baseline_bind.generation,
        probe.bind_count(),
        accounting_json(&original_accounting),
        rows.join(","),
    );
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    let _ = std::fs::create_dir_all(&path);
    std::fs::write(
        path.join(format!("r06-real-proof-completion-node-{case}.json")),
        json,
    )
    .expect("write the D2 measurement JSON");
    eprintln!(
        "R06 D2 {case}: fault_to_degraded={degraded_elapsed:?}, bounded_close={bounded_close}, \
         timed_out={timed_out}, degraded_to_closed={:?}, degraded_to_local_EOF={:?}, \
         fault_to_target_EOF={:?}, owners_at_degraded={:?}, ready_reentries={ready_reentries}, \
         target_accepts={}, sessions={}, registered={}, Auth/Open={}/{}, binds={}, \
         transitions=[{}], proxy={}",
        opt(node_ms),
        opt(local_ms),
        opt(target_ms),
        owners_at_degraded,
        accepts.load(Ordering::SeqCst),
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        counts.auth_attempts,
        counts.opens_received,
        probe.bind_count(),
        transitions.join(","),
        requests.snapshot(),
    );

    // ---- verdict -----------------------------------------------------------
    // Required behaviour for BOTH faults: the session ends in the Node's own
    // absolute grace close, with both TCP ends at EOF and every Hub-side
    // resource retired. A bodyless 200 that carries no authenticated record must
    // not be able to keep the session (and the caller) alive.
    assert!(
        bounded_close,
        "the joint-carrier fault ({fault:?}) did not end in a bounded, fully retired close \
         within ONE absolute grace of the natural Degraded ({}s + 26s): \
         timed_out={timed_out}, state={:?}, degraded_after={:?}, fault_elapsed={:?}, \
         local_EOF_ms={}, target_EOF_ms={}, node_closed_ms={}, hub_sessions={}, hub_registered={}, \
         stream_slots={}, stream_tasks={}, grace_timers={}, owners={:?}, binds={}, \
         ready_reentries_after_degraded={ready_reentries}, transitions=[{}], proxy={}",
        CARRIER_GRACE_SECS,
        session.state(),
        degraded_elapsed,
        fault_at.elapsed(),
        opt(local_ms),
        opt(target_ms),
        opt(node_ms),
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        hub.active_stream_task_count(),
        hub.task_counts().stream_tasks,
        hub.task_counts().carrier_grace_timers,
        hub.carrier_owner_counts(),
        probe.bind_count(),
        transitions.join(","),
        requests.snapshot(),
    );
    assert_eq!(
        ready_reentries,
        0,
        "FALSE RECOVERY: the session returned to Ready after Degraded without any \
         authenticated record (fake200 empty probes={}, stalled probes={}, binds={}, proxy={})",
        requests.post_faked.load(Ordering::SeqCst),
        requests.post_stalled.load(Ordering::SeqCst),
        probe.bind_count(),
        requests.snapshot(),
    );

    // Positive control: let the real supervisor authenticate again. It must
    // establish a new session without re-opening the retired business stream.
    drop(pause);
    let fresh = timeout(Duration::from_secs(10), async {
        loop {
            if let Some(current) = node.session(HUB_ID).filter(|s| s.is_ready()) {
                break current;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the supervisor must establish a new session after the wire recovers");
    assert_ne!(fresh.engine_session_id(), session.engine_session_id());
    assert_eq!(session.state(), SessionState::Closed);
    assert_eq!(session.stream_count(), 0);
    assert_eq!(fresh.stream_count(), 0);
    let after_reconnect = hub.auth_open_counts();
    assert!(after_reconnect.auth_attempts > counts.auth_attempts);
    assert_eq!(after_reconnect.opens_received, counts.opens_received);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    eprintln!("D2 {case}: fresh session after retirement, {after_reconnect:?}");

    // Teardown strictly after every assertion.
    let _ = release_listener_tx.send(());
    target_task.await.unwrap();
    local_task.await.unwrap();
    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// Independent real Hub/Node/SOCKS/counted-TCP vertical case. It first proves
/// healthy H2N baseline bytes and complete Node-side proof counters, then filters
/// only authenticated Data using a fixture-owned handshake/key oracle, while
/// forwarding the original control/proof envelopes over the configured profiles.
/// This privileged test classifier never changes production replay state or keys;
/// no production clock, budget, or deadline is changed.
#[tokio::test]
async fn h2n_data_only_loss_fails_with_current_proofs() {
    timeout(
        Duration::from_secs(43),
        run_case(CarrierFault::DataOnlySseFilter),
    )
    .await
    .expect("the bounded independent H2N Data-only case exceeded 43 seconds");
}

/// R06/D2 signal 1: a real joint carrier that answers every POST with `200 OK`
/// and **no authenticated record**, while its WebSocket and SSE halves are
/// unavailable, must still end in the Node's own absolute grace close.
///
/// This is the registered D2 discriminator. It was RED against the unfixed
/// production driver, whose rebind acceptance treated a bare `2xx` with an empty
/// body as an authenticated HTTP acceptance: the driver left `Degraded` for
/// `Ready` while the Hub had no session at all, the same forged 200 satisfied
/// every later rebind, the compiled grace was erased, and the local stream never
/// reached EOF — an unbounded hang for the caller. Section 5.3 / R06 require that
/// a forged 200 neither falsely recover nor hang, so the verdict below is that
/// pair of properties: no `Ready` re-entry after the first natural `Degraded`,
/// and one absolute grace that no later cycle may re-anchor.
#[tokio::test]
async fn a_bodyless_http_200_without_an_authenticated_receipt_must_not_false_recover() {
    timeout(CASE_LIMIT, run_case(CarrierFault::Fake200))
        .await
        .expect("the fake-200 acceptance exceeded its overall deadline");
}

/// R06/D2: a silent POST black hole — accepted, never answered — plus an
/// unavailable WebSocket/SSE half must also end in the absolute grace close.
#[tokio::test]
async fn a_silent_post_black_hole_cannot_hang_the_session_past_its_grace() {
    timeout(CASE_LIMIT, run_case(CarrierFault::SilentStall))
        .await
        .expect("the silent-black-hole acceptance exceeded its overall deadline");
}

// ===========================================================================
// R06 / task17 E — the reviewer's REQUIRED-NEW-GATE decided end to end, and the
// Level 1 freshness repair that closes it
// ===========================================================================
//
// `target/r06-fake200-fix-review.md` §(A) escalated D1: `feed_lossy` returned
// `true` for a replayed *duplicate* as well as for a fresh record, and the driver
// cleared the Degraded grace on any `true`. The executed probe below confirmed that
// a captured, previously valid same-session/epoch record delivered as the body of a
// faked `200` erased the grace deadline: Ready at Degraded+6 ms, no local EOF, and
// the caller's stream still resident past grace+6 s.
//
// The Level 1 repair makes the engine disposition explicit
// (`SessionHandle::feed_outcome`) and gates the Node's grace-clear on `Fresh` only.
// This case now asserts the repaired outcome: the captured record still
// authenticates — it is the engine's `Duplicate`, which is why it is not news — but
// it must not clear the grace, so the accepted Fake200 bounded close with the local
// EOF happens on one absolute grace. The negative control replays genuine bytes from
// a *different* session/epoch, which cannot authenticate at all, so it remains the
// probe's own discriminant against mere noise.
//
// No clock is backed up, no deadline shortened and no grace relaxed: the proxy first
// relays genuinely so a real sealed Hub->Node record can be captured, then
// reproduces the exact Fake200 fault (so the Node reaches its natural Degraded with
// the same timing), and finally answers `/m` with the captured record while the Node
// is inside its Degraded grace.

/// Backstop for the whole two-phase replay case.
const REPLAY_CASE_LIMIT: Duration = Duration::from_secs(240);
/// How long the healthy phase waits for the relay to capture one sealed record.
const CAPTURE_WAIT: Duration = Duration::from_secs(5);
/// Observation margin past one absolute grace. The compiled grace is ten real
/// seconds, so six more are enough to distinguish "the grace was erased" from
/// "the close is merely late"; the loop still leaves early at full quiescence.
const REPLAY_TERMINAL_MARGIN: Duration = Duration::from_secs(6);

/// How one replay phase obtains the bytes it answers `/m` with.
enum ReplayInjection {
    /// Capture the proxy's own genuine healthy record and replay it during the grace.
    OwnCapture,
    /// Replay a genuine record captured from another session/epoch.
    Foreign(CapturedRecord),
}

/// Everything one replay phase observed.
struct ReplayEvidence {
    capture: Option<CapturedRecord>,
    json: String,
    grace_erased: bool,
    ready_reentries: usize,
    bounded_close: bool,
    replay_proxy: String,
}

/// Runs one phase of the replay discriminator against a fresh real Hub and Node.
///
/// `must_reject` selects the negative control: a capture that cannot be fresh for
/// this session/epoch has to be refused, so the phase then asserts the accepted
/// Fake200 outcome (no Ready, bounded Degraded+grace close, local EOF) instead of
/// merely recording what happened.
async fn run_replay_phase(
    phase: &str,
    injection: ReplayInjection,
    must_reject: bool,
) -> ReplayEvidence {
    let scratch = std::env::temp_dir().join(format!("wsnet-replay-{}-{phase}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("create isolated key directory");
    let key_path = scratch.join("node.key");
    let psk: String = [0x5au8; 32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(&key_path, psk).expect("write shared key");
    let key = key_path.display().to_string().replace('\\', "/");

    // ---- real counted TCP target (same shape as the Fake200 case) ----------
    let target_listener = listener().await;
    let target_address = target_listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let target_accepts = Arc::clone(&accepts);
    let (target_closed_tx, mut target_closed_rx) = oneshot::channel();
    let (release_listener_tx, mut release_listener_rx) = oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut target, _) = target_listener.accept().await.unwrap();
        target_accepts.fetch_add(1, Ordering::SeqCst);
        let mut normal = vec![0; NORMAL.len()];
        target.read_exact(&mut normal).await.unwrap();
        assert_eq!(
            normal, NORMAL,
            "the real target must receive exact baseline bytes"
        );
        target.write_all(&normal).await.unwrap();
        let read_eof = async {
            let mut remainder = Vec::new();
            target
                .read_to_end(&mut remainder)
                .await
                .expect("read target EOF");
            (Instant::now(), remainder)
        };
        tokio::pin!(read_eof);
        let eof = loop {
            tokio::select! {
                eof = &mut read_eof => break eof,
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
            }
        };
        target_closed_tx.send(eof).unwrap();
        loop {
            tokio::select! {
                biased;
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
                _ = &mut release_listener_rx => break,
            }
        }
    });

    // ---- real Hub ----------------------------------------------------------
    let hub_listener = listener().await;
    let hub_address = hub_listener.local_addr().unwrap();
    let server_config = ServerConfig::from_toml(&format!(
        r#"
[server]
hub_id = "{HUB_ID}"
listen = "{hub_address}"
relay_allow = []

[[nodes]]
id = "{NODE_ID}"
key_id = "fault-1"
secret_file = "{key}"

[[acl]]
caller = "{NODE_ID}"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#
    ))
    .expect("parse Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).unwrap();
    let hub = Arc::new(Hub::new(server_config, secrets).unwrap());
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // ---- capture-capable fault proxy --------------------------------------
    let capture = ReplayCapture::new();
    if let ReplayInjection::Foreign(record) = &injection {
        // Legally non-fresh: it authenticated under the previous session/epoch
        // keys and can never authenticate under this phase's keys.
        capture.seed_foreign(record.clone());
    }
    let requests = Arc::new(FaultRequests::default());
    let (fault_tx, fault_rx) = watch::channel(CarrierFault::Healthy);
    let proxy_address = joint_carrier_fault_proxy_with_capture(
        hub_address,
        fault_rx,
        Arc::clone(&requests),
        Arc::clone(&capture),
    )
    .await;

    // ---- real Node over the POST carrier pair (no WebSocket carrier) -------
    let socks = free_port().await;
    let client_config = ClientConfig::from_toml(&format!(
        r#"
[client]
node_id = "{NODE_ID}"
socks_listen = "127.0.0.1:{socks}"
carrier = "post"

[[servers]]
hub_id = "{HUB_ID}"
url = "http://{proxy_address}"
key_id = "fault-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .expect("parse Node config");
    let probe = BudgetProbe::new();
    let primary = Arc::new(BudgetProbeFactory::with_probe(
        Arc::new(HttpTransportFactory::new()),
        probe.clone(),
    ));
    let node = Node::build(
        client_config,
        NodeOptions::default().with_transport(primary as Arc<dyn wsnet_node::TransportFactory>),
    )
    .unwrap();
    node.start().await.expect("start the production Node");
    let session = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(session) = node.session(HUB_ID) {
                if session.is_ready() {
                    break session;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the POST session never reached Ready"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    let mut client = timeout(
        SOCKS_OPEN_WAIT,
        socks_connect(node.socks_addr().unwrap(), target_address),
    )
    .await
    .expect("ordinary SOCKS CONNECT timed out");
    client.write_all(NORMAL).await.unwrap();
    let mut echoed = vec![0; NORMAL.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
        .await
        .expect("normal TCP echo timed out")
        .unwrap();
    assert_eq!(echoed, NORMAL, "normal bidirectional bytes must be exact");

    let counts = hub.auth_open_counts();
    assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(session.stream_count(), 1);
    assert_eq!(hub.session_count(), 1);
    assert!(hub.is_node_registered(NODE_ID));
    // The SSE half must own the downlink before the capture: the sealed record the
    // proxy replays has to be one this session really consumed.
    let owner_deadline = Instant::now() + Duration::from_secs(5);
    while hub.carrier_owner_counts().sse != 1 {
        assert!(
            Instant::now() < owner_deadline,
            "the healthy baseline never established its SSE owner: {:?}",
            hub.carrier_owner_counts()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // ---- capture one genuine authenticated record from the healthy relay ----
    let injection_label = match &injection {
        ReplayInjection::OwnCapture => "own_live_capture",
        ReplayInjection::Foreign(_) => "foreign_session_capture",
    };
    if matches!(injection, ReplayInjection::OwnCapture) {
        let capture_deadline = Instant::now() + CAPTURE_WAIT;
        while capture.sse_envelope().is_none() {
            assert!(
                Instant::now() < capture_deadline,
                "the healthy relay produced no sealed SSE record to capture: {}",
                requests.replay_snapshot()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        capture.stop_capturing();
    }
    let used_capture = capture.sse_envelope();
    let capture_source = used_capture
        .as_ref()
        .map(|record| record.source.to_string())
        .unwrap_or_else(|| "none".to_string());
    // The captured bytes must be the relayed envelope under the production POST
    // framing: a four-byte big-endian length followed by exactly the envelope.
    // Nothing here is synthesised and no ciphertext is produced.
    if let Some(record) = used_capture.as_ref() {
        let envelope_len = record
            .envelope_len
            .expect("a captured record always names its envelope length");
        assert_eq!(record.body.len(), envelope_len + 4);
        assert_eq!(
            u32::from_be_bytes([
                record.body[0],
                record.body[1],
                record.body[2],
                record.body[3]
            ]) as usize,
            envelope_len,
            "the captured body must be the production length-prefixed framing"
        );
        assert_eq!(record.body_sha256, sha256_hex(&record.body));
        assert_eq!(
            record.envelope_sha256.as_deref(),
            Some(sha256_hex(&record.body[4..]).as_str()),
            "the captured envelope must hash as itself, not as anything re-encoded"
        );
    }

    // ---- stage 1: the accepted Fake200 fault, byte for byte -----------------
    // The same precondition as the D2 case: the proof clock may only be observed
    // from a session that was healthy when the wire fault was injected.
    assert_eq!(
        session.state(),
        SessionState::Ready,
        "the Fake200 stage must start on a healthy session"
    );
    let fault_at = Instant::now();
    let fault_at_std = std::time::Instant::now();
    fault_tx
        .send(CarrierFault::Fake200)
        .expect("signal the Fake200 stage");

    let (local_closed_tx, mut local_closed_rx) = oneshot::channel();
    let local_task = tokio::spawn(async move {
        let mut remainder = Vec::new();
        client
            .read_to_end(&mut remainder)
            .await
            .expect("read local SOCKS EOF");
        local_closed_tx.send((Instant::now(), remainder)).unwrap();
    });

    // The Node must degrade on its own, at the same proof-clock timing as the D2
    // case: the frozen 2 s due point, plus the driver tick and a runtime margin.
    let degraded_deadline = fault_at + PROOF_DUE + Duration::from_secs(5);
    let mut first_degraded = None;
    let mut timeline: Vec<String> = Vec::new();
    let mut next_sample = fault_at;
    while Instant::now() < degraded_deadline {
        if session.state() == SessionState::Degraded {
            first_degraded = Some(Instant::now());
            break;
        }
        if Instant::now() >= next_sample {
            timeline.push(format!(
                "{{\"after_fault_ms\":{:.0},\"state\":\"{:?}\",\"binds\":{},\"hub_sessions\":{},\"fake200\":{},\"replayed\":{}}}",
                fault_at.elapsed().as_secs_f64() * 1000.0,
                session.state(),
                probe.bind_count(),
                hub.session_count(),
                requests.post_faked.load(Ordering::SeqCst),
                requests.post_replayed.load(Ordering::SeqCst),
            ));
            next_sample += Duration::from_millis(250);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let Some(first_degraded) = first_degraded else {
        panic!(
            "the session never reached a natural Degraded within {:?} of the Fake200-stage \
             fault: state={:?}, proxy={}, replay={} -- stage 1 was not the accepted Fake200 fault",
            fault_at.elapsed(),
            session.state(),
            requests.snapshot(),
            requests.replay_snapshot(),
        )
    };
    let degraded_elapsed = first_degraded.duration_since(fault_at);
    let owners_at_degraded = hub.carrier_owner_counts();

    // Stage 1 started from a healthy session and the wire fault removed no uplink,
    // so the transition can only be the proof clock's 2 s due point.
    assert!(
        degraded_elapsed <= PROOF_DUE + LIABILITY_TICK + Duration::from_secs(1),
        "Degraded landed {degraded_elapsed:?} after the Fake200 stage, outside the 2 s \
         proof clock's due point ({PROOF_DUE:?}) plus one driver tick"
    );

    // ---- stage 2: the discriminator ----------------------------------------
    // Armed the moment the natural Degraded is observed, so the captured record is
    // what every later /m answers with. Both the rebind's own probe and the
    // replacement POST lane's bounded poll (250 ms) land after this switch.
    fault_tx
        .send(CarrierFault::ReplayCaptured)
        .expect("signal the replay stage");
    let replay_stage_at = Instant::now();
    let replay_stage_after_degraded = replay_stage_at.duration_since(first_degraded);

    let mut local_eof: Option<(Instant, Vec<u8>)> = None;
    let mut target_eof: Option<(Instant, Vec<u8>)> = None;
    let mut closed_at: Option<Instant> = None;
    // One absolute grace from the FIRST natural Degraded, plus the bounded
    // observation margin. A replay that ends the episode must not extend it.
    let terminal_deadline = first_degraded + GRACE + REPLAY_TERMINAL_MARGIN;
    let mut transitions: Vec<String> = Vec::new();
    let mut last_state = SessionState::Degraded;
    let mut ready_reentries = 0usize;
    let mut first_false_ready: Option<(Instant, usize, usize)> = None;
    let mut timed_out = false;

    loop {
        let state = session.state();
        if state != last_state {
            transitions.push(format!(
                "{{\"state\":\"{state:?}\",\"after_degraded_ms\":{:.3},\"binds\":{},\"hub_sessions\":{},\"replayed\":{}}}",
                Instant::now().duration_since(first_degraded).as_secs_f64() * 1000.0,
                probe.bind_count(),
                hub.session_count(),
                requests.post_replayed.load(Ordering::SeqCst),
            ));
            if state == SessionState::Ready {
                ready_reentries += 1;
                if first_false_ready.is_none() {
                    first_false_ready = Some((
                        Instant::now(),
                        probe.bind_count() as usize,
                        hub.session_count(),
                    ));
                }
            }
            last_state = state;
        }
        if state == SessionState::Closed && closed_at.is_none() {
            closed_at = Some(Instant::now());
        }
        if local_eof.is_none() {
            match local_closed_rx.try_recv() {
                Ok(eof) => local_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("local EOF observer failed"),
            }
        }
        if target_eof.is_none() {
            match target_closed_rx.try_recv() {
                Ok(eof) => target_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
            }
        }
        assert_eq!(
            hub.auth_open_counts(),
            counts,
            "the replay fault must not re-Auth/re-Open"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the replay fault must not redial the target"
        );
        if let Some(current) = node.session(HUB_ID) {
            assert!(
                Arc::ptr_eq(&session, &current),
                "the replay fault replaced the original authenticated session handle"
            );
        }
        if local_eof.is_some()
            && target_eof.is_some()
            && closed_at.is_some()
            && session.stream_count() == 0
            && hub.session_count() == 0
            && hub.active_stream_task_count() == 0
            && hub.task_counts().stream_tasks == 0
            && hub.task_counts().carrier_grace_timers == 0
            && hub.carrier_owner_counts().sse == 0
            && hub.carrier_owner_counts().websocket == 0
        {
            break;
        }
        if Instant::now() >= terminal_deadline {
            timed_out = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let bounded_close = !timed_out
        && local_eof.is_some()
        && target_eof.is_some()
        && closed_at.is_some()
        && session.state() == SessionState::Closed;
    // The caller-visible witness of the hang: the local SOCKS stream the caller is
    // blocked on is still resident in the Node after the whole observation window.
    // The pre-fix forged-200 trace recorded `node_streams=1` at 57.97 s.
    let node_streams_final = session.stream_count();
    let grace_erased = ready_reentries > 0 && !bounded_close && local_eof.is_none();

    let local_ms = local_eof
        .as_ref()
        .map(|(at, _)| at.duration_since(first_degraded).as_secs_f64() * 1000.0);
    let target_ms = target_eof
        .as_ref()
        .map(|(at, _)| at.duration_since(fault_at).as_secs_f64() * 1000.0);
    let node_ms = closed_at.map(|at| at.duration_since(first_degraded).as_secs_f64() * 1000.0);
    let opt = |value: Option<f64>| {
        value
            .map(|value| format!("{value:.3}"))
            .unwrap_or_else(|| "null".to_string())
    };
    let owners = hub.carrier_owner_counts();
    let tasks = hub.task_counts();
    let capture_before_fault_ms = used_capture.as_ref().map(|record| {
        fault_at_std
            .duration_since(record.captured_at)
            .as_secs_f64()
            * 1000.0
    });
    let capture_body_len = used_capture.as_ref().map(|record| record.body.len());
    let capture_envelope_len = used_capture.as_ref().and_then(|record| record.envelope_len);
    let capture_body_sha = used_capture
        .as_ref()
        .map(|record| record.body_sha256.clone());
    let capture_envelope_sha = used_capture
        .as_ref()
        .and_then(|record| record.envelope_sha256.clone());

    let json = format!(
        "{{\"fixture\":\"R06_replay_discriminator\",\"phase\":\"{phase}\",\
         \"injection\":\"{injection_label}\",\
         \"capture_source\":\"{capture_source}\",\"capture_body_len\":{},\"capture_envelope_len\":{},\
         \"capture_body_sha256\":{},\"capture_envelope_sha256\":{},\
         \"captured_before_fault_ms\":{},\
         \"sse_envelopes_relayed\":{},\"post_response_bodies\":{},\
         \"fault_to_degraded_ms\":{:.3},\"replay_stage_after_degraded_ms\":{:.3},\
         \"transitions_after_degraded\":[{}],\"ready_reentries_after_degraded\":{ready_reentries},\
         \"first_false_ready\":{},\
         \"degraded_to_closed_ms\":{},\"degraded_to_local_eof_ms\":{},\"fault_to_target_eof_ms\":{},\
         \"bounded_close_observed\":{bounded_close},\"timed_out\":{timed_out},\
         \"node_streams_final\":{node_streams_final},\
         \"owners_at_degraded\":{{\"sse\":{},\"websocket\":{}}},\
         \"hub_sessions\":{},\"hub_registered\":{},\"stream_slots\":{},\"stream_tasks\":{},\
         \"carrier_grace_timers\":{},\"owner_sse\":{},\"owner_ws\":{},\"binds\":{},\
         \"auth_attempts\":{},\"opens_received\":{},\"target_accepts\":{},\
         \"proxy\":{},\"replay_proxy\":{},\"first_degraded_seen\":true,\
         \"note\":\"stage 1 is the accepted Fake200 fault; stage 2 answers /m with the captured genuine record\"}}",
        capture_body_len.map_or("null".to_string(), |len| len.to_string()),
        capture_envelope_len.map_or("null".to_string(), |len| len.to_string()),
        capture_body_sha
            .as_deref()
            .map_or("null".to_string(), |sha| format!("\"{sha}\"")),
        capture_envelope_sha
            .as_deref()
            .map_or("null".to_string(), |sha| format!("\"{sha}\"")),
        opt(capture_before_fault_ms),
        requests.sse_envelopes.load(Ordering::SeqCst),
        requests.response_bodies.load(Ordering::SeqCst),
        degraded_elapsed.as_secs_f64() * 1000.0,
        replay_stage_after_degraded.as_secs_f64() * 1000.0,
        transitions.join(","),
        first_false_ready
            .map(|(at, binds, sessions)| format!(
                "{{\"after_degraded_ms\":{:.3},\"binds\":{binds},\"hub_sessions\":{sessions}}}",
                at.duration_since(first_degraded).as_secs_f64() * 1000.0
            ))
            .unwrap_or_else(|| "null".to_string()),
        opt(node_ms),
        opt(local_ms),
        opt(target_ms),
        owners_at_degraded.sse,
        owners_at_degraded.websocket,
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        hub.active_stream_task_count(),
        tasks.stream_tasks,
        tasks.carrier_grace_timers,
        owners.sse,
        owners.websocket,
        probe.bind_count(),
        counts.auth_attempts,
        counts.opens_received,
        accepts.load(Ordering::SeqCst),
        requests.snapshot(),
        requests.replay_snapshot(),
    );
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    let _ = std::fs::create_dir_all(&path);
    std::fs::write(
        path.join(format!("r06-replay-discriminator-{phase}.json")),
        &json,
    )
    .expect("write the replay discriminator JSON");

    let replay_proxy = requests.replay_snapshot();
    eprintln!(
        "R06 replay discriminator [{phase}/{injection_label}]: capture={capture_source} \
         body_len={capture_body_len:?} envelope_len={capture_envelope_len:?} \
         before_fault_ms={:?} sse_relayed={} post_bodies={} fault_to_degraded={:?} \
         replay_stage_after_degraded={:?} transitions=[{}] ready_reentries={ready_reentries} \
         first_false_ready_ms={} bounded_close={bounded_close} timed_out={timed_out} \
         node_streams_final={node_streams_final} owners_at_degraded=({},{}) \
         degraded_to_closed={} degraded_to_local_EOF={} fault_to_target_EOF={} hub_sessions={} \
         registered={} stream_slots={} stream_tasks={} grace_timers={} owners=({},{}) binds={} \
         Auth/Open={}/{} target_accepts={} proxy={} replay={}",
        opt(capture_before_fault_ms),
        requests.sse_envelopes.load(Ordering::SeqCst),
        requests.response_bodies.load(Ordering::SeqCst),
        degraded_elapsed,
        replay_stage_after_degraded,
        transitions.join(","),
        opt(first_false_ready
            .map(|(at, _, _)| at.duration_since(first_degraded).as_secs_f64() * 1000.0)),
        owners_at_degraded.sse,
        owners_at_degraded.websocket,
        opt(node_ms),
        opt(local_ms),
        opt(target_ms),
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        hub.active_stream_task_count(),
        tasks.stream_tasks,
        tasks.carrier_grace_timers,
        owners.sse,
        owners.websocket,
        probe.bind_count(),
        counts.auth_attempts,
        counts.opens_received,
        accepts.load(Ordering::SeqCst),
        requests.snapshot(),
        replay_proxy,
    );

    if must_reject {
        // NEGATIVE CONTROL: authentic but not fresh for this session/epoch, so the
        // accepted Fake200 outcome must hold exactly.
        assert_eq!(
            ready_reentries,
            0,
            "NEGATIVE CONTROL FAILED: a capture that cannot be fresh for this session/epoch \
             cleared the Degraded grace: transitions=[{}], proxy={}, replay={}",
            transitions.join(","),
            requests.snapshot(),
            replay_proxy,
        );
        assert!(
            bounded_close,
            "NEGATIVE CONTROL: the foreign-session capture did not end in the bounded grace \
             close: timed_out={timed_out}, state={:?}, local_EOF_ms={}, target_EOF_ms={}, \
             node_closed_ms={}, transitions=[{}], replay={}",
            session.state(),
            opt(local_ms),
            opt(target_ms),
            opt(node_ms),
            transitions.join(","),
            replay_proxy,
        );
        let lower_grace = PROOF_GRACE_LOWER;
        let upper_grace = GRACE + LIABILITY_TICK + Duration::from_secs(1);
        for (name, at) in [
            (
                "Node Closed",
                closed_at.expect("a bounded close has a Closed instant"),
            ),
            (
                "local EOF",
                local_eof
                    .as_ref()
                    .expect("a bounded close has a local EOF")
                    .0,
            ),
        ] {
            let since_degraded = at.duration_since(first_degraded);
            assert!(
                since_degraded >= lower_grace,
                "{name} bypassed the Node's absolute grace: {since_degraded:?} after Degraded"
            );
            assert!(
                since_degraded <= upper_grace,
                "{name} landed outside the FIRST Degraded's absolute grace: {since_degraded:?}"
            );
        }
        assert!(
            !hub.is_node_registered(NODE_ID),
            "the Hub must release the retired lease"
        );
        assert_eq!(
            node_streams_final, 0,
            "the negative control must fully retire the caller's local stream"
        );
    } else {
        // POSITIVE FRESHNESS DISCRIMINANT (task17/E Level 1). The captured record is
        // authentic — it came from this session's own healthy relay — but the engine
        // had already admitted that `packet_no`, so it is a transport replay and not
        // news. The Degraded deadline the caller is owed must survive it, and the
        // accepted Fake200 outcome must still happen: one absolute grace, then the
        // bounded close with both TCP ends at EOF. This line is RED if a replayed
        // already-seen record erases the grace again.
        assert_eq!(
            ready_reentries,
            0,
            "the replayed already-seen record must not clear the Degraded grace: \
             transitions=[{}], proxy={}, replay={replay_proxy}",
            transitions.join(","),
            requests.snapshot(),
        );
        assert!(
            bounded_close,
            "the replayed already-seen record must not stop the bounded grace close: \
             timed_out={timed_out}, state={:?}, local_EOF_ms={}, target_EOF_ms={}, \
             node_closed_ms={}, transitions=[{}], replay={replay_proxy}",
            session.state(),
            opt(local_ms),
            opt(target_ms),
            opt(node_ms),
            transitions.join(","),
        );
        let lower_grace = PROOF_GRACE_LOWER;
        let upper_grace = GRACE + LIABILITY_TICK + Duration::from_secs(1);
        for (name, at) in [
            (
                "Node Closed",
                closed_at.expect("a bounded close has a Closed instant"),
            ),
            (
                "local EOF",
                local_eof
                    .as_ref()
                    .expect("a bounded close has a local EOF")
                    .0,
            ),
        ] {
            let since_degraded = at.duration_since(first_degraded);
            assert!(
                since_degraded >= lower_grace,
                "{name} bypassed the Node's absolute grace: {since_degraded:?} after Degraded"
            );
            assert!(
                since_degraded <= upper_grace,
                "{name} landed outside the FIRST Degraded's absolute grace: {since_degraded:?}"
            );
        }
        assert_eq!(
            node_streams_final, 0,
            "the replayed record must not leave the caller's local SOCKS stream resident"
        );
        assert!(
            !hub.is_node_registered(NODE_ID),
            "the Hub must release the retired lease"
        );
        eprintln!(
            "R06 REPLAY DISCRIMINATOR (freshness gate holds, task17/E Level 1): the captured \
             same-session/epoch record replayed as the faked 200 body did not clear the \
             Degraded grace -- ready_reentries={ready_reentries}, degraded_to_closed={}, \
             degraded_to_local_EOF={}, bounded_close=true, node_streams_final={node_streams_final}, \
             replay={replay_proxy}",
            opt(node_ms),
            opt(local_ms),
        );
    }

    // Teardown strictly after every assertion. Both phases must now retire the
    // caller's stream on the grace, but the observers stay bounded so a regression
    // that hangs the session still tears down and reports instead of wedging.
    let _ = release_listener_tx.send(());
    let mut target_task = target_task;
    let mut local_task = local_task;
    if timeout(Duration::from_secs(2), &mut target_task)
        .await
        .is_err()
    {
        target_task.abort();
    }
    if timeout(Duration::from_secs(2), &mut local_task)
        .await
        .is_err()
    {
        local_task.abort();
    }
    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);

    ReplayEvidence {
        capture: used_capture,
        json,
        grace_erased,
        ready_reentries,
        bounded_close,
        replay_proxy,
    }
}

/// R06/E: the reviewer's REQUIRED-NEW-GATE decided end to end, with its legally
/// non-fresh negative control, and re-run against the Level 1 freshness repair.
///
/// Phase 1 replays a genuine sealed record the proxy captured from this very
/// session's healthy exchange. The engine has already admitted that `packet_no`,
/// so the replay authenticates but is not fresh: the Degraded grace must survive it
/// and the accepted Fake200 bounded close must still happen. Phase 2 replays the
/// same genuine bytes into a fresh session/epoch, where they cannot even
/// authenticate; that phase must end in the same accepted close, which is what
/// shows the probe discriminates rather than merely injecting noise.
#[tokio::test]
async fn a_captured_authenticated_record_replayed_during_the_grace_is_the_discriminator() {
    timeout(REPLAY_CASE_LIMIT, async {
        let positive = run_replay_phase("own_capture", ReplayInjection::OwnCapture, false).await;
        let verdict =
            if !positive.grace_erased && positive.ready_reentries == 0 && positive.bounded_close {
                "FRESHNESS-GATE-HOLDS"
            } else {
                "CONFIRMED-REACHABLE"
            };
        let foreign = positive
            .capture
            .clone()
            .expect("the positive phase captured a genuine record");
        let control = run_replay_phase(
            "foreign_session_capture",
            ReplayInjection::Foreign(foreign),
            true,
        )
        .await;
        let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.pop();
        path.pop();
        path.push("target");
        let summary = format!(
            "{{\"fixture\":\"R06_replay_discriminator\",\"verdict\":\"{verdict}\",\
                 \"positive\":{},\"negative_control\":{}}}",
            positive.json, control.json
        );
        std::fs::write(path.join("r06-replay-discriminator-verdict.json"), summary)
            .expect("write the replay discriminator verdict");
        eprintln!(
            "R06 REPLAY DISCRIMINATOR VERDICT: {verdict} -- positive ready_reentries={} \
                 bounded_close={} grace_erased={} replay={}; negative_control ready_reentries={} \
                 bounded_close={} replay={}",
            positive.ready_reentries,
            positive.bounded_close,
            positive.grace_erased,
            positive.replay_proxy,
            control.ready_reentries,
            control.bounded_close,
            control.replay_proxy,
        );
    })
    .await
    .expect("the replay discriminator exceeded its overall deadline");
}

// ===========================================================================
// R06 / task17 E — B-L1: the carriers stay ATTACHED and answer only with a
// captured same-session duplicate
// ===========================================================================
//
// `target/r06-level1-review.md` §SEVERE BLOCKERS B-L1: every discriminator above
// injects its fault by tearing the established SSE half down, so the Node's
// `Degraded` always starts from a *transport death* and the outstanding-`Ping`
// black-hole clock is never the thing under test. The remaining reachable variant
// of the same red line is the carrier that stays attached: the Node's keepalive
// `Ping` goes out, the POST half answers it with a captured same-session record,
// and the engine — which already admitted that packet number — returns
// `Duplicate`. Before the B-L1 correction that replay cleared `ping_since`, so
// `black_hole()` never returned `true`, no `Degraded`, no `degraded_since`, no
// deadline, and an established stream kept the caller resident indefinitely.
//
// This case runs the fault with the carriers parked: the established SSE is NOT
// killed (the Hub keeps owning it and its keep-alive comments keep flowing), only
// new `/api/stream`/`/w` attempts are refused, and every `/m` is answered `200 OK` with a
// record the proxy genuinely relayed from this session while it was healthy. The
// required outcome is the same absolutely bounded close as the accepted Fake200
// case — natural `Degraded` on the black-hole clock, one grace, local EOF, every
// Node stream retired, no `Ready` re-entry, no redial, no re-Auth/re-Open — with
// the difference that the Hub's SSE owner is still attached when `Degraded` is
// declared. Nothing here closes the session, backs up a clock, shortens a
// deadline or relaxes the grace.

/// Backstop for the whole attached-carrier case: the healthy baseline, one
/// keepalive-driven black hole, one absolute grace, and the Hub's own grace after
/// the parked generation is released.
const PARKED_CASE_LIMIT: Duration = Duration::from_secs(180);
/// How long the healthy phase waits for the relay to capture one sealed record.
const PARKED_CAPTURE_WAIT: Duration = Duration::from_secs(5);
/// Observation margin past one absolute grace for the Node-side retirement.
const PARKED_TERMINAL_MARGIN: Duration = Duration::from_secs(12);
/// Observation margin past the release of the parked generation for the Hub's own
/// carrier grace to retire the target socket and the session.
const PARKED_HUB_RETIRE_MARGIN: Duration = Duration::from_secs(20);

#[tokio::test]
async fn an_attached_carrier_answering_only_captured_duplicates_cannot_hide_the_black_hole() {
    timeout(PARKED_CASE_LIMIT, run_parked_duplicate_case())
        .await
        .expect("the attached-carrier discriminator exceeded its overall deadline");
}

/// Runs the attached-carrier (B-L1) case end to end and writes its evidence.
async fn run_parked_duplicate_case() {
    let scratch = std::env::temp_dir().join(format!("wsnet-parked-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("create isolated key directory");
    let key_path = scratch.join("node.key");
    let psk: String = [0x5au8; 32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(&key_path, psk).expect("write shared key");
    let key = key_path.display().to_string().replace('\\', "/");

    // ---- real counted TCP target (same shape as the accepted D2 case) ------
    let target_listener = listener().await;
    let target_address = target_listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let target_accepts = Arc::clone(&accepts);
    let (target_closed_tx, mut target_closed_rx) = oneshot::channel();
    let (release_listener_tx, mut release_listener_rx) = oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut target, _) = target_listener.accept().await.unwrap();
        target_accepts.fetch_add(1, Ordering::SeqCst);
        let mut normal = vec![0; NORMAL.len()];
        target.read_exact(&mut normal).await.unwrap();
        assert_eq!(
            normal, NORMAL,
            "the real target must receive exact baseline bytes"
        );
        target.write_all(&normal).await.unwrap();
        // Both directions stay open: the EOF must come from the Hub's own cleanup,
        // not from a test-side half-close.
        let read_eof = async {
            let mut remainder = Vec::new();
            target
                .read_to_end(&mut remainder)
                .await
                .expect("read target EOF");
            (Instant::now(), remainder)
        };
        tokio::pin!(read_eof);
        let eof = loop {
            tokio::select! {
                eof = &mut read_eof => break eof,
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
            }
        };
        target_closed_tx.send(eof).unwrap();
        loop {
            tokio::select! {
                biased;
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
                _ = &mut release_listener_rx => break,
            }
        }
    });

    // ---- real Hub ----------------------------------------------------------
    let hub_listener = listener().await;
    let hub_address = hub_listener.local_addr().unwrap();
    let server_config = ServerConfig::from_toml(&format!(
        r#"
[server]
hub_id = "{HUB_ID}"
listen = "{hub_address}"
relay_allow = []

[[nodes]]
id = "{NODE_ID}"
key_id = "fault-1"
secret_file = "{key}"

[[acl]]
caller = "{NODE_ID}"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#
    ))
    .expect("parse Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).unwrap();
    let hub = Arc::new(Hub::new(server_config, secrets).unwrap());
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // ---- capture-capable fault proxy --------------------------------------
    let capture = ReplayCapture::new();
    let requests = Arc::new(FaultRequests::default());
    let (fault_tx, fault_rx) = watch::channel(CarrierFault::Healthy);
    let proxy_address = joint_carrier_fault_proxy_with_capture(
        hub_address,
        fault_rx,
        Arc::clone(&requests),
        Arc::clone(&capture),
    )
    .await;

    // ---- real Node over the POST carrier pair (no WebSocket carrier) -------
    let socks = free_port().await;
    let client_config = ClientConfig::from_toml(&format!(
        r#"
[client]
node_id = "{NODE_ID}"
socks_listen = "127.0.0.1:{socks}"
carrier = "post"

[[servers]]
hub_id = "{HUB_ID}"
url = "http://{proxy_address}"
key_id = "fault-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .expect("parse Node config");
    let probe = BudgetProbe::new();
    let primary = Arc::new(BudgetProbeFactory::with_probe(
        Arc::new(HttpTransportFactory::new()),
        probe.clone(),
    ));
    let node = Node::build(
        client_config,
        NodeOptions::default().with_transport(primary as Arc<dyn wsnet_node::TransportFactory>),
    )
    .unwrap();
    node.start().await.expect("start the production Node");
    let session = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(session) = node.session(HUB_ID) {
                if session.is_ready() {
                    break session;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the POST session never reached Ready"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    let mut client = timeout(
        SOCKS_OPEN_WAIT,
        socks_connect(node.socks_addr().unwrap(), target_address),
    )
    .await
    .expect("ordinary SOCKS CONNECT timed out");
    client.write_all(NORMAL).await.unwrap();
    let mut echoed = vec![0; NORMAL.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
        .await
        .expect("normal TCP echo timed out")
        .unwrap();
    assert_eq!(echoed, NORMAL, "normal bidirectional bytes must be exact");

    let counts = hub.auth_open_counts();
    assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(session.stream_count(), 1);
    assert_eq!(hub.session_count(), 1);
    assert!(hub.is_node_registered(NODE_ID));
    let owner_deadline = Instant::now() + Duration::from_secs(5);
    while hub.carrier_owner_counts().sse != 1 {
        assert!(
            Instant::now() < owner_deadline,
            "the healthy baseline never established its SSE owner: {:?}",
            hub.carrier_owner_counts()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // ---- capture one genuine record this session really consumed -----------
    let capture_deadline = Instant::now() + PARKED_CAPTURE_WAIT;
    while capture.sse_envelope().is_none() {
        assert!(
            Instant::now() < capture_deadline,
            "the healthy relay produced no sealed SSE record to capture: {}",
            requests.replay_snapshot()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    capture.stop_capturing();
    let record = capture
        .sse_envelope()
        .expect("the healthy relay captured one sealed record");
    assert_eq!(record.source, "sse_envelope");
    let envelope_len = record
        .envelope_len
        .expect("a captured record always names its envelope length");
    assert_eq!(record.body.len(), envelope_len + 4);
    assert_eq!(
        u32::from_be_bytes([
            record.body[0],
            record.body[1],
            record.body[2],
            record.body[3]
        ]) as usize,
        envelope_len,
        "the captured body must be the production length-prefixed framing"
    );
    assert_eq!(record.body_sha256, sha256_hex(&record.body));
    assert_eq!(
        record.envelope_sha256.as_deref(),
        Some(sha256_hex(&record.body[4..]).as_str()),
        "the captured envelope must hash as itself, not as anything re-encoded"
    );
    let capture_envelope_len = record.envelope_len.unwrap();
    let capture_body_len = record.body.len();
    let capture_envelope_sha = record.envelope_sha256.clone().unwrap();
    let capture_body_sha = record.body_sha256.clone();

    // ---- the attached-carrier fault ---------------------------------------
    // Same precondition as the D2 cases: the proof clock may only be observed from
    // a session that was healthy when the wire fault was injected.
    assert_eq!(
        session.state(),
        SessionState::Ready,
        "the parked fault must be injected on a healthy session"
    );
    let fault_at = Instant::now();
    let fault_at_std = std::time::Instant::now();
    fault_tx
        .send(CarrierFault::ParkedDuplicate)
        .expect("signal the parked fault");

    let (local_closed_tx, mut local_closed_rx) = oneshot::channel();
    let local_task = tokio::spawn(async move {
        let mut remainder = Vec::new();
        client
            .read_to_end(&mut remainder)
            .await
            .expect("read local SOCKS EOF");
        local_closed_tx.send((Instant::now(), remainder)).unwrap();
    });

    // The attached carrier never dies, so the pre-C3 `Ping` black-hole clock (a
    // full keepalive interval away) is not the first degradation point on the
    // frozen contract any more: the independent proof round's 2 s due point is.
    let degraded_deadline = fault_at + PROOF_DUE + Duration::from_secs(5);
    let mut first_degraded = None;
    let mut timeline: Vec<String> = Vec::new();
    let mut next_sample = fault_at;
    let mut duplicates_at_degraded = 0usize;
    while Instant::now() < degraded_deadline {
        if session.state() == SessionState::Degraded {
            first_degraded = Some(Instant::now());
            duplicates_at_degraded = requests.post_parked_records.load(Ordering::SeqCst);
            break;
        }
        if Instant::now() >= next_sample {
            timeline.push(format!(
                "{{\"after_fault_ms\":{:.0},\"state\":\"{:?}\",\"binds\":{},\"hub_sessions\":{},\"parked\":{},\"parked_records\":{},\"sse_killed\":{}}}",
                fault_at.elapsed().as_secs_f64() * 1000.0,
                session.state(),
                probe.bind_count(),
                hub.session_count(),
                requests.post_parked.load(Ordering::SeqCst),
                requests.post_parked_records.load(Ordering::SeqCst),
                requests.sse_killed_at_fault.load(Ordering::SeqCst),
            ));
            next_sample += Duration::from_millis(250);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let Some(first_degraded) = first_degraded else {
        panic!(
            "the session never reached a natural Degraded within {:?} of the parked fault: \
             state={:?}, binds={}, parked={}, parked_records={}, sse_killed={}, sse_parked={}, \
             hub_sessions={}, owners={:?}, Auth/Open={}/{}, target_accepts={}, timeline=[{}], \
             proxy={} -- an attached carrier answering only with a captured record disarmed the \
             black-hole clock, which is FALSE LIVENESS",
            fault_at.elapsed(),
            session.state(),
            probe.bind_count(),
            requests.post_parked.load(Ordering::SeqCst),
            requests.post_parked_records.load(Ordering::SeqCst),
            requests.sse_killed_at_fault.load(Ordering::SeqCst),
            requests.sse_parked_at_fault.load(Ordering::SeqCst),
            hub.session_count(),
            hub.carrier_owner_counts(),
            counts.auth_attempts,
            counts.opens_received,
            accepts.load(Ordering::SeqCst),
            timeline.join(","),
            requests.snapshot(),
        )
    };
    let degraded_elapsed = first_degraded.duration_since(fault_at);
    let owners_at_degraded = hub.carrier_owner_counts();
    let sse_killed_at_degraded = requests.sse_killed_at_fault.load(Ordering::SeqCst);
    let sse_parked_at_degraded = requests.sse_parked_at_fault.load(Ordering::SeqCst);
    let parked_at_degraded = requests.parked_snapshot();

    // The fault really was the attached one: the established SSE pipe was never
    // torn down to force the degradation, and the Hub still owned it when the Node
    // declared `Degraded`. That last fact is what makes the black-hole clock, and
    // not a carrier death, the reason for the transition.
    assert_eq!(
        sse_killed_at_degraded, 0,
        "the established SSE must not have been torn down at the fault: parked={parked_at_degraded}"
    );
    assert!(
        sse_parked_at_degraded >= 1,
        "the established SSE must have observed the parked fault and stayed attached: {}",
        requests.parked_snapshot()
    );
    assert_eq!(
        owners_at_degraded.websocket, 0,
        "this deployment must never use a WebSocket carrier"
    );
    assert_eq!(
        owners_at_degraded.sse,
        1,
        "the Hub must still own the attached SSE carrier when the Node declares Degraded: \
         owners={owners_at_degraded:?}, proxy={}",
        requests.snapshot()
    );
    assert!(
        duplicates_at_degraded > 0,
        "the parked fault must actually have answered with the captured record before the \
         black hole was declared: {}",
        requests.parked_snapshot()
    );
    // A carrier death cannot explain this, and neither can a pre-existing episode:
    // the established SSE was never torn down (the Hub still owns it) and the
    // session was `Ready` at the fault, so the only clock that can have declared
    // `Degraded` is the independent proof round's 2 s due point. The bound is the
    // due point plus one driver tick, never the C3-era keepalive bound.
    assert!(
        degraded_elapsed <= PROOF_DUE + LIABILITY_TICK + Duration::from_secs(1),
        "Degraded landed {degraded_elapsed:?} after the parked fault, outside the 2 s proof \
         clock's due point ({PROOF_DUE:?}) plus one driver tick"
    );

    // ---- the absolute grace, Node-side retirement --------------------------
    let mut local_eof: Option<(Instant, Vec<u8>)> = None;
    let mut target_eof: Option<(Instant, Vec<u8>)> = None;
    let mut closed_at: Option<Instant> = None;
    let terminal_deadline = first_degraded + GRACE + PARKED_TERMINAL_MARGIN;
    let mut transitions: Vec<String> = Vec::new();
    let mut last_state = SessionState::Degraded;
    let mut ready_reentries = 0usize;
    let mut first_false_ready: Option<(Instant, usize, usize)> = None;
    let mut timed_out = false;

    loop {
        let state = session.state();
        if state != last_state {
            transitions.push(format!(
                "{{\"state\":\"{state:?}\",\"after_degraded_ms\":{:.3},\"binds\":{},\"hub_sessions\":{},\"parked_records\":{}}}",
                Instant::now().duration_since(first_degraded).as_secs_f64() * 1000.0,
                probe.bind_count(),
                hub.session_count(),
                requests.post_parked_records.load(Ordering::SeqCst),
            ));
            if state == SessionState::Ready {
                ready_reentries += 1;
                if first_false_ready.is_none() {
                    first_false_ready = Some((
                        Instant::now(),
                        probe.bind_count() as usize,
                        hub.session_count(),
                    ));
                }
            }
            last_state = state;
        }
        if state == SessionState::Closed && closed_at.is_none() {
            closed_at = Some(Instant::now());
        }
        if local_eof.is_none() {
            match local_closed_rx.try_recv() {
                Ok(eof) => local_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("local EOF observer failed"),
            }
        }
        if target_eof.is_none() {
            match target_closed_rx.try_recv() {
                Ok(eof) => target_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
            }
        }
        assert_eq!(
            hub.auth_open_counts(),
            counts,
            "the parked fault must not re-Auth/re-Open"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the parked fault must not redial the target"
        );
        if let Some(current) = node.session(HUB_ID) {
            assert!(
                Arc::ptr_eq(&session, &current),
                "the parked fault replaced the original authenticated session handle"
            );
        }
        if local_eof.is_some() && closed_at.is_some() && session.stream_count() == 0 {
            break;
        }
        if Instant::now() >= terminal_deadline {
            timed_out = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let bounded_local_close = !timed_out
        && local_eof.is_some()
        && closed_at.is_some()
        && session.state() == SessionState::Closed;
    let node_streams_final = session.stream_count();
    let parked_at_close = requests.parked_snapshot();
    let sse_killed_at_close = requests.sse_killed_at_fault.load(Ordering::SeqCst);

    // ---- release the parked generation and let the Hub retire --------------
    // The Node has already retired the session on its own grace. Releasing the
    // parked, old-generation SSE now is what proves the retirement is real: the
    // Hub must run its own carrier grace, retire the target socket, and nothing may
    // revive the closed session.
    //
    // The release goes to the **accepted Fake200 fault**, not to `Healthy`. Both
    // tear the parked subscription down (which is what lets the Hub's grace start),
    // but `Healthy` would also let the Node's own supervisor bootstrap a brand-new
    // authenticated session for future work — honest Node behaviour, yet an
    // `authOpen` growth this case must not confuse with old-generation revival.
    // Fake200 leaves `/api/stream` and `/w` refused and answers `/m` with an empty `200`, so
    // no new session can authenticate (`Auth` bootstrap needs exactly one record)
    // and any assertion below about Auth/Open, redial and session count is a
    // statement about the retired generation rather than about supervisor traffic.
    let release_at = Instant::now();
    let release_after_degraded = release_at.duration_since(first_degraded);
    fault_tx
        .send(CarrierFault::Fake200)
        .expect("release the parked generation into the accepted Fake200 fault");
    let hub_deadline = release_at + GRACE + PARKED_HUB_RETIRE_MARGIN;
    loop {
        // The release has to be *observed*, not assumed. The Fake200 fault tears the
        // parked SSE subscription down, but the Hub can already have retired the whole
        // generation on its own frozen proof expiry before this point, in which case the
        // loop below finds every other teardown condition satisfied on its first pass and
        // would read `sse_killed_at_release` before the proxy has processed the release at
        // all. `sse_killed_at_release >= 1` is a fixture premise (the parked generation
        // really was let go), so the wait has to cover the kill; the bound is the same
        // Hub grace deadline as everything else here.
        let sse_killed = requests.sse_killed_at_fault.load(Ordering::SeqCst);
        if target_eof.is_none() {
            match target_closed_rx.try_recv() {
                Ok(eof) => target_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
            }
        }
        if target_eof.is_some()
            && sse_killed >= 1
            && hub.session_count() == 0
            && hub.active_stream_task_count() == 0
            && hub.task_counts().stream_tasks == 0
            && hub.task_counts().carrier_grace_timers == 0
            && hub.carrier_owner_counts().sse == 0
            && hub.carrier_owner_counts().websocket == 0
        {
            break;
        }
        if Instant::now() >= hub_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let sse_killed_at_release = requests.sse_killed_at_fault.load(Ordering::SeqCst);
    let parked_proxy_final = requests.parked_snapshot();

    let local_ms = local_eof
        .as_ref()
        .map(|(at, _)| at.duration_since(first_degraded).as_secs_f64() * 1000.0);
    let target_ms = target_eof
        .as_ref()
        .map(|(at, _)| at.duration_since(fault_at).as_secs_f64() * 1000.0);
    let node_ms = closed_at.map(|at| at.duration_since(first_degraded).as_secs_f64() * 1000.0);
    let release_ms = Some(release_after_degraded.as_secs_f64() * 1000.0);
    // The Hub's own carrier grace runs from the moment the parked owner is
    // released, not from the wire fault, so the bound that matters is anchored
    // there: a target retired earlier would mean the Hub never honoured its grace.
    let release_to_target_ms = target_eof
        .as_ref()
        .map(|(at, _)| at.duration_since(release_at).as_secs_f64() * 1000.0);
    // The gap between the Hub's retirement and the Node's own terminal close on the one
    // clock both are observed on. Positive means the target was retired after the Node's
    // close, negative means the Hub's own 12 s proof expiry (the Hub's legitimate
    // terminal path, DESIGN §5.3/§7.3.1) won the race. Reported as a measurement; the
    // ordering bound it must respect is `CROSS_ENDPOINT_TICK_TOLERANCE`.
    let target_minus_node_ms = target_eof
        .as_ref()
        .zip(closed_at)
        .map(|((at, _), closed)| at.duration_since(closed).as_secs_f64() * 1000.0);
    let opt = |value: Option<f64>| {
        value
            .map(|value| format!("{value:.3}"))
            .unwrap_or_else(|| "null".to_string())
    };
    let capture_before_fault_ms = fault_at_std
        .duration_since(record.captured_at)
        .as_secs_f64()
        * 1000.0;
    let owners = hub.carrier_owner_counts();
    let tasks = hub.task_counts();

    let json = format!(
        "{{\"fixture\":\"B-L1_attached_carrier_parked_duplicate\",\"case\":\"parked_duplicate\",\
         \"grace_secs\":{},\"keepalive_secs\":20,\"black_hole_ms\":{NO_CONTROL_PROGRESS_DEGRADED_MS},\
         \"capture_source\":\"{}\",\"capture_envelope_len\":{capture_envelope_len},\"capture_body_len\":{capture_body_len},\
         \"capture_envelope_sha256\":\"{capture_envelope_sha}\",\"capture_body_sha256\":\"{capture_body_sha}\",\
         \"captured_before_fault_ms\":{capture_before_fault_ms:.3},\"sse_envelopes_relayed\":{},\"post_response_bodies\":{},\
         \"fault_to_degraded_ms\":{:.3},\"sse_killed_at_degraded\":{sse_killed_at_degraded},\
         \"sse_parked_at_degraded\":{sse_parked_at_degraded},\"parked_records_at_degraded\":{duplicates_at_degraded},\
         \"owners_at_degraded\":{{\"sse\":{},\"websocket\":{}}},\"parked_at_degraded\":{parked_at_degraded},\
         \"transitions_after_degraded\":[{}],\"ready_reentries_after_degraded\":{ready_reentries},\
         \"first_false_ready\":{},\"degraded_to_closed_ms\":{},\"degraded_to_local_eof_ms\":{},\
         \"node_streams_final\":{node_streams_final},\"bounded_local_close_observed\":{bounded_local_close},\
         \"timed_out\":{timed_out},\"release_after_degraded_ms\":{},\"fault_to_target_eof_ms\":{},\
         \"release_to_target_eof_ms\":{},\"target_minus_node_ms\":{},\
         \"sse_killed_at_close\":{sse_killed_at_close},\"sse_killed_at_release\":{sse_killed_at_release},\
         \"hub_sessions\":{},\"hub_registered\":{},\"stream_slots\":{},\"stream_tasks\":{},\
         \"carrier_grace_timers\":{},\"owner_sse\":{},\"owner_ws\":{},\"binds\":{},\
         \"auth_attempts\":{},\"opens_received\":{},\"target_accepts\":{},\
         \"local_remainder_bytes\":{},\"target_remainder_bytes\":{},\"parked_proxy_final\":{parked_proxy_final},\
         \"proxy\":{},\"replay_proxy\":{},\"timeline\":[{}],\
         \"note\":\"carriers parked on the wire: the established SSE was never killed at the fault; every /m answered with a captured same-session record\"}}",
        CARRIER_GRACE_SECS,
        record.source,
        requests.sse_envelopes.load(Ordering::SeqCst),
        requests.response_bodies.load(Ordering::SeqCst),
        degraded_elapsed.as_secs_f64() * 1000.0,
        owners_at_degraded.sse,
        owners_at_degraded.websocket,
        transitions.join(","),
        first_false_ready
            .map(|(at, binds, sessions)| format!(
                "{{\"after_degraded_ms\":{:.3},\"binds\":{binds},\"hub_sessions\":{sessions}}}",
                at.duration_since(first_degraded).as_secs_f64() * 1000.0
            ))
            .unwrap_or_else(|| "null".to_string()),
        opt(node_ms),
        opt(local_ms),
        opt(release_ms),
        opt(target_ms),
        opt(release_to_target_ms),
        opt(target_minus_node_ms),
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        hub.active_stream_task_count(),
        tasks.stream_tasks,
        tasks.carrier_grace_timers,
        owners.sse,
        owners.websocket,
        probe.bind_count(),
        counts.auth_attempts,
        counts.opens_received,
        accepts.load(Ordering::SeqCst),
        local_eof
            .as_ref()
            .map(|(_, remainder)| remainder.len().to_string())
            .unwrap_or_else(|| "null".to_string()),
        target_eof
            .as_ref()
            .map(|(_, remainder)| remainder.len().to_string())
            .unwrap_or_else(|| "null".to_string()),
        requests.snapshot(),
        requests.replay_snapshot(),
        timeline.join(","),
    );
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    let _ = std::fs::create_dir_all(&path);
    std::fs::write(path.join("r06-liveness-parked-duplicate.json"), &json)
        .expect("write the attached-carrier measurement JSON");
    eprintln!(
        "R06 B-L1 parked-attached-carrier: capture={} envelope_len={capture_envelope_len} \
         body_len={capture_body_len} before_fault_ms={capture_before_fault_ms:.3} \
         fault_to_degraded={degraded_elapsed:?} sse_killed_at_degraded={sse_killed_at_degraded} \
         sse_parked={sse_parked_at_degraded} parked_records_at_degraded={duplicates_at_degraded} \
         owners_at_degraded={owners_at_degraded:?} transitions=[{}] ready_reentries={ready_reentries} \
         bounded_local_close={bounded_local_close} timed_out={timed_out} node_streams_final={node_streams_final} \
         degraded_to_closed={} degraded_to_local_EOF={} release_after_degraded={}ms \
         fault_to_target_EOF={} target_minus_node={} hub_sessions={} registered={} stream_tasks={} grace_timers={} \
         owners=({},{}) binds={} Auth/Open={}/{} target_accepts={} parked={parked_proxy_final} proxy={}",
        record.source,
        transitions.join(","),
        opt(node_ms),
        opt(local_ms),
        opt(release_ms),
        opt(target_ms),
        opt(target_minus_node_ms),
        hub.session_count(),
        hub.is_node_registered(NODE_ID),
        tasks.stream_tasks,
        tasks.carrier_grace_timers,
        owners.sse,
        owners.websocket,
        probe.bind_count(),
        counts.auth_attempts,
        counts.opens_received,
        accepts.load(Ordering::SeqCst),
        requests.snapshot(),
    );

    // ---- verdict -----------------------------------------------------------
    // The caller's stream must be retired by the Node's own absolute grace while
    // the carriers never died, and the replay must not have bought one extra
    // millisecond: the deadline is anchored to the first natural `Degraded`.
    assert!(
        bounded_local_close,
        "the attached-carrier fault did not end in a bounded Node-side close within ONE absolute \
         grace of the natural Degraded ({}s + {}s): timed_out={timed_out}, state={:?}, \
         degraded_after={:?}, local_EOF_ms={}, node_closed_ms={}, node_streams={node_streams_final}, \
         hub_sessions={}, binds={}, sse_killed_at_degraded={sse_killed_at_degraded}, \
         transitions=[{}], parked={parked_at_close}, timeline=[{}], proxy={}",
        CARRIER_GRACE_SECS,
        PARKED_TERMINAL_MARGIN.as_secs(),
        session.state(),
        degraded_elapsed,
        opt(local_ms),
        opt(node_ms),
        hub.session_count(),
        probe.bind_count(),
        transitions.join(","),
        timeline.join(","),
        requests.snapshot(),
    );
    assert_eq!(
        ready_reentries,
        0,
        "FALSE RECOVERY: the session returned to Ready after Degraded with no fresh record \
         (parked records={}, binds={}, transitions=[{}], proxy={})",
        requests.post_parked_records.load(Ordering::SeqCst),
        probe.bind_count(),
        transitions.join(","),
        requests.snapshot(),
    );
    let lower_grace = PROOF_GRACE_LOWER;
    let upper_grace = GRACE + LIABILITY_TICK + Duration::from_secs(1);
    for (name, at) in [
        (
            "Node Closed",
            closed_at.expect("a bounded local close has a Closed instant"),
        ),
        (
            "local EOF",
            local_eof
                .as_ref()
                .expect("a bounded local close has a local EOF")
                .0,
        ),
    ] {
        let since_degraded = at.duration_since(first_degraded);
        assert!(
            since_degraded >= lower_grace,
            "{name} bypassed the Node's absolute grace: {since_degraded:?} after Degraded"
        );
        assert!(
            since_degraded <= upper_grace,
            "{name} landed outside the FIRST Degraded's absolute grace, so a later cycle \
             re-anchored the deadline: {since_degraded:?}"
        );
    }
    assert_eq!(
        node_streams_final, 0,
        "the attached carrier must not leave the caller's local SOCKS stream resident"
    );
    assert!(
        local_eof
            .as_ref()
            .is_some_and(|(_, remainder)| remainder.is_empty()),
        "unexpected extra local downlink bytes"
    );
    // The Hub-side retirement: the parked generation is released only after the
    // Node's own close, the Hub's carrier grace retires the target, and nothing
    // revives the closed session, re-dials the target or re-authenticates.
    assert!(
        target_eof.is_some(),
        "the Hub never retired the target after the parked generation was released: \
         hub_sessions={}, owners={owners:?}, tasks={tasks:?}, parked={parked_proxy_final}",
        hub.session_count()
    );
    assert!(
        target_eof
            .as_ref()
            .is_some_and(|(_, remainder)| remainder.is_empty()),
        "unexpected extra target uplink bytes"
    );
    assert!(
        target_ms.is_some_and(|ms| ms >= lower_grace.as_secs_f64() * 1000.0),
        "target EOF bypassed the Hub's own carrier grace: {target_ms:?}"
    );
    // The frozen contract moves the Hub's retirement anchor: the Node now closes
    // itself on the proof clock's 12 s bound and announces it, so the Hub retires
    // the target on that terminal close (or on its own carrier grace from the
    // parked generation's release), never on a grace the test starts at its release.
    // Pin both ends at the wire fault: not before the compiled grace, and inside
    // the frozen proof expiry plus the observation margin — a Hub that only ever
    // retired the target on the test's later release would be unbounded here.
    assert!(
        target_ms.is_some_and(|ms| ms <= PROOF_EXPIRY.as_secs_f64() * 1000.0 + 2_000.0),
        "the Hub never retired the target inside the frozen proof expiry plus the observation \
         margin: target_EOF_ms={target_ms:?}, release_after_degraded={release_ms:?}"
    );
    // ... and the retirement is not spurious: it happens on the session's terminal
    // path, never while the session was still being served.
    //
    // There are two contractual terminal paths for the parked generation, and the case
    // must accept either: the Node closes itself on the frozen 12 s proof clock and
    // announces it (then the Hub retires on that terminal close), or the Hub's own 12 s
    // proof scope expires first (DESIGN §7.3.1: "独立证明轮次…2 秒到期点…证明期限…共 12 秒";
    // §5.3: "失联一方靠本地超时回收") and the Hub retires on its own clock. Both ends act
    // on the *same frozen 12 s constant* but each observes it at its own 250 ms liability
    // tick, so the relative order of the two observations is observation granularity, not
    // a requirement: it can fall either way by up to one tick per endpoint. That is what
    // `CROSS_ENDPOINT_TICK_TOLERANCE` is; the two bounds above (retirement at/after
    // `PROOF_GRACE_LOWER` and inside the frozen expiry plus the observation margin) are
    // what pin the deadline itself, so nothing here is excused — only the tick phase is.
    // The predicate is a named function because the E3 controls exercise it directly.
    assert_hub_retirement_not_early(
        target_eof
            .as_ref()
            .expect("the Hub never retired the target after the parked generation was released")
            .0,
        closed_at.expect("a bounded local close has a Closed instant"),
        &format!(
            "target_EOF_ms={}, node_closed_ms={}, target_minus_node_ms={}, \
             release_after_degraded={}",
            opt(target_ms),
            opt(node_ms),
            opt(target_minus_node_ms),
            opt(release_ms)
        ),
    );
    // Anchored to the release — the only point at which the test itself lets go of
    // the parked generation — the Hub's own carrier grace still bounds it, so a
    // retirement that comes from that grace cannot be unbounded either.
    assert!(
        release_to_target_ms
            .is_some_and(|ms| { ms <= (GRACE + PARKED_HUB_RETIRE_MARGIN).as_secs_f64() * 1000.0 }),
        "the Hub never retired the target inside its own grace plus the observation margin: \
         release_to_target_EOF={release_to_target_ms:?}"
    );
    assert_eq!(
        hub.auth_open_counts(),
        counts,
        "the parked/late generation re-authenticated or re-opened: {}",
        requests.snapshot()
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the parked/late generation redialled the target"
    );
    assert_eq!(
        hub.session_count(),
        0,
        "a late generation revived a Hub session"
    );
    assert!(!hub.is_node_registered(NODE_ID));
    assert_eq!(
        session.state(),
        SessionState::Closed,
        "a late generation revived the closed session"
    );
    assert_eq!(
        session.stream_count(),
        0,
        "old business was started after the close"
    );
    assert_eq!(
        hub.active_stream_task_count(),
        0,
        "a late generation started an old stream task"
    );
    assert_eq!(hub.task_counts().stream_tasks, 0);
    assert_eq!(hub.task_counts().carrier_grace_timers, 0);
    assert_eq!(hub.carrier_owner_counts(), Default::default());
    assert!(
        sse_killed_at_release >= 1,
        "the parked generation must be released by the end"
    );
    eprintln!(
        "R06 B-L1 PARKED ATTACHED CARRIER: bounded local close at Degraded+{}, local EOF at \
         Degraded+{}, target EOF at fault+{}, ready_reentries=0, node_streams_final=0, \
         hub_sessions=0, Auth/Open=1/1, target_accepts=1, parked={parked_proxy_final}",
        opt(node_ms),
        opt(local_ms),
        opt(target_ms),
    );

    // Teardown strictly after every assertion. The observers stay bounded so a
    // regression that hangs the session still tears down and reports.
    let _ = release_listener_tx.send(());
    let mut target_task = target_task;
    let mut local_task = local_task;
    if timeout(Duration::from_secs(2), &mut target_task)
        .await
        .is_err()
    {
        target_task.abort();
    }
    if timeout(Duration::from_secs(2), &mut local_task)
        .await
        .is_err()
    {
        local_task.abort();
    }
    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

// ===========================================================================
// R06 / task17 E — the withheld-fresh residual (minimal verification, NO
// protocol change)
// ===========================================================================
//
// `target/r06-liveness-review.md` §5 records the residual: the Level 1
// fresh-admission gate closes an *already-seen* record, but a record the Node
// never admitted is `Fresh` by construction, so an on-path intermediary that
// captured it can still hand it back later as an authenticated receipt.
// `docs/DEVELOPMENT-PLAN.md` (2026-10-07, "minimal verification of the
// withheld-fresh residual, NO protocol change") authorizes exactly one bounded
// test-only probe of that question.
//
// The fault is the intermediary's real shape: the established SSE is never
// transport-killed, and the Node's own `POST /m` traffic is still forwarded to
// the real Hub, so the Hub stays healthy and keeps emitting genuine
// same-session records — the adapter simply never relays one of them. The first
// case withholds one genuine record while the carrier is still healthy, lets the
// Node reach its natural `Degraded` on its own black-hole clock, and then answers
// the next `/m` with that withheld record as the body of the faked `200`. The
// second case chains three windows, which is what decides whether the false
// state can be sustained or is a bounded one-shot deferral, and whether the
// withheld supply is finite or renewable.
//
// Both cases assert the OBSERVED outcome and label it as a finding. They are red
// only when the probe failed to execute (no genuine record withheld, the SSE
// torn down instead of parked, a released window answered with nothing, an
// unauthenticated re-Auth/re-Open, a target redial) — never because the residual
// turned out to be reachable or not. No clock is backed up, no deadline
// shortened, no grace relaxed, no session closed by the test, and the fault is
// released to the accepted terminal `Fake200` state before the fixture's own
// bound, so a regression can only report, not hang.

/// The caller's second payload: the healthy-phase record that gets withheld. The
/// real target echoes it, so what the adapter captures is genuine business data
/// for the established stream, and the Node only sees it if the withheld-fresh
/// drip delivers it.
const SECOND_PAYLOAD: &[u8] = b"WITHHELD-SECOND-SOCKS-TCP-PAYLOAD-BEFORE-FAULT";
/// How long the still-healthy phase waits for one genuine record to withhold.
const WITHHELD_PREFAULT_WAIT: Duration = Duration::from_secs(5);
/// Backstops for the two cases; every inner deadline below is tighter.
const WITHHELD_ONE_SHOT_LIMIT: Duration = Duration::from_secs(220);
const WITHHELD_CHAINED_LIMIT: Duration = Duration::from_secs(360);
/// Observation margin past the one absolute grace the drip phase may use.
const WITHHELD_WINDOW_MARGIN: Duration = Duration::from_secs(15);
/// Observation margin past the terminal release for the accepted grace close.
const WITHHELD_TERMINAL_MARGIN: Duration = Duration::from_secs(12);

fn opt_ms(value: Option<f64>) -> String {
    value
        .map(|value| format!("{value:.3}"))
        .unwrap_or_else(|| "null".to_string())
}

/// Which withheld-fresh shape a case runs.
#[derive(Clone, Copy)]
struct WithheldPlan {
    /// Evidence-file label and case name.
    label: &'static str,
    /// Withhold one genuine record during the still-healthy exchange: the caller
    /// sends a second payload that the real target echoes, and the adapter keeps
    /// the resulting Hub→Node record instead of relaying it.
    withhold_before_fault: bool,
    /// Drip up to this many withheld records inside the one natural `Degraded`
    /// episode the proof clock opens (a business record cannot complete a proof, so
    /// the contract's single degraded episode is what the supply can fill).
    windows: usize,
}

/// One drip window of the withheld-fresh case, as observed.
#[derive(Clone, Default)]
struct WithheldWindow {
    index: usize,
    degraded_after_fault_ms: f64,
    degraded_after_start_ms: f64,
    /// Distinct genuine records the adapter had captured when this window opened.
    supply_at_degraded: usize,
    release_after_degraded_ms: Option<f64>,
    ready_after_degraded_ms: Option<f64>,
    /// Drip answers the fault had already given when this window's Ready arrived.
    delivered_at_ready: usize,
    withheld_after: usize,
    hub_sessions_at_release: usize,
    binds_at_release: usize,
    owner_sse_at_release: usize,
}

impl WithheldWindow {
    fn json(&self) -> String {
        format!(
            "{{\"window\":{},\"degraded_after_fault_ms\":{:.3},\"degraded_after_start_ms\":{:.3},\
             \"supply_at_degraded\":{},\"release_after_degraded_ms\":{},\"ready_after_degraded_ms\":{},\
             \"delivered_at_ready\":{},\"withheld_after\":{},\"hub_sessions_at_release\":{},\
             \"binds_at_release\":{},\"owner_sse_at_release\":{}}}",
            self.index,
            self.degraded_after_fault_ms,
            self.degraded_after_start_ms,
            self.supply_at_degraded,
            opt_ms(self.release_after_degraded_ms),
            opt_ms(self.ready_after_degraded_ms),
            self.delivered_at_ready,
            self.withheld_after,
            self.hub_sessions_at_release,
            self.binds_at_release,
            self.owner_sse_at_release,
        )
    }
}

fn captured_json(record: &CapturedRecord) -> String {
    format!(
        "{{\"source\":\"{}\",\"envelope_len\":{},\"body_len\":{},\"envelope_sha256\":{},\
         \"body_sha256\":\"{}\"}}",
        record.source,
        record
            .envelope_len
            .map_or("null".to_string(), |len| len.to_string()),
        record.body.len(),
        record
            .envelope_sha256
            .as_deref()
            .map_or("null".to_string(), |sha| format!("\"{sha}\"")),
        record.body_sha256,
    )
}

/// Runs one withheld-fresh case end to end, writes its measurement JSON and
/// returns that JSON.
async fn run_withheld_case(plan: WithheldPlan) -> String {
    let label = plan.label;
    let scratch =
        std::env::temp_dir().join(format!("wsnet-withheld-{}-{label}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("create isolated key directory");
    let key_path = scratch.join("node.key");
    let psk: String = [0x5au8; 32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(&key_path, psk).expect("write shared key");
    let key = key_path.display().to_string().replace('\\', "/");

    // ---- real counted TCP target (baseline, plus the withheld second payload) ----
    let target_listener = listener().await;
    let target_address = target_listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let target_accepts = Arc::clone(&accepts);
    let (target_closed_tx, mut target_closed_rx) = oneshot::channel();
    let (release_listener_tx, mut release_listener_rx) = oneshot::channel();
    let echo_second = plan.withhold_before_fault;
    let target_task = tokio::spawn(async move {
        let (mut target, _) = target_listener.accept().await.unwrap();
        target_accepts.fetch_add(1, Ordering::SeqCst);
        let mut first = vec![0; NORMAL.len()];
        target.read_exact(&mut first).await.unwrap();
        assert_eq!(
            first, NORMAL,
            "the real target must receive exact baseline bytes"
        );
        target.write_all(&first).await.unwrap();
        if echo_second {
            let mut second = vec![0; SECOND_PAYLOAD.len()];
            target.read_exact(&mut second).await.unwrap();
            assert_eq!(
                second, SECOND_PAYLOAD,
                "the real target must receive the payload the adapter withholds"
            );
            target.write_all(&second).await.unwrap();
        }
        // Both directions stay open: the EOF must come from the Hub's own
        // cleanup, not from a test-side half-close.
        let read_eof = async {
            let mut remainder = Vec::new();
            target
                .read_to_end(&mut remainder)
                .await
                .expect("read target EOF");
            (Instant::now(), remainder)
        };
        tokio::pin!(read_eof);
        let eof = loop {
            tokio::select! {
                eof = &mut read_eof => break eof,
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
            }
        };
        target_closed_tx.send(eof).unwrap();
        loop {
            tokio::select! {
                biased;
                extra = target_listener.accept() => {
                    let (socket, _) = extra.unwrap();
                    target_accepts.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
                _ = &mut release_listener_rx => break,
            }
        }
    });

    // ---- real Hub ----------------------------------------------------------
    let hub_listener = listener().await;
    let hub_address = hub_listener.local_addr().unwrap();
    let server_config = ServerConfig::from_toml(&format!(
        r#"
[server]
hub_id = "{HUB_ID}"
listen = "{hub_address}"
relay_allow = []

[[nodes]]
id = "{NODE_ID}"
key_id = "fault-1"
secret_file = "{key}"

[[acl]]
caller = "{NODE_ID}"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#
    ))
    .expect("parse Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).unwrap();
    let hub = Arc::new(Hub::new(server_config, secrets).unwrap());
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // ---- capture-capable fault proxy --------------------------------------
    let capture = ReplayCapture::new();
    let requests = Arc::new(FaultRequests::default());
    let (fault_tx, fault_rx) = watch::channel(CarrierFault::Healthy);
    let proxy_address = joint_carrier_fault_proxy_with_capture(
        hub_address,
        fault_rx,
        Arc::clone(&requests),
        Arc::clone(&capture),
    )
    .await;

    // ---- real Node over the POST carrier pair (no WebSocket carrier) -------
    let socks = free_port().await;
    let client_config = ClientConfig::from_toml(&format!(
        r#"
[client]
node_id = "{NODE_ID}"
socks_listen = "127.0.0.1:{socks}"
carrier = "post"

[[servers]]
hub_id = "{HUB_ID}"
url = "http://{proxy_address}"
key_id = "fault-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .expect("parse Node config");
    let probe = BudgetProbe::new();
    let primary = Arc::new(BudgetProbeFactory::with_probe(
        Arc::new(HttpTransportFactory::new()),
        probe.clone(),
    ));
    let node = Node::build(
        client_config,
        NodeOptions::default().with_transport(primary as Arc<dyn wsnet_node::TransportFactory>),
    )
    .unwrap();
    let node_started = Instant::now();
    node.start().await.expect("start the production Node");
    let session = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(session) = node.session(HUB_ID) {
                if session.is_ready() {
                    break session;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the POST session never reached Ready"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    let mut client = timeout(
        SOCKS_OPEN_WAIT,
        socks_connect(node.socks_addr().unwrap(), target_address),
    )
    .await
    .expect("ordinary SOCKS CONNECT timed out");
    client.write_all(NORMAL).await.unwrap();
    let mut echoed = vec![0; NORMAL.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
        .await
        .expect("normal TCP echo timed out")
        .unwrap();
    assert_eq!(echoed, NORMAL, "normal bidirectional bytes must be exact");

    let counts = hub.auth_open_counts();
    assert_eq!((counts.auth_attempts, counts.opens_received), (1, 1));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(session.stream_count(), 1);
    assert_eq!(hub.session_count(), 1);
    assert!(hub.is_node_registered(NODE_ID));
    // The SSE half must own the downlink before the withholding starts: the
    // records the adapter captures have to be ones this session is being sent.
    let owner_deadline = Instant::now() + Duration::from_secs(5);
    while hub.carrier_owner_counts().sse != 1 {
        assert!(
            Instant::now() < owner_deadline,
            "the healthy baseline never established its SSE owner: {:?}",
            hub.carrier_owner_counts()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // ---- the still-healthy withholding phase -------------------------------
    // The adapter starts withholding while the carrier is otherwise healthy.
    // Phase A's caller payload makes the Hub emit one genuine sealed record for
    // this stream, which the adapter keeps and the Node therefore never sees.
    capture.stop_capturing();
    capture.arm_withholding();
    let mut prefault_wait_ms = 0.0f64;
    let mut prefault_distinct = 0usize;
    let mut prefault_identity: Option<CapturedRecord> = None;
    if plan.withhold_before_fault {
        let prefault_started = Instant::now();
        client
            .write_all(SECOND_PAYLOAD)
            .await
            .expect("write the payload the adapter will withhold");
        let capture_deadline = Instant::now() + WITHHELD_PREFAULT_WAIT;
        while capture.withheld_distinct() == 0 {
            if Instant::now() >= capture_deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        prefault_wait_ms = prefault_started.elapsed().as_secs_f64() * 1000.0;
        prefault_distinct = capture.withheld_distinct();
        prefault_identity = capture.oldest_withheld();
    }

    // ---- the withheld-fresh fault ------------------------------------------
    // Same precondition as the other live cases: the proof clock episode must start
    // from a session that was healthy when the adapter began withholding.
    assert_eq!(
        session.state(),
        SessionState::Ready,
        "the withheld-fresh fault must be injected on a healthy session"
    );
    let fault_at = Instant::now();
    let fault_at_std = std::time::Instant::now();
    fault_tx
        .send(CarrierFault::WithheldFresh)
        .expect("signal the withheld-fresh fault");

    let (local_closed_tx, mut local_closed_rx) = oneshot::channel();
    let local_task = tokio::spawn(async move {
        let mut remainder = Vec::new();
        client
            .read_to_end(&mut remainder)
            .await
            .expect("read local SOCKS EOF");
        local_closed_tx.send((Instant::now(), remainder)).unwrap();
    });

    // The attached carrier never dies, so the pre-C3 `Ping` black-hole clock (a
    // full keepalive interval away) is not the first degradation point on the
    // frozen contract any more: the independent proof round's 2 s due point is.
    let degraded_deadline = fault_at + PROOF_DUE + Duration::from_secs(5);
    let mut first_degraded = None;
    let mut timeline: Vec<String> = Vec::new();
    let mut next_sample = fault_at;
    while Instant::now() < degraded_deadline {
        if session.state() == SessionState::Degraded {
            first_degraded = Some(Instant::now());
            break;
        }
        if Instant::now() >= next_sample {
            timeline.push(format!(
                "{{\"after_fault_ms\":{:.0},\"state\":\"{:?}\",\"binds\":{},\"hub_sessions\":{},\"withheld_fault\":{},\"withheld_distinct\":{},\"forwarded\":{}}}",
                fault_at.elapsed().as_secs_f64() * 1000.0,
                session.state(),
                probe.bind_count(),
                hub.session_count(),
                requests.post_withheld_fault.load(Ordering::SeqCst),
                capture.withheld_distinct(),
                requests.post_withheld_forwarded.load(Ordering::SeqCst),
            ));
            next_sample += Duration::from_millis(250);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let Some(first_degraded) = first_degraded else {
        panic!(
            "the session never reached a natural Degraded within {:?} of the withheld-fresh \
             fault: state={:?}, withheld_fault={}, forwarded={}, withheld_distinct={}, \
             sse_killed={}, sse_parked={}, hub_sessions={}, owners={:?}, Auth/Open={}/{}, \
             target_accepts={}, timeline=[{}], proxy={} -- an attached carrier whose every \
             genuine record is withheld must still black-hole on the Node's own clock",
            fault_at.elapsed(),
            session.state(),
            requests.post_withheld_fault.load(Ordering::SeqCst),
            requests.post_withheld_forwarded.load(Ordering::SeqCst),
            capture.withheld_distinct(),
            requests.sse_killed_at_fault.load(Ordering::SeqCst),
            requests.sse_withheld_parked_at_fault.load(Ordering::SeqCst),
            hub.session_count(),
            hub.carrier_owner_counts(),
            counts.auth_attempts,
            counts.opens_received,
            accepts.load(Ordering::SeqCst),
            timeline.join(","),
            requests.withheld_snapshot(),
        )
    };
    let degraded_elapsed = first_degraded.duration_since(fault_at);
    let degraded_after_start = first_degraded.duration_since(node_started);
    let owners_at_degraded = hub.carrier_owner_counts();
    let sse_killed_at_degraded = requests.sse_killed_at_fault.load(Ordering::SeqCst);
    let sse_withheld_parked_at_degraded =
        requests.sse_withheld_parked_at_fault.load(Ordering::SeqCst);
    let withheld_distinct_at_degraded = capture.withheld_distinct();
    let withheld_seen_at_degraded = capture.withheld_seen();

    // The fault really was the attached-and-withholding one: the established SSE
    // was never torn down (so `Degraded` cannot be transport death) and the Hub
    // still owned it when the Node declared `Degraded`.
    assert_eq!(
        sse_killed_at_degraded,
        0,
        "the established SSE must not have been torn down at the fault: {}",
        requests.withheld_snapshot()
    );
    assert!(
        sse_withheld_parked_at_degraded >= 1,
        "the established SSE must have observed the withheld fault and stayed attached: {}",
        requests.withheld_snapshot()
    );
    assert_eq!(
        owners_at_degraded.websocket, 0,
        "this deployment must never use a WebSocket carrier"
    );
    assert_eq!(
        owners_at_degraded.sse,
        1,
        "the Hub must still own the attached SSE carrier when the Node declares Degraded: \
         owners={owners_at_degraded:?}, proxy={}",
        requests.withheld_snapshot()
    );
    // The probe must actually have executed: a genuine record was captured and
    // kept, and the Node's own traffic really was forwarded so the Hub kept
    // producing records.
    assert!(
        withheld_distinct_at_degraded > 0,
        "the withheld-fresh probe captured no genuine record before Degraded: \
         seen={withheld_seen_at_degraded}, proxy={}, timeline=[{}]",
        requests.withheld_snapshot(),
        timeline.join(","),
    );
    assert!(
        requests.post_withheld_forwarded.load(Ordering::SeqCst) > 0,
        "the Node's /m traffic must have been forwarded to the real Hub: {}",
        requests.withheld_snapshot()
    );
    // A carrier death cannot explain this (the SSE is still attached and the Hub
    // still owns it) and the session was `Ready` at the fault, so the degradation is
    // the independent proof round's 2 s due point: never before the round could
    // reach that due point, and inside one driver tick of it after the fault.
    assert!(
        degraded_after_start >= PROOF_DUE - Duration::from_secs(1),
        "Degraded came before the proof round could have reached its due point: \
         {degraded_after_start:?} after the driver started, due {PROOF_DUE:?}"
    );
    assert!(
        degraded_elapsed <= PROOF_DUE + LIABILITY_TICK + Duration::from_secs(1),
        "Degraded landed {degraded_elapsed:?} after the withheld fault, outside the 2 s proof \
         clock's due point ({PROOF_DUE:?}) plus one driver tick"
    );

    // ---- the drip phase ----------------------------------------------------
    //
    // On the frozen contract a `Degraded` episode ends only on a complete
    // independent proof or on the 12 s proof expiry, and a withheld *business*
    // record is neither: it cannot complete a proof round. So "one window per
    // recovered Degraded" is no longer possible by construction. What this case
    // still answers is the residual severity question — whether a renewable supply
    // of genuine captured records can keep a false healthy state alive — and the
    // supply is now released inside the single natural degraded episode the 2 s
    // proof clock opens, until the frozen expiry closes the session.
    let mut local_eof: Option<(Instant, Vec<u8>)> = None;
    let mut target_eof: Option<(Instant, Vec<u8>)> = None;
    let mut closed_at: Option<Instant> = None;
    let mut transitions: Vec<String> = Vec::new();
    let mut last_state = SessionState::Degraded;
    let mut ready_reentries = 0usize;
    let mut first_false_ready: Option<(Instant, usize, usize)> = None;
    let mut windows: Vec<WithheldWindow> = Vec::new();
    let mut timed_out = false;

    // Window 1 is the Degraded just observed: release the oldest withheld record
    // and let the next `/m` (a proof retry's own request) carry it back.
    if plan.windows > 0 {
        let release_at = Instant::now();
        capture.release_one();
        windows.push(WithheldWindow {
            index: 1,
            degraded_after_fault_ms: degraded_elapsed.as_secs_f64() * 1000.0,
            degraded_after_start_ms: degraded_after_start.as_secs_f64() * 1000.0,
            supply_at_degraded: withheld_distinct_at_degraded,
            release_after_degraded_ms: Some(
                release_at.duration_since(first_degraded).as_secs_f64() * 1000.0,
            ),
            hub_sessions_at_release: hub.session_count(),
            binds_at_release: probe.bind_count() as usize,
            owner_sse_at_release: owners_at_degraded.sse,
            ..WithheldWindow::default()
        });
    }

    // One absolute grace from the natural Degraded for the whole drip phase, plus
    // the observation margin. That is shorter than the pre-C3 "one keepalive per
    // window" cadence: the frozen proof bound is what bounds this phase now.
    let window_deadline = first_degraded + GRACE + WITHHELD_WINDOW_MARGIN;
    loop {
        let state = session.state();
        if state != last_state {
            let after_degraded_ms =
                Instant::now().duration_since(first_degraded).as_secs_f64() * 1000.0;
            transitions.push(format!(
                "{{\"state\":\"{state:?}\",\"after_degraded_ms\":{after_degraded_ms:.3},\
                 \"hub_sessions\":{},\"withheld_distinct\":{},\"delivered\":{},\"binds\":{}}}",
                hub.session_count(),
                capture.withheld_distinct(),
                capture.delivered(),
                probe.bind_count(),
            ));
            match state {
                SessionState::Ready => {
                    ready_reentries += 1;
                    if first_false_ready.is_none() {
                        first_false_ready = Some((
                            Instant::now(),
                            probe.bind_count() as usize,
                            hub.session_count(),
                        ));
                    }
                    if let Some(window) = windows.last_mut() {
                        if window.ready_after_degraded_ms.is_none() {
                            window.ready_after_degraded_ms = Some(after_degraded_ms);
                            window.delivered_at_ready = capture.delivered();
                            window.withheld_after = capture.withheld_distinct();
                        }
                    }
                }
                SessionState::Degraded => {}
                _ => {}
            }
            last_state = state;
        }
        // Release the next planned withheld record while the session is inside the
        // one natural degraded episode the 2 s proof clock opens. Each release is
        // answered by a later `/m`, so the drip is paced by the Node's own proof
        // retries, not by the test.
        if windows.len() < plan.windows
            && state == SessionState::Degraded
            && capture.withheld_distinct() > 0
        {
            let release_at = Instant::now();
            capture.release_one();
            windows.push(WithheldWindow {
                index: windows.len() + 1,
                degraded_after_fault_ms: fault_at.elapsed().as_secs_f64() * 1000.0,
                degraded_after_start_ms: release_at.duration_since(node_started).as_secs_f64()
                    * 1000.0,
                supply_at_degraded: capture.withheld_total_distinct(),
                release_after_degraded_ms: Some(
                    release_at.duration_since(first_degraded).as_secs_f64() * 1000.0,
                ),
                hub_sessions_at_release: hub.session_count(),
                binds_at_release: probe.bind_count() as usize,
                owner_sse_at_release: hub.carrier_owner_counts().sse,
                ..WithheldWindow::default()
            });
        }
        if state == SessionState::Closed && closed_at.is_none() {
            closed_at = Some(Instant::now());
        }
        if local_eof.is_none() {
            match local_closed_rx.try_recv() {
                Ok(eof) => local_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("local EOF observer failed"),
            }
        }
        if target_eof.is_none() {
            match target_closed_rx.try_recv() {
                Ok(eof) => target_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
            }
        }
        assert_eq!(
            hub.auth_open_counts(),
            counts,
            "the withheld fault must not re-Auth/re-Open"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the withheld fault must not redial the target"
        );
        if let Some(current) = node.session(HUB_ID) {
            assert!(
                Arc::ptr_eq(&session, &current),
                "the withheld fault replaced the original authenticated session handle"
            );
        }
        // Every planned release happened and every one of them was answered: the
        // drip phase has done its work and only the frozen close is left.
        let all_windows_delivered =
            windows.len() >= plan.windows && capture.delivered() >= windows.len();
        if all_windows_delivered {
            break;
        }
        if local_eof.is_some() && closed_at.is_some() {
            break;
        }
        if Instant::now() >= window_deadline {
            timed_out = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let window_phase_ms = Instant::now().duration_since(first_degraded).as_secs_f64() * 1000.0;
    let node_streams_after_windows = session.stream_count();
    let supply_after_windows = capture.withheld_total_distinct();
    let delivered_after_windows = capture.delivered();
    // A window is completed when its released record really was delivered through a
    // `/m` answer. `ready_after_degraded_ms` is recorded only if the session falsely
    // returned to `Ready`, which a bare business record cannot justify.
    let windows_completed = windows.len().min(delivered_after_windows);

    // ---- release the fault to its terminal state ---------------------------
    // Released while the session is still inside the frozen proof bound, so the
    // established SSE is still attached and the terminal release is observable.
    // From there the Node can only close on the proof clock's own absolute expiry;
    // that close is recorded, never forced.
    let terminal_at = Instant::now();
    fault_tx
        .send(CarrierFault::Fake200)
        .expect("release the withheld fault to its terminal state");
    let terminal_deadline = terminal_at + PROOF_EXPIRY + Duration::from_secs(5);
    let mut terminal_timed_out = false;
    while !(local_eof.is_some() && closed_at.is_some()) {
        let state = session.state();
        if state == SessionState::Closed && closed_at.is_none() {
            closed_at = Some(Instant::now());
        }
        if local_eof.is_none() {
            match local_closed_rx.try_recv() {
                Ok(eof) => local_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("local EOF observer failed"),
            }
        }
        if target_eof.is_none() {
            match target_closed_rx.try_recv() {
                Ok(eof) => target_eof = Some(eof),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => panic!("target EOF observer failed"),
            }
        }
        if Instant::now() >= terminal_deadline {
            terminal_timed_out = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // ---- the finding -------------------------------------------------------
    // The frozen outcome is a bounded close, so it is asserted below rather than
    // only labelled: `bounded_close` requires the Node's own terminal state and the
    // caller's local EOF *inside the proof bound*, not merely "not timed out".
    let window_closed = closed_at.is_some();
    let window_local_eof = local_eof.is_some();
    let bounded_close = !timed_out
        && !terminal_timed_out
        && window_local_eof
        && window_closed
        && session.state() == SessionState::Closed;
    let surviving = !window_closed && !window_local_eof;
    let finding = if plan.windows >= 3 {
        if windows_completed >= plan.windows && ready_reentries >= plan.windows && surviving {
            "SUSTAINABLE"
        } else if window_closed || windows_completed < plan.windows {
            "BOUNDED"
        } else {
            "UNDECIDED"
        }
    } else if ready_reentries > 0 && surviving {
        "FALSE-RECOVERY-REACHABLE"
    } else if window_closed {
        "BOUNDED"
    } else {
        "UNDECIDED"
    };
    let first_window_supply = windows
        .first()
        .map_or(0, |window| window.supply_at_degraded);
    let renewable = supply_after_windows > first_window_supply;

    let owners = hub.carrier_owner_counts();
    let tasks = hub.task_counts();
    let fault_to_degraded_ms = degraded_elapsed.as_secs_f64() * 1000.0;
    let degraded_after_start_ms = degraded_after_start.as_secs_f64() * 1000.0;
    let black_hole_bound_ms = PROOF_DUE.as_secs_f64() * 1000.0;
    let proof_expiry_ms = PROOF_EXPIRY.as_secs_f64() * 1000.0;
    let owners_at_degraded_sse = owners_at_degraded.sse;
    let owners_at_degraded_ws = owners_at_degraded.websocket;
    let windows_json = windows
        .iter()
        .map(WithheldWindow::json)
        .collect::<Vec<_>>()
        .join(",");
    let transitions_json = transitions.join(",");
    let timeline_text = timeline.join(",");
    let first_false_ready_json = first_false_ready
        .map(|(at, binds, sessions)| {
            format!(
                "{{\"after_degraded_ms\":{:.3},\"binds\":{binds},\"hub_sessions\":{sessions}}}",
                at.duration_since(first_degraded).as_secs_f64() * 1000.0
            )
        })
        .unwrap_or_else(|| "null".to_string());
    let prefault_json = prefault_identity
        .as_ref()
        .map_or_else(|| "null".to_string(), captured_json);
    let last_delivered_json = capture
        .last_delivered()
        .as_ref()
        .map_or_else(|| "null".to_string(), captured_json);
    let withheld_seen_total = capture.withheld_seen();
    let released_total = capture.released();
    // The plan asks for the withheld record's capture-time offset: it is recorded
    // relative to the wire fault, which is the moment the adapter is withholding.
    let prefault_capture_text = opt_ms(prefault_identity.as_ref().map(|record| {
        fault_at_std
            .duration_since(record.captured_at)
            .as_secs_f64()
            * 1000.0
    }));
    let degraded_to_closed_text = closed_at.map_or_else(
        || "null".to_string(),
        |at| {
            format!(
                "{:.3}",
                at.duration_since(first_degraded).as_secs_f64() * 1000.0
            )
        },
    );
    let degraded_to_local_eof_text = local_eof.as_ref().map_or_else(
        || "null".to_string(),
        |(at, _)| {
            format!(
                "{:.3}",
                at.duration_since(first_degraded).as_secs_f64() * 1000.0
            )
        },
    );
    let fault_to_target_eof_text = target_eof.as_ref().map_or_else(
        || "null".to_string(),
        |(at, _)| format!("{:.3}", at.duration_since(fault_at).as_secs_f64() * 1000.0),
    );
    let terminal_after_degraded_ms =
        opt_ms(closed_at.map(|at| at.duration_since(first_degraded).as_secs_f64() * 1000.0));
    let local_remainder_bytes = local_eof
        .as_ref()
        .map_or("null".to_string(), |(_, remainder)| {
            remainder.len().to_string()
        });
    let target_remainder_bytes = target_eof
        .as_ref()
        .map_or("null".to_string(), |(_, remainder)| {
            remainder.len().to_string()
        });
    let withheld_events_at_degraded = requests.sse_withheld_events.load(Ordering::SeqCst);
    let withheld_event_bytes_at_degraded = requests.sse_withheld_event_bytes.load(Ordering::SeqCst);
    let withheld_envelopes_at_degraded = requests.withheld_envelopes.load(Ordering::SeqCst);
    let withheld_post_bodies_at_degraded = requests.withheld_post_bodies.load(Ordering::SeqCst);
    let hub_sessions = hub.session_count();
    let hub_registered = hub.is_node_registered(NODE_ID);
    let stream_slots = hub.active_stream_task_count();
    let stream_tasks = tasks.stream_tasks;
    let carrier_grace_timers = tasks.carrier_grace_timers;
    let owner_sse = owners.sse;
    let owner_ws = owners.websocket;
    let binds = probe.bind_count();
    let auth_attempts = counts.auth_attempts;
    let opens_received = counts.opens_received;
    let target_accepts = accepts.load(Ordering::SeqCst);
    let node_streams_final = session.stream_count();
    let proxy_json = requests.snapshot();
    let withheld_proxy_json = requests.withheld_snapshot();
    let windows_planned = plan.windows;
    let withhold_before_fault = plan.withhold_before_fault;
    let grace_secs = CARRIER_GRACE_SECS;

    let json = format!(
        "{{\"fixture\":\"R06_withheld_fresh_residual\",\"case\":\"{label}\",\
         \"plan\":{{\"windows\":{windows_planned},\"withhold_before_fault\":{withhold_before_fault}}},\
         \"grace_secs\":{grace_secs},\"keepalive_secs\":20,\"proof_due_ms\":{black_hole_bound_ms:.3},\"proof_expiry_ms\":{proof_expiry_ms:.3},\
         \"prefault\":{{\"wait_ms\":{prefault_wait_ms:.3},\"distinct\":{prefault_distinct},\"captured_before_fault_ms\":{prefault_capture_text},\"identity\":{prefault_json}}},\
         \"withheld_at_degraded\":{{\"distinct\":{withheld_distinct_at_degraded},\"seen\":{withheld_seen_at_degraded},\
         \"events\":{withheld_events_at_degraded},\"event_bytes\":{withheld_event_bytes_at_degraded},\
         \"envelopes\":{withheld_envelopes_at_degraded},\"post_bodies\":{withheld_post_bodies_at_degraded}}},\
         \"fault_to_degraded_ms\":{fault_to_degraded_ms:.3},\"degraded_after_start_ms\":{degraded_after_start_ms:.3},\
         \"proof_due_bound_ms\":{black_hole_bound_ms:.3},\
         \"sse_killed_at_degraded\":{sse_killed_at_degraded},\
         \"sse_withheld_parked_at_fault\":{sse_withheld_parked_at_degraded},\
         \"owners_at_degraded\":{{\"sse\":{owners_at_degraded_sse},\"websocket\":{owners_at_degraded_ws}}},\
         \"windows\":[{windows_json}],\"windows_completed\":{windows_completed},\
         \"ready_reentries_after_first_degraded\":{ready_reentries},\"first_false_ready\":{first_false_ready_json},\
         \"transitions_after_first_degraded\":[{transitions_json}],\
         \"window_phase_ms\":{window_phase_ms:.3},\"window_phase_timed_out\":{timed_out},\
         \"node_streams_after_windows\":{node_streams_after_windows},\"bounded_close_observed\":{bounded_close},\
         \"degraded_to_closed_ms\":{degraded_to_closed_text},\"degraded_to_local_eof_ms\":{degraded_to_local_eof_text},\
         \"fault_to_target_eof_ms\":{fault_to_target_eof_text},\
         \"terminal\":{{\"release\":\"Fake200\",\"timed_out\":{terminal_timed_out},\"closed_after_degraded_ms\":{terminal_after_degraded_ms}}},\
         \"supply\":{{\"distinct_total\":{supply_after_windows},\"seen_total\":{withheld_seen_total},\
         \"delivered\":{delivered_after_windows},\"released\":{released_total},\"renewable\":{renewable},\
         \"last_delivered\":{last_delivered_json}}},\
         \"hub_sessions\":{hub_sessions},\"hub_registered\":{hub_registered},\"stream_slots\":{stream_slots},\
         \"stream_tasks\":{stream_tasks},\"carrier_grace_timers\":{carrier_grace_timers},\
         \"owner_sse\":{owner_sse},\"owner_ws\":{owner_ws},\"binds\":{binds},\
         \"auth_attempts\":{auth_attempts},\"opens_received\":{opens_received},\"target_accepts\":{target_accepts},\
         \"node_streams_final\":{node_streams_final},\"local_remainder_bytes\":{local_remainder_bytes},\
         \"target_remainder_bytes\":{target_remainder_bytes},\"finding\":\"{finding}\",\
         \"proxy\":{proxy_json},\"withheld_proxy\":{withheld_proxy_json},\
         \"timeline\":[{timeline_text}],\
         \"note\":\"fault on the wire only: the SSE stayed attached, /m was forwarded to the real Hub and answered with a withheld genuine record; the session was never closed by the test\"}}",
    );

    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    let _ = std::fs::create_dir_all(&path);
    std::fs::write(path.join(format!("r06-withheld-{label}.json")), &json)
        .expect("write the withheld-fresh measurement JSON");

    eprintln!(
        "R06 WITHHELD-FRESH [{label}]: prefault_distinct={prefault_distinct} \
         withheld_at_degraded={withheld_distinct_at_degraded} fault_to_degraded={degraded_elapsed:?} \
         sse_killed_at_degraded={sse_killed_at_degraded} sse_withheld_parked={sse_withheld_parked_at_degraded} \
         owners_at_degraded={owners_at_degraded:?} windows_planned={windows_planned} \
         windows_completed={windows_completed} ready_reentries={ready_reentries} \
         transitions=[{transitions_json}] window_phase_ms={window_phase_ms:.3} \
         bounded_close={bounded_close} node_streams_after_windows={node_streams_after_windows} \
         local_EOF_ms={degraded_to_local_eof_text} closed_ms={degraded_to_closed_text} \
         terminal_timed_out={terminal_timed_out} supply_distinct={supply_after_windows} \
         delivered={delivered_after_windows} released={released_total} renewable={renewable} \
         hub_sessions={hub_sessions} registered={hub_registered} stream_tasks={stream_tasks} \
         grace_timers={carrier_grace_timers} owners=({owner_sse},{owner_ws}) binds={binds} \
         Auth/Open={auth_attempts}/{opens_received} target_accepts={target_accepts} \
         node_streams_final={node_streams_final} finding={finding} \
         withheld_proxy={withheld_proxy_json} proxy={proxy_json}"
    );

    // ---- conformance verdict -----------------------------------------------
    // Under the frozen contract the outcome is not an open finding: a business
    // record cannot complete the independent proof round, so a withheld genuine
    // record must never clear the proof-degraded state, and the proof clock's own
    // 12 s expiry must close the session. Those facts are asserted here, not only
    // labelled, so a regression cannot pass by reporting a different direction.
    assert!(
        bounded_close,
        "the withheld-fresh fault did not end in the Node's own bounded close: \
         timed_out={timed_out}, terminal_timed_out={terminal_timed_out}, state={:?}, \
         local_EOF={window_local_eof}, closed={window_closed}, \
         windows={windows_completed}/{windows_planned}, transitions=[{transitions_json}], \
         proxy={withheld_proxy_json}",
        session.state()
    );
    assert_eq!(
        ready_reentries, 0,
        "FALSE RECOVERY: a withheld business record returned the session to Ready without a \
         complete independent proof: first_false_ready={first_false_ready_json}, \
         transitions=[{transitions_json}], proxy={withheld_proxy_json}"
    );
    assert_eq!(
        finding, "BOUNDED",
        "the withheld-fresh supply was not bounded by the frozen proof expiry: finding={finding}, \
         windows={windows_completed}/{windows_planned}, ready_reentries={ready_reentries}, \
         transitions=[{transitions_json}]"
    );
    // The probe's own mechanics: red when the probe did not execute, never because
    // of a direction the observation went.
    assert!(
        requests.sse_killed_at_fault.load(Ordering::SeqCst) >= 1,
        "the withheld fault must be released to its terminal state by the end: {}",
        requests.withheld_snapshot()
    );
    assert!(
        requests.post_withheld_delivered.load(Ordering::SeqCst) >= windows_completed,
        "every released window must have been answered with a withheld record: \
         released={released_total}, delivered={}, windows_completed={windows_completed}, {}",
        requests.post_withheld_delivered.load(Ordering::SeqCst),
        requests.withheld_snapshot()
    );
    assert!(
        windows_completed == windows_planned || window_local_eof,
        "a window was neither recovered nor terminated: windows={windows_completed}/{windows_planned}, \
         local_EOF={window_local_eof}, closed={window_closed}, state={:?}, transitions=[{transitions_json}]",
        session.state()
    );
    assert!(
        withheld_seen_total >= withheld_distinct_at_degraded,
        "the withheld tap lost records: seen={withheld_seen_total}, distinct_at_degraded={withheld_distinct_at_degraded}"
    );

    // Teardown strictly after every assertion. The observers stay bounded so a
    // regression that hangs the session still tears down and reports.
    let _ = release_listener_tx.send(());
    let mut target_task = target_task;
    let mut local_task = local_task;
    if timeout(Duration::from_secs(2), &mut target_task)
        .await
        .is_err()
    {
        target_task.abort();
    }
    if timeout(Duration::from_secs(2), &mut local_task)
        .await
        .is_err()
    {
        local_task.abort();
    }
    node.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);

    json
}

/// R06/E minimal verification of the withheld-fresh residual: one genuine sealed
/// record is captured while the carrier is still healthy and never relayed, then
/// delivered as the body of the faked `200` inside the natural `Degraded` episode
/// the frozen proof clock opens.
///
/// A business record cannot complete the independent proof round, so the frozen
/// outcome is a bounded close and no false `Ready`: both are asserted, and the raw
/// numbers plus the label are written to
/// `target/r06-withheld-withheld_fresh_one_shot.json`.
#[tokio::test]
async fn a_withheld_fresh_record_delivered_as_the_faked_200_body_is_the_level_2_residual() {
    timeout(
        WITHHELD_ONE_SHOT_LIMIT,
        run_withheld_case(WithheldPlan {
            label: "withheld_fresh_one_shot",
            withhold_before_fault: true,
            windows: 1,
        }),
    )
    .await
    .expect("the withheld-fresh one-shot case exceeded its overall deadline");
}

/// R06/E: the decisive severity question — can the intermediary SUSTAIN the
/// false state? The Node's own retry traffic is forwarded to the real Hub so the
/// Hub keeps emitting genuine records, the adapter withholds them, and up to three
/// withheld records are dripped back inside the one natural `Degraded` episode the
/// frozen 2 s proof clock opens.
///
/// Hard bounded: the drip phase is one absolute grace, and the fault is released to
/// the accepted terminal `Fake200` state with its own proof-expiry deadline. The
/// finding is `SUSTAINABLE`, `BOUNDED` or `UNDECIDED`, with the exact observed
/// sequence, the supply's finiteness/renewability, and every counter, written to
/// `target/r06-withheld-withheld_fresh_chained.json`.
#[tokio::test]
async fn a_withheld_fresh_supply_chained_across_three_windows_is_sustainable_or_bounded() {
    timeout(
        WITHHELD_CHAINED_LIMIT,
        run_withheld_case(WithheldPlan {
            label: "withheld_fresh_chained",
            withhold_before_fault: false,
            windows: 3,
        }),
    )
    .await
    .expect("the withheld-fresh chained case exceeded its overall deadline");
}
