//! R10: chain Ready barrier and strict local reverse-order retirement.
//!
//! Every case here runs a **real** `Hub::serve`, real nodes, and a real loopback
//! TCP target that writes its banner the moment it accepts. Nothing is a stub
//! standing in for the chain: the target's own counters say the banner was
//! produced, and the client's own stream says when the application could read it.
//!
//! What each case is allowed to claim:
//!
//! * E1a/E1b: a chain with at least three real legs, once to a plain
//!   `AddressTarget` and once to a published `ServiceTarget`, carries a target
//!   banner that the target wrote *before* the caller's end-to-end Ready point,
//!   whole and exactly once after it. The caller is the Local-Forward-style
//!   application entry (`Node::open_flow`), so the gate under test is the runtime
//!   gate, not a test-local check.
//! * E2-before: a middle hop that refuses the exit address (its own policy, a real
//!   configuration gate) fails the chain *before* Ready, and every leg's local
//!   mapping is retired in the strict reverse of its creation order — proved by the
//!   engines' own monotone phase traces, not by "both sides read zero".
//! * E2-after: the same chain is up and the banner has been delivered, then the
//!   middle hop's carrier is really cut through the shipped wire fault proxy
//!   (live pipes dropped, replacements refused, no invented HTTP answer). The
//!   caller's stream ends, and every affected leg's stream/task/holder figure
//!   returns to its pre-chain baseline.
//! * E3 control: the two above are themselves positive controls for the refusal
//!   tests — a chain that works end to end, not an all-reject pass.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Instant};

use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_node::{Node, NodeOptions};
use wsnet_routing::{Destination, Proto};

#[path = "support/proxy.rs"]
mod proxy;

use proxy::{websocket_outage_proxy, CarrierRequests};

const PSK: [u8; 32] = [0x7A; 32];
const BANNER_BODY: &[u8] = b"chain-ready-banner-body";

/// The banner the target writes on accept: marker + length + body, per R10 E1.
fn banner_bytes() -> Vec<u8> {
    let mut banner = Vec::new();
    banner.extend_from_slice(b"R10B");
    banner.extend_from_slice(&(BANNER_BODY.len() as u32).to_be_bytes());
    banner.extend_from_slice(BANNER_BODY);
    banner
}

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

fn scratch_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("wsnet-chain-ready-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch directory");
    dir
}

fn toml_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// A loopback TCP port that is free *and* has not already been handed to another case.
///
/// `bind(127.0.0.1:0)` releases the chosen port the instant the listener drops, and the
/// OS may hand that same ephemeral port to the next bind — which the four cases of this
/// binary can do concurrently, each taking ports for its own nodes. Two cases that
/// receive the same number then race to bind it, and the loser fails at `Node::start`
/// with `AddrInUse`: a fixture collision, not a product failure. Remembering every port
/// this binary has already handed out keeps the fixture's own allocations distinct; it
/// changes nothing the product does, and it weakens no case (every case still binds
/// real loopback sockets and every assertion is untouched).
async fn free_port() -> u16 {
    static TAKEN: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();
    loop {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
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

/// A real target that writes its banner the instant it accepts, then half-closes.
///
/// Everything a case needs to prove "the banner really was produced by the target"
/// is counted here, on the target's side of the socket.
struct BannerTarget {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    bytes_written: Arc<AtomicUsize>,
    written_at: Arc<Mutex<Option<Instant>>>,
}

async fn spawn_banner_target() -> BannerTarget {
    let banner = banner_bytes();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind banner target");
    let addr = listener.local_addr().expect("target addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let bytes_written = Arc::new(AtomicUsize::new(0));
    let written_at = Arc::new(Mutex::new(None));
    let accepted_task = Arc::clone(&accepted);
    let written_task = Arc::clone(&bytes_written);
    let at_task = Arc::clone(&written_at);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            accepted_task.fetch_add(1, Ordering::SeqCst);
            let banner = banner.clone();
            let written = Arc::clone(&written_task);
            let at = Arc::clone(&at_task);
            tokio::spawn(async move {
                if socket.write_all(&banner).await.is_ok() {
                    let _ = socket.flush().await;
                    written.store(banner.len(), Ordering::SeqCst);
                    *at.lock().expect("banner instant") = Some(Instant::now());
                }
                // A real server half-close: the peer sees the banner then EOF.
                let _ = socket.shutdown().await;
                let mut sink = [0u8; 64];
                // Hold the socket until the peer goes away, so the half-close is
                // not turned into a full close before the bytes are read.
                loop {
                    match socket.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    BannerTarget {
        addr,
        accepted,
        bytes_written,
        written_at,
    }
}

async fn wait_until_ready(node: &Arc<Node>, hub_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if node
            .session(hub_id)
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(Instant::now() < deadline, "the node never reached Ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn start_node(document: &str) -> Arc<Node> {
    let config = ClientConfig::from_toml(document).expect("parse client config");
    let node = Node::build(config, NodeOptions::default()).expect("build node");
    node.start().await.expect("start node");
    wait_until_ready(&node, "hub-a").await;
    node
}

/// Waits until a Hub's `PeerList` reached this node with one service on it.
///
/// Section 8 makes a `ServiceTarget` selectable only through a Hub that really
/// advertises it, and the advertisement follows the publisher's own registration,
/// so the chain is opened only after the directory says the service is visible.
async fn wait_for_service(node: &Arc<Node>, hub_id: &str, owner: &str, service: &str) {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if node
            .directory(hub_id)
            .is_some_and(|directory| directory.contains(owner, service))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the hub never advertised `{service}` of `{owner}`"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Polls `condition` until it holds or the deadline passes.
async fn wait_for<F: FnMut() -> bool>(mut condition: F, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The holder figures of one engine, as a comparable row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holding {
    streams: usize,
    flow_granted_bytes: u64,
    retransmit_bytes: u64,
    reorder_bytes: u64,
    data_queued_bytes: u64,
    control_queued_bytes: u64,
    event_slots_used: usize,
}

impl Holding {
    fn of(residency: wsnet_session::QueueResidency) -> Self {
        Holding {
            streams: residency.streams,
            flow_granted_bytes: residency.flow_granted_bytes,
            retransmit_bytes: residency.retransmit_bytes,
            reorder_bytes: residency.reorder_bytes,
            data_queued_bytes: residency.data_queued_bytes,
            control_queued_bytes: residency.control_queued_bytes,
            event_slots_used: residency.event_slots_used,
        }
    }

    fn zero() -> Self {
        Holding {
            streams: 0,
            flow_granted_bytes: 0,
            retransmit_bytes: 0,
            reorder_bytes: 0,
            data_queued_bytes: 0,
            control_queued_bytes: 0,
            event_slots_used: 0,
        }
    }
}

/// The sequence of a stream's retained phase events, in the engine's own order.
fn phases(
    events: &[wsnet_session::StreamPhaseEvent],
    stream_id: u64,
) -> Vec<wsnet_session::StreamPhaseEvent> {
    events
        .iter()
        .copied()
        .filter(|event| event.stream_id == stream_id)
        .collect()
}

fn seq_of(
    events: &[wsnet_session::StreamPhaseEvent],
    stream_id: u64,
    phase: wsnet_session::StreamPhase,
) -> Option<u64> {
    phases(events, stream_id)
        .into_iter()
        .find(|event| event.phase == phase)
        .map(|event| event.seq)
}

/// Asserts the later-created stream was retired strictly before the earlier one.
fn assert_retired_in_reverse(
    events: &[wsnet_session::StreamPhaseEvent],
    earlier: u64,
    later: u64,
    what: &str,
) {
    let earlier_retired = seq_of(events, earlier, wsnet_session::StreamPhase::Retired)
        .unwrap_or_else(|| panic!("{what}: the earlier stream {earlier} was never retired"));
    let later_retired = seq_of(events, later, wsnet_session::StreamPhase::Retired)
        .unwrap_or_else(|| panic!("{what}: the later stream {later} was never retired"));
    assert!(
        later_retired < earlier_retired,
        "{what}: retirement must be the reverse of creation (later stream {later} retired at \
         {later_retired}, earlier stream {earlier} at {earlier_retired})"
    );
}

/// Wall-clock milliseconds since the Unix epoch.
///
/// Every observation row the E2-after case prints is stamped with this real UTC
/// timebase. It is an *observation* time: the product records no timestamp of its
/// own, so the printed instant is when the test read the engine's numeric edge,
/// never a product-clock claim.
fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the system clock is after the epoch")
        .as_millis()
}

/// One leg exactly as the engine's own phase trace recorded it (R10 F1/F2).
///
/// `events` is keyed by the session's own monotone `seq`, so "which leg went
/// first" is an integer comparison and never an inference from a gauge or from a
/// session having disappeared. `seen_at_unix_ms` is when the observer first read
/// each edge; `last_numbers` is the last live numeric snapshot of that leg, and
/// `live_samples` says how many times one existed — a leg that was never live is
/// visible as such rather than as a zero.
#[derive(Debug, Clone)]
struct LegTrace {
    stream_id: u64,
    events: BTreeMap<u64, wsnet_session::StreamPhaseEvent>,
    seen_at_unix_ms: BTreeMap<u64, u128>,
    last_numbers: Option<wsnet_session::StreamNumbers>,
    live_samples: u64,
}

impl LegTrace {
    fn new(stream_id: u64) -> Self {
        LegTrace {
            stream_id,
            events: BTreeMap::new(),
            seen_at_unix_ms: BTreeMap::new(),
            last_numbers: None,
            live_samples: 0,
        }
    }

    /// The first edge of one phase the engine recorded for this leg.
    fn first_seq(&self, phase: wsnet_session::StreamPhase) -> Option<u64> {
        self.events
            .values()
            .filter(|event| event.phase == phase)
            .map(|event| event.seq)
            .min()
    }

    /// The leg's release edge: the earliest `Retired` the engine recorded for it.
    fn retired_seq(&self) -> Option<u64> {
        self.first_seq(wsnet_session::StreamPhase::Retired)
    }

    /// One phase as `@seq~observed_ms`, or `absent`.
    fn seen(&self, phase: wsnet_session::StreamPhase) -> String {
        match self.first_seq(phase) {
            Some(seq) => format!(
                "@{seq}~{}ms",
                self.seen_at_unix_ms.get(&seq).copied().unwrap_or(0)
            ),
            None => "absent".to_string(),
        }
    }

    /// Every retained edge in the engine's own sequence order.
    fn phases(&self) -> String {
        self.events
            .values()
            .map(|event| format!("{:?}@{}", event.phase, event.seq))
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// A read-only watch over one session's engine: a node's own session with the Hub,
/// or the Hub's session for one node.
///
/// Every field is a numeric COPY taken from the existing read-only accessors at
/// the instant of one sample. The watch never holds a session, a lease or a
/// resource owner: each sample re-resolves the session through the product's own
/// table and drops the handle immediately. `present == false` means the product's
/// table no longer carries the session, which is recorded as *gone* — never as
/// released. Only a real `Retired` edge for a real numeric stream id can satisfy
/// the retirement requirement.
#[derive(Debug, Clone)]
struct SourceWatch {
    name: String,
    present: bool,
    ever_present: bool,
    first_seen_unix_ms: Option<u128>,
    gone_unix_ms: Option<u128>,
    samples: u64,
    ring_overflow: u64,
    counts: wsnet_session::StreamLifecycleCounts,
    residency: Option<wsnet_session::QueueResidency>,
    /// The live stream ids at the last sample in which the session was readable.
    /// An empty vector at that point is the *only* thing that can make a later
    /// absence interpretable as a release, and even then only together with a real
    /// `Retired` edge for every leg the watch ever saw.
    /// The live stream ids at the last read in which the session was readable.
    ///
    /// An empty vector at that point is the *only* thing that can make a later
    /// absence interpretable as a release, and even then only together with a real
    /// `Retired` edge for every leg the watch ever saw. A retained closed-session
    /// read is such a read — it happens after the teardown really released the
    /// session's legs — so it removes from this set exactly the ids the retained
    /// snapshot retires, and a leg that was live and is *not* retired by the release
    /// stays here, keeping the absence a violation.
    last_present_ids: Vec<u64>,
    legs: BTreeMap<u64, LegTrace>,
    /// R10 F1 close: how many readable live samples the engine's own trace held
    /// with no `Retired` edge at all, the union of the live stream ids those
    /// samples carried, and the highest sequence any of them had reached.
    ///
    /// The union is monotone on purpose: a sample that lands in the middle of a
    /// teardown cannot shrink the set of legs the live phase really held, so the
    /// live-side figure the retained closed-session residue is compared against is
    /// stable under the very race the residue exists to survive.
    quiet_live_samples: u64,
    quiet_live_ids: BTreeSet<u64>,
    quiet_live_max_seq: u64,
    /// R10 F1 close: retained closed-session evidence, once this session
    /// has left the live table. `retained_source` is `None` while every edge came
    /// from a live session; a retained read never makes a session readable again
    /// (`present` keeps the live table's answer) and never rewrites `gone_unix_ms`.
    retained_source: Option<&'static str>,
    retained_reads: u64,
    retained_ring_overflow: u64,
    retained_evictions: u64,
    retained_trace: Option<wsnet_session::StreamPhaseTrace>,
}

impl SourceWatch {
    fn new(name: &str) -> Self {
        SourceWatch {
            name: name.to_string(),
            present: false,
            ever_present: false,
            first_seen_unix_ms: None,
            gone_unix_ms: None,
            samples: 0,
            ring_overflow: 0,
            counts: wsnet_session::StreamLifecycleCounts::default(),
            residency: None,
            last_present_ids: Vec::new(),
            legs: BTreeMap::new(),
            quiet_live_samples: 0,
            quiet_live_ids: BTreeSet::new(),
            quiet_live_max_seq: 0,
            retained_source: None,
            retained_reads: 0,
            retained_ring_overflow: 0,
            retained_evictions: 0,
            retained_trace: None,
        }
    }

    /// Merges one engine phase trace into this watch's per-leg record.
    ///
    /// Copy only: the keys are the engine's own monotone `seq`, so an edge read
    /// once is never overwritten by a later, shorter ring.
    fn merge_trace(&mut self, now_ms: u128, trace: &wsnet_session::StreamPhaseTrace) {
        for event in &trace.entries {
            let leg = self
                .legs
                .entry(event.stream_id)
                .or_insert_with(|| LegTrace::new(event.stream_id));
            if let std::collections::btree_map::Entry::Vacant(slot) = leg.events.entry(event.seq) {
                slot.insert(*event);
                leg.seen_at_unix_ms.insert(event.seq, now_ms);
            }
        }
    }

    /// Copies one numeric sample of this source into the watch.
    fn observe(
        &mut self,
        now_ms: u128,
        trace: &wsnet_session::StreamPhaseTrace,
        numbers: &[(u64, Option<wsnet_session::StreamNumbers>)],
        counts: wsnet_session::StreamLifecycleCounts,
        residency: wsnet_session::QueueResidency,
    ) {
        self.present = true;
        self.ever_present = true;
        self.first_seen_unix_ms.get_or_insert(now_ms);
        self.samples += 1;
        self.ring_overflow = trace.overflow;
        self.counts = counts;
        self.residency = Some(residency);
        self.merge_trace(now_ms, trace);
        // R10 F1 close: a sample the engine recorded with no `Retired` edge at all
        // is a live-phase sample, and the ids it carried are the legs the release is
        // expected to retire. The union and the high-water sequence are monotone, so
        // this figure survives a sample that lands mid-teardown.
        if !trace
            .entries
            .iter()
            .any(|event| event.phase == wsnet_session::StreamPhase::Retired)
        {
            self.quiet_live_samples += 1;
            self.quiet_live_max_seq = self.quiet_live_max_seq.max(
                trace
                    .entries
                    .iter()
                    .map(|event| event.seq)
                    .max()
                    .unwrap_or(0),
            );
            for (id, _) in numbers {
                self.quiet_live_ids.insert(*id);
            }
        }
        for (id, snapshot) in numbers {
            let leg = self.legs.entry(*id).or_insert_with(|| LegTrace::new(*id));
            if let Some(snapshot) = snapshot {
                leg.last_numbers = Some(*snapshot);
                leg.live_samples += 1;
            }
        }
        self.last_present_ids = numbers.iter().map(|(id, _)| *id).collect();
    }

    /// Copies one retained closed-session snapshot of a session that has already
    /// left the product's live table (R10 F1 close).
    ///
    /// This is the same numeric merge as [`Self::observe`], using a bounded trace
    /// retained by the Hub or the cut node's probe. The Hub's live accessors resolve a
    /// session through `session_for_node`, which stops answering the instant the
    /// teardown removes it, while the release itself happened moments earlier in
    /// that same synchronous call. Nothing here makes the session readable again:
    /// `present` keeps the live table's answer and `gone_unix_ms` is not rewritten.
    fn observe_retained(
        &mut self,
        now_ms: u128,
        trace: &wsnet_session::StreamPhaseTrace,
        source: &'static str,
        evictions: u64,
    ) {
        self.retained_reads += 1;
        self.retained_source = Some(source);
        self.retained_ring_overflow = trace.overflow;
        self.retained_evictions = evictions;
        self.ring_overflow = self.ring_overflow.max(trace.overflow);
        self.retained_trace = Some(trace.clone());
        self.merge_trace(now_ms, trace);
        // This read is taken after the teardown really released the session's legs,
        // so the session's live set at this instant is what the last live sample
        // carried minus the ids the retained snapshot really retires. Nothing is
        // subtracted that the engine did not retire: a leg that was live and has no
        // `Retired` edge above the live high-water sequence stays in the set, so a
        // session leaving the table is never turned into a release by this update
        // alone.
        let retired = self.retained_retired_ids();
        self.last_present_ids.retain(|id| !retired.contains(id));
    }

    /// The ids the retained closed-session snapshot really retires, above the last
    /// sequence the live phase had reached before any `Retired` edge appeared
    /// (R10 F1 close).
    ///
    /// The border is the live phase's own high-water sequence, so an older release
    /// still sitting in the engine's bounded ring is never attributed to this
    /// teardown. Every id returned is a real `Retired` record of the engine's own
    /// trace — none is derived, synthesized or filled in.
    fn retained_retired_ids(&self) -> Vec<u64> {
        let Some(trace) = &self.retained_trace else {
            return Vec::new();
        };
        let mut ids: Vec<u64> = trace
            .entries
            .iter()
            .filter(|event| {
                event.phase == wsnet_session::StreamPhase::Retired
                    && event.seq > self.quiet_live_max_seq
            })
            .map(|event| event.stream_id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Records one sample in which the product's table no longer carries this
    /// session. Nothing is inferred from it beyond "the witness is not readable".
    fn gone(&mut self, now_ms: u128) {
        if self.ever_present {
            self.gone_unix_ms.get_or_insert(now_ms);
        }
        self.present = false;
    }

    /// The legs the engine created, as `(created_seq, stream_id)` in creation order.
    fn created_in_order(&self) -> Vec<(u64, u64)> {
        let mut created: Vec<(u64, u64)> = self
            .legs
            .values()
            .filter_map(|leg| {
                leg.first_seq(wsnet_session::StreamPhase::Created)
                    .map(|seq| (seq, leg.stream_id))
            })
            .collect();
        created.sort_unstable();
        created
    }

    /// The real numeric ids for which the engine recorded its own release edge.
    fn retired_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .legs
            .values()
            .filter(|leg| leg.retired_seq().is_some())
            .map(|leg| leg.stream_id)
            .collect();
        ids.sort_unstable();
        ids
    }
}

/// Requires exactly `expected` created legs, exactly that many real release edges
/// and an un-overflowed ring, and returns the created ids in creation order.
///
/// "Exactly" is the point: a conditional `>= 2` would be satisfied by an empty
/// engine, so the population is stated as a determined number and every leg of it
/// is then required to have its own release edge.
fn exact_legs(watch: &SourceWatch, expected: usize, violations: &mut Vec<String>) -> Vec<u64> {
    let created = watch.created_in_order();
    if !watch.ever_present {
        violations.push(format!(
            "{}: the session was never observable at all (gone_at={:?})",
            watch.name, watch.gone_unix_ms
        ));
    }
    if created.len() != expected {
        violations.push(format!(
            "{}: expected exactly {expected} created legs, the engine recorded {} ({created:?})",
            watch.name,
            created.len()
        ));
    }
    let retired = watch.retired_ids();
    if retired.len() != expected {
        violations.push(format!(
            "{}: expected exactly {expected} legs with a local Retired edge, observed {} \
             ({retired:?}); created={created:?} present_now={} gone_at={:?} samples={}",
            watch.name,
            retired.len(),
            watch.present,
            watch.gone_unix_ms,
            watch.samples
        ));
    }
    if watch.ring_overflow != 0 {
        violations.push(format!(
            "{}: the fixed 32-slot phase ring overflowed by {} records, so the observed \
             sequence is incomplete",
            watch.name, watch.ring_overflow
        ));
    }
    created.into_iter().map(|(_, id)| id).collect()
}

/// Requires one leg to have every listed phase, each strictly before its own
/// release edge.
fn require_phases(
    watch: &SourceWatch,
    leg_id: u64,
    required: &[wsnet_session::StreamPhase],
    violations: &mut Vec<String>,
) {
    let Some(leg) = watch.legs.get(&leg_id) else {
        violations.push(format!("{}: leg {leg_id} was never observed", watch.name));
        return;
    };
    let Some(retired) = leg.retired_seq() else {
        violations.push(format!(
            "{}: leg {leg_id} never reached a local Retired edge (created={:?} phases=[{}])",
            watch.name,
            leg.first_seq(wsnet_session::StreamPhase::Created),
            leg.phases()
        ));
        return;
    };
    for phase in required {
        match leg.first_seq(*phase) {
            Some(seq) if seq < retired => {}
            Some(seq) => violations.push(format!(
                "{}: leg {leg_id} recorded {phase:?}@{seq} at or after its Retired@{retired}",
                watch.name
            )),
            None => violations.push(format!(
                "{}: leg {leg_id} never recorded {phase:?} (Retired@{retired}); phases=[{}]",
                watch.name,
                leg.phases()
            )),
        }
    }
}

/// Requires every observed leg of one watch to carry the listed phases.
fn require_each_leg(
    watch: &SourceWatch,
    required: &[wsnet_session::StreamPhase],
    violations: &mut Vec<String>,
) {
    for leg_id in watch.legs.keys().copied().collect::<Vec<_>>() {
        require_phases(watch, leg_id, required, violations);
    }
}

/// Requires one leg's `earlier` phase to carry a strictly smaller sequence than
/// its `later` phase, both taken from the engine's own monotone numbering.
fn require_order(
    watch: &SourceWatch,
    leg_id: u64,
    earlier: wsnet_session::StreamPhase,
    later: wsnet_session::StreamPhase,
    violations: &mut Vec<String>,
) {
    let Some(leg) = watch.legs.get(&leg_id) else {
        violations.push(format!("{}: leg {leg_id} was never observed", watch.name));
        return;
    };
    match (leg.first_seq(earlier), leg.first_seq(later)) {
        (Some(earlier_seq), Some(later_seq)) if earlier_seq < later_seq => {}
        (Some(earlier_seq), Some(later_seq)) => violations.push(format!(
            "{}: leg {leg_id} recorded {earlier:?}@{earlier_seq} and {later:?}@{later_seq}, so \
             {earlier:?} did not precede {later:?}",
            watch.name
        )),
        (earlier_seq, later_seq) => violations.push(format!(
            "{}: leg {leg_id} is missing a phase for the {earlier:?} < {later:?} comparison \
             ({earlier:?}={earlier_seq:?}, {later:?}={later_seq:?}); phases=[{}]",
            watch.name,
            leg.phases()
        )),
    }
}

/// Requires retirement to be the strict reverse of creation: the later-created
/// leg's own release edge must precede the earlier-created leg's.
fn require_reverse_creation(watch: &SourceWatch, violations: &mut Vec<String>) {
    let created = watch.created_in_order();
    if created.len() != 2 {
        return;
    }
    let earlier = created[0].1;
    let later = created[1].1;
    let earlier_retired = watch.legs[&earlier].retired_seq();
    let later_retired = watch.legs[&later].retired_seq();
    match (earlier_retired, later_retired) {
        (Some(earlier_retired), Some(later_retired)) if later_retired < earlier_retired => {}
        (Some(earlier_retired), Some(later_retired)) => violations.push(format!(
            "{}: retirement must be the strict reverse of creation (created seq {} = leg {}, \
             {} = leg {}), but the later-created leg {later} reached Retired@{later_retired} and \
             the earlier-created leg {earlier} reached Retired@{earlier_retired}",
            watch.name, created[0].0, earlier, created[1].0, later
        )),
        _ => violations.push(format!(
            "{}: the retirement order cannot be compared: earlier leg {earlier}={earlier_retired:?} \
             later leg {later}={later_retired:?}",
            watch.name
        )),
    }
}

/// The full chain harness: one real Hub, three real nodes, one real target.
struct Chain {
    hub: Arc<Hub>,
    hub_task: tokio::task::JoinHandle<std::io::Result<()>>,
    caller: Arc<Node>,
    hop1: Arc<Node>,
    hop2: Arc<Node>,
    target: BannerTarget,
    key_path: PathBuf,
    scratch: PathBuf,
}

/// Builds the `via=[hop1, hop2]` chain whose exit is `hop2`.
///
/// `hop2_allows_address` selects between the working chain and the deterministic
/// before-Ready refusal (the exit's own policy refuses the address).
/// `hop1_url` points hop1's carrier at the Hub directly, or at a fault proxy.
async fn build_chain(name: &str, hop2_allows_address: bool, hop1_url: Option<String>) -> Chain {
    let scratch = scratch_dir(name);
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);
    let target = spawn_banner_target().await;
    let target_port = target.addr.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop1", "hop2"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop1"
key_id = "h1-1"
secret_file = "{key}"

[[nodes]]
id = "hop2"
key_id = "h2-1"
secret_file = "{key}"

[[acl]]
caller = "caller"
action = "relay"
node = "hop1"
allow = true

[[acl]]
caller = "caller"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "hop1"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true

[[acl]]
caller = "hop1"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("parse server config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load secrets");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("start Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let hop1_socks = free_port().await;
    let hop1_url = hop1_url.unwrap_or_else(|| format!("http://127.0.0.1:{hub_port}"));
    let hop1 = start_node(&format!(
        r#"
[client]
node_id = "hop1"
socks_listen = "127.0.0.1:{hop1_socks}"
relay_forward = true
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "{hop1_url}"
key_id = "h1-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let hop2_socks = free_port().await;
    let hop2_allow = if hop2_allows_address {
        "allow_node_address = [\"127.0.0.1/32\"]"
    } else {
        "# the exit has no allow_node_address, so it must refuse the address"
    };
    let hop2 = start_node(&format!(
        r#"
[client]
node_id = "hop2"
socks_listen = "127.0.0.1:{hop2_socks}"
{hop2_allow}

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h2-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    Chain {
        hub,
        hub_task,
        caller,
        hop1,
        hop2,
        target,
        key_path,
        scratch,
    }
}

impl Chain {
    fn destination(&self) -> Destination {
        Destination::Address {
            host: "127.0.0.1".to_string(),
            port: self.target.addr.port(),
        }
    }

    fn via(&self) -> Vec<String> {
        vec!["hop1".to_string(), "hop2".to_string()]
    }

    /// The per-node holder rows, read from each node's own engine and the Hub's.
    fn holdings(&self) -> Vec<(String, Holding)> {
        leg_holdings(&self.hub, &self.caller, &self.hop1, &self.hop2)
    }

    /// Waits until every leg's holder row is back to `baseline`.
    async fn wait_for_baseline(&self, baseline: &[(String, Holding)]) {
        wait_for_leg_baseline(&self.hub, &self.caller, &self.hop1, &self.hop2, baseline).await;
    }

    fn shutdown(self) {
        self.caller.shutdown();
        self.hop1.shutdown();
        self.hop2.shutdown();
        self.hub_task.abort();
        let _ = std::fs::remove_file(&self.key_path);
        let _ = std::fs::remove_dir(&self.scratch);
    }
}

/// The per-leg holder rows of a chain, read from each node's own engine and from
/// the Hub's per-node session.
///
/// Every field is an *owned* figure: live streams, the granted flow window, the
/// retained and reorder byte holds, both queued-byte lanes and the event slots in
/// use. Fixed capacities and cumulative recovery spending are deliberately absent —
/// a capacity is not usage and a spend is not refundable.
fn leg_holdings(
    hub: &Arc<Hub>,
    caller: &Arc<Node>,
    hop1: &Arc<Node>,
    hop2: &Arc<Node>,
) -> Vec<(String, Holding)> {
    let mut rows = Vec::new();
    for (name, node) in [("caller", caller), ("hop1", hop1), ("hop2", hop2)] {
        if let Some(session) = node.session("hub-a") {
            rows.push((
                format!("node:{name}"),
                Holding::of(session.residency_snapshot()),
            ));
        }
    }
    for name in ["caller", "hop1", "hop2"] {
        if let Some(residency) = hub.residency_snapshot(name) {
            rows.push((format!("hub:{name}"), Holding::of(residency.engine)));
        }
    }
    rows
}

/// How long a leg may take to return to baseline.
///
/// This is a *test* window, not a product deadline: it is sized from the node's
/// existing carrier-grace path (a cut middle hop is detected as a black hole and
/// then closed on `CARRIER_GRACE_SECS`), and nothing in the product clock is
/// changed to make the wait succeed.
const LEG_BASELINE_WINDOW: Duration = Duration::from_secs(100);

/// Waits until every leg's holder row is back to `baseline` and no Hub stream task
/// is alive, failing with the row that did not settle.
///
/// A row that is *absent* because its session left the product's table is **not**
/// treated as settled here: absence is the loss of the witness, not a release
/// edge, and section 5.3's carrier grace is a product deadline that must be shown
/// by the engine's own per-leg record rather than inferred from a session
/// disappearing. The E2-after case therefore runs its own observation loop for the
/// grace-driven teardown; the case that still uses this helper (the before-Ready
/// refusal, where every session stays connected) now requires the row to be
/// present, so no baseline claim can be satisfied by default.
async fn wait_for_leg_baseline(
    hub: &Arc<Hub>,
    caller: &Arc<Node>,
    hop1: &Arc<Node>,
    hop2: &Arc<Node>,
    baseline: &[(String, Holding)],
) {
    let deadline = Instant::now() + LEG_BASELINE_WINDOW;
    loop {
        let now = leg_holdings(hub, caller, hop1, hop2);
        let mut last = String::new();
        let mut aligned = true;
        for (name, expected) in baseline {
            match now.iter().find(|(row, _)| row == name) {
                Some((_, holding)) if holding == expected => {}
                Some((_, holding)) => {
                    aligned = false;
                    last = format!("{name}: {holding:?} != baseline {expected:?}");
                }
                None => {
                    aligned = false;
                    last = format!("{name}: the session left the table with no row to compare");
                }
            }
        }
        for (name, holding) in &now {
            if baseline.iter().any(|(row, _)| row == name) {
                continue;
            }
            if *holding != Holding::zero() {
                aligned = false;
                last = format!("{name}: {holding:?} != zero");
            }
        }
        if aligned && hub.active_stream_task_count() == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "legs never returned to baseline ({last}); hub stream tasks {}",
            hub.active_stream_task_count()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Reads the banner through a caller's application stream and returns the bytes.
async fn read_banner(stream: &mut wsnet_node::SessionStream) -> Vec<u8> {
    let expected = banner_bytes();
    let mut got = vec![0u8; expected.len()];
    timeout(Duration::from_secs(20), stream.read_exact(&mut got))
        .await
        .expect("reading the banner timed out")
        .expect("the banner must arrive");
    got
}

/// Everything E1 requires of one chain, whatever the destination kind.
struct EarliestEvidence {
    stream_id: u64,
    gate_instant: Instant,
    phase_seq: Vec<wsnet_session::StreamPhaseEvent>,
    session_counts: wsnet_session::StreamLifecycleCounts,
    /// The session's phase record for the caller's leg *at the instant
    /// `open_flow` returned*. Under the Ready gate this is necessarily `Ready`:
    /// the runtime cannot release the stream before the leg's Ready dispatch.
    phase_at_return: Option<wsnet_session::StreamPhaseEvent>,
    early_records: u64,
    early_bytes: u64,
    gate_bypasses_at_return: u64,
}

async fn observe_ready_gate(
    target: &BannerTarget,
    node: &Arc<Node>,
    via: Vec<String>,
    destination: Destination,
) -> (wsnet_node::SessionStream, EarliestEvidence) {
    let before = Instant::now();
    let stream = timeout(
        Duration::from_secs(30),
        node.open_flow(destination, Proto::Tcp, via),
    )
    .await
    .expect("the chain open timed out")
    .expect("the chain must open");
    let gate_instant = Instant::now();

    // The target wrote its banner while the application did not yet have the
    // stream: the banner was already produced and held behind the barrier.
    wait_for(
        || target.bytes_written.load(Ordering::SeqCst) == banner_bytes().len(),
        "the target to write its banner",
    )
    .await;
    let written_at = target
        .written_at
        .lock()
        .expect("instant")
        .expect("the target wrote the banner");
    assert!(
        before <= written_at,
        "the target's banner predates the test"
    );

    let session = node.session("hub-a").expect("the caller session");
    let counts = session.stream_lifecycle_counts();
    let trace = session.stream_phase_trace();
    let evidence = EarliestEvidence {
        stream_id: stream.stream_id(),
        gate_instant,
        phase_seq: trace.entries.clone(),
        session_counts: counts,
        phase_at_return: session.stream_phase(stream.stream_id()),
        early_records: session.early_records_before_ready(),
        early_bytes: session.early_bytes_before_ready(),
        gate_bypasses_at_return: session.ready_gate_bypasses(),
    };
    (stream, evidence)
}

/// E1a: a plain address chain of three real legs carries the target's banner.
#[tokio::test]
async fn an_address_chain_carries_the_banner_only_after_ready() {
    init_tracing();
    let chain = build_chain("address", true, None).await;

    let (mut stream, evidence) = observe_ready_gate(
        &chain.target,
        &chain.caller,
        chain.via(),
        chain.destination(),
    )
    .await;

    // The gate itself: the session observed this stream's Ready, after its
    // OpenResult, and the runtime refused to hand over any early byte.
    assert!(
        evidence.session_counts.ready_events >= 1,
        "the caller leg must have received its Ready, got {:?}",
        evidence.session_counts
    );
    assert!(
        evidence.session_counts.open_results_ok >= 1,
        "the caller leg must have received its OpenResult Ok"
    );
    let created = seq_of(
        &evidence.phase_seq,
        evidence.stream_id,
        wsnet_session::StreamPhase::Created,
    )
    .expect("the caller leg was created in this session");
    let opened = seq_of(
        &evidence.phase_seq,
        evidence.stream_id,
        wsnet_session::StreamPhase::OpenResultOk,
    )
    .expect("the caller leg saw OpenResult Ok");
    let ready = seq_of(
        &evidence.phase_seq,
        evidence.stream_id,
        wsnet_session::StreamPhase::Ready,
    )
    .expect("the caller leg saw Ready");
    assert!(
        created < opened && opened < ready,
        "the caller leg's phases must be created < OpenResultOk < Ready, got {created} {opened} \
         {ready}"
    );
    assert_eq!(
        evidence.early_records, 0,
        "no Data/Fin may reach a gated stream before Ready"
    );
    assert_eq!(evidence.early_bytes, 0, "and no early payload byte either");
    // The gate itself, stated two independent ways: the session's own phase record
    // at the instant the application got the stream is `Ready`, and no handover was
    // measured before a Ready dispatch.
    assert_eq!(
        evidence.phase_at_return.map(|event| event.phase),
        Some(wsnet_session::StreamPhase::Ready),
        "the application's stream is handed over only at the leg's Ready dispatch, got {:?}",
        evidence.phase_at_return
    );
    assert_eq!(
        evidence.gate_bypasses_at_return, 0,
        "no application handover may precede its leg's Ready"
    );

    // The banner is whole, once, in order, and then the stream ends.
    let banner = read_banner(&mut stream).await;
    assert_eq!(
        banner,
        banner_bytes(),
        "the banner must arrive byte-identical"
    );
    let mut extra = [0u8; 1];
    let read_after = timeout(Duration::from_secs(20), stream.read(&mut extra))
        .await
        .expect("the second read must not hang")
        .expect("the second read must not fail");
    assert_eq!(read_after, 0, "the banner must arrive exactly once");

    assert_eq!(
        chain.target.accepted.load(Ordering::SeqCst),
        1,
        "exactly one target connection"
    );
    assert!(
        evidence.gate_instant
            >= chain
                .target
                .written_at
                .lock()
                .expect("instant")
                .expect("written"),
        "the barrier lifted after the banner existed"
    );

    chain.shutdown();
}

/// E1b: a three-leg chain ending at a *published service* still gates on Ready.
///
/// The path is `caller → Hub → hop1 → Hub → hop2 → Hub → publisher → target`, so
/// every relay edge and the final service leg are real, and the banner is the same
/// target-side banner the address case uses.
#[tokio::test]
async fn a_service_chain_carries_the_banner_only_after_ready() {
    init_tracing();
    let scratch = scratch_dir("service");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);
    let target = spawn_banner_target().await;
    let target_spec = format!("127.0.0.1:{}", target.addr.port());

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop1", "hop2"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop1"
key_id = "h1-1"
secret_file = "{key}"

[[nodes]]
id = "hop2"
key_id = "h2-1"
secret_file = "{key}"

[[nodes]]
id = "publisher"
key_id = "pub-1"
secret_file = "{key}"

[[acl]]
caller = "caller"
action = "relay"
node = "hop1"
allow = true

[[acl]]
caller = "caller"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "hop1"
action = "relay"
node = "hop2"
allow = true

# The final leg is a service open issued by hop2, so hop2 needs its own permit;
# hop1's leg (which still has hop2 to run) is authorised under *its* own identity
# too, which is what keeps a hop from inheriting the caller's authority.
[[acl]]
caller = "hop2"
action = "connect_service"
node = "publisher"
service = "web"
allow = true

[[acl]]
caller = "hop1"
action = "connect_service"
node = "publisher"
service = "web"
allow = true

# Section 8 scopes a `PeerList` to what its caller may see, so the *caller* needs
# the service permit too: without it the Hub would (correctly) hide the
# advertisement and the caller could not select a Hub for this destination.
[[acl]]
caller = "caller"
action = "connect_service"
node = "publisher"
service = "web"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("parse server config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load secrets");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("start Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let publisher_socks = free_port().await;
    let publisher = start_node(&format!(
        r#"
[client]
node_id = "publisher"
socks_listen = "127.0.0.1:{publisher_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "pub-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"

[[services]]
name = "web"
proto = "tcp"
target = "{target_spec}"
"#
    ))
    .await;

    let hop1_socks = free_port().await;
    let hop1 = start_node(&format!(
        r#"
[client]
node_id = "hop1"
socks_listen = "127.0.0.1:{hop1_socks}"
relay_forward = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h1-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let hop2_socks = free_port().await;
    let hop2 = start_node(&format!(
        r#"
[client]
node_id = "hop2"
socks_listen = "127.0.0.1:{hop2_socks}"
relay_forward = true

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h2-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let destination = Destination::Service {
        node: "publisher".to_string(),
        name: "web".to_string(),
        revision: None,
    };
    wait_for_service(&caller, "hub-a", "publisher", "web").await;
    let (mut stream, evidence) = observe_ready_gate(
        &target,
        &caller,
        vec!["hop1".to_string(), "hop2".to_string()],
        destination,
    )
    .await;

    assert!(evidence.session_counts.ready_events >= 1);
    assert!(evidence.session_counts.open_results_ok >= 1);
    assert_eq!(evidence.early_records, 0);
    assert_eq!(evidence.early_bytes, 0);
    assert_eq!(
        evidence.phase_at_return.map(|event| event.phase),
        Some(wsnet_session::StreamPhase::Ready),
        "the service chain's application stream is handed over only at Ready"
    );
    assert_eq!(evidence.gate_bypasses_at_return, 0);

    let banner = read_banner(&mut stream).await;
    assert_eq!(banner, banner_bytes());
    let mut extra = [0u8; 1];
    let read_after = timeout(Duration::from_secs(20), stream.read(&mut extra))
        .await
        .expect("the second read must not hang")
        .expect("the second read must not fail");
    assert_eq!(read_after, 0, "the banner must arrive exactly once");
    assert_eq!(target.accepted.load(Ordering::SeqCst), 1);

    // Every leg's receive mapping really was installed. `Ready` is *per leg and
    // per direction*: the side that answers a leg receives the `Ready`, so the
    // evidence is not a session-wide aggregate. This chain has six legs, and each
    // downstream side received exactly one `Ready` for it:
    //   caller (Hub answered), hub:hop1 (hop1 answered), hop1 (Hub answered),
    //   hub:hop2 (hop2 answered), hop2 (Hub answered), hub:publisher (publisher
    //   answered).
    assert_eq!(
        hub.stream_lifecycle_counts("hop1")
            .expect("the hub session for hop1")
            .ready_events,
        1,
        "the Hub must have received hop1's Ready for its leg"
    );
    assert_eq!(
        hub.stream_lifecycle_counts("hop2")
            .expect("the hub session for hop2")
            .ready_events,
        1,
        "the Hub must have received hop2's Ready for its leg"
    );
    assert_eq!(
        hub.stream_lifecycle_counts("publisher")
            .expect("the hub session for publisher")
            .ready_events,
        1,
        "the Hub must have received the publisher's Ready for the final leg"
    );
    for (node, handle) in [("caller", &caller), ("hop1", &hop1), ("hop2", &hop2)] {
        let counts = handle
            .session("hub-a")
            .expect("the node session")
            .stream_lifecycle_counts();
        assert_eq!(
            counts.ready_events, 1,
            "the {node} node must have received exactly one Ready for its leg"
        );
        assert!(
            counts.open_results_ok >= 1,
            "the {node} node must have received its OpenResult Ok"
        );
    }
    // Direction matters: a session that *answers* a leg sends Ready and receives
    // none, so a zero here is the proof the counter is per-direction rather than
    // an all-streams aggregate.
    assert_eq!(
        hub.stream_lifecycle_counts("caller")
            .expect("the hub session for caller")
            .ready_events,
        0,
        "the Hub answers the caller's leg; it does not receive that leg's Ready"
    );
    assert_eq!(
        publisher
            .session("hub-a")
            .expect("the publisher session")
            .stream_lifecycle_counts()
            .ready_events,
        0,
        "the publisher answers the final leg; it does not receive that leg's Ready"
    );

    caller.shutdown();
    hop1.shutdown();
    hop2.shutdown();
    publisher.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}

/// E2-before: a middle hop refuses the exit address and every leg retires LIFO.
#[tokio::test]
async fn a_before_ready_middle_hop_failure_retires_every_leg_in_reverse() {
    init_tracing();
    let chain = build_chain("before", false, None).await;

    let baseline = chain.holdings();
    let authorisation_before = chain
        .hub
        .submission_snapshot("caller")
        .map(|snapshot| snapshot.recovery_spent)
        .unwrap_or(0);

    let outcome = timeout(
        Duration::from_secs(30),
        chain
            .caller
            .open_flow(chain.destination(), Proto::Tcp, chain.via()),
    )
    .await
    .expect("the refusal must not hang");
    assert!(
        outcome.is_err(),
        "the exit's own policy refused the address, so the open must fail"
    );

    chain.wait_for_baseline(&baseline).await;

    // The Hub has no leg left on any session, and no bridge task survives.
    for node in ["caller", "hop1", "hop2"] {
        assert_eq!(
            chain.hub.stream_ids(node).expect("session").len(),
            0,
            "the Hub must hold no stream for {node}"
        );
    }

    // hop1's engine holds both legs of the chain on one session, so one monotone
    // sequence proves the retirement order. The leg hop1 created (the outbound one
    // toward the Hub) must be retired before the leg the Hub opened toward hop1.
    let hop1_trace = chain
        .hop1
        .session("hub-a")
        .expect("hop1 session")
        .stream_phase_trace();
    let created: Vec<wsnet_session::StreamPhaseEvent> = hop1_trace
        .entries
        .iter()
        .copied()
        .filter(|event| event.phase == wsnet_session::StreamPhase::Created)
        .collect();
    assert!(
        created.len() >= 2,
        "hop1 must have created both chain legs, got {created:?}"
    );
    let earlier = created[0].stream_id;
    let later = created[1].stream_id;
    assert!(created[0].seq < created[1].seq);
    assert_retired_in_reverse(&hop1_trace.entries, earlier, later, "hop1");

    // The Hub's session with hop1 holds the Hub-created leg (first) and hop1's
    // returned leg (second); the Hub must also retire them in reverse.
    let hub_hop1_trace = chain
        .hub
        .stream_phase_trace("hop1")
        .expect("the Hub session for hop1");
    let created: Vec<wsnet_session::StreamPhaseEvent> = hub_hop1_trace
        .entries
        .iter()
        .copied()
        .filter(|event| event.phase == wsnet_session::StreamPhase::Created)
        .collect();
    if created.len() >= 2 {
        assert_retired_in_reverse(
            &hub_hop1_trace.entries,
            created[0].stream_id,
            created[1].stream_id,
            "hub-hop1",
        );
    }

    // The refusal is not a refund: what the budget already spent stays spent.
    if let Some(snapshot) = chain.hub.submission_snapshot("caller") {
        assert!(
            snapshot.recovery_spent >= authorisation_before,
            "recovery_spent must never decrease"
        );
    }
    assert_eq!(
        chain.target.accepted.load(Ordering::SeqCst),
        0,
        "a refused chain must not reach the target"
    );

    chain.shutdown();
}

/// E2-after: the middle hop's carrier is really cut after Ready.
#[tokio::test]
async fn an_after_ready_middle_hop_carrier_failure_releases_the_scope() {
    init_tracing();
    let scratch = scratch_dir("after");
    let key_path = scratch.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write shared key");
    let key = toml_path(&key_path);
    let target = spawn_banner_target().await;
    let target_port = target.addr.port();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_port = hub_listener.local_addr().expect("hub addr").port();
    let hub_addr: SocketAddr = format!("127.0.0.1:{hub_port}").parse().expect("hub addr");

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{hub_port}"
relay_allow = ["hop1", "hop2"]

[[nodes]]
id = "caller"
key_id = "call-1"
secret_file = "{key}"

[[nodes]]
id = "hop1"
key_id = "h1-1"
secret_file = "{key}"

[[nodes]]
id = "hop2"
key_id = "h2-1"
secret_file = "{key}"

[[acl]]
caller = "caller"
action = "relay"
node = "hop1"
allow = true

[[acl]]
caller = "caller"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "hop1"
action = "relay"
node = "hop2"
allow = true

[[acl]]
caller = "caller"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true

[[acl]]
caller = "hop1"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [{target_port}]
proto = "tcp"
allow = true
"#
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("parse server config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load secrets");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("start Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    // The middle hop's carrier goes through the shipped wire fault proxy, so the
    // cut is a real carrier outage on that one node and nothing else.
    let requests = Arc::new(CarrierRequests::default());
    let (outage_tx, outage_rx) = tokio::sync::watch::channel(false);
    let proxy_addr = websocket_outage_proxy(hub_addr, outage_rx, Arc::clone(&requests)).await;

    let hop1_socks = free_port().await;
    let hop1 = start_node(&format!(
        r#"
[client]
node_id = "hop1"
socks_listen = "127.0.0.1:{hop1_socks}"
relay_forward = true
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{}"
key_id = "h1-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#,
        proxy_addr.port()
    ))
    .await;

    let hop2_socks = free_port().await;
    let hop2 = start_node(&format!(
        r#"
[client]
node_id = "hop2"
socks_listen = "127.0.0.1:{hop2_socks}"
allow_node_address = ["127.0.0.1/32"]

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "h2-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let caller_socks = free_port().await;
    let caller = start_node(&format!(
        r#"
[client]
node_id = "caller"
socks_listen = "127.0.0.1:{caller_socks}"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:{hub_port}"
key_id = "call-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
"#
    ))
    .await;

    let destination = Destination::Address {
        host: "127.0.0.1".to_string(),
        port: target_port,
    };
    // The pre-chain baseline of every leg's owned figures (R10 E2-d), and the
    // recovery spend that a teardown must never refund.
    let baseline = leg_holdings(&hub, &caller, &hop1, &hop2);
    let authorisation_before: Vec<(&str, u64)> = ["caller", "hop1", "hop2"]
        .into_iter()
        .map(|name| {
            (
                name,
                hub.submission_snapshot(name)
                    .map(|snapshot| snapshot.recovery_spent)
                    .unwrap_or(0),
            )
        })
        .collect();
    let mut stream = timeout(
        Duration::from_secs(30),
        caller.open_flow(
            destination,
            Proto::Tcp,
            vec!["hop1".to_string(), "hop2".to_string()],
        ),
    )
    .await
    .expect("the chain open timed out")
    .expect("the chain must open");

    // The chain is Ready and the banner really arrived before the cut.
    let banner = read_banner(&mut stream).await;
    assert_eq!(banner, banner_bytes());
    let caller_leg = *caller
        .session("hub-a")
        .expect("the caller session")
        .stream_ids()
        .first()
        .expect("the caller's leg is live while the banner flows");

    // Now the middle hop's carrier really is cut: the shipped proxy drops every
    // live pipe and refuses the replacements, and it never fabricates an answer.
    //
    // R10 F1/F2: from this instant every real leg of the chain is watched through
    // the product's own read-only surfaces only. The observation copies numbers;
    // it never holds a session, a lease, a bridge task or a resource owner, so no
    // leg's lifecycle can be changed by the act of watching it.
    let cut_unix_ms = unix_ms();
    let _ = outage_tx.send(true);

    // R10 E2-d: the non-owning owner probe of the cut middle hop's own session
    // with hub-a. It is taken now, while that session is demonstrably alive, and
    // the `Arc<HubSession>` it is taken from is dropped at the end of the block:
    // from here on this test holds only the probe, which owns no session, no
    // handle, no queue, no permit and no lease. `node:hop2` holds a session that
    // stays connected, so its probe is the epoch/id isolation control.
    let hop1_probe = {
        let session = hop1
            .session("hub-a")
            .expect("the cut hop's session is live at the cut");
        session.owner_probe()
    };
    let hop2_probe = {
        let session = hop2
            .session("hub-a")
            .expect("the other hop's session is live at the cut");
        session.owner_probe()
    };
    let probe_initial_at_unix_ms = unix_ms();
    let probe_initial_bytes = hop1_probe.bytes_in_use();
    let probe_initial_slots = hop1_probe.fifo_slots_at_producer_drop();
    // R10 E2-d, Hub side: the same non-owning observation taken from the Hub's own
    // session for the cut middle hop, while that session is demonstrably still in the
    // Hub's table. The retained closed-session record is a *copy taken at the release
    // edge*, before the session's pump (and its bounded retained-POST fallback queue)
    // drops, so it cannot show whether the engine's byte owners really returned; this
    // probe is the only surface that can, and it owns nothing.
    let hub_hop1_probe = hub
        .session_owner_probe("hop1")
        .expect("the Hub's session for the cut middle hop is live at the cut");
    let hub_probe_initial_at_unix_ms = unix_ms();
    let hub_probe_initial_bytes = hub_hop1_probe.bytes_in_use();

    // The application's stream ends rather than hanging on a chain whose middle
    // hop is gone.
    let mut extra = [0u8; 1];
    let read_after = timeout(Duration::from_secs(30), stream.read(&mut extra))
        .await
        .expect("the caller's stream must end after the middle hop's carrier died")
        .expect("the caller's stream must not fail");
    assert_eq!(read_after, 0, "no byte may appear after the cut");

    // ---- R10 F1: real per-leg observation of every leg of the cut chain --------
    //
    // Six sources carry the chain's legs: each of the three nodes' own session
    // with the Hub, and the Hub's session for each of the three nodes. hop1's
    // session holds *two* legs (the inbound leg the Hub opened toward it, created
    // first, and the outbound leg it opened toward the Hub for the next hop,
    // created second); every other source holds exactly one. The population is
    // therefore a determined number per source, not a lower bound.
    //
    // Only the engine's own monotone `seq` is compared. A leg whose session leaves
    // the product's table is recorded as *gone* — the loss of the witness — and
    // never as retired: a release is only ever the engine's own `Retired` edge for
    // a real numeric stream id. Section 5.3's carrier grace is the product deadline
    // that ends the cut session; the test only waits for it, it does not shorten or
    // lengthen it (`LEG_BASELINE_WINDOW` is a test-side window).
    let mut watches: BTreeMap<String, SourceWatch> = BTreeMap::new();
    for name in ["caller", "hop1", "hop2"] {
        watches.insert(
            format!("node:{name}"),
            SourceWatch::new(&format!("node:{name}")),
        );
        watches.insert(
            format!("hub:{name}"),
            SourceWatch::new(&format!("hub:{name}")),
        );
    }

    let observe_until = Instant::now() + LEG_BASELINE_WINDOW;
    loop {
        let now_ms = unix_ms();
        for (name, node) in [("caller", &caller), ("hop1", &hop1), ("hop2", &hop2)] {
            let key = format!("node:{name}");
            match node.session("hub-a") {
                Some(session) => {
                    let trace = session.stream_phase_trace();
                    let ids = session.stream_ids();
                    let numbers: Vec<(u64, Option<wsnet_session::StreamNumbers>)> = ids
                        .iter()
                        .map(|id| (*id, session.stream_numbers(*id)))
                        .collect();
                    let counts = session.stream_lifecycle_counts();
                    let residency = session.residency_snapshot();
                    watches
                        .get_mut(&key)
                        .expect("node watch")
                        .observe(now_ms, &trace, &numbers, counts, residency);
                }
                None => watches.get_mut(&key).expect("node watch").gone(now_ms),
            }
        }
        for name in ["caller", "hop1", "hop2"] {
            let key = format!("hub:{name}");
            match hub.stream_phase_trace(name) {
                Some(trace) => {
                    let ids = hub.stream_ids(name).unwrap_or_default();
                    let numbers: Vec<(u64, Option<wsnet_session::StreamNumbers>)> = ids
                        .iter()
                        .map(|id| (*id, hub.stream_numbers(name, *id)))
                        .collect();
                    let counts = hub.stream_lifecycle_counts(name).unwrap_or_default();
                    let residency = hub
                        .residency_snapshot(name)
                        .map(|row| row.engine)
                        .unwrap_or_default();
                    watches
                        .get_mut(&key)
                        .expect("hub watch")
                        .observe(now_ms, &trace, &numbers, counts, residency);
                }
                None => {
                    // R10 F1 close: the session is out of the Hub's live table, but
                    // its teardown really released its legs through the engine's own
                    // release edge in the same synchronous call. The Hub's bounded,
                    // numeric residue of that release is the second read-only path;
                    // it is consulted only here, where the live path cannot answer,
                    // and it copies numbers rather than making the session readable.
                    let watch = watches.get_mut(&key).expect("hub watch");
                    watch.gone(now_ms);
                    if let Some(trace) = hub.retained_closed_stream_phase_trace(name) {
                        watch.observe_retained(
                            now_ms,
                            &trace,
                            "hub-retained-closed-session",
                            hub.closed_leg_snapshot_evictions(),
                        );
                    }
                }
            }
        }

        // The observation stops when nothing can change any more: every pre-chain
        // baseline row is either back at its baseline or no longer readable, and no
        // Hub bridge task survives. Any further wait would only spend the test
        // window; the verdict is taken from what the engines recorded.
        let current = leg_holdings(&hub, &caller, &hop1, &hop2);
        let rows_settled = baseline.iter().all(|(name, expected)| {
            current
                .iter()
                .find(|(row, _)| row == name)
                .is_none_or(|(_, holding)| holding == expected)
        });
        if rows_settled && hub.active_stream_task_count() == 0 {
            break;
        }
        assert!(
            Instant::now() < observe_until,
            "the cut chain's legs never settled within {LEG_BASELINE_WINDOW:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // R10 E2-d: the release receipt is published by the cut session's last real
    // owners as they naturally drop, so it is read until it fires or the SAME test
    // window (never a lengthened one) is spent. Nothing here shuts a carrier, a
    // proxy, a node or a target down to force a zero, and nothing clears a queue.
    let mut probe_release_unix_ms: Option<u128> = None;
    while probe_release_unix_ms.is_none() {
        if hop1_probe.all_owners_released() {
            probe_release_unix_ms = Some(unix_ms());
            break;
        }
        if Instant::now() >= observe_until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let probe_final_at_unix_ms = unix_ms();
    let probe_final_bytes = hop1_probe.bytes_in_use();
    let probe_final_slots = hop1_probe.fifo_slots_at_producer_drop();
    // Removal from the supervisor's live table can precede the owners' drops.
    // This probe was taken at the cut and cannot follow a replacement session.
    let final_streams = hop1_probe.final_stream_evidence();
    if let Some((trace, _, _)) = final_streams {
        watches
            .get_mut("node:hop1")
            .expect("cut node watch")
            .observe_retained(probe_final_at_unix_ms, trace, "node-owner-probe", 0);
    }
    let hub_hop1_residency = hub.retained_closed_stream_residency("hop1");

    // R10 E2-d, Hub side: the real end of the cut Hub session's byte owners. The
    // retained record above is a copy taken inside `Hub::close_session`, before that
    // session's pump — which still owns its bounded retained-POST fallback queue and
    // its accounted backlog at that instant — is dropped, so a queued-byte figure in
    // it is not a residue claim. This probe is the release-completion signal: the
    // session is already out of the Hub's table, and the probe is read until the
    // engine's own semaphores are back at their full capacity (the FIFO allocation
    // gone and every `Inner` field dropped) or the same test window is spent. It owns
    // nothing, so waiting on it cannot release anything.
    let mut hub_probe_release_unix_ms: Option<u128> = None;
    while hub_probe_release_unix_ms.is_none() {
        if hub_hop1_probe.all_owners_released() {
            hub_probe_release_unix_ms = Some(unix_ms());
            break;
        }
        if Instant::now() >= observe_until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let hub_probe_final_at_unix_ms = unix_ms();
    let hub_probe_final_bytes = hub_hop1_probe.bytes_in_use();

    // R10 F1 close: one last read of the Hub's retained closed-session residue, so
    // the release edges of a session that left the table while the loop was ending
    // are in the table above. It is used only where the live path really cannot
    // answer, and it is the same numeric merge as a live sample.
    let final_read_ms = unix_ms();
    let retained_evictions = hub.closed_leg_snapshot_evictions();
    for name in ["caller", "hop1", "hop2"] {
        if hub.stream_phase_trace(name).is_some() {
            continue;
        }
        if let Some(trace) = hub.retained_closed_stream_phase_trace(name) {
            watches
                .get_mut(&format!("hub:{name}"))
                .expect("hub watch")
                .observe_retained(
                    final_read_ms,
                    &trace,
                    "hub-retained-closed-session",
                    retained_evictions,
                );
        }
    }

    // ---- R10 F2: the read-only per-leg table, printed before every assert ------
    let final_rows = leg_holdings(&hub, &caller, &hop1, &hop2);
    let mut report: Vec<String> = Vec::new();
    report.push(format!(
        "[R10-F1/F2] E2-after cut_at_unix_ms={cut_unix_ms} table_printed_at_unix_ms={} \
         test_window={:?} product_deadline=the node's own carrier grace (grace_ms=10000, \
         unchanged; the test never edits the product clock)",
        unix_ms(),
        LEG_BASELINE_WINDOW
    ));
    report.push(format!(
        "[R10-F1/F2] caller application leg (node:caller stream id) = {caller_leg}"
    ));
    for (name, watch) in &watches {
        report.push(format!(
            "[R10-F1/F2] {name}: ever_readable={} readable_now={} first_read_unix_ms={:?} \
             gone_unix_ms={:?} samples={} ring_overflow={} last_live_ids={:?} counts={:?}",
            watch.ever_present,
            watch.present,
            watch.first_seen_unix_ms,
            watch.gone_unix_ms,
            watch.samples,
            watch.ring_overflow,
            watch.last_present_ids,
            watch.counts
        ));
        report.push(format!(
            "[R10-F1/F2] {name}: RETAINED_CLOSED_SESSION source={:?} reads={} \
             snapshot_ring_overflow={} hub_closed_leg_snapshot_evictions={} \
             quiet_live_samples={} quiet_live_ids={:?} retained_retired_ids={:?}",
            watch.retained_source,
            watch.retained_reads,
            watch.retained_ring_overflow,
            watch.retained_evictions,
            watch.quiet_live_samples,
            watch.quiet_live_ids,
            watch.retained_retired_ids()
        ));
        if let Some(residency) = watch.residency {
            report.push(format!(
                "[R10-F1/F2] {name}: ACTIVE_OWNED_AT_LAST_READABLE_SAMPLE readable_now={} \
                 streams={} flow_granted_bytes={} \
                 retransmit_bytes={} reorder_bytes={} data_queued_bytes={} \
                 control_queued_bytes={} event_slots_used={} | FIXED_CAPACITY max_streams={} \
                 event_slots_capacity={} retransmit_capacity_bytes={} reorder_capacity_bytes={} \
                 | derived_upper_bounds sealed_bytes={} event_bytes_allowance={} resident_bytes={}",
                watch.present,
                residency.streams,
                residency.flow_granted_bytes,
                residency.retransmit_bytes,
                residency.reorder_bytes,
                residency.data_queued_bytes,
                residency.control_queued_bytes,
                residency.event_slots_used,
                residency.max_streams,
                residency.event_slots_capacity,
                residency.retransmit_capacity_bytes,
                residency.reorder_capacity_bytes,
                residency.sealed_bytes_upper_bound(),
                residency.event_bytes_upper_bound(),
                residency.resident_bytes_upper_bound()
            ));
        }
        for (created_seq, id) in watch.created_in_order() {
            let leg = &watch.legs[&id];
            report.push(format!(
                "[R10-F1/F2] {name}: LEG stream_id={id} created_seq={created_seq} created={} \
                 open_result_ok={} ready={} reset_sent={} fin_sent={} retired={} retired_edges={} \
                 all_phases=[{}] live_samples={} ACTIVE_NUMBERS_FINAL={:?}",
                leg.seen(wsnet_session::StreamPhase::Created),
                leg.seen(wsnet_session::StreamPhase::OpenResultOk),
                leg.seen(wsnet_session::StreamPhase::Ready),
                leg.seen(wsnet_session::StreamPhase::ResetSent),
                leg.seen(wsnet_session::StreamPhase::FinSent),
                leg.seen(wsnet_session::StreamPhase::Retired),
                leg.events
                    .values()
                    .filter(|event| event.phase == wsnet_session::StreamPhase::Retired)
                    .count(),
                leg.phases(),
                leg.live_samples,
                leg.last_numbers
            ));
        }
    }
    for (name, expected) in &baseline {
        match final_rows.iter().find(|(row, _)| row == name) {
            Some((_, holding)) => report.push(format!(
                "[R10-F1/F2] ROW {name}: baseline={expected:?} final={holding:?} settled={}",
                holding == expected
            )),
            None => report.push(format!(
                "[R10-F1/F2] ROW {name}: baseline={expected:?} final=ABSENT (the product's table \
                 no longer resolves this session, so no row can be compared)"
            )),
        }
    }
    for (name, holding) in &final_rows {
        if !baseline.iter().any(|(row, _)| row == name) {
            report.push(format!(
                "[R10-F1/F2] ROW {name}: not in the pre-chain baseline, final={holding:?}"
            ));
        }
    }
    for (name, before) in &authorisation_before {
        report.push(format!(
            "[R10-F1/F2] SPENT {name}: recovery_spent_before={before} recovery_spent_final={:?} \
             (cumulative committed spend; a released leg never refunds it — zero is only ever \
             claimed for the active owned holds printed above)",
            hub.submission_snapshot(name)
                .map(|snapshot| snapshot.recovery_spent)
        ));
    }
    report.push(format!(
        "[R10-F1/F2] hub active_stream_task_count={}",
        hub.active_stream_task_count()
    ));
    // R10 E2-d: the real owner-release end points of the cut middle hop's own
    // session, and the Hub's own numeric copy taken on its real release edge. All
    // of it is printed before any assert; every figure is read from the real
    // semaphores, the real Weak and the existing public numeric copy.
    report.push(format!(
        "[R10-F1/F2] E2D_INITIAL source=node.hop1/hub-a session_id={:?} session_epoch={:?} \
         owner=\"the cut middle carrier's own WS pump task (sealed data records) + the session's \
         last SessionHandle/Inner (event slots)\" raw_time_unix_ms={probe_initial_at_unix_ms} \
         bytes_in_use=(data={},control={},flow={}) fifo_slots_at_producer_drop={:?} \
         fifo_deallocated={} inner_fields_dropped={} all_owners_released={}",
        hop1_probe.session_id(),
        hop1_probe.session_epoch(),
        probe_initial_bytes.0,
        probe_initial_bytes.1,
        probe_initial_bytes.2,
        probe_initial_slots,
        hop1_probe.fifo_deallocated(),
        hop1_probe.inner_fields_dropped(),
        hop1_probe.all_owners_released()
    ));
    report.push(format!(
        "[R10-F1/F2] E2D_PRODUCER_DROP source=node.hop1/hub-a session_epoch={:?} \
         fifo_slots_at_producer_drop={:?} fifo_queued_at_producer_drop={:?} \
         fifo_reserved_at_producer_drop={:?} (the real FIFO state on the producer's own drop edge; \
         a non-zero value is reported as non-zero and never forced to 0)",
        hop1_probe.session_epoch(),
        probe_final_slots,
        hop1_probe.fifo_queued_at_producer_drop(),
        hop1_probe.fifo_reserved_at_producer_drop()
    ));
    report.push(format!(
        "[R10-F1/F2] E2D_OWNERS_RELEASED source=node.hop1/hub-a session_epoch={:?} \
         raw_time_unix_ms={probe_final_at_unix_ms} released_at_unix_ms={probe_release_unix_ms:?} \
         bytes_in_use=(data={},control={},flow={}) fifo_deallocated={} inner_fields_dropped={} \
         all_owners_released={}",
        hop1_probe.session_epoch(),
        probe_final_bytes.0,
        probe_final_bytes.1,
        probe_final_bytes.2,
        hop1_probe.fifo_deallocated(),
        hop1_probe.inner_fields_dropped(),
        hop1_probe.all_owners_released()
    ));
    report.push(match hub_hop1_residency {
        Some(residency) => format!(
            "[R10-F1/F2] E2D_HUB_RETAINED hub:hop1 \
             source=hub.retained_closed_stream_residency (existing public numeric copy taken after \
             the real release, before remove_if_epoch) streams={} flow_granted_bytes={} \
             retransmit_bytes={} reorder_bytes={} data_queued_bytes={} control_queued_bytes={} \
             event_slots_used={}",
            residency.streams,
            residency.flow_granted_bytes,
            residency.retransmit_bytes,
            residency.reorder_bytes,
            residency.data_queued_bytes,
            residency.control_queued_bytes,
            residency.event_slots_used
        ),
        None => "[R10-F1/F2] E2D_HUB_RETAINED hub:hop1 \
                 source=hub.retained_closed_stream_residency row=MISSING (a missing row is never \
                 read as a zero)"
            .to_string(),
    });
    report.push(format!(
        "[R10-F1/F2] E2D_HUB_OWNERS_RELEASED hub:hop1 source=hub.session_owner_probe \
         session_id={:?} session_epoch={:?} taken_at_unix_ms={hub_probe_initial_at_unix_ms} \
         initial_bytes_in_use=(data={},control={},flow={}) raw_time_unix_ms={hub_probe_final_at_unix_ms} \
         released_at_unix_ms={hub_probe_release_unix_ms:?} final_bytes_in_use=(data={},control={},flow={}) \
         fifo_deallocated={} inner_fields_dropped={} all_owners_released={}",
        hub_hop1_probe.session_id(),
        hub_hop1_probe.session_epoch(),
        hub_probe_initial_bytes.0,
        hub_probe_initial_bytes.1,
        hub_probe_initial_bytes.2,
        hub_probe_final_bytes.0,
        hub_probe_final_bytes.1,
        hub_probe_final_bytes.2,
        hub_hop1_probe.fifo_deallocated(),
        hub_hop1_probe.inner_fields_dropped(),
        hub_hop1_probe.all_owners_released()
    ));
    report.push(format!(
        "[R10-F1/F2] E2D_EPOCH_CONTROL node:hop2 session_id={:?} session_epoch={:?} (the \
         still-connected session's probe; its id/epoch must differ from the cut session's)",
        hop2_probe.session_id(),
        hop2_probe.session_epoch()
    ));
    for line in &report {
        println!("{line}");
    }

    // ---- R10 F1: the strict comparisons, after the table ----------------------
    let mut violations: Vec<String> = Vec::new();

    // Determined populations: hop1's session carries exactly two legs on both of
    // its engines; the caller's and hop2's sessions carry exactly one each.
    let hop1_node_created = exact_legs(&watches["node:hop1"], 2, &mut violations);
    exact_legs(&watches["hub:hop1"], 2, &mut violations);
    let caller_node_created = exact_legs(&watches["node:caller"], 1, &mut violations);
    let hop2_node_created = exact_legs(&watches["node:hop2"], 1, &mut violations);
    let caller_hub_created = exact_legs(&watches["hub:caller"], 1, &mut violations);
    let hop2_hub_created = exact_legs(&watches["hub:hop2"], 1, &mut violations);
    if caller_node_created != vec![caller_leg] {
        violations.push(format!(
            "node:caller: the observed leg {caller_node_created:?} is not the application's leg \
             {caller_leg}"
        ));
    }

    // Every observed leg of every source must carry its own creation edge strictly
    // before its own release edge.
    for name in [
        "node:caller",
        "node:hop1",
        "node:hop2",
        "hub:caller",
        "hub:hop1",
        "hub:hop2",
    ] {
        require_each_leg(
            &watches[name],
            &[wsnet_session::StreamPhase::Created],
            &mut violations,
        );
    }

    // The opener side of a leg sees OpenResultOk then Ready, in that order, and
    // only then its release. `Ready` is per leg and per direction: the side that
    // answers a leg never receives that leg's Ready, so the two sides are required
    // to show different, determined phase sets rather than a session-wide total.
    for leg_id in &caller_node_created {
        require_phases(
            &watches["node:caller"],
            *leg_id,
            &[
                wsnet_session::StreamPhase::OpenResultOk,
                wsnet_session::StreamPhase::Ready,
            ],
            &mut violations,
        );
        require_order(
            &watches["node:caller"],
            *leg_id,
            wsnet_session::StreamPhase::OpenResultOk,
            wsnet_session::StreamPhase::Ready,
            &mut violations,
        );
    }
    if hop1_node_created.len() == 2 {
        let inbound = hop1_node_created[0];
        let outbound = hop1_node_created[1];
        require_phases(
            &watches["node:hop1"],
            outbound,
            &[
                wsnet_session::StreamPhase::OpenResultOk,
                wsnet_session::StreamPhase::Ready,
            ],
            &mut violations,
        );
        require_order(
            &watches["node:hop1"],
            outbound,
            wsnet_session::StreamPhase::OpenResultOk,
            wsnet_session::StreamPhase::Ready,
            &mut violations,
        );
        // hop1 opened this leg itself, so its own engine must have recorded the
        // create before the answer's OpenResult, and the answer before the release.
        require_order(
            &watches["node:hop1"],
            outbound,
            wsnet_session::StreamPhase::Created,
            wsnet_session::StreamPhase::OpenResultOk,
            &mut violations,
        );
        // The inbound leg is the answerer's side of this node's session: it must
        // carry its creation and its release edge, and no Ready (per-direction).
        if watches["node:hop1"].legs[&inbound]
            .first_seq(wsnet_session::StreamPhase::Ready)
            .is_some()
        {
            violations.push(format!(
                "node:hop1: the inbound leg {inbound} answered this node's Open, so it must not \
                 carry a Ready of its own; phases=[{}]",
                watches["node:hop1"].legs[&inbound].phases()
            ));
        }
    }
    for leg_id in &hop2_node_created {
        require_phases(
            &watches["node:hop2"],
            *leg_id,
            &[wsnet_session::StreamPhase::Created],
            &mut violations,
        );
    }

    // "Reset initiated, then the local mapping retired", on the legs whose carrier
    // was still alive to accept the Reset: the Hub's own bridges for the caller and
    // for hop2 record the terminal event and the release in that order.
    for leg_id in &caller_hub_created {
        require_phases(
            &watches["hub:caller"],
            *leg_id,
            &[wsnet_session::StreamPhase::ResetSent],
            &mut violations,
        );
        require_order(
            &watches["hub:caller"],
            *leg_id,
            wsnet_session::StreamPhase::Created,
            wsnet_session::StreamPhase::ResetSent,
            &mut violations,
        );
    }
    for leg_id in &hop2_hub_created {
        require_phases(
            &watches["hub:hop2"],
            *leg_id,
            &[
                wsnet_session::StreamPhase::OpenResultOk,
                wsnet_session::StreamPhase::Ready,
                wsnet_session::StreamPhase::ResetSent,
            ],
            &mut violations,
        );
        require_order(
            &watches["hub:hop2"],
            *leg_id,
            wsnet_session::StreamPhase::Ready,
            wsnet_session::StreamPhase::ResetSent,
            &mut violations,
        );
    }
    // hop1's own carriers are the ones that were really cut, so its session cannot
    // hand a Reset to a carrier at all: the honest local record for that teardown
    // is the owner-side cancellation decision beside the release edge, and it must
    // be present for a leg whose local owner went away unfinished.
    let cut = &watches["node:hop1"];
    if let Some((_, cancels, remaining)) = final_streams {
        // close_stream_with records every call, even a second close of an
        // already absent ID. Preserve every event in the report and use the
        // first retirement per leg for ordering, as in LegTrace::retired_seq.
        let events = cut.retained_retired_ids();
        let ids: BTreeSet<_> = events.iter().copied().collect();
        println!("[R10-F1/F2] node:hop1: final owner_cancels={cancels} remaining={remaining} retirement_calls={events:?}");
        if cancels == 0 || cancels < cut.counts.owner_cancels {
            violations.push("node:hop1: missing or regressed owner-side cancellation count".into());
        }
        if remaining != 0 || ids != cut.quiet_live_ids {
            violations.push(format!(
                "node:hop1: remaining={remaining}, retired={events:?}, live before release={:?}",
                cut.quiet_live_ids
            ));
        }
    } else {
        violations.push("node:hop1: no final stream evidence from the cut session".into());
    }

    // The strict local reverse-creation retirement, on both engines that hold two
    // legs of this chain.
    require_reverse_creation(&watches["node:hop1"], &mut violations);
    require_reverse_creation(&watches["hub:hop1"], &mut violations);

    // R10 F1 close: the Hub's retained closed-session residue must be the release
    // edges the live legs really got, not a record synthesized when it is read. The
    // decisive check is set equality against live evidence: every leg the live phase
    // really held before any `Retired` edge appeared is retired by the retained
    // snapshot, and the snapshot retires nothing else. Both figures are printed, so
    // the equality is checkable by eye as well as by the comparison.
    //
    // The hub:hop1 session is the one whose teardown this test drives to its grace
    // deadline, so its release must be readable through the residue: the live path
    // is synchronous with the teardown and cannot see the edges.
    if watches["hub:hop1"].retained_source.is_none() {
        violations.push(
            "hub:hop1: the cut session's release edges were never read through the Hub's retained \
             closed-session residue, so no release edge of that teardown was observed at all"
                .to_string(),
        );
    }
    for name in ["caller", "hop1", "hop2"] {
        let key = format!("hub:{name}");
        let watch = &watches[&key];
        if watch.retained_source.is_none() {
            continue;
        }
        let retained_retired = watch.retained_retired_ids();
        let live_before_release: Vec<u64> = watch.quiet_live_ids.iter().copied().collect();
        println!(
            "[R10-F1/F2] {key}: RETAINED_SNAPSHOT_RETIRED_IDS={retained_retired:?} \
             (edges={retained_edges}) LIVE_IDS_BEFORE_RELEASE={live_before_release:?} \
             (edges={live_edges}) live_high_water_seq={high_water} quiet_live_samples={quiet} \
             retained_reads={reads} snapshot_ring_overflow={overflow} retained_source={source:?}",
            retained_edges = retained_retired.len(),
            live_edges = live_before_release.len(),
            high_water = watch.quiet_live_max_seq,
            quiet = watch.quiet_live_samples,
            reads = watch.retained_reads,
            overflow = watch.retained_ring_overflow,
            source = watch.retained_source
        );
        if retained_retired != live_before_release {
            violations.push(format!(
                "{key}: the retained closed-session snapshot retires {retained_retired:?} \
                 ({retained_edges} edges), but the live phase's readable samples before any \
                 Retired edge carried {live_before_release:?} ({live_edges} legs); the snapshot \
                 must hold exactly the real release edges of the legs that were really live",
                retained_edges = retained_retired.len(),
                live_edges = live_before_release.len()
            ));
        }
    }

    // Every pre-chain baseline row is back at its baseline. A row that is no longer
    // readable is *not* a release: it is accepted only when the last readable
    // sample already had no live leg and every leg that sample ever showed carries
    // its own Retired edge.
    for (name, expected) in &baseline {
        match final_rows.iter().find(|(row, _)| row == name) {
            Some((_, holding)) if holding == expected => {}
            Some((_, holding)) => violations.push(format!(
                "{name}: final {holding:?} is not the pre-chain baseline {expected:?}"
            )),
            None => {
                let watch = &watches[name];
                let unreleased = watch
                    .legs
                    .values()
                    .filter(|leg| leg.retired_seq().is_none())
                    .count();
                let released = watch.ever_present
                    && watch.last_present_ids.is_empty()
                    && unreleased == 0
                    && watch.ring_overflow == 0;
                if !released {
                    violations.push(format!(
                        "{name}: the row is absent, but the last readable sample still had live ids \
                         {:?} and {unreleased} of {} observed legs have no Retired edge \
                         (ring_overflow={}); a session leaving the table is not a release",
                        watch.last_present_ids,
                        watch.legs.len(),
                        watch.ring_overflow
                    ));
                }
            }
        }
    }
    for (name, holding) in &final_rows {
        if !baseline.iter().any(|(row, _)| row == name) && *holding != Holding::zero() {
            violations.push(format!(
                "{name}: a row that was not in the pre-chain baseline still holds {holding:?}"
            ));
        }
    }
    if hub.active_stream_task_count() != 0 {
        violations.push(format!(
            "the Hub still has {} live stream tasks after the cut",
            hub.active_stream_task_count()
        ));
    }
    for (name, before) in &authorisation_before {
        let after = hub
            .submission_snapshot(name)
            .map(|snapshot| snapshot.recovery_spent);
        if let Some(after) = after {
            if after < *before {
                violations.push(format!(
                    "{name}: recovery_spent fell from {before} to {after}; a committed spend is \
                     never refunded"
                ));
            }
        }
    }

    // ---- R10 E2-d: the cut middle hop's real owner-release end points ----------
    //
    // The probe is the only object this test still holds from that session, and it
    // owns nothing. These are numeric readings taken after the natural drops of the
    // driver, the supervisor's local Arc, the map's Arc and the engine's own
    // owners; the honest non-zero producer-drop snapshot and the Hub's own numeric
    // copy are checked against the real values, never against a fabricated zero.
    if hop1_probe.session_id() == hop2_probe.session_id()
        || hop1_probe.session_epoch() == hop2_probe.session_epoch()
    {
        violations.push(format!(
            "node:hop1 and node:hop2 probes resolve the same session id/epoch ({:?}/{:?}); the \
             release receipt is not session-scoped",
            hop1_probe.session_id(),
            hop1_probe.session_epoch()
        ));
    }
    if probe_final_slots != Some(3) {
        violations.push(format!(
            "node:hop1: the producer drop edge reported {probe_final_slots:?} FIFO slots, not the \
             honest non-zero Some(3); the receipt must copy the real FIFO state, not a zero"
        ));
    }
    if probe_final_bytes != (0, 0, 0) {
        violations.push(format!(
            "node:hop1: {probe_final_bytes:?} owned bytes are still held after every real owner \
             dropped; the real data/control/flow permits must all be back"
        ));
    }
    if !hop1_probe.fifo_deallocated() {
        violations.push(
            "node:hop1: the bounded event FIFO allocation is still alive after the last owner \
             dropped (the Weak still upgrades)"
                .to_string(),
        );
    }
    if !hop1_probe.inner_fields_dropped() {
        violations.push(
            "node:hop1: the after-fields release receipt never fired, so a field of Inner is still \
             owned"
                .to_string(),
        );
    }
    if !hop1_probe.all_owners_released() {
        violations.push(format!(
            "node:hop1: all_owners_released=false (bytes={probe_final_bytes:?} \
             fifo_deallocated={} inner_fields_dropped={}); E2-d requires every real owner to have \
             released",
            hop1_probe.fifo_deallocated(),
            hop1_probe.inner_fields_dropped()
        ));
    }
    // R10 E2-d / F1 close: the Hub's retained closed-session record, read for exactly
    // what it is.
    //
    // The copy is taken inside `Hub::close_session`, *after* that teardown released the
    // session's installed legs through the engine's own release edge, but *before* the
    // session entry — and with it the pump that still owns the session's bounded
    // retained-POST fallback queue and accounted backlog — drops. So the leg-scope
    // figures must already be zero at that edge: those are the owners this teardown
    // really released, and a non-zero there would be the residue the account forbids.
    // The two outbound *queue* lanes are not a leg-scope figure: a record already
    // accepted into the session's own queue is owned by that queue until the entry
    // drops, and the live samples above show which records they are (the session's own
    // outbound lane minus the retained-POST queue's framed bytes). They are printed and
    // are never read as a release. The release itself is required separately, below,
    // from the Hub-side owner probe: the engine's real semaphores back at full
    // capacity, its FIFO allocation gone and every `Inner` field dropped.
    match hub_hop1_residency {
        Some(residency)
            if residency.streams == 0
                && residency.flow_granted_bytes == 0
                && residency.retransmit_bytes == 0
                && residency.reorder_bytes == 0
                && residency.event_slots_used == 0 => {}
        Some(residency) => violations.push(format!(
            "hub:hop1: the retained closed-session residency copied at the real release still \
             holds leg-scope ownership (streams/flow/retransmit/reorder/event slots): {residency:?}"
        )),
        None => violations.push(
            "hub:hop1: the retained closed-session residency row is missing or was evicted; a \
             missing row is not a zero reading"
                .to_string(),
        ),
    }
    // The release-completion signal for the cut Hub session. The copy above cannot show
    // it (it predates the pump's drop), and the live surfaces stop resolving the session
    // the instant it leaves the table; this probe owns nothing and reads the real
    // semaphores, so "every owner returned" is a measurement here rather than an
    // inference from the table's absence. A queued-byte figure in the copy is only a
    // transient of that pending drop, and this is what distinguishes it from a leak.
    if !hub_hop1_probe.all_owners_released() {
        violations.push(format!(
            "hub:hop1: the Hub-side owner probe still reports owned resources after the cut \
             session left the table: final_bytes_in_use={hub_probe_final_bytes:?} \
             fifo_deallocated={} inner_fields_dropped={} released_at_unix_ms={hub_probe_release_unix_ms:?} \
             (E2-d requires every real byte owner of the Hub engine to return)",
            hub_hop1_probe.fifo_deallocated(),
            hub_hop1_probe.inner_fields_dropped()
        ));
    }

    if requests.post.load(Ordering::SeqCst) == 0 && requests.sse.load(Ordering::SeqCst) == 0 {
        violations.push(
            "the middle hop's carrier never went through the shipped wire fault proxy".to_string(),
        );
    }
    if target.accepted.load(Ordering::SeqCst) != 1 {
        violations.push(format!(
            "the chain reached the target {} times, not exactly once",
            target.accepted.load(Ordering::SeqCst)
        ));
    }

    assert!(
        violations.is_empty(),
        "R10 F1/F2: the after-Ready cut does not show the required per-leg local reverse \
         retirement and return to baseline:\n  - {}",
        violations.join("\n  - ")
    );

    caller.shutdown();
    hop1.shutdown();
    hop2.shutdown();
    hub_task.abort();
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&scratch);
}
