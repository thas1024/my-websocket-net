//! Read-only observation shim for the production session submission budget.
//!
//! E (task17) needs a *trusted native* measurement of the shared 10 s / 20 % /
//! one-time 64 KiB recovery budget at the real carrier boundary. The production
//! carriers already receive a [`CarrierAccounting`] (the session's physical-start
//! authority) and the session already exposes a read-only snapshot, so this file
//! adds no production code: it wraps a real [`TransportFactory`] and records the
//! `CarrierAccounting` clone each real [`HubTransport::bind`] hands out.
//!
//! Everything here is observation only. `open`, `authenticate`, `bind` and `health`
//! are delegated verbatim to the wrapped real transport, so the bytes on the wire
//! and the Node/Hub behaviour are exactly those of the un-wrapped run. The shim
//! never calls `start`, `freeze_post_batch`, or any mutating budget entry point; it
//! only reads `SubmissionCore::snapshot()`/`exposure_snapshot()`.
//!
//! Boundary note: the accountings recorded are the Node's *uplink* sending
//! direction. The Hub's downlink direction is a different authority object and is
//! NOT observable this way.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wsnet_node::{
    BoundSession, BoxFuture, CarrierAccounting, CarrierIo, HubEndpoint, HubTransport, NodeError,
    TransportFactory,
};
use wsnet_session::RecoveryBudgetSnapshot;

/// One observed carrier bind generation.
#[derive(Clone)]
pub struct BindObservation {
    /// 1-based bind generation within this factory instance.
    pub generation: u64,
    /// Session id presented to the carrier (same session across a rebind).
    pub session_id: [u8; 16],
    /// Session key epoch presented to the carrier.
    pub session_epoch: [u8; 16],
    /// When the real transport's `bind` was invoked.
    pub bound_at: Instant,
    /// The session's physical-start authority for the uplink direction.
    pub accounting: CarrierAccounting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetReading {
    pub original_payload: u64,
    pub repeated_payload: u64,
    pub rolling_used: u64,
    pub rolling_available: u64,
    pub initial_remaining: u64,
    pub lifetime_cap: u64,
    pub recovery_spent: u64,
    pub history_len: usize,
    /// `(genesis packet no, exposure anchor, burned allocations)` from the core.
    pub exposure: (Option<u64>, u64, u64),
    pub attempts: u64,
    pub live_business_instances: usize,
}

/// Records every real carrier bind of one Node session.
#[derive(Clone, Default)]
pub struct BudgetProbe {
    inner: Arc<Mutex<ProbeState>>,
}

#[derive(Default)]
struct ProbeState {
    binds: Vec<BindObservation>,
}

impl BudgetProbe {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind_count(&self) -> u64 {
        self.inner.lock().expect("probe lock").binds.len() as u64
    }

    /// Clones every observed bind generation (accounting included).
    pub fn binds(&self) -> Vec<BindObservation> {
        self.inner.lock().expect("probe lock").binds.clone()
    }

    /// Most recent bind observation, if any carrier bound yet.
    pub fn latest(&self) -> Option<BindObservation> {
        self.inner.lock().expect("probe lock").binds.last().cloned()
    }

    /// Reads the latest production budget snapshot for the uplink direction.
    pub fn reading(&self) -> Option<BudgetReading> {
        let latest = self.latest()?;
        let core = latest.accounting.submission();
        let snapshot: RecoveryBudgetSnapshot = core.snapshot();
        Some(BudgetReading {
            original_payload: snapshot.original_payload,
            repeated_payload: snapshot.repeated_payload,
            rolling_used: snapshot.rolling_used,
            rolling_available: snapshot.rolling_available,
            initial_remaining: snapshot.initial_remaining,
            lifetime_cap: snapshot.lifetime_cap,
            recovery_spent: snapshot.recovery_spent,
            history_len: snapshot.history_len,
            exposure: core.exposure_snapshot(),
            attempts: core.attempts(),
            live_business_instances: core.live_business_instances(),
        })
    }

    fn record(&self, session: &BoundSession, accounting: &CarrierAccounting) {
        let mut state = self.inner.lock().expect("probe lock");
        let generation = state.binds.len() as u64 + 1;
        state.binds.push(BindObservation {
            generation,
            session_id: session.session_id,
            session_epoch: session.session_epoch,
            bound_at: Instant::now(),
            accounting: accounting.clone(),
        });
    }
}

/// A real transport factory plus the bind observations it produces.
pub struct BudgetProbeFactory {
    inner: Arc<dyn TransportFactory>,
    probe: BudgetProbe,
}

impl BudgetProbeFactory {
    /// A factory that shares an existing probe, so a primary and its fallback
    /// carrier set record into one observation log for the same session.
    pub fn with_probe(inner: Arc<dyn TransportFactory>, probe: BudgetProbe) -> Self {
        BudgetProbeFactory { inner, probe }
    }
}

impl TransportFactory for BudgetProbeFactory {
    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>> {
        let inner = Arc::clone(&self.inner);
        let endpoint = endpoint.clone();
        let probe = self.probe.clone();
        Box::pin(async move {
            let real = inner.open(&endpoint).await?;
            Ok(Arc::new(BudgetProbeTransport { real, probe }) as Arc<dyn HubTransport>)
        })
    }
}

/// Delegates every carrier operation to the real transport, recording binds.
struct BudgetProbeTransport {
    real: Arc<dyn HubTransport>,
    probe: BudgetProbe,
}

impl HubTransport for BudgetProbeTransport {
    fn authenticate(&self, auth: Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, NodeError>> {
        self.real.authenticate(auth)
    }

    fn bind(
        &self,
        session: BoundSession,
        accounting: CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
        self.probe.record(&session, &accounting);
        self.real.bind(session, accounting)
    }

    fn health(&self, session: BoundSession) -> BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
        self.real.health(session)
    }
}

/// Milliseconds between two instants, for the measurement JSON.
pub fn millis_between(from: Instant, to: Instant) -> f64 {
    to.saturating_duration_since(from).as_secs_f64() * 1000.0
}

/// Convenience for a measurement table: `(label, reading, elapsed_ms)`.
pub type ReadingRow = (String, BudgetReading, f64);

/// Collects rows and renders one compact JSON object for the evidence index.
pub struct Measurement {
    pub rows: Vec<ReadingRow>,
}

impl Measurement {
    pub fn new() -> Self {
        Measurement { rows: Vec::new() }
    }

    pub fn push(
        &mut self,
        label: impl Into<String>,
        reading: Option<BudgetReading>,
        since: Instant,
    ) {
        if let Some(reading) = reading {
            self.rows
                .push((label.into(), reading, millis_between(since, Instant::now())));
        }
    }

    pub fn to_json(&self, extra: &str) -> String {
        let mut out = String::from("{\"rows\":[");
        for (index, (label, reading, elapsed)) in self.rows.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"label\":\"{label}\",\"elapsed_ms\":{elapsed:.3},\"original_payload\":{},\"repeated_payload\":{},\"rolling_used\":{},\"rolling_available\":{},\"initial_remaining\":{},\"lifetime_cap\":{},\"recovery_spent\":{},\"history_len\":{},\"genesis_packet\":{},\"exposure_anchor\":{},\"burned_allocations\":{},\"attempts\":{},\"live_business_instances\":{}}}",
                reading.original_payload,
                reading.repeated_payload,
                reading.rolling_used,
                reading.rolling_available,
                reading.initial_remaining,
                reading.lifetime_cap,
                reading.recovery_spent,
                reading.history_len,
                reading
                    .exposure
                    .0
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                reading.exposure.1,
                reading.exposure.2,
                reading.attempts,
                reading.live_business_instances,
            ));
        }
        out.push_str("],");
        out.push_str(extra);
        out.push('}');
        out
    }
}

impl Default for Measurement {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded wait helper used by the fixture instead of fixed sleeps.
pub async fn wait_until<F>(what: &str, budget: Duration, mut condition: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + budget;
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
