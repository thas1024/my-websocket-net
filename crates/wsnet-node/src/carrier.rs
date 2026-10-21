//! Carrier channels: sealed envelopes in, sealed envelopes out.
//!
//! A carrier moves the bytes [`wsnet_crypto::seal`] produced and nothing else, so
//! the node's session driver never learns whether an envelope arrived over a
//! WebSocket, a `POST /m` response, or an SSE event. What it does learn is the
//! carrier's *kind*, because section 6.1 makes uplink capability a property of
//! the carrier rather than a convention the scheduler is trusted to remember.
//!
//! The inbound half is **charged at the earliest producer** (R08 E2 repair). A
//! producer reads one envelope off its transport and must hold an
//! [`InboundCharge`] for it before it may queue it; when the session's ledger is
//! spent the producer stops reading its socket or HTTP body, so the bound reaches
//! the transport instead of growing an unaccounted staging queue. The charge then
//! travels with the value — carrier → merged queue → session driver → stream
//! consumer — and is returned only when the consumer drops it, which is what makes
//! one ledger cover the whole chain rather than one hop of it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};

/// Which carrier implementation a [`CarrierIo`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    /// A WebSocket binary message per envelope.
    Ws,
    /// `POST /m` request or response bodies.
    Post,
    /// A server-sent event stream.
    Sse,
}

impl CarrierKind {
    /// A stable, log-safe name.
    pub const fn name(self) -> &'static str {
        match self {
            CarrierKind::Ws => "ws",
            CarrierKind::Post => "post",
            CarrierKind::Sse => "sse",
        }
    }

    /// Whether this carrier may carry client-to-server business data.
    ///
    /// DESIGN.md section 6.1: "C→S 可选 WS 或 HTTPS POST ... 不可选择 SSE". SSE is
    /// a downlink-only carrier, so an SSE channel is never drained into an uplink.
    pub const fn is_uplink_capable(self) -> bool {
        !matches!(self, CarrierKind::Sse)
    }
}

/// The shared state of one session's inbound ledger.
///
/// Deliberately private: nothing outside this module can mint, inspect or move a
/// permit, and the only handle a caller ever sees is the cloneable
/// [`InboundBudget`] and the opaque [`InboundCharge`] it produces.
struct Ledger {
    /// Sealed bytes not yet returned.
    bytes: Arc<Semaphore>,
    /// Envelopes not yet returned.
    ///
    /// The byte budget alone is not a bound: a thousand tiny `Ping`-sized
    /// envelopes cost almost nothing in bytes while still costing a `Vec<u8>` and
    /// a queue node each. Whichever budget binds first is the real bound.
    records: Arc<Semaphore>,
    capacity_bytes: usize,
    capacity_records: usize,
    /// The part of `capacity_bytes` no carrier producer may hold.
    reserved_bytes: usize,
    /// Fired whenever a charge is returned, so a parked producer rechecks.
    returned: Notify,
    /// Sealed bytes a producer has decoded but not yet charged (R08 E1/E2).
    ///
    /// This is *not* a second permit pool and it grants nothing: it is the
    /// observation of the fixed staging bound below, kept next to the ledger so a
    /// reader sees the whole producer-side residence in one place. A charge is
    /// still taken from the semaphores; a staged envelope holds only this counter
    /// until the charge succeeds.
    staged_bytes: AtomicUsize,
    /// Envelopes a producer has decoded but not yet charged.
    staged_records: AtomicUsize,
    /// Guards the two staging figures so a reading is a real snapshot of both.
    staging: Mutex<()>,
    /// Decision counts for the two POST carrier lanes (R08 F1 lane observation).
    ///
    /// Two lanes × [`POST_LANE_EVENTS`] events, kept as plain counters next to the
    /// ledger because the ledger is the one per-session handle that already reaches
    /// every producer: the control lane, the data lane and the session that reports
    /// them all hold this value. They change no decision — they only make "the data
    /// lane exited", "the data lane is retrying" and "the data lane is waiting for
    /// the submission budget" distinguishable numbers instead of an inference from
    /// a byte snapshot.
    post_lane_events: [AtomicUsize; POST_LANE_EVENTS * POST_LANE_COUNT],
    /// How many refused POST bodies one lane is holding **right now** (R08 F1).
    ///
    /// A gauge rather than a counter: the decision counts above can say the lane
    /// waited on the allowance, but not how deep its own park was when it did. This
    /// is the number the caller-side fix is about — a park of 2 with independent
    /// fresh work behind it is a different state from a lane with nothing to serve
    /// — so it is published from the same per-session ledger the two lanes already
    /// reach. Pure observation: nothing reads it back into a decision.
    parked_depth: [AtomicUsize; POST_LANE_COUNT],
    /// The largest `parked_depth` observed on each lane (read-only high-water mark).
    ///
    /// A peak cannot be reconstructed from a current gauge plus counters, and "the
    /// park really reached the shipped cap" is exactly the premise the full-park
    /// discrimination case needs. Written only by the lane's own depth report.
    parked_peak: [AtomicUsize; POST_LANE_COUNT],
}

/// Which POST lane a decision belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostLaneId {
    /// The lane that also runs the response-only poll (§6.2).
    Control,
    /// The bulk lane, which only sends when it has uplink work.
    Data,
}

impl PostLaneId {
    const fn index(self) -> usize {
        match self {
            PostLaneId::Control => 0,
            PostLaneId::Data => 1,
        }
    }
}

/// How many lanes [`Ledger::post_lane_events`] accounts for.
const POST_LANE_COUNT: usize = 2;
/// How many decision points each POST lane records.
const POST_LANE_EVENTS: usize = 8;

/// One POST lane decision point (R08 F1 lane observation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PostLaneEvent {
    /// A request was actually handed to the HTTP client.
    Request,
    /// The request failed at the transport (a retained batch is being retried).
    SendError,
    /// A retry is about to be attempted after a failure or a wait.
    Retry,
    /// A successful response was decoded (or accepted as empty).
    ResponseOk,
    /// `freeze_post_batch` refused with a budget error: the lane is waiting for
    /// the submission allowance rather than for the network.
    BudgetWait,
    /// The lane stopped for good (its loop returned).
    FatalStop,
    /// An independent fresh batch was attempted **while the refused-body park was
    /// already at its cap** (R08 F1 repair-11).
    ///
    /// The gate that used to sit at the park's cap meant a full park stopped the
    /// lane from trying any fresh work at all, so a later eligible entry could wait
    /// behind two unfundable ones. This counter makes that decision visible; it is
    /// a count of attempts, never a claim that they were funded.
    FreshProbe,
    /// A refused body was released because the **peer is provably done with every
    /// stream it covers** (R18O, repaired): the peer reset each of those streams, or an
    /// accepted `Reset` from this side will be delivered. Mere local retirement is not
    /// this proof — the uplink lane's receiver is the peer, so a body the engine merely
    /// forgot is still kept. This is terminal cleanup: it is not a delivery, an
    /// acknowledgement or a refund, and no business identity changes.
    RetiredPark,
}

impl PostLaneEvent {
    const fn index(self) -> usize {
        match self {
            PostLaneEvent::Request => 0,
            PostLaneEvent::SendError => 1,
            PostLaneEvent::Retry => 2,
            PostLaneEvent::ResponseOk => 3,
            PostLaneEvent::BudgetWait => 4,
            PostLaneEvent::FatalStop => 5,
            PostLaneEvent::FreshProbe => 6,
            PostLaneEvent::RetiredPark => 7,
        }
    }
}

/// Read-only decision counts of the two POST carrier lanes (R08 F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PostLaneCounts {
    /// Requests handed to the HTTP client on the control lane.
    pub control_requests: usize,
    /// Requests handed to the HTTP client on the bulk lane.
    pub data_requests: usize,
    /// Transport failures on the control lane.
    pub control_send_errors: usize,
    /// Transport failures on the bulk lane.
    pub data_send_errors: usize,
    /// Retries attempted on the control lane.
    pub control_retries: usize,
    /// Retries attempted on the bulk lane.
    pub data_retries: usize,
    /// Successful or empty responses on the control lane.
    pub control_responses_ok: usize,
    /// Successful or empty responses on the bulk lane.
    pub data_responses_ok: usize,
    /// Budget refusals while freezing a batch on the control lane.
    pub control_budget_waits: usize,
    /// Budget refusals while freezing a batch on the bulk lane.
    pub data_budget_waits: usize,
    /// Times the control lane's loop returned.
    pub control_fatal_stops: usize,
    /// Times the bulk lane's loop returned.
    pub data_fatal_stops: usize,
    /// Fresh-batch attempts made while the control lane's park was already full.
    pub control_fresh_probes: usize,
    /// Fresh-batch attempts made while the bulk lane's park was already full.
    pub data_fresh_probes: usize,
    /// Refused bodies the control lane released because every covered stream had
    /// retired (R18O; terminal cleanup, never a delivery).
    pub control_retired_park_releases: usize,
    /// Refused bodies the bulk lane released because every covered stream had
    /// retired (R18O; terminal cleanup, never a delivery).
    pub data_retired_park_releases: usize,
    /// Refused bodies the control lane holds right now (gauge, R08 F1 repair-11).
    pub control_parked_depth: usize,
    /// Refused bodies the bulk lane holds right now (gauge, R08 F1 repair-11).
    pub data_parked_depth: usize,
    /// High-water mark of [`Self::control_parked_depth`].
    pub control_parked_peak: usize,
    /// High-water mark of [`Self::data_parked_depth`].
    pub data_parked_peak: usize,
}

/// How many sealed bytes one session's merged inbound path may hold at once.
///
/// The number is the section 7.5 session window, and it is that number on purpose.
/// The engine will not grant more than `SESSION_WINDOW_BYTES - CONTROL_QUEUE_BYTES`
/// of flow windows in total, so a **compliant** peer can never have more than that
/// much sealed business on the wire at once: the ledger's spendable part is exactly
/// that budget, which is why the carrier stage can never park a legitimate record and
/// can never be the constraint a real deployment feels. A peer that ignores its
/// credit — or a future bug that stages beyond it — still cannot make this process
/// hold more than one session window of sealed inbound bytes: it stops reading its
/// transport instead.
///
/// This is **not** a claim about process RSS: kernel socket buffers, TLS records
/// and the allocator are outside the ledger and are reported as excluded rather
/// than estimated. Section 7.5's 8 MiB window is unconsumed *business credit*, a
/// different quantity with a different owner; this constant is the residence of the
/// envelopes themselves.
pub const SESSION_INBOUND_BYTES: usize = wsnet_limits::SESSION_WINDOW_BYTES as usize;

/// How many sealed envelopes the same path may hold at once.
pub const SESSION_INBOUND_RECORDS: usize = 256;

/// The part of the ledger a carrier producer may **never** spend (DESIGN §7.5).
///
/// A carrier sees sealed bytes: it cannot tell an authenticated control record from
/// business data before the session driver has opened it, so a ledger a flood could
/// fill to the last byte would park exactly the control records the 100 ms deadline
/// is measured on — measured, not argued: with the whole ledger spendable an inbound
/// `Pong` waited **1.37 s** behind three paused consumers
/// (`r08_peer_flood_with_paused_consumers_is_bounded_at_the_producer_and_loses_nothing`).
///
/// Reserving the section 7.5 control budget at the carrier is the same rule the
/// engine already applies to its own send queues: business is capped below the
/// reserve, so a control record always finds room the moment it arrives. The reserve
/// is deliberately *not* a second semaphore nothing can use — it is headroom no
/// carrier-stage business is ever granted, which is why
/// `in_flight_bytes <= spendable_bytes` is the checkable invariant.
pub const CONTROL_HEADROOM_BYTES: usize = wsnet_limits::CONTROL_QUEUE_BYTES;

/// The largest single envelope a legal peer can produce.
///
/// Asserted below to fit the spendable part of the ledger, because a record that
/// could never be charged would have to be dropped or waited for forever.
pub const MAX_ENVELOPE_BYTES: usize = wsnet_limits::MAX_CARRIER_RECORD;

const _: () = assert!(
    SESSION_INBOUND_BYTES - CONTROL_HEADROOM_BYTES >= MAX_ENVELOPE_BYTES,
    "the spendable part of the inbound ledger must fit one whole legal envelope"
);

const _: () = assert!(CONTROL_HEADROOM_BYTES < SESSION_INBOUND_BYTES);

/// How many decoded-but-not-yet-charged sealed bytes one session's producers may
/// hold across every carrier at once (R08 E1/E2).
///
/// A producer must decode an envelope before it can charge it, and a POST body
/// must be read whole before it can be decoded, so there is always a window in
/// which a record is owned by the node and not yet on the ledger. That window is
/// **bounded here on purpose**: it is a fixed staging budget, not an implicit
/// unbounded `Vec`. The value is the session window, and a lane that only issues a
/// POST while its residue has room for one whole response
/// ([`STAGED_RESPONSE_BYTES`]) can therefore never exceed it — the residue after a
/// response is at most this many framed bytes.
pub const STAGED_BYTES_CAPACITY: usize = SESSION_INBOUND_BYTES;

/// How many decoded-but-not-yet-charged envelopes the same staging may hold.
pub const STAGED_RECORDS_CAPACITY: usize = SESSION_INBOUND_RECORDS;

/// The largest one POST response can be, from shipped constants.
///
/// The Hub answers a POST with at most [`wsnet_limits::MAX_POST_BATCH_RECORDS`]
/// records inside [`wsnet_limits::MAX_POST_BATCH_BYTES`] framed wire bytes (its
/// own `append`-style admission), so a lane that only issues a request while the
/// residue has this much room can never exceed its staging bound.
pub const STAGED_RESPONSE_BYTES: usize = wsnet_limits::MAX_POST_BATCH_BYTES;

/// The most records one POST response can carry, from shipped constants.
pub const STAGED_RESPONSE_RECORDS: usize = wsnet_limits::MAX_POST_BATCH_RECORDS;

const _: () = assert!(STAGED_BYTES_CAPACITY >= STAGED_RESPONSE_BYTES);
const _: () = assert!(STAGED_RECORDS_CAPACITY >= STAGED_RESPONSE_RECORDS);

/// One session's inbound ledger, as a cloneable handle.
///
/// This is an **owned opaque wrapper**, not a channel capacity: the charge is the
/// envelope's own length and record slot, held by whoever owns the envelope and
/// returned the moment it is dropped. Two properties are load-bearing:
///
/// * **Nothing is dropped.** A producer that cannot afford an envelope waits for
///   room instead of discarding it. On the shipped carriers that means the reader
///   stops reading its transport, so the peer sees real backpressure rather than
///   a silent loss of records it believes were delivered.
/// * **The driver never waits on it.** Only carrier tasks (and the HTTP/SSE
///   response readers) await the ledger; no scheduling decision inside the driver
///   loop can be delayed by it.
#[derive(Clone)]
pub struct InboundBudget {
    inner: Arc<Ledger>,
}

/// Why an envelope could not be charged.
///
/// Both variants are carrier-ending facts, and neither is a record the session
/// silently swallows: the first is unreachable through the shipped codecs and is
/// reported before the carrier ends, and the second means the ledger is gone with
/// the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressRefused {
    /// Larger than the whole byte budget, so no amount of waiting would fit it.
    PastBudget {
        /// The envelope's sealed size.
        bytes: usize,
    },
    /// The ledger was closed because the session ended.
    Closed,
}

/// The charge one queued envelope holds, as an owned RAII permit pair.
///
/// Opaque on purpose: the value proves a charge exists but exposes neither the
/// semaphores nor the raw permits, and it cannot be split or cloned. Dropping it
/// returns the bytes and the record slot to the session ledger, which is what
/// wakes any producer parked on it.
pub struct InboundCharge {
    _bytes: OwnedSemaphorePermit,
    _records: OwnedSemaphorePermit,
    len: usize,
    ledger: Arc<Ledger>,
}

impl InboundCharge {
    /// The sealed envelope length this charge covers.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the charge covers an empty envelope.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for InboundCharge {
    fn drop(&mut self) {
        // `notify_waiters` wakes every parked producer and `notify_one` leaves a
        // permit for one that has not parked yet, so a return that races with a
        // producer's recheck is never lost.
        self.ledger.returned.notify_waiters();
        self.ledger.returned.notify_one();
    }
}

impl core::fmt::Debug for InboundCharge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InboundCharge")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// The accounting guard for one decoded-but-not-yet-charged envelope (R08 E1).
///
/// This is deliberately **not** a permit: it grants no admission and cannot make a
/// producer able to queue anything. It exists so the fixed staging bound can be
/// observed from the same handle producers already share, and so the counter
/// returns exactly when the envelope stops being staged — when it is charged (the
/// guard is dropped after `IngressSender::try_send` succeeds), when the carrier
/// ends, or when the owning lane is dropped.
///
/// The bound itself is structural rather than enforced here: a POST lane only
/// issues another request while its residue has room for one whole response
/// ([`STAGED_RESPONSE_BYTES`]), and the WebSocket pump parks at most one envelope
/// ([`MAX_ENVELOPE_BYTES`]). A gauge that could refuse would have to drop or
/// mis-account the record it refused, which is why the refusal lives in the
/// producer's request gate and not in this guard.
pub struct StagedRecord {
    ledger: Arc<Ledger>,
    bytes: usize,
}

impl StagedRecord {
    /// The sealed envelope length this guard covers.
    pub fn len(&self) -> usize {
        self.bytes
    }

    /// Whether the guard covers an empty envelope.
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }
}

impl Drop for StagedRecord {
    fn drop(&mut self) {
        let _staging = self
            .ledger
            .staging
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.ledger
            .staged_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
        self.ledger.staged_records.fetch_sub(1, Ordering::AcqRel);
    }
}

impl core::fmt::Debug for StagedRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StagedRecord")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// One sealed envelope together with the charge its producer holds for it.
///
/// The two travel together for the whole chain, so the release point is the
/// envelope's own drop: there is no "remember to give the bytes back" step in the
/// driver, on an error path, or on a cancellation.
#[derive(Debug)]
pub struct CarrierRecord {
    envelope: Vec<u8>,
    charge: InboundCharge,
}

impl CarrierRecord {
    /// Pairs one sealed envelope with the charge already taken for it.
    pub fn new(envelope: Vec<u8>, charge: InboundCharge) -> Self {
        CarrierRecord { envelope, charge }
    }

    /// The sealed envelope bytes.
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    /// The sealed envelope length.
    pub fn len(&self) -> usize {
        self.envelope.len()
    }

    /// Whether the sealed envelope is empty.
    pub fn is_empty(&self) -> bool {
        self.envelope.is_empty()
    }

    /// Splits the record into its envelope and the charge that covers it.
    pub fn into_parts(self) -> (Vec<u8>, InboundCharge) {
        (self.envelope, self.charge)
    }
}

/// The ledger's current residency, as read-only numbers (R08 E1).
///
/// Reported rather than inferred: the figures come from the semaphores
/// themselves, so an observer can never see a charge that no envelope holds, and
/// the capacities are reported next to them because a residence figure without
/// its bound cannot be told apart from a leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundResidency {
    /// Sealed bytes currently charged to the ledger.
    pub in_flight_bytes: usize,
    /// Envelopes currently charged to the ledger.
    pub in_flight_records: usize,
    /// The byte budget. Never exceeded by `in_flight_bytes`.
    pub capacity_bytes: usize,
    /// The record budget. Never exceeded by `in_flight_records`.
    pub capacity_records: usize,
    /// The part of `capacity_bytes` a carrier producer is never granted.
    pub reserved_bytes: usize,
    /// What a carrier producer may actually hold: `capacity_bytes - reserved_bytes`.
    pub spendable_bytes: usize,
    /// Sealed bytes producers have decoded but not yet charged (R08 E1/E2).
    ///
    /// A POST response body must be read whole before it can be decoded, and a
    /// WebSocket frame before it can be charged, so this is the residence that
    /// exists *in front of* the ledger. It is bounded by
    /// [`STAGED_BYTES_CAPACITY`] plus one response allowance
    /// ([`STAGED_RESPONSE_BYTES`]), never by an implicit unbounded queue.
    pub staged_bytes: usize,
    /// Envelopes producers have decoded but not yet charged.
    pub staged_records: usize,
    /// The fixed staging byte capacity.
    pub staging_capacity_bytes: usize,
    /// The fixed staging record capacity.
    pub staging_capacity_records: usize,
}

impl InboundBudget {
    /// Builds one session's ledger from its two capacities, with no reserve.
    pub fn new(capacity_bytes: usize, capacity_records: usize) -> Self {
        InboundBudget::with_reserve(capacity_bytes, capacity_records, 0)
    }

    /// Builds a ledger whose last `reserved_bytes` are never handed to a producer.
    pub fn with_reserve(
        capacity_bytes: usize,
        capacity_records: usize,
        reserved_bytes: usize,
    ) -> Self {
        let spendable_bytes = capacity_bytes.saturating_sub(reserved_bytes);
        InboundBudget {
            inner: Arc::new(Ledger {
                bytes: Arc::new(Semaphore::new(spendable_bytes)),
                records: Arc::new(Semaphore::new(capacity_records)),
                capacity_bytes,
                capacity_records,
                reserved_bytes: capacity_bytes - spendable_bytes,
                returned: Notify::new(),
                staged_bytes: AtomicUsize::new(0),
                staged_records: AtomicUsize::new(0),
                staging: Mutex::new(()),
                post_lane_events: std::array::from_fn(|_| AtomicUsize::new(0)),
                parked_depth: std::array::from_fn(|_| AtomicUsize::new(0)),
                parked_peak: std::array::from_fn(|_| AtomicUsize::new(0)),
            }),
        }
    }

    /// The ledger every shipped session uses, from the two protocol-derived caps.
    pub fn session_default() -> Self {
        InboundBudget::with_reserve(
            SESSION_INBOUND_BYTES,
            SESSION_INBOUND_RECORDS,
            CONTROL_HEADROOM_BYTES,
        )
    }

    /// The byte budget.
    pub fn capacity_bytes(&self) -> usize {
        self.inner.capacity_bytes
    }

    /// The record budget.
    pub fn capacity_records(&self) -> usize {
        self.inner.capacity_records
    }

    /// Whether one envelope of `len` sealed bytes could ever be admitted.
    ///
    /// A producer checks this before waiting: an envelope larger than the whole
    /// budget can never fit, and waiting for it would park a carrier forever.
    pub fn admits(&self, len: usize) -> bool {
        len <= self.spendable_bytes()
    }

    /// Takes a charge without waiting, or reports that the ledger is spent.
    pub fn try_charge(&self, len: usize) -> Option<InboundCharge> {
        if !self.admits(len) {
            return None;
        }
        self.charge_now(len).ok()
    }

    /// Waits for room for one envelope and returns it holding its own charge.
    ///
    /// The **byte** charge is taken first and the record slot second, and the order
    /// is the whole accounting story: the envelope already exists in the producer's
    /// hand — it was read off the transport before this call — so the moment it can
    /// be counted is the moment it can be charged. Charging bytes first means a
    /// producer parked on the *record* budget still has its envelope's bytes on the
    /// ledger, and the byte figure therefore never understates what this path is
    /// holding.
    pub async fn charge(&self, len: usize) -> Result<InboundCharge, IngressRefused> {
        if !self.admits(len) {
            return Err(IngressRefused::PastBudget { bytes: len });
        }
        let count = u32::try_from(len).map_err(|_| IngressRefused::PastBudget { bytes: len })?;
        let bytes = Arc::clone(&self.inner.bytes)
            .acquire_many_owned(count)
            .await
            .map_err(|_| IngressRefused::Closed)?;
        let records = Arc::clone(&self.inner.records)
            .acquire_owned()
            .await
            .map_err(|_| IngressRefused::Closed)?;
        Ok(InboundCharge {
            _bytes: bytes,
            _records: records,
            len,
            ledger: Arc::clone(&self.inner),
        })
    }

    /// Resolves when some charge has been returned.
    ///
    /// A wake hint only: it grants nothing, and a producer that wakes re-runs
    /// [`Self::try_charge`] and parks again if the room went to someone else.
    pub async fn capacity_returned(&self) {
        self.inner.returned.notified().await;
    }

    /// What a carrier producer may hold: the budget minus the §7.5 reserve.
    pub fn spendable_bytes(&self) -> usize {
        self.inner.capacity_bytes - self.inner.reserved_bytes
    }

    /// The ledger as read-only numbers.
    pub fn residency(&self) -> InboundResidency {
        let capacity_bytes = self.inner.capacity_bytes;
        let capacity_records = self.inner.capacity_records;
        let spendable_bytes = self.spendable_bytes();
        let (staged_bytes, staged_records) = {
            let _staging = self
                .inner
                .staging
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            (
                self.inner.staged_bytes.load(Ordering::Acquire),
                self.inner.staged_records.load(Ordering::Acquire),
            )
        };
        InboundResidency {
            in_flight_bytes: spendable_bytes.saturating_sub(self.inner.bytes.available_permits()),
            in_flight_records: capacity_records
                .saturating_sub(self.inner.records.available_permits()),
            capacity_bytes,
            capacity_records,
            reserved_bytes: self.inner.reserved_bytes,
            spendable_bytes,
            staged_bytes,
            staged_records,
            staging_capacity_bytes: STAGED_BYTES_CAPACITY,
            staging_capacity_records: STAGED_RECORDS_CAPACITY,
        }
    }

    /// The fixed byte capacity of the decoded-but-not-yet-charged staging.
    pub fn staging_capacity_bytes(&self) -> usize {
        STAGED_BYTES_CAPACITY
    }

    /// Records one POST-lane decision (R08 F1 lane observation).
    ///
    /// Pure counting: it takes no permit, touches no budget and is read by no
    /// decision, so it cannot change what the lane does.
    pub(crate) fn note_post_lane(&self, lane: PostLaneId, event: PostLaneEvent) {
        let index = lane.index() * POST_LANE_EVENTS + event.index();
        self.inner.post_lane_events[index].fetch_add(1, Ordering::AcqRel);
    }

    /// The two POST lanes' read-only decision counts (R08 F1).
    ///
    /// `data_requests` flat while `data_budget_waits` climbs is a lane blocked on
    /// the submission allowance rather than on the network; a climbing
    /// `data_fatal_stops` is a lane that stopped for good. The byte snapshots alone
    /// cannot tell those apart from a lane that is merely retrying a slow peer.
    pub fn post_lane_counts(&self) -> PostLaneCounts {
        let read = |lane: PostLaneId, event: PostLaneEvent| {
            self.inner.post_lane_events[lane.index() * POST_LANE_EVENTS + event.index()]
                .load(Ordering::Acquire)
        };
        PostLaneCounts {
            control_requests: read(PostLaneId::Control, PostLaneEvent::Request),
            data_requests: read(PostLaneId::Data, PostLaneEvent::Request),
            control_send_errors: read(PostLaneId::Control, PostLaneEvent::SendError),
            data_send_errors: read(PostLaneId::Data, PostLaneEvent::SendError),
            control_retries: read(PostLaneId::Control, PostLaneEvent::Retry),
            data_retries: read(PostLaneId::Data, PostLaneEvent::Retry),
            control_responses_ok: read(PostLaneId::Control, PostLaneEvent::ResponseOk),
            data_responses_ok: read(PostLaneId::Data, PostLaneEvent::ResponseOk),
            control_budget_waits: read(PostLaneId::Control, PostLaneEvent::BudgetWait),
            data_budget_waits: read(PostLaneId::Data, PostLaneEvent::BudgetWait),
            control_fatal_stops: read(PostLaneId::Control, PostLaneEvent::FatalStop),
            data_fatal_stops: read(PostLaneId::Data, PostLaneEvent::FatalStop),
            control_fresh_probes: read(PostLaneId::Control, PostLaneEvent::FreshProbe),
            data_fresh_probes: read(PostLaneId::Data, PostLaneEvent::FreshProbe),
            control_retired_park_releases: read(PostLaneId::Control, PostLaneEvent::RetiredPark),
            data_retired_park_releases: read(PostLaneId::Data, PostLaneEvent::RetiredPark),
            control_parked_depth: self.inner.parked_depth[PostLaneId::Control.index()]
                .load(Ordering::Acquire),
            data_parked_depth: self.inner.parked_depth[PostLaneId::Data.index()]
                .load(Ordering::Acquire),
            control_parked_peak: self.inner.parked_peak[PostLaneId::Control.index()]
                .load(Ordering::Acquire),
            data_parked_peak: self.inner.parked_peak[PostLaneId::Data.index()]
                .load(Ordering::Acquire),
        }
    }

    /// Publishes one POST lane's current held-body depth (R08 F1 repair-11).
    ///
    /// A gauge plus a high-water mark, written by the lane as it parks, drains or
    /// retries a refused body. It is read back by tests only: no decision consults
    /// it, it takes no permit and it changes no byte, record, credit or budget.
    pub(crate) fn note_post_park_depth(&self, lane: PostLaneId, depth: usize) {
        let index = lane.index();
        self.inner.parked_depth[index].store(depth, Ordering::Release);
        self.inner.parked_peak[index].fetch_max(depth, Ordering::AcqRel);
    }

    /// The fixed record capacity of the decoded-but-not-yet-charged staging.
    pub fn staging_capacity_records(&self) -> usize {
        STAGED_RECORDS_CAPACITY
    }

    /// Registers one decoded envelope as staged and returns its accounting guard.
    ///
    /// Pure accounting: the admission decision is the producer's, and the bound is
    /// structural (a POST lane only issues a request while its residue has room for
    /// one whole response; the WS pump parks at most one envelope). The guard drops
    /// the figures the moment the envelope stops being staged, so the reading can
    /// never show a staged record no one owns.
    pub fn stage(&self, len: usize) -> StagedRecord {
        let _staging = self
            .inner
            .staging
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.inner.staged_bytes.fetch_add(len, Ordering::AcqRel);
        self.inner.staged_records.fetch_add(1, Ordering::AcqRel);
        StagedRecord {
            ledger: Arc::clone(&self.inner),
            bytes: len,
        }
    }

    /// The non-waiting half of [`Self::charge`], for the synchronous path.
    fn charge_now(&self, len: usize) -> Result<InboundCharge, IngressRefused> {
        let count = u32::try_from(len).map_err(|_| IngressRefused::PastBudget { bytes: len })?;
        let bytes = Arc::clone(&self.inner.bytes)
            .try_acquire_many_owned(count)
            .map_err(|_| IngressRefused::Closed)?;
        let records = Arc::clone(&self.inner.records)
            .try_acquire_owned()
            .map_err(|_| IngressRefused::Closed)?;
        Ok(InboundCharge {
            _bytes: bytes,
            _records: records,
            len,
            ledger: Arc::clone(&self.inner),
        })
    }
}

/// A producer's send failed because the ledger could not afford it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressError {
    /// The queue's receiver is gone, so the carrier is over.
    Closed,
    /// The envelope can never fit the ledger.
    Refused(IngressRefused),
}

/// Why a non-waiting send did not queue the envelope.
#[derive(Debug)]
pub enum IngressTryError {
    /// The ledger is spent right now: the envelope is returned so the caller can
    /// hold it and retry after a returned charge. Nothing is dropped.
    Parked(Vec<u8>),
    /// The queue's receiver is gone, so the carrier is over.
    Closed,
    /// The envelope can never fit the ledger.
    Refused(IngressRefused),
}

/// One carrier's inbound producer: a queue sender bound to the session ledger.
///
/// This is the shipping seam for R08 E2. Every shipped producer holds one of
/// these — the WebSocket pump, the POST response readers and the SSE reader — so
/// "charge before queue" is a property of the type rather than a rule each call
/// site is trusted to remember.
#[derive(Clone)]
pub struct IngressSender {
    tx: mpsc::UnboundedSender<CarrierRecord>,
    budget: InboundBudget,
}

impl IngressSender {
    /// Binds a queue sender to the session ledger whose charges its records carry.
    pub fn new(tx: mpsc::UnboundedSender<CarrierRecord>, budget: InboundBudget) -> Self {
        IngressSender { tx, budget }
    }

    /// The ledger this producer charges.
    pub fn budget(&self) -> &InboundBudget {
        &self.budget
    }

    /// Whether the receiving half is gone, which ends the carrier.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Resolves when some charge has been returned to the ledger.
    ///
    /// The wake a producer parks on while it holds an envelope it could not yet
    /// charge; it grants nothing and the producer rechecks the ledger.
    pub async fn capacity_returned(&self) {
        self.budget.capacity_returned().await
    }

    /// Resolves once the receiving half is gone.
    ///
    /// The same signal a producer's `inbound.closed()` used before the ledger was
    /// introduced, so a retry loop that parks on "the session is gone" keeps its
    /// exact wait rather than polling.
    pub async fn closed(&self) {
        self.tx.closed().await
    }

    /// Charges and queues one envelope, waiting for room.
    ///
    /// Used by the HTTP and SSE producers, whose transport really is an await
    /// point: a spent ledger pauses that read, which is the backpressure the
    /// landed fix owes the peer.
    pub async fn send(&self, envelope: Vec<u8>) -> Result<(), IngressError> {
        let charge = self
            .budget
            .charge(envelope.len())
            .await
            .map_err(IngressError::Refused)?;
        self.tx
            .send(CarrierRecord::new(envelope, charge))
            .map_err(|_| IngressError::Closed)
    }

    /// Charges and queues one envelope if the ledger can afford it right now.
    ///
    /// Used by the unsplit WebSocket pump, which must never await ingress capacity
    /// inside its owner loop: a refusal returns the envelope so the caller can park
    /// it and stop reading, while the same loop keeps servicing writes, flushes and
    /// control frames.
    pub fn try_send(&self, envelope: Vec<u8>) -> Result<(), IngressTryError> {
        if !self.budget.admits(envelope.len()) {
            return Err(IngressTryError::Refused(IngressRefused::PastBudget {
                bytes: envelope.len(),
            }));
        }
        let Some(charge) = self.budget.try_charge(envelope.len()) else {
            return Err(IngressTryError::Parked(envelope));
        };
        self.tx
            .send(CarrierRecord::new(envelope, charge))
            .map_err(|_| IngressTryError::Closed)
    }
}

/// One established carrier, as a pair of sealed-envelope channels.
///
/// The transport owns the socket or HTTP request and pumps it; the node owns the
/// two channels. Dropping the whole value (or the receiver half) ends the
/// carrier, which is how a failed carrier is torn down.
pub struct CarrierIo {
    /// Which carrier this is.
    pub kind: CarrierKind,
    /// Sealed envelopes arriving from the Hub, each already holding its charge.
    pub inbound: mpsc::UnboundedReceiver<CarrierRecord>,
    /// Sealed envelopes the carrier must send.
    ///
    /// The value carries section 7.5's queue budget, and the carrier holds it until
    /// the bytes have actually been written — or, for `POST`, until the request that
    /// carries them has settled, including its retries. Unwrapping to `Vec<u8>` at
    /// the hand-off would release the budget while the bytes are still in flight,
    /// which is what let a slow carrier grow the queue without bound.
    ///
    /// This half is unused, and therefore dropped, for a carrier that is not
    /// uplink capable.
    pub outbound: wsnet_session::OutboundSender,
}

impl CarrierIo {
    /// Builds a carrier from both halves.
    pub fn new(
        kind: CarrierKind,
        inbound: mpsc::UnboundedReceiver<CarrierRecord>,
        outbound: wsnet_session::OutboundSender,
    ) -> Self {
        CarrierIo {
            kind,
            inbound,
            outbound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Section 6.1: SSE must never be selected as an uplink.
    #[test]
    fn sse_is_downlink_only() {
        assert!(!CarrierKind::Sse.is_uplink_capable());
        assert!(CarrierKind::Ws.is_uplink_capable());
        assert!(CarrierKind::Post.is_uplink_capable());
    }

    #[test]
    fn names_are_distinct() {
        let names = [
            CarrierKind::Ws.name(),
            CarrierKind::Post.name(),
            CarrierKind::Sse.name(),
        ];
        let unique: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len());
    }

    /// R08 E4 boundary: the largest envelope a **legal** peer can produce is exactly
    /// the one the ledger admits and charges, and the refusal of anything larger
    /// happens in the transport decoder *before* the ledger (pinned separately by
    /// `wsnet-transport`'s `ws::decode_ref`/`post::decode` tests, which reject
    /// `MAX_CARRIER_RECORD + 1`). Neither half is faked here: no over-sized business
    /// record is constructed, the wire is untouched, and the ledger is not asked to
    /// reject what the decoder already refused.
    #[test]
    fn the_largest_legal_envelope_is_admitted_and_charged_inside_the_spendable_ledger() {
        let budget = InboundBudget::session_default();
        assert_eq!(
            budget.capacity_bytes(),
            wsnet_limits::SESSION_WINDOW_BYTES as usize
        );
        assert_eq!(budget.capacity_records(), SESSION_INBOUND_RECORDS);
        assert_eq!(
            budget.residency().reserved_bytes,
            CONTROL_HEADROOM_BYTES,
            "the §7.5 control reserve is reported next to the capacity it is part of"
        );
        assert_eq!(
            budget.spendable_bytes(),
            SESSION_INBOUND_BYTES - CONTROL_HEADROOM_BYTES,
            "the §7.5 control reserve is never spendable by a carrier producer"
        );
        // The link to the decoder's boundary, as an equality rather than an
        // assumption: the largest envelope the ledger can ever see is the transport's
        // own per-record limit, so "the largest legal envelope" is one quantity.
        assert_eq!(MAX_ENVELOPE_BYTES, wsnet_limits::MAX_CARRIER_RECORD);
        assert!(
            budget.admits(MAX_ENVELOPE_BYTES),
            "one whole legal envelope must fit the spendable ledger"
        );
        let charge = budget
            .try_charge(MAX_ENVELOPE_BYTES)
            .expect("the largest legal envelope is chargeable");
        let residency = budget.residency();
        assert_eq!(residency.in_flight_bytes, MAX_ENVELOPE_BYTES);
        assert_eq!(residency.in_flight_records, 1);
        assert_eq!(residency.staged_bytes, 0, "nothing is staged yet");
        assert!(residency.in_flight_bytes <= residency.spendable_bytes);
        assert!(residency.in_flight_bytes + residency.reserved_bytes <= residency.capacity_bytes);
        drop(charge);
        assert_eq!(budget.residency().in_flight_bytes, 0);
    }

    /// R08 E1: the fixed staging bound really covers one whole response, and its
    /// figures return the moment the staged envelope stops being staged.
    #[test]
    fn the_staging_bound_covers_one_whole_response_and_returns_on_drop() {
        let budget = InboundBudget::session_default();
        // Shipped caps are compile-time constants, so state the containment as a
        // compile-time assertion: it is exactly as strong as the runtime `assert!`
        // was (it cannot be optimised out) and it is not an assertion on constants
        // evaluated at run time.
        const _: () = assert!(STAGED_BYTES_CAPACITY >= STAGED_RESPONSE_BYTES);
        const _: () = assert!(STAGED_RECORDS_CAPACITY >= STAGED_RESPONSE_RECORDS);
        assert_eq!(STAGED_RESPONSE_BYTES, wsnet_limits::MAX_POST_BATCH_BYTES);
        assert_eq!(
            STAGED_RESPONSE_RECORDS,
            wsnet_limits::MAX_POST_BATCH_RECORDS
        );

        {
            let _first = budget.stage(STAGED_RESPONSE_BYTES);
            let _second = budget.stage(16);
            let residency = budget.residency();
            assert_eq!(residency.staged_bytes, STAGED_RESPONSE_BYTES + 16);
            assert_eq!(residency.staged_records, 2);
            assert_eq!(
                residency.in_flight_bytes, 0,
                "staging is not a charge: the ledger is untouched"
            );
            assert_eq!(residency.staging_capacity_bytes, STAGED_BYTES_CAPACITY);
            assert_eq!(residency.staging_capacity_records, STAGED_RECORDS_CAPACITY);
        }
        assert_eq!(budget.residency().staged_bytes, 0);
        assert_eq!(budget.residency().staged_records, 0);
    }

    /// R08 E2: the ledger refuses rather than over-admitting, and a dropped charge
    /// returns exactly what it took.
    #[test]
    fn the_ledger_bounds_bytes_and_records_and_returns_every_charge() {
        let budget = InboundBudget::new(4096, 4);
        let charges: Vec<_> = (0..4)
            .map(|_| budget.try_charge(1024).expect("within both budgets"))
            .collect();
        let residency = budget.residency();
        assert_eq!(residency.in_flight_bytes, 4096);
        assert_eq!(residency.in_flight_records, 4);
        assert!(budget.try_charge(1).is_none(), "the record budget binds");
        drop(charges);
        assert_eq!(budget.residency().in_flight_bytes, 0);
        assert_eq!(budget.residency().in_flight_records, 0);
        assert!(budget.try_charge(4097).is_none(), "past the whole budget");
        assert!(!budget.admits(4097));
    }

    /// The charge records its own length, so the byte figure cannot understate.
    #[test]
    fn a_charge_reports_the_bytes_it_covers() {
        let budget = InboundBudget::new(4096, 4);
        let charge = budget.try_charge(1500).expect("within budget");
        assert_eq!(charge.len(), 1500);
        assert!(!charge.is_empty());
        assert_eq!(budget.residency().in_flight_bytes, 1500);
    }

    /// R08 E2: an envelope no ledger could ever afford is refused, and the refusal
    /// names the size rather than parking a producer forever.
    #[tokio::test]
    async fn an_envelope_past_the_whole_ledger_is_refused_not_waited_for() {
        let budget = InboundBudget::new(4096, 4);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ingress = IngressSender::new(tx, budget.clone());
        let refused = ingress
            .send(vec![0u8; 4097])
            .await
            .expect_err("past the whole budget");
        assert_eq!(
            refused,
            IngressError::Refused(IngressRefused::PastBudget { bytes: 4097 })
        );
        assert!(rx.try_recv().is_err(), "nothing may be queued");
        assert_eq!(budget.residency().in_flight_bytes, 0);
    }

    /// R08 E2's decisive negative: the **old** place of admission does not bound this.
    ///
    /// The pre-repair design admitted at the driver that fanned carriers into the
    /// merged queue, so a producer could push every envelope it read into an
    /// uncharged channel and only then meet the bound — which is why the original
    /// independent review found `ws.rs` and `http.rs` staging the whole flood before
    /// the adapter ever saw it. The two sides are measured here against exactly the
    /// same flood and the same paused consumer:
    ///
    /// * the shipped path (a producer charging the ledger) holds a bounded number of
    ///   envelopes and loses none of them;
    /// * an uncharged `mpsc::unbounded_channel` — literally the old staging shape —
    ///   holds all of it at once.
    ///
    /// The second half is not production code and is not a proposal: it is the
    /// counterexample that makes the first half's bound falsifiable. If the charge
    /// were ever moved back downstream of the producer, the bound would stop
    /// appearing here and the whole flood would be resident again.
    #[tokio::test]
    async fn the_old_staging_shape_is_unbounded_where_the_producer_charge_is_not() {
        const FLOOD: usize = 16;
        const RECORD: usize = wsnet_limits::MAX_CARRIER_RECORD;

        // The old shape: a bare unbounded channel between the reader and the adapter.
        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        for _ in 0..FLOOD {
            raw_tx.send(vec![0xA5u8; RECORD]).expect("unbounded");
        }
        let staged = std::iter::from_fn(|| raw_rx.try_recv().ok())
            .map(|record| record.len())
            .sum::<usize>();
        assert_eq!(
            staged,
            FLOOD * RECORD,
            "an uncharged staging channel holds the entire flood: this is the shape the \
             repair removed"
        );
        drop(raw_tx);

        // The shipped shape: the producer charges first, so the same flood cannot be
        // staged at all — what is resident is what the ledger affords.
        let ledger = InboundBudget::with_reserve(
            RECORD * 4,
            SESSION_INBOUND_RECORDS,
            CONTROL_HEADROOM_BYTES,
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        let producer = IngressSender::new(tx, ledger.clone());
        let mut offered = 0usize;
        let mut accepted = 0usize;
        for _ in 0..FLOOD {
            offered += 1;
            match producer.try_send(vec![0xA5u8; RECORD]) {
                Ok(()) => accepted += 1,
                Err(IngressTryError::Parked(_)) => break,
                Err(other) => panic!("the flood must park, not fail: {other:?}"),
            }
        }
        assert_eq!(
            accepted,
            ledger.spendable_bytes() / RECORD,
            "the resident envelopes are exactly what the spendable ledger affords"
        );
        assert!(
            accepted < offered,
            "the flood must not all be resident: {accepted} of {offered} offered"
        );
        // Take the resident envelopes WITHOUT dropping them: their charges stay on
        // the ledger exactly as long as the payloads are owned by someone.
        let resident: Vec<CarrierRecord> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(
            resident.len(),
            accepted,
            "every accepted envelope is exactly one charged envelope — no unaccounted \
             copy exists behind the ledger"
        );
        assert_eq!(
            ledger.residency().in_flight_records,
            accepted,
            "a resident envelope still holds its charge"
        );
        // And nothing was lost: releasing them all returns the ledger to zero.
        drop(resident);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while ledger.residency().in_flight_records != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "dropping every resident envelope must return every charge: {:?}",
                ledger.residency()
            );
            tokio::task::yield_now().await;
        }
    }

    /// R08 E2: the unsplit pump's non-waiting send returns the envelope instead of
    /// dropping it, and the same envelope goes through once a charge comes back.
    #[tokio::test]
    async fn a_spent_ledger_parks_a_record_instead_of_dropping_it() {
        let budget = InboundBudget::new(64, 4);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let producer = IngressSender::new(tx, budget.clone());
        producer
            .try_send(vec![7u8; 64])
            .expect("the ledger has room");
        let parked = match producer.try_send(vec![9u8; 8]) {
            Err(IngressTryError::Parked(envelope)) => envelope,
            other => panic!("a spent ledger must park the record, got {other:?}"),
        };
        assert_eq!(parked, vec![9u8; 8], "the envelope is returned intact");
        assert_eq!(
            budget.residency().in_flight_bytes,
            64,
            "the parked record holds no charge yet"
        );

        // Consuming the queued record returns its charge, and the parked record —
        // the very same bytes — is then admitted.
        let queued = rx.recv().await.expect("the first record is queued");
        drop(queued);
        producer.try_send(parked).expect("room is back");
        let second = rx.recv().await.expect("the parked record is queued");
        assert_eq!(second.envelope(), &[9u8; 8]);
    }

    /// R08 E2: the waiting form really waits — a producer whose ledger is spent
    /// gets nothing queued until something is consumed.
    #[tokio::test]
    async fn the_waiting_form_queues_only_after_a_charge_is_returned() {
        let budget = InboundBudget::new(32, 1);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let producer = IngressSender::new(tx, budget.clone());
        producer
            .send(vec![1u8; 32])
            .await
            .expect("the ledger has room");
        let mut waiting = {
            let producer = producer.clone();
            tokio::spawn(async move { producer.send(vec![2u8; 32]).await })
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut waiting)
                .await
                .is_err(),
            "a spent ledger must not admit a record on its own"
        );
        let queued = rx.recv().await.expect("the first record is queued");
        drop(queued);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("the parked producer resumes")
            .expect("no panic")
            .expect("the record fits now");
        let second = rx.recv().await.expect("the parked record is queued");
        assert_eq!(second.envelope(), &[2u8; 32]);
    }
}
