//! Session-owned submission core: private synchronous stage → start → commit.
//!
//! This is the accounting authority for one authenticated sending direction. It
//! owns the sender gate, the shared recovery budget, the direction's
//! `packet_no` allocator and a bounded cache of prepared envelopes. It does NOT
//! own the engine's queue/event/stream state: there is no `Inner`, queue, event
//! sender, carrier or task back-reference.
//!
//! The frozen shape is:
//!
//! 1. `prepare` (gate held): validate closure/span/gap, pre-reserve the budget
//!    debit, allocate one irreversible `packet_no`, seal once and cache the
//!    resulting immutable bytes.
//! 2. `start` (gate held, no budget/cache lock held): hand the cached bytes to a
//!    carrier-owned [`AuditedSink`], then commit or roll back the pre-reservation
//!    from the raw outcome and capture one fresh final [`Instant`]. The budget
//!    mutex and the protected-slot mutex are already released before that call;
//!    the instance's own immutable bytes are the authorized handoff, not a
//!    re-entrant cache lock.
//! 3. `close` (gate held for revocation only): prohibit every later start.
//!
//! Nothing in the gate awaits, re-enters, invokes a public callback, wakes a
//! waiter or drops a permit. Credit wakes happen only after the gate is
//! released. The legacy byte path ([`SubmissionCore::seal_legacy`]) is kept for
//! compatibility and is explicitly NOT physically accounted: it never debits
//! the budget, never advances exposure and never reports an attempt.
//!
//! # Audit boundaries
//!
//! * [`AuditedSink`] is a raw-outcome normalizer owned by the carrier. It cannot
//!   commit, refund or advance exposure; the core holds all authorization. The
//!   concrete WebSocket/HTTP adapters for Hub and Node are later carrier tasks,
//!   not this slice.
//! * A prepared instance is retryable with the SAME cached ciphertext and
//!   `packet_no` after a definite refusal. It is never re-sealed, because
//!   re-sealing a non-idempotent instance would be a new identity.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
// `std::time::Instant` panics on wasm32-unknown-unknown; this alias is the std
// type on native and a `Date.now()` stand-in on wasm32 (src/instant.rs).
use crate::instant::Instant;

use bytes::Bytes;
use tokio::sync::watch;
use wsnet_crypto::{
    seal, Direction, EnvelopeContext, EnvelopeError, PacketNoAllocator, PacketNoError, SessionKeys,
};
use wsnet_limits::{MAX_POST_BATCH_RECORDS, REPLAY_MAX_FORWARD_JUMP, REPLAY_WINDOW};
use wsnet_protocol::MessageKind;

use super::{
    BudgetAdmissionError, BusinessRecord, RecoveryBudget, RecoveryBudgetSnapshot, Reservation,
    SubmissionCharge, MAX_STAGED_INSTANCES,
};
use crate::engine::SessionError;

/// The frozen batch bound: one attempt carries at most one framed POST batch.
const MAX_ATTEMPT_RECORDS: usize = MAX_POST_BATCH_RECORDS;

/// Control's own bounded staging set, kept SEPARATE from the business
/// prepared-instance set. A session whose business side has filled every one of
/// its cached envelopes must still be able to prepare `Progress`/`Resume`/`Reset`;
/// this is the session-level equivalent of the engine's independent control queue
/// reserve. It is a fixed array, allocated once with the authority.
pub const MAX_CONTROL_STAGED_INSTANCES: usize = 16;

thread_local! {
    /// Set while THIS thread holds a submission gate. A sink that calls back into
    /// the core would otherwise self-deadlock on the non-reentrant gate mutex.
    ///
    /// The `const` initializer form is what `clippy::missing_const_for_thread_local`
    /// requires; it is supported well below the frozen MSRV 1.75 (unlike the general
    /// inline-`const`-expression feature, which the macro does not use).
    static IN_GATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Which ordered business lane one prepared instance belongs to.
///
/// These five kinds are §7.2's ordered payload traffic, including zero-payload
/// `Fin`/`OpenResult`/`Ready`. They never overtake earlier business through the
/// control reserve, and control never borrows their ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BusinessLane {
    /// Ordered stream bytes.
    Data,
    /// One UDP datagram: application-generated traffic, not signalling.
    Datagram,
    /// Final offset for a stream; a required instance.
    Fin,
    /// Answer that created a stream; a required instance.
    OpenResult,
    /// Stream installed; a required instance.
    Ready,
}

impl BusinessLane {
    /// Whether the instance is required for the session to stay coherent: a
    /// later allocation must stop before passing it by a whole replay window.
    pub const fn is_required(self) -> bool {
        matches!(
            self,
            BusinessLane::Fin | BusinessLane::OpenResult | BusinessLane::Ready
        )
    }
}

/// Typed classification of a wire message kind for lane selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficClass {
    /// Ordered business, which must stay FIFO even at zero payload.
    Business(BusinessLane),
    /// True control with its own independent reserve.
    Control,
}

/// Maps a message kind to its ordered business lane, or `None` for control.
pub fn business_lane(kind: MessageKind) -> Option<BusinessLane> {
    match kind {
        MessageKind::Data => Some(BusinessLane::Data),
        MessageKind::Datagram => Some(BusinessLane::Datagram),
        MessageKind::Fin => Some(BusinessLane::Fin),
        MessageKind::OpenResult => Some(BusinessLane::OpenResult),
        MessageKind::Ready => Some(BusinessLane::Ready),
        _ => None,
    }
}

/// Maps a message kind to its traffic class. Control keeps its own reserve and
/// can never make a business record overtake its predecessor.
pub fn traffic_class(kind: MessageKind) -> TrafficClass {
    match business_lane(kind) {
        Some(lane) => TrafficClass::Business(lane),
        None => TrafficClass::Control,
    }
}

/// Opaque identity of one sender generation: one authenticated binding epoch of
/// this sending direction.
///
/// It is minted only by [`SubmissionCore::begin_generation`] and is carried by
/// every instance and frozen body prepared while it is current. Rebinding opens a
/// new generation WITHOUT resetting the shared budget, the `packet_no` space or the
/// exposure/protected-span ledgers. A carrier can read it and cancel it; it cannot
/// invent one, and `SenderGeneration(u64)` is private on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SenderGeneration(u64);

impl SenderGeneration {
    /// The raw generation counter, for diagnostics and durable logs only.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Opaque identity of one physical submission capability (one prepared instance or
/// one frozen POST batch).
///
/// It is minted only inside [`SubmissionCore`] while the sender gate is held, so
/// cancelling it linearizes with [`SubmissionCore::start`]. A carrier cannot mint
/// an `AttemptId` for arbitrary bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptId(u64);

impl AttemptId {
    /// The raw attempt counter, for diagnostics and durable logs only.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// The raw outcome a carrier adapter reports for one synchronous start attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawStart {
    /// Definitely not written: no bytes left the process.
    NotStarted,
    /// The carrier accepted the bytes.
    Accepted,
    /// A write may have happened; the carrier cannot tell.
    Uncertain,
}

/// A carrier-owned, synchronous start target.
///
/// Implementations are raw-outcome normalizers only. They must not block on a
/// runtime, must not re-enter this core, and cannot commit/refund/advance
/// exposure: the core holds the gate, the reservation and the span guard while
/// calling [`AuditedSink::start`].
pub trait AuditedSink {
    /// Hands one sealed envelope to the carrier and classifies the raw result.
    fn start(&mut self, envelope: &[u8]) -> RawStart;
}

/// Typed start outcome of one physical attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    /// The backend definitely did not start: zero charge, retryable identity.
    NotStarted,
    /// The backend accepted the bytes: the pre-reserved debit is committed.
    Accepted,
    /// The backend may have started: the debit is committed (never refunded).
    Uncertain,
}

/// Errors from preparation/authorization, before any backend start.
#[derive(Debug, thiserror::Error)]
pub enum SubmissionError {
    /// The authoritative preparation/start gate is closed.
    #[error("submission gate is closed; no new physical start is authorized")]
    Closed,
    /// The generation or attempt this capability belongs to was cancelled.
    ///
    /// Cancellation wins the sender gate before the start, so nothing was written
    /// and nothing is charged. Revoking an already-started attempt never refunds it.
    #[error("submission capability was cancelled; no physical start is authorized")]
    Revoked,
    /// A start adapter called back into the core while the gate was held.
    #[error("submission core was re-entered from a start adapter")]
    Reentrant,
    /// The prepared instance was created by a different direction's authority.
    #[error("prepared instance belongs to a different submission authority")]
    ForeignInstance,
    /// The bounded prepared-instance cache is full.
    #[error("prepared instance cache is full")]
    StagingFull,
    /// The record belongs to another session/direction authority.
    #[error("business record belongs to a different recovery authority")]
    ForeignRecord,
    /// A recovery was attempted without a retained original.
    #[error("recovery requires a retained business record")]
    RecoveryWithoutRecord,
    /// Business history is not configured usable: H was zero while business is on.
    #[error("configured business history cannot hold one sample; initialization error")]
    BusinessHistoryUnavailable,
    /// The direction's `packet_no` space is exhausted.
    #[error("packet_no space is exhausted; re-establish the session")]
    PacketSpaceExhausted,
    /// The forward allocation gap reached the frozen maximum jump.
    #[error("forward allocation gap reached the frozen replay bound")]
    ForwardGapExceeded,
    /// A protected instance would be left more than one replay window behind.
    #[error("a protected instance would leave the frozen replay window")]
    ProtectedSpanExceeded,
    /// A protected required instance would be passed by a whole replay window.
    #[error("a protected required instance would be passed by a whole replay window")]
    RequiredSpanExceeded,
    /// The shared budget refused the attempt; see the refusal for a recheck hint.
    #[error("submission budget refused the attempt: {0:?}")]
    Budget(BudgetAdmissionError),
    /// The `packet_no` allocator failed.
    #[error("packet_no allocation failed: {0}")]
    PacketNo(#[from] PacketNoError),
    /// Sealing failed. The allocated `packet_no` is still irreversibly burned.
    #[error("envelope sealing failed: {0}")]
    Crypto(#[from] EnvelopeError),
    /// A framed POST batch exceeded the frozen byte bound.
    #[error("framed batch is {bytes} bytes, over the {limit}-byte bound")]
    FramedBodyTooLarge {
        /// Observed batch length.
        bytes: usize,
        /// The frozen bound.
        limit: usize,
    },
    /// A batch carried more than the frozen record bound.
    #[error("batch has {records} records, over the {limit}-record bound")]
    BatchTooLarge {
        /// Observed record count.
        records: usize,
        /// The frozen bound.
        limit: usize,
    },
}

/// Configured limits for one direction's submission authority.
#[derive(Clone, Copy, Debug)]
pub struct SubmissionLimits {
    /// Effective session window in bytes.
    pub session_bytes: usize,
    /// Effective carrier queue window in bytes (before the control reserve).
    pub queue_bytes: usize,
    /// Control's reserved share, subtracted with saturating arithmetic.
    pub control_reserve: usize,
    /// Whether ordered business is configured at all.
    pub business_enabled: bool,
    /// Bounded physical batch capacity (`<=` 64).
    pub batch_capacity: usize,
}

impl SubmissionLimits {
    /// Derives the frozen history sizing input from real session limits.
    ///
    /// `H = min(4096, floor(min(session, queue).saturating_sub(control) / size_of Sample))`.
    /// Sizing happens inside [`RecoveryBudget::from_resident_limits`]; no queue
    /// permit is reserved here.
    pub fn from_session_window(
        queue_bytes: u64,
        session_bytes: u64,
        control_reserve: usize,
    ) -> Self {
        Self {
            session_bytes: usize::try_from(session_bytes).unwrap_or(usize::MAX),
            queue_bytes: usize::try_from(queue_bytes).unwrap_or(usize::MAX),
            control_reserve,
            business_enabled: true,
            batch_capacity: MAX_ATTEMPT_RECORDS,
        }
    }

    /// A low-level authority with no business history: legal only for controls.
    pub fn controls_only() -> Self {
        Self {
            session_bytes: 0,
            queue_bytes: 0,
            control_reserve: 0,
            business_enabled: false,
            batch_capacity: MAX_ATTEMPT_RECORDS,
        }
    }
}

/// Mutable state of the one sender gate.
///
/// Everything that must linearize with a physical start lives here: terminal
/// closure, the current sender generation, the capability counter and the bounded
/// cancellation sets. There is no second gate, no public callback and no escapable
/// staged ticket: cancellation is one mutation under this mutex, so it cannot
/// interleave with a start that already holds it.
#[derive(Debug)]
struct GateState {
    closed: bool,
    /// Current (newest) sender generation. Only [`Self::advance_generation`] moves
    /// it, and that never touches accounting.
    generation: u64,
    /// Monotone capability counter for prepared instances and frozen bodies.
    next_attempt: u64,
    /// Highest cancelled generation, if any. Cancellation is terminal for every
    /// capability minted in that generation or older.
    revoked_generation: Option<u64>,
    /// Conservative attempt floor, set only by the bounded-set overflow path.
    revoked_attempt_floor: Option<u64>,
    /// Out-of-order cancelled attempts. Fixed size: no allocation, no unbounded
    /// owner, and a cancel storm can only fail closed.
    revoked_attempts: [u64; MAX_STAGED_INSTANCES],
    revoked_attempt_count: usize,
}

impl GateState {
    /// The open, generation-zero, nothing-cancelled state.
    ///
    /// Written out rather than derived because `[u64; 64]` has no `Default` impl
    /// (std provides it only up to 32 elements), so `#[derive(Default)]` cannot be
    /// used and a manual `Default` would only restate this body.
    #[allow(clippy::new_without_default)]
    fn new() -> Self {
        Self {
            closed: false,
            generation: 0,
            next_attempt: 0,
            revoked_generation: None,
            revoked_attempt_floor: None,
            revoked_attempts: [0; MAX_STAGED_INSTANCES],
            revoked_attempt_count: 0,
        }
    }

    fn current_generation(&self) -> SenderGeneration {
        SenderGeneration(self.generation)
    }

    fn generation_revoked(&self, generation: SenderGeneration) -> bool {
        self.revoked_generation
            .is_some_and(|floor| generation.0 <= floor)
    }

    fn attempt_revoked(&self, attempt: AttemptId) -> bool {
        self.revoked_attempt_floor
            .is_some_and(|floor| attempt.0 <= floor)
            || self.revoked_attempts[..self.revoked_attempt_count].contains(&attempt.0)
    }

    /// Mints the next capability id. Only ever called while the gate is held.
    fn mint_attempt(&mut self) -> AttemptId {
        let attempt = AttemptId(self.next_attempt);
        self.next_attempt = self.next_attempt.saturating_add(1);
        attempt
    }

    /// Opens a fresh generation. Rebinding must NOT reset the shared budget, the
    /// `packet_no` allocator, exposure or the protected span; it only advances this
    /// counter.
    fn advance_generation(&mut self) -> SenderGeneration {
        self.generation = self.generation.saturating_add(1);
        self.current_generation()
    }

    /// Cancels one generation. Returns whether anything changed so the caller can
    /// publish the revocation wake outside the gate.
    fn revoke_generation(&mut self, generation: SenderGeneration) -> bool {
        if self.generation_revoked(generation) {
            return false;
        }
        self.revoked_generation = Some(
            self.revoked_generation
                .map_or(generation.0, |floor| floor.max(generation.0)),
        );
        true
    }

    /// Cancels one capability. Returns whether anything changed.
    fn revoke_attempt(&mut self, attempt: AttemptId) -> bool {
        if self.attempt_revoked(attempt) {
            return false;
        }
        if self.revoked_attempt_count < self.revoked_attempts.len() {
            self.revoked_attempts[self.revoked_attempt_count] = attempt.0;
            self.revoked_attempt_count += 1;
            return true;
        }
        // Bounded overflow: collapse the explicit set into one conservative floor.
        // Over-revoking older attempts fails closed (refused start, zero charge), so
        // this cannot grow memory or leave a capability alive.
        let floor = self.revoked_attempts[..self.revoked_attempt_count]
            .iter()
            .copied()
            .max()
            .unwrap_or(attempt.0)
            .max(attempt.0);
        self.revoked_attempt_floor =
            Some(self.revoked_attempt_floor.map_or(floor, |f| f.max(floor)));
        self.revoked_attempt_count = 0;
        true
    }
}

/// One held sender gate. Clears the thread-local reentry mark on drop; the
/// caller must never drop an instance/permit inside this scope.
struct GateGuard<'a> {
    gate: std::sync::MutexGuard<'a, GateState>,
}

impl GateGuard<'_> {
    fn is_closed(&self) -> bool {
        self.gate.closed
    }

    fn state(&self) -> &GateState {
        &self.gate
    }

    fn state_mut(&mut self) -> &mut GateState {
        &mut self.gate
    }
}

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        IN_GATE.with(|flag| flag.set(false));
    }
}

/// A live prepared/protected instance's identity inside the bounded cache.
#[derive(Clone, Copy, Debug)]
struct ProtectedEntry {
    packet_no: u64,
    required: bool,
}

/// Which bounded staging set an instance occupies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstanceClass {
    /// Ordered business payload traffic.
    Business,
    /// True control traffic with its own independent reserve.
    Control,
}

/// Sentinel for "this instance holds no protected slot".
const NO_PROTECTED_SLOT: usize = usize::MAX;

fn encode_slot(class: InstanceClass, index: usize) -> usize {
    match class {
        InstanceClass::Business => index,
        InstanceClass::Control => MAX_STAGED_INSTANCES + index,
    }
}

fn decode_slot(encoded: usize) -> Option<(InstanceClass, usize)> {
    if encoded == NO_PROTECTED_SLOT {
        None
    } else if encoded < MAX_STAGED_INSTANCES {
        Some((InstanceClass::Business, encoded))
    } else {
        Some((InstanceClass::Control, encoded - MAX_STAGED_INSTANCES))
    }
}

/// Fixed-size protected-instance sets. Never allocates after construction.
///
/// Business and control have SEPARATE arrays: sixty-four live business envelopes
/// must not be able to fill the slots control needs for `Progress`, `Resume` or
/// `Reset`. The span guard consults both, so control still cannot bypass the replay
/// window or the allocation-gap guard.
#[derive(Debug)]
struct Protected {
    business: [Option<ProtectedEntry>; MAX_STAGED_INSTANCES],
    control: [Option<ProtectedEntry>; MAX_CONTROL_STAGED_INSTANCES],
    business_len: usize,
    control_len: usize,
}

impl Protected {
    fn new() -> Self {
        Self {
            business: [None; MAX_STAGED_INSTANCES],
            control: [None; MAX_CONTROL_STAGED_INSTANCES],
            business_len: 0,
            control_len: 0,
        }
    }

    fn insert(&mut self, class: InstanceClass, entry: ProtectedEntry) -> Option<usize> {
        let (slots, len) = match class {
            InstanceClass::Business => (&mut self.business[..], &mut self.business_len),
            InstanceClass::Control => (&mut self.control[..], &mut self.control_len),
        };
        let index = slots.iter().position(|slot| slot.is_none())?;
        slots[index] = Some(entry);
        *len += 1;
        Some(encode_slot(class, index))
    }

    fn remove(&mut self, encoded: usize) {
        let Some((class, index)) = decode_slot(encoded) else {
            return;
        };
        let (slots, len) = match class {
            InstanceClass::Business => (&mut self.business[..], &mut self.business_len),
            InstanceClass::Control => (&mut self.control[..], &mut self.control_len),
        };
        if slots.get(index).is_some_and(|slot| slot.is_some()) {
            slots[index] = None;
            *len -= 1;
        }
    }

    fn len(&self) -> usize {
        self.business_len + self.control_len
    }

    fn min_packet(&self) -> Option<u64> {
        self.business
            .iter()
            .chain(self.control.iter())
            .flatten()
            .map(|entry| entry.packet_no)
            .min()
    }

    fn min_required(&self) -> Option<u64> {
        self.business
            .iter()
            .chain(self.control.iter())
            .flatten()
            .filter(|entry| entry.required)
            .map(|entry| entry.packet_no)
            .min()
    }
}

/// Irreversible allocation/exposure bookkeeping for one direction.
#[derive(Debug)]
struct ExposureState {
    /// `next_unused` captured BEFORE the first preparation/start of this session.
    genesis: Option<u64>,
    /// One past the highest packet number whose exposure is irreversible. Only
    /// Accepted/Uncertain attempts advance it.
    anchor: u64,
    /// Allocations that were abandoned without ever starting.
    burned: u64,
}

/// The core-owned state. No engine/queue/carrier backlink, and the one sender gate
/// lives here so a frozen body can hold the same authority without a second gate.
///
/// `pub(crate)` rather than `pub(super)` because the frozen POST body's crate-level
/// constructor takes it; it is still not nameable outside `wsnet-session`.
#[derive(Debug)]
pub(crate) struct CoreState {
    budget: RecoveryBudget,
    business_available: bool,
    /// Why the typed business path is unavailable, when configuration made it so.
    initialization_error: Option<super::BudgetInitError>,
    batch_capacity: usize,
    /// Bounded counts of live prepared business / control instances. Kept apart so
    /// a full business cache cannot starve the control reserve.
    live_business: AtomicUsize,
    live_control: AtomicUsize,
    exposure: Mutex<ExposureState>,
    protected: Mutex<Protected>,
    /// Physical attempts that reached Accepted/Uncertain.
    attempts: AtomicU64,
    /// Producers waiting for a *business staging slot* to be released (R17 N2).
    ///
    /// Notification only, and deliberately separate from the queue budget's
    /// `QueueCapacity`: the queue permit is returned when the carrier takes the
    /// envelope out of the queue (`PreparedOutbound::into_instance`), while the
    /// staged identity is only freed when the instance itself is dropped, which
    /// for a started attempt is after the physical write. A producer refused with
    /// `StagingFull` therefore cannot rely on the budget wake alone — the last
    /// in-flight instance freeing a slot would otherwise wake nobody. Draining
    /// this list releases no permit, no budget and no credit; it only calls the
    /// registered wakers, outside the lock.
    staging_waiters: Mutex<Vec<Waker>>,
    /// The one sender gate: preparation, cancellation and start linearize here.
    gate: Mutex<GateState>,
    /// Test-only clock seam for deterministic slow-start/first-DATA regressions.
    /// Production always reads `Instant::now()`.
    #[cfg(test)]
    now_override: Mutex<Option<Instant>>,
}

impl CoreState {
    fn owns(&self, record: &BusinessRecord) -> bool {
        self.budget.owns_record(record)
    }

    /// The shared accounting authority of this core. Visible to the frozen-body
    /// module so a definite-never-started rollback can wake credit waiters.
    pub(super) fn budget(&self) -> &RecoveryBudget {
        &self.budget
    }

    /// Acquires the sender gate, refusing a re-entrant call from a sink.
    fn enter_gate(&self) -> Result<GateGuard<'_>, SubmissionError> {
        if IN_GATE.with(|flag| flag.get()) {
            return Err(SubmissionError::Reentrant);
        }
        // Poisoning is recovered rather than propagated: the flags this lock
        // protects are always consistent, and a panicking start adapter must not
        // turn the whole session into permanent panics.
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        IN_GATE.with(|flag| flag.set(true));
        Ok(GateGuard { gate })
    }

    /// Locks the gate for cancellation/query paths that are never re-entrant.
    fn lock_gate(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A fresh `Instant`, or the test-only override when one is installed.
    fn now(&self) -> Instant {
        #[cfg(test)]
        {
            if let Some(at) = *self
                .now_override
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
            {
                return at;
            }
        }
        Instant::now()
    }

    /// Registers `cx` to be woken when a business staging slot is released.
    ///
    /// The contract is the queue capacity's: a release that already happened is
    /// not remembered, so the caller registers first and then re-reads
    /// `live_business_instances`. Only notification is registered here; this
    /// grants nothing and consumes nothing.
    fn register_staging_waiter(&self, cx: &mut Context<'_>) {
        let waker = cx.waker();
        let mut waiters = match self.staging_waiters.lock() {
            Ok(waiters) => waiters,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !waiters.iter().any(|registered| registered.will_wake(waker)) {
            waiters.push(waker.clone());
        }
    }

    /// Wakes the producers that registered for a freed business staging slot.
    ///
    /// Called only AFTER the live business count has been decremented, i.e. the
    /// capacity really exists. The waker list is taken under the lock and woken
    /// outside it, so a woken task may immediately retry without deadlocking on
    /// this mutex. A no-op when nobody waits; never a release of budget, permit
    /// or credit.
    fn wake_staging_waiters(&self) {
        let waiters = {
            let mut waiters = match self.staging_waiters.lock() {
                Ok(waiters) => waiters,
                Err(poisoned) => poisoned.into_inner(),
            };
            std::mem::take(&mut *waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }

    /// The frozen first-DATA authorization transaction.
    ///
    /// The stale/revocation check, the fresh final `Instant`, the re-classification
    /// of the whole-batch pre-reserve and the commit all happen under the SAME
    /// sender gate as a physical start, so a completed close/revocation cannot lose
    /// to a commit that already passed an unguarded `is_stale()` check.
    ///
    /// `Err(..)` means the origins became terminal first, or the fresh final
    /// instant cannot fund the re-classified whole-batch split: in either case
    /// nothing was charged, no DATA frame may be written, and the caller rolls the
    /// untouched reservation back. The pre-reserve is deliberately NOT consumed on
    /// the error path, so the release stays exactly the unstarted hold.
    pub(super) fn authorize_first_data(
        &self,
        reservation: &mut Option<Reservation>,
        records: &[BusinessRecord],
        generation: SenderGeneration,
        attempt: AttemptId,
    ) -> Result<SubmissionCharge, FirstDataRefusal> {
        let gate = self.enter_gate().map_err(|_| FirstDataRefusal::Reentrant)?;
        if gate.is_closed() {
            drop(gate);
            return Err(FirstDataRefusal::Closed);
        }
        if gate.state().generation_revoked(generation) || gate.state().attempt_revoked(attempt) {
            drop(gate);
            return Err(FirstDataRefusal::Revoked);
        }
        // The linearization instant of the POST handoff: captured under the gate,
        // BEFORE the first DATA frame is produced. A pre-reserved batch may have
        // been held across whole windows, so its classification is settled here and
        // not at the pre-reserve.
        let at = self.now();
        match reservation
            .as_mut()
            .map(|reservation| reservation.reanchor(at, records))
        {
            Some(Err(_)) => {
                // The re-anchor's only refusals are an unaffordable fresh split and
                // an unreachable counter overflow; both mean "nothing started,
                // nothing charged, no DATA".
                drop(gate);
                // Expiry under the lock (and the still-held reservation) is visible
                // to waiters even though the handoff itself was refused.
                self.budget().publish_change();
                Err(FirstDataRefusal::AllowanceExhausted)
            }
            outcome => {
                let publish = matches!(outcome, Some(Ok(true)));
                let committed = reservation
                    .take()
                    .map(|reservation| reservation.commit(records))
                    .unwrap_or_default();
                drop(gate);
                if publish {
                    self.budget().publish_change();
                }
                Ok(committed)
            }
        }
    }
}

/// Why the first DATA handoff of a frozen POST batch was refused. Nothing was
/// written to the carrier and nothing was charged in either case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FirstDataRefusal {
    /// The authoritative preparation/start gate was already closed.
    Closed,
    /// The generation or attempt was cancelled before the handoff.
    Revoked,
    /// The fresh final instant's window needs more of the nonreplenishing lifetime
    /// supplement than remains. The pre-reserved split is NOT reused: the batch is
    /// refused with zero DATA and zero charge before anything is written.
    AllowanceExhausted,
    /// The handoff was attempted from inside a start adapter on this thread.
    Reentrant,
}

/// Owned, immutable prepared envelope. Private fields: only the core creates it.
#[derive(Debug)]
struct InstanceInner {
    core: Arc<CoreState>,
    record: Option<BusinessRecord>,
    lane: Option<BusinessLane>,
    /// The generation this capability was minted in. Cancelling the generation
    /// refuses every start of this instance, however long a carrier holds it.
    generation: SenderGeneration,
    /// The capability id, cancellable before its start.
    attempt: AttemptId,
    packet_no: u64,
    /// The single cached ciphertext. Never rewritten after sealing.
    bytes: Bytes,
    /// Encoded slot in the bounded protected sets, or [`NO_PROTECTED_SLOT`].
    protected_index: AtomicUsize,
    settled: AtomicBool,
    /// Whether this instance ever reached the engine's outbound queue (R17 N2).
    ///
    /// A prepared instance that is dropped before it was queued (a `prepare` that
    /// failed reserve, an immediately abandoned attempt) frees a staging slot
    /// too, but nobody can be waiting for *that* release: no producer observed
    /// the slot handed to a carrier. Waking then would be a spurious notification
    /// for every queue-budget waiter. Only a drop on the real carrier hand-off
    /// path — an instance that was actually queued — reports the release.
    queued: AtomicBool,
}

impl InstanceInner {
    /// Whether this is a true-control capability.
    fn is_control(&self) -> bool {
        self.record.is_none()
    }

    /// Releases the protected slot, if any. Idempotent.
    fn release_protected(&self) -> Option<usize> {
        let index = self
            .protected_index
            .swap(NO_PROTECTED_SLOT, Ordering::AcqRel);
        (index != NO_PROTECTED_SLOT).then_some(index)
    }
}

impl Drop for InstanceInner {
    fn drop(&mut self) {
        if let Some(index) = self.release_protected() {
            if let Ok(mut protected) = self.core.protected.lock() {
                protected.remove(index);
            }
        }
        if self.is_control() {
            self.core.live_control.fetch_sub(1, Ordering::AcqRel);
        } else {
            let before = self.core.live_business.fetch_sub(1, Ordering::AcqRel);
            // R17 N2: the staged identity is exactly what a producer refused
            // with `StagingFull` waits for, and it is only freed here — the queue
            // permit was returned much earlier, at the carrier hand-off. Wake the
            // registered producers now that the count really went down; this is
            // a notification, not a permit/credit release. A drop that never
            // reached the queue is only worth a wake if it releases the *last*
            // slot of a saturated cache, which keeps ordinary failed prepares
            // from waking queue-budget waiters for nothing.
            let was_saturated = before >= MAX_STAGED_INSTANCES;
            if self.queued.load(Ordering::Acquire) || was_saturated {
                self.core.wake_staging_waiters();
            }
        }
        if !self.settled.load(Ordering::Acquire) {
            // Abandoned without an Accepted/Uncertain outcome: the allocation is
            // irreversibly burned and never advances exposure.
            if let Ok(mut exposure) = self.core.exposure.lock() {
                exposure.burned = exposure.burned.saturating_add(1);
            }
        }
    }
}

/// One prepared, not-yet-started physical identity.
///
/// Holds the single cached ciphertext and (while in flight) the pre-reserved
/// debit. Dropping it without a start refunds nothing already charged but does
/// roll back an in-flight reservation, because a dropped instance definitely
/// never started.
#[derive(Debug)]
pub struct PreparedInstance {
    inner: Arc<InstanceInner>,
    reservation: Option<Reservation>,
}

impl PreparedInstance {
    /// Marks that the engine really queued this instance for a carrier (R17 N2).
    ///
    /// Crate-private on purpose: only the engine's own enqueue path may say that
    /// a staged identity became visible to a carrier, which is the event whose
    /// release a refused producer waits for. A no-op for control instances, which
    /// free no business slot.
    pub(crate) fn note_queued(&self) {
        self.inner.queued.store(true, Ordering::Release);
    }

    /// The cached sealed envelope. Never re-encrypted.
    pub fn bytes(&self) -> &Bytes {
        &self.inner.bytes
    }

    /// The irreversibly allocated packet number.
    pub fn packet_no(&self) -> u64 {
        self.inner.packet_no
    }

    /// The retained business original, if this is a business instance.
    pub fn record(&self) -> Option<&BusinessRecord> {
        self.inner.record.as_ref()
    }

    /// The ordered business lane, if this is a business instance.
    pub fn lane(&self) -> Option<BusinessLane> {
        self.inner.lane
    }

    /// The sender generation this capability was minted in. Cancelling that
    /// generation refuses every later start of this instance.
    pub fn generation(&self) -> SenderGeneration {
        self.inner.generation
    }

    /// The cancellable capability id.
    pub fn attempt(&self) -> AttemptId {
        self.inner.attempt
    }

    /// Rolls back an in-flight reservation and reports whether a credit wake is
    /// due. Never publishes: the caller owns that decision so a wake can be kept
    /// outside the sender gate.
    fn rollback_in_flight(&mut self) -> bool {
        match self.reservation.take() {
            Some(reservation) => reservation.rollback(),
            None => false,
        }
    }

    fn publish_credit(&self) {
        self.inner.core.budget.publish_change();
    }

    /// Releases this instance's UNSTARTED pre-reservation while keeping the SAME
    /// cached ciphertext, packet number and retained business identity.
    ///
    /// A carrier that has to represent one immutable envelope in a different
    /// framing before its first DATA handoff — for example a signed POST body that
    /// charges the whole surviving batch at that handoff — uses this to hand the
    /// identity over without a second debit and without losing the copy. A later
    /// `start` re-reserves the same identity, so no charge, provenance flag,
    /// exposure anchor or packet number is affected.
    ///
    /// This is only valid for a definitely-not-started instance: never call it
    /// after Accepted/Uncertain and never from inside a start adapter. The credit
    /// wake is published here, outside any sender gate, exactly as `Drop` does.
    pub fn detach_unstarted_reservation(&mut self) {
        if self.rollback_in_flight() {
            self.publish_credit();
        }
    }
}

impl Drop for PreparedInstance {
    fn drop(&mut self) {
        // A definitely-not-started instance leaves no debit behind. This runs
        // outside the sender gate: the core never drops an instance while held.
        if self.rollback_in_flight() {
            self.publish_credit();
        }
    }
}

/// A charged physical attempt that reached Accepted/Uncertain.
#[derive(Debug)]
pub struct PhysicalAttempt {
    inner: Arc<InstanceInner>,
    charge: SubmissionCharge,
    outcome: StartOutcome,
    at: Instant,
}

impl PhysicalAttempt {
    /// The immutable identity/bytes this attempt submitted.
    pub fn bytes(&self) -> &Bytes {
        &self.inner.bytes
    }

    pub fn packet_no(&self) -> u64 {
        self.inner.packet_no
    }

    pub fn record(&self) -> Option<&BusinessRecord> {
        self.inner.record.as_ref()
    }

    pub fn lane(&self) -> Option<BusinessLane> {
        self.inner.lane
    }

    /// The sender generation this attempt was minted in.
    pub fn generation(&self) -> SenderGeneration {
        self.inner.generation
    }

    /// The capability id of this attempt.
    pub fn attempt(&self) -> AttemptId {
        self.inner.attempt
    }

    /// The whole-batch charge committed for this attempt.
    pub fn charge(&self) -> SubmissionCharge {
        self.charge
    }

    pub fn outcome(&self) -> StartOutcome {
        self.outcome
    }

    /// The fresh final `Instant` captured under the sender gate as the
    /// linearization point of this attempt: the gate-held instant immediately
    /// before the irreversible raw start, at which the whole-batch split was
    /// re-anchored and settled. Never the prepare/freeze time and never a later
    /// flush/response timestamp.
    pub fn at(&self) -> Instant {
        self.at
    }
}

/// Result of one [`SubmissionCore::start`] call.
#[derive(Debug)]
pub struct StartReceipt {
    /// Raw outcome classification.
    pub outcome: StartOutcome,
    /// The committed charge; always zero for `NotStarted`.
    pub charge: SubmissionCharge,
    /// Present only for Accepted/Uncertain.
    pub attempt: Option<PhysicalAttempt>,
    /// The unchanged cached instance, present whenever nothing started.
    pub retryable: Option<PreparedInstance>,
    /// Why the core refused before reaching the backend, if it did.
    pub error: Option<SubmissionError>,
}

impl StartReceipt {
    fn refused(instance: PreparedInstance, error: Option<SubmissionError>) -> Self {
        Self {
            outcome: StartOutcome::NotStarted,
            charge: SubmissionCharge::default(),
            attempt: None,
            retryable: Some(instance),
            error,
        }
    }
}

/// Session-owned submission authority for one direction.
///
/// `pub` only so the carrier tasks can hand it an owned audited sink; the
/// stage/start/commit transaction itself is not a public callback or ticket
/// API: the only start entry point is [`SubmissionCore::start`], which consumes
/// an instance produced by the core.
#[derive(Debug)]
pub struct SubmissionCore {
    context: EnvelopeContext,
    keys: SessionKeys,
    direction: Direction,
    allocator: PacketNoAllocator,
    closed: watch::Sender<bool>,
    /// Monotone cancellation epoch. A subscriber observes that something was
    /// cancelled, then asks [`Self::is_revoked`] about its own capability.
    revocation: watch::Sender<u64>,
    state: Arc<CoreState>,
}

impl SubmissionCore {
    /// A controls-only authority: the frozen H=0 case is legal here, and the
    /// typed business path refuses instead of waiting forever.
    pub fn new(context: EnvelopeContext, keys: SessionKeys, direction: Direction) -> Self {
        Self::with_limits(context, keys, direction, SubmissionLimits::controls_only())
    }

    /// Builds the authority with configured finite history/cache/provenance.
    ///
    /// A business-enabled configuration whose computed history cannot hold one
    /// sample degrades to controls-only AND records the initialization error, so
    /// the condition stays observable ([`Self::business_available`],
    /// [`Self::initialization_error`]) instead of silently turning a business
    /// session into a controls-only one forever. [`Self::try_with_limits`] returns
    /// that error instead of degrading at all.
    pub fn with_limits(
        context: EnvelopeContext,
        keys: SessionKeys,
        direction: Direction,
        limits: SubmissionLimits,
    ) -> Self {
        let (budget, business_available, initialization_error) =
            match RecoveryBudget::from_resident_limits(
                limits.session_bytes,
                limits.queue_bytes,
                limits.control_reserve,
                limits.business_enabled,
            ) {
                Ok(budget) => (budget, limits.business_enabled, None),
                Err(error) => (
                    RecoveryBudget::from_resident_limits(0, 0, 0, false)
                        .expect("controls-only recovery budget is always constructible"),
                    false,
                    Some(error),
                ),
            };
        Self::assemble(
            context,
            keys,
            direction,
            budget,
            business_available,
            initialization_error,
            limits.batch_capacity,
        )
    }

    /// Fallible constructor: a business-enabled configuration whose bounded history
    /// cannot hold one sample is an explicit initialization error rather than a
    /// silent permanent degradation.
    pub fn try_with_limits(
        context: EnvelopeContext,
        keys: SessionKeys,
        direction: Direction,
        limits: SubmissionLimits,
    ) -> Result<Self, super::BudgetInitError> {
        let budget = RecoveryBudget::from_resident_limits(
            limits.session_bytes,
            limits.queue_bytes,
            limits.control_reserve,
            limits.business_enabled,
        )?;
        Ok(Self::assemble(
            context,
            keys,
            direction,
            budget,
            limits.business_enabled,
            None,
            limits.batch_capacity,
        ))
    }

    fn assemble(
        context: EnvelopeContext,
        keys: SessionKeys,
        direction: Direction,
        budget: RecoveryBudget,
        business_available: bool,
        initialization_error: Option<super::BudgetInitError>,
        batch_capacity: usize,
    ) -> Self {
        let (closed, _) = watch::channel(false);
        let (revocation, _) = watch::channel(0u64);
        Self {
            context,
            keys,
            direction,
            allocator: PacketNoAllocator::new(),
            closed,
            revocation,
            state: Arc::new(CoreState {
                budget,
                business_available,
                initialization_error,
                batch_capacity: batch_capacity.min(MAX_ATTEMPT_RECORDS),
                live_business: AtomicUsize::new(0),
                live_control: AtomicUsize::new(0),
                exposure: Mutex::new(ExposureState {
                    genesis: None,
                    anchor: 0,
                    burned: 0,
                }),
                protected: Mutex::new(Protected::new()),
                attempts: AtomicU64::new(0),
                staging_waiters: Mutex::new(Vec::new()),
                gate: Mutex::new(GateState::new()),
                #[cfg(test)]
                now_override: Mutex::new(None),
            }),
        }
    }

    pub fn context(&self) -> &EnvelopeContext {
        &self.context
    }

    /// Crate-internal: direction keys must never be copyable by a carrier. The
    /// engine derives the receive key from here; the carrier-visible surface hands
    /// out sealed bytes, never key material (review F6).
    pub(crate) fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    /// Whether ordered business traffic is configured for this direction. `false`
    /// means only true control is admissible; the reason is
    /// [`Self::initialization_error`].
    pub fn business_available(&self) -> bool {
        self.state.business_available
    }

    /// The configuration error that degraded this authority to controls-only, if
    /// any. Never silent: a wiring layer can report it.
    pub fn initialization_error(&self) -> Option<super::BudgetInitError> {
        self.state.initialization_error
    }

    /// Mints one retained business identity for this authority.
    ///
    /// `payload_bytes` is what this identity will physically submit; an engine that
    /// hands over a framed record declares the encoded plaintext length, so the
    /// charge can never under-count framing the carrier must write.
    pub fn new_business_record(&self, payload_bytes: u64) -> BusinessRecord {
        self.state.budget.new_record(payload_bytes)
    }

    /// Crate-internal: registers a waker for the next released BUSINESS staging
    /// slot (R17 N2).
    ///
    /// Wired from the engine's existing `register_queue_waker`, so the public
    /// surface is unchanged. It registers notification only; the caller still
    /// has to re-read `live_business_instances()` because a release that already
    /// happened is not remembered.
    pub(crate) fn register_staging_waker(&self, cx: &mut Context<'_>) {
        self.state.register_staging_waiter(cx);
    }

    /// The shared accounting authority, for this crate's own unit tests.
    /// TEST-ONLY and deliberately not part of the carrier surface: a reachable
    /// `budget()` would let a caller bypass the gate with a gate-less admission
    /// (review F5). Carriers use `prepare`/`start`/`freeze_post_batch`/`snapshot`.
    #[cfg(test)]
    pub(crate) fn budget(&self) -> &RecoveryBudget {
        &self.state.budget
    }

    /// The current sender generation. A new instance is minted in it and can only
    /// start while it remains uncancelled.
    pub fn current_generation(&self) -> SenderGeneration {
        self.state.lock_gate().current_generation()
    }

    /// Opens a NEW sender generation (a rebind). It deliberately does not reset the
    /// shared budget, the `packet_no` allocator, exposure or the protected span.
    pub fn begin_generation(&self) -> SenderGeneration {
        let mut gate = self.state.lock_gate();
        gate.advance_generation()
    }

    /// Cancels one generation and every capability minted in it.
    ///
    /// The mutation linearizes with `start` under the same sender gate, and the
    /// revocation wake is published AFTER the gate is released. An attempt that
    /// already reached Accepted/Uncertain is never refunded; a capability cancelled
    /// first can never start.
    pub fn cancel_generation(&self, generation: SenderGeneration) -> bool {
        let changed = self.state.lock_gate().revoke_generation(generation);
        if changed {
            self.publish_revocation();
        }
        changed
    }

    /// Cancels one prepared instance / frozen body before its start.
    pub fn cancel_attempt(&self, attempt: AttemptId) -> bool {
        let changed = self.state.lock_gate().revoke_attempt(attempt);
        if changed {
            self.publish_revocation();
        }
        changed
    }

    /// Whether this capability is already cancelled. A re-entrant call from inside
    /// a start adapter reports `true`, which is the conservative authorization
    /// answer.
    pub fn is_revoked(&self, generation: SenderGeneration, attempt: AttemptId) -> bool {
        match self.state.enter_gate() {
            Ok(gate) => {
                gate.state().generation_revoked(generation) || gate.state().attempt_revoked(attempt)
            }
            Err(_) => true,
        }
    }

    /// Subscribe BEFORE querying so a cancel that races the query is still
    /// observed. The value is a monotone epoch, not a per-capability verdict.
    pub fn subscribe_revocation(&self) -> watch::Receiver<u64> {
        self.revocation.subscribe()
    }

    pub fn revocation_epoch(&self) -> u64 {
        *self.revocation.borrow()
    }

    /// Subscribe BEFORE reading [`Self::next_budget_change`], so a credit change
    /// that races the query is still observed. The value is a change hint, never a
    /// verdict and never a grant: a woken waiter must re-run `prepare`/`start`,
    /// which re-check the authoritative sender gate and the fresh budget. No
    /// mutable budget, permit, reservation, raw stage or re-entry callback is
    /// reachable through this surface.
    pub fn subscribe_budget_change(&self) -> watch::Receiver<()> {
        // The guard is deliberately NOT taken here: publication happens outside the
        // accounting lock, and the budget's own watcher is the only wake source.
        self.state.budget.subscribe()
    }

    /// The next instant at which the shared budget can change on its own, i.e. when
    /// its oldest retained sample expires. `None` means no self-driven change is
    /// scheduled, so a refused carrier must resume on real original/progress/
    /// close/cancellation events instead of a fabricated refill.
    ///
    /// The query uses the same clock seam as [`Self::snapshot`], and like it, it may
    /// prune expired samples and publish that change. It grants nothing: it never
    /// increases the allowance, never resets the lifetime supplement and never
    /// extends a recovery selection.
    pub fn next_budget_change(&self) -> Option<Instant> {
        self.state
            .budget
            .snapshot_with_clock(|| self.state.now())
            .next_change_at
    }

    fn publish_revocation(&self) {
        // Outside the gate: cancellation never wakes a waiter while holding it.
        self.revocation
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    }

    pub fn snapshot(&self) -> RecoveryBudgetSnapshot {
        // Same clock seam as prepare/start, so a test that installs a deterministic
        // instant also observes a deterministic ten-second window.
        self.state.budget.snapshot_with_clock(|| self.state.now())
    }

    pub fn next_unused(&self) -> Option<u64> {
        self.allocator.next_unused()
    }

    /// `(genesis anchor, exposure anchor, burned allocations)`, for diagnostics.
    pub fn exposure_snapshot(&self) -> (Option<u64>, u64, u64) {
        match self.state.exposure.lock() {
            Ok(exposure) => (exposure.genesis, exposure.anchor, exposure.burned),
            Err(poisoned) => {
                let exposure = poisoned.into_inner();
                (exposure.genesis, exposure.anchor, exposure.burned)
            }
        }
    }

    /// Total live prepared instances across both bounded staging sets.
    pub fn live_instances(&self) -> usize {
        self.live_business_instances() + self.live_control_instances()
    }

    /// Live business prepared instances, against the business staging bound.
    pub fn live_business_instances(&self) -> usize {
        self.state.live_business.load(Ordering::Acquire)
    }

    /// Live control prepared instances, against the independent control bound.
    pub fn live_control_instances(&self) -> usize {
        self.state.live_control.load(Ordering::Acquire)
    }

    /// The bounded staging capacity for business prepared instances.
    ///
    /// Read-only cap for R08's residence account: [`Self::live_business_instances`]
    /// can never exceed this, so a byte bound may be formed as
    /// `capacity × (largest legally prepared instance)` without assuming how many
    /// instances a caller holds. It grants, reserves and refunds nothing, and it is
    /// the same constant the admission check at `prepare` uses.
    pub fn staged_business_capacity(&self) -> usize {
        MAX_STAGED_INSTANCES
    }

    /// The bounded staging capacity for true-control prepared instances.
    ///
    /// The independent §7.5 control reserve expressed as a count: control staging
    /// never draws on the business capacity above. Read-only.
    pub fn staged_control_capacity(&self) -> usize {
        MAX_CONTROL_STAGED_INSTANCES
    }

    /// The whole-batch byte cap a frozen POST body is validated against.
    ///
    /// Read-only: a `FrozenPostBatch` can never carry more signed bytes than this
    /// ([`Self::freeze_post_batch`] refuses past it), so the bound is checkable
    /// against shipped numbers.
    pub fn frozen_batch_byte_capacity(&self) -> usize {
        wsnet_limits::MAX_POST_BATCH_BYTES
    }

    /// The configured whole-batch record cap (`<= MAX_POST_BATCH_RECORDS`).
    ///
    /// Read-only. The frozen batch is the point at which one physical POST attempt
    /// charges every surviving business record exactly once, so this is the count
    /// side of the same bound.
    pub fn frozen_batch_record_capacity(&self) -> usize {
        self.state.batch_capacity
    }

    /// Bytes the bounded recovery history can hold: the shipped slot cap times one
    /// retired sample's size.
    ///
    /// R08's residence account needs every application-owned pool, and the history is
    /// the one Core pool that is a fixed real copy rather than an alias. The slots are
    /// reserved once at construction (`History::try_new` uses `try_reserve_exact`, so
    /// the vector never reallocates), which is what makes
    /// `history_capacity × size_of::<Sample>()` a real ownership figure instead of an
    /// estimate.
    ///
    /// Additive and read-only: it derives the number from the existing snapshot and
    /// the type's own size, and it grants, reserves, refunds and changes nothing in
    /// the charge/classification algorithm.
    pub fn history_byte_capacity(&self) -> usize {
        self.snapshot()
            .history_capacity
            .saturating_mul(std::mem::size_of::<super::Sample>())
    }

    /// Number of packet numbers still protected by the span guard: unstarted
    /// cached instances plus accepted instances that are required and not yet
    /// confirmed complete.
    pub fn protected_instances(&self) -> usize {
        match self.state.protected.lock() {
            Ok(protected) => protected.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    pub fn attempts(&self) -> u64 {
        self.state.attempts.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Subscribe before observing lifecycle/admission. No spawned forwarding task.
    pub fn subscribe_closed(&self) -> watch::Receiver<bool> {
        self.closed.subscribe()
    }

    /// Irreversible. Never invoke observers while holding the sender gate, and
    /// never call this from inside a start adapter: it acquires the same
    /// non-reentrant gate. The crate calls it only from session close, outside
    /// any submission transaction.
    pub(crate) fn close(&self) {
        self.revoke_preparation();
        self.publish_closed();
    }

    fn revoke_preparation(&self) {
        // A poisoned gate still holds a consistent `closed` flag (it is only ever
        // written under this lock), so poisoning must not cascade into a session
        // that panics on every later submission.
        self.state.lock_gate().closed = true;
    }

    fn publish_closed(&self) {
        // Every closer completes publication, even if the first closer paused
        // after revocation. Exactly one watch version, always outside the gate.
        self.closed.send_if_modified(|closed| {
            if *closed {
                false
            } else {
                *closed = true;
                true
            }
        });
    }

    /// Installs the test-only clock override. Production always reads the real
    /// clock; this exists so a slow synchronous start / first DATA can be crossed
    /// over the ten-second window deterministically.
    #[cfg(test)]
    pub(crate) fn set_test_clock(&self, at: Option<Instant>) {
        *self
            .state
            .now_override
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = at;
    }

    /// Compatibility seam until owned typed carrier adapters replace byte output.
    /// Caller encodes BEFORE entering here; no stream/queue/cache lock is acquired.
    /// A close-winning call consumes no nonce. A prepare-winning call may return
    /// ciphertext after close, but it is NOT thereby authorized for physical start.
    ///
    /// This path is explicitly NOT accounted: it neither debits the recovery
    /// budget nor advances exposure, so it must not be reported as a physical
    /// attempt. Use [`Self::prepare`]/[`Self::start`] for that.
    ///
    /// A re-entrant call (from a start adapter on this thread) is refused rather
    /// than allowed to self-deadlock on the non-reentrant gate; the only in-tree
    /// callers are engine internals outside any start transaction.
    pub(crate) fn seal_legacy(&self, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        let gate = match self.state.enter_gate() {
            Ok(gate) => gate,
            Err(_) => return Err(SessionError::Closed),
        };
        if gate.is_closed() {
            return Err(SessionError::Closed);
        }
        let packet_no = self.allocator.allocate()?;
        // Failed sealing deliberately cannot roll the allocator back.
        Ok(seal(
            self.keys.message_key(self.direction),
            &self.context,
            self.direction,
            packet_no,
            plaintext,
        )?)
    }

    /// Prepares one immutable business instance.
    ///
    /// The `packet_no` is allocated irreversibly; a later definite refusal
    /// keeps the same identity and ciphertext retryable.
    pub fn prepare(
        &self,
        record: &BusinessRecord,
        lane: BusinessLane,
        plaintext: &[u8],
    ) -> Result<PreparedInstance, SubmissionError> {
        self.prepare_inner(Some(record), Some(lane), plaintext, false)
    }

    /// Creates a legal recovery instance for a retained original: the SAME
    /// business identity, a NEW cached envelope, exactly one spent (never
    /// refundable) recovery selection.
    pub fn recover(
        &self,
        record: &BusinessRecord,
        lane: BusinessLane,
        plaintext: &[u8],
    ) -> Result<PreparedInstance, SubmissionError> {
        self.prepare_inner(Some(record), Some(lane), plaintext, true)
    }

    /// Prepares one true-control instance.
    ///
    /// Control keeps its own independent reserve: it occupies no business
    /// history, funds no business recovery credit and never borrows the ordered
    /// business FIFO. It is still subject to the same sender gate, bounded cache
    /// and protected-span/allocation-gap guards.
    pub fn prepare_control(&self, plaintext: &[u8]) -> Result<PreparedInstance, SubmissionError> {
        self.prepare_inner(None, None, plaintext, false)
    }

    fn prepare_inner(
        &self,
        record: Option<&BusinessRecord>,
        lane: Option<BusinessLane>,
        plaintext: &[u8],
        spend_recovery: bool,
    ) -> Result<PreparedInstance, SubmissionError> {
        let (result, publish) = self.prepare_locked(record, lane, plaintext, spend_recovery);
        if publish {
            // Credit/expiry wake strictly outside the gate.
            self.state.budget.publish_change();
        }
        result
    }

    fn prepare_locked(
        &self,
        record: Option<&BusinessRecord>,
        lane: Option<BusinessLane>,
        plaintext: &[u8],
        spend_recovery: bool,
    ) -> (Result<PreparedInstance, SubmissionError>, bool) {
        let mut gate = match self.state.enter_gate() {
            Ok(gate) => gate,
            Err(error) => return (Err(error), false),
        };
        if gate.is_closed() {
            return (Err(SubmissionError::Closed), false);
        }
        if record.is_some() && !self.state.business_available {
            return (Err(SubmissionError::BusinessHistoryUnavailable), false);
        }
        if let Some(record) = record {
            if !self.state.owns(record) {
                return (Err(SubmissionError::ForeignRecord), false);
            }
        }
        // Cancellation of the current generation is terminal for new
        // capabilities: a rebind must open a new generation first.
        let generation = gate.state().current_generation();
        if gate.state().generation_revoked(generation) {
            return (Err(SubmissionError::Revoked), false);
        }
        // Business and control have SEPARATE bounded staging sets, so a full
        // business cache can never be the reason a `Progress`/`Resume`/`Reset`
        // cannot be prepared.
        if record.is_some() {
            if self.state.live_business.load(Ordering::Acquire) >= MAX_STAGED_INSTANCES {
                return (Err(SubmissionError::StagingFull), false);
            }
        } else if self.state.live_control.load(Ordering::Acquire) >= MAX_CONTROL_STAGED_INSTANCES {
            return (Err(SubmissionError::StagingFull), false);
        }
        let attempt = gate.state_mut().mint_attempt();
        if spend_recovery {
            let record = match record {
                Some(record) => record,
                None => return (Err(SubmissionError::RecoveryWithoutRecord), false),
            };
            let selection = match self.state.budget.new_recovery_selection(record) {
                Ok(selection) => selection,
                Err(error) => return (Err(SubmissionError::Budget(error)), false),
            };
            // One-way spend: there is no refund path and close never resets it.
            selection.consume();
        }
        let next = match self.allocator.next_unused() {
            Some(next) => next,
            None => return (Err(SubmissionError::PacketSpaceExhausted), false),
        };
        {
            let mut exposure = match self.state.exposure.lock() {
                Ok(exposure) => exposure,
                Err(poisoned) => poisoned.into_inner(),
            };
            if exposure.genesis.is_none() {
                // Genesis anchor is captured BEFORE the first allocation/start.
                exposure.genesis = Some(next);
                exposure.anchor = next;
            }
            let gap = next.saturating_sub(exposure.anchor);
            if gap >= REPLAY_MAX_FORWARD_JUMP {
                return (Err(SubmissionError::ForwardGapExceeded), false);
            }
            let protected = match self.state.protected.lock() {
                Ok(protected) => protected,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(min) = protected.min_packet() {
                if next.saturating_sub(min) >= REPLAY_WINDOW {
                    return (Err(SubmissionError::ProtectedSpanExceeded), false);
                }
            }
            if let Some(required) = protected.min_required() {
                if next.saturating_sub(required) >= REPLAY_WINDOW {
                    return (Err(SubmissionError::RequiredSpanExceeded), false);
                }
            }
        }
        let single = record.cloned();
        let records: &[BusinessRecord] = single.as_slice();
        let (reservation, publish) = self
            .state
            .budget
            .reserve_with_clock(records, || self.state.now());
        let reservation = match reservation {
            Ok(reservation) => reservation,
            Err(error) => return (Err(SubmissionError::Budget(error)), publish),
        };
        // Allocation happens only after admission, so a budget refusal does not
        // burn a packet number. Once allocated, it is irreversible.
        let packet_no = match self.allocator.allocate() {
            Ok(packet_no) => packet_no,
            Err(error) => {
                let restored = reservation.rollback();
                self.note_burn();
                return (Err(SubmissionError::PacketNo(error)), publish || restored);
            }
        };
        let sealed = match seal(
            self.keys.message_key(self.direction),
            &self.context,
            self.direction,
            packet_no,
            plaintext,
        ) {
            Ok(sealed) => sealed,
            Err(error) => {
                let restored = reservation.rollback();
                self.note_burn();
                return (Err(SubmissionError::Crypto(error)), publish || restored);
            }
        };
        let class = if record.is_some() {
            InstanceClass::Business
        } else {
            InstanceClass::Control
        };
        let protected_index = {
            let mut protected = match self.state.protected.lock() {
                Ok(protected) => protected,
                Err(poisoned) => poisoned.into_inner(),
            };
            let entry = ProtectedEntry {
                packet_no: packet_no.get(),
                required: lane.is_some_and(BusinessLane::is_required),
            };
            match protected.insert(class, entry) {
                Some(index) => index,
                None => {
                    let restored = reservation.rollback();
                    self.note_burn();
                    return (Err(SubmissionError::StagingFull), publish || restored);
                }
            }
        };
        if class == InstanceClass::Business {
            self.state.live_business.fetch_add(1, Ordering::AcqRel);
        } else {
            self.state.live_control.fetch_add(1, Ordering::AcqRel);
        }
        (
            Ok(PreparedInstance {
                inner: Arc::new(InstanceInner {
                    core: Arc::clone(&self.state),
                    record: single,
                    lane,
                    generation,
                    attempt,
                    packet_no: packet_no.get(),
                    bytes: Bytes::from(sealed),
                    protected_index: AtomicUsize::new(protected_index),
                    settled: AtomicBool::new(false),
                    queued: AtomicBool::new(false),
                }),
                reservation: Some(reservation),
            }),
            publish,
        )
    }

    fn note_burn(&self) {
        let mut exposure = match self.state.exposure.lock() {
            Ok(exposure) => exposure,
            Err(poisoned) => poisoned.into_inner(),
        };
        exposure.burned = exposure.burned.saturating_add(1);
    }

    /// Starts one prepared instance through a carrier-owned audited sink.
    ///
    /// The sender gate is held across the synchronous raw start, so a close that
    /// wins the gate first prohibits this start, while a start that wins may
    /// commit before the closer. The pre-reserve is re-anchored and re-classified
    /// at the fresh gate-held instant immediately before the backend is touched, so
    /// a held-across-windows instance is refused (zero start, zero charge) rather
    /// than settled with a stale split. No budget/cache guard is held during the
    /// start, and the post-start commit cannot fail.
    pub fn start<S: AuditedSink + ?Sized>(
        &self,
        instance: PreparedInstance,
        sink: &mut S,
    ) -> StartReceipt {
        let (receipt, publish) = self.start_locked(instance, sink);
        if publish {
            self.state.budget.publish_change();
        }
        receipt
    }

    fn start_locked<S: AuditedSink + ?Sized>(
        &self,
        mut instance: PreparedInstance,
        sink: &mut S,
    ) -> (StartReceipt, bool) {
        let gate = match self.state.enter_gate() {
            Ok(gate) => gate,
            Err(error) => {
                let restored = instance.rollback_in_flight();
                return (StartReceipt::refused(instance, Some(error)), restored);
            }
        };
        if gate.is_closed() {
            let restored = instance.rollback_in_flight();
            // Publish only after the gate is released.
            drop(gate);
            return (
                StartReceipt::refused(instance, Some(SubmissionError::Closed)),
                restored,
            );
        }
        if !Arc::ptr_eq(&instance.inner.core, &self.state) {
            let restored = instance.rollback_in_flight();
            drop(gate);
            return (
                StartReceipt::refused(instance, Some(SubmissionError::ForeignInstance)),
                restored,
            );
        }
        if gate.state().generation_revoked(instance.inner.generation)
            || gate.state().attempt_revoked(instance.inner.attempt)
        {
            // Cancellation won the gate before this start: no bytes, zero charge.
            let restored = instance.rollback_in_flight();
            drop(gate);
            return (
                StartReceipt::refused(instance, Some(SubmissionError::Revoked)),
                restored,
            );
        }
        let single = instance.inner.record.clone();
        let records: &[BusinessRecord] = single.as_slice();
        // The gate-held instant immediately BEFORE the irreversible raw start is this
        // attempt's linearization point. It is fresh (never the prepare/freeze time,
        // never a later flush/response timestamp) and it is fallible: a whole-batch
        // split that the window cannot fund is refused with zero start and zero
        // charge. A post-start commit may therefore stay infallible. Reading it under
        // the gate excludes every other admission path, so it cannot be older than a
        // sample another thread inserts while we wait for the budget lock.
        let at = self.state.now();
        let (mut reservation, publish) = match instance.reservation.take() {
            Some(reservation) => (reservation, false),
            None => {
                // Retry after a definite refusal re-reserves the same identity.
                match self.state.budget.reserve_with_clock(records, || at) {
                    (Ok(reservation), publish) => (reservation, publish),
                    (Err(error), publish) => {
                        return (
                            StartReceipt::refused(instance, Some(SubmissionError::Budget(error))),
                            publish,
                        );
                    }
                }
            }
        };
        // Re-anchor/re-classify the pre-reserved debit at `at`; the pre-reserve may
        // have been created at prepare time, whole windows earlier.
        let publish = match reservation.reanchor(at, records) {
            Ok(changed) => publish || changed,
            Err(error) => {
                // Nothing reached the backend: release this reservation's own
                // unstarted hold and hand the unchanged identity back for a retry.
                let restored = reservation.rollback();
                instance.reservation = None;
                drop(gate);
                return (
                    StartReceipt::refused(instance, Some(SubmissionError::Budget(error))),
                    publish || restored,
                );
            }
        };
        // The raw start runs under the gate, with no budget/cache guard held.
        let raw = sink.start(&instance.inner.bytes);
        match raw {
            RawStart::NotStarted => {
                let restored = reservation.rollback();
                let receipt = StartReceipt::refused(instance, None);
                drop(gate);
                (receipt, publish || restored)
            }
            RawStart::Accepted | RawStart::Uncertain => {
                let outcome = if raw == RawStart::Accepted {
                    StartOutcome::Accepted
                } else {
                    StartOutcome::Uncertain
                };
                // Infallible: the classification was settled at `at` before the
                // backend was touched, so this only publishes the flags.
                let charge = reservation.commit(records);
                instance.inner.settled.store(true, Ordering::Release);
                {
                    let mut exposure = match self.state.exposure.lock() {
                        Ok(exposure) => exposure,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    // Only Accepted/Uncertain advance the exposure anchor.
                    exposure.anchor = exposure
                        .anchor
                        .max(instance.inner.packet_no.saturating_add(1));
                }
                // Ordered data that is already exposed no longer pins the span;
                // a required instance keeps its slot until it is released, so a
                // later allocation cannot pass it by a whole replay window.
                if !instance.inner.lane.is_some_and(BusinessLane::is_required) {
                    if let Some(index) = instance.inner.release_protected() {
                        if let Ok(mut protected) = self.state.protected.lock() {
                            protected.remove(index);
                        }
                    }
                }
                self.state.attempts.fetch_add(1, Ordering::AcqRel);
                let attempt = PhysicalAttempt {
                    inner: Arc::clone(&instance.inner),
                    charge,
                    outcome,
                    at,
                };
                let receipt = StartReceipt {
                    outcome,
                    charge,
                    attempt: Some(attempt),
                    retryable: None,
                    error: None,
                };
                drop(gate);
                (receipt, publish)
            }
        }
    }

    /// Freezes already-signed POST bytes into a batch whose FIRST DATA handoff
    /// charges the whole surviving batch exactly once. The bytes are never
    /// modified, pruned or re-encoded afterwards.
    pub fn freeze_post_batch(
        &self,
        bytes: Bytes,
        records: Vec<BusinessRecord>,
    ) -> Result<super::body::FrozenPostBatch, SubmissionError> {
        let (result, publish) = self.freeze_locked(bytes, records);
        if publish {
            self.state.budget.publish_change();
        }
        result
    }

    fn freeze_locked(
        &self,
        bytes: Bytes,
        records: Vec<BusinessRecord>,
    ) -> (Result<super::body::FrozenPostBatch, SubmissionError>, bool) {
        let mut gate = match self.state.enter_gate() {
            Ok(gate) => gate,
            Err(error) => return (Err(error), false),
        };
        if gate.is_closed() {
            return (Err(SubmissionError::Closed), false);
        }
        let generation = gate.state().current_generation();
        if gate.state().generation_revoked(generation) {
            return (Err(SubmissionError::Revoked), false);
        }
        let attempt = gate.state_mut().mint_attempt();
        if bytes.len() > wsnet_limits::MAX_POST_BATCH_BYTES {
            return (
                Err(SubmissionError::FramedBodyTooLarge {
                    bytes: bytes.len(),
                    limit: wsnet_limits::MAX_POST_BATCH_BYTES,
                }),
                false,
            );
        }
        if records.len() > self.state.batch_capacity {
            return (
                Err(SubmissionError::BatchTooLarge {
                    records: records.len(),
                    limit: self.state.batch_capacity,
                }),
                false,
            );
        }
        if records.iter().any(|record| !self.state.owns(record)) {
            return (Err(SubmissionError::ForeignRecord), false);
        }
        // Pre-reserve while the gate is held: the debit is visible to concurrent
        // admission, so two bodies cannot spend the same allowance. The commit
        // itself happens at the first DATA handoff under the same gate.
        let (reservation, publish) = self
            .state
            .budget
            .reserve_with_clock(&records, || self.state.now());
        let reservation = match reservation {
            Ok(reservation) => reservation,
            Err(error) => return (Err(SubmissionError::Budget(error)), publish),
        };
        let receiver = self.closed.subscribe();
        drop(gate);
        (
            Ok(super::body::FrozenPostBatch::new(
                bytes,
                records,
                reservation,
                receiver,
                Arc::clone(&self.state),
                generation,
                attempt,
            )),
            publish,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use wsnet_crypto::{open, Psk};

    fn ctx() -> EnvelopeContext {
        EnvelopeContext::new("hub", [1; 16], [2; 16])
    }

    fn keys() -> SessionKeys {
        SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok")
    }

    fn core() -> SubmissionCore {
        SubmissionCore::new(ctx(), keys(), Direction::ClientToServer)
    }

    /// A business authority whose history is exactly `history` samples.
    fn business_core(history: usize) -> SubmissionCore {
        let sample = std::mem::size_of::<super::super::Sample>();
        let bytes = sample.saturating_mul(history);
        SubmissionCore::with_limits(
            ctx(),
            keys(),
            Direction::ClientToServer,
            SubmissionLimits {
                session_bytes: bytes,
                queue_bytes: bytes,
                control_reserve: 0,
                business_enabled: true,
                batch_capacity: MAX_ATTEMPT_RECORDS,
            },
        )
    }

    #[derive(Debug)]
    struct ScriptedSink {
        outcome: RawStart,
        seen: Vec<Vec<u8>>,
    }

    impl ScriptedSink {
        fn new(outcome: RawStart) -> Self {
            Self {
                outcome,
                seen: Vec::new(),
            }
        }
    }

    impl AuditedSink for ScriptedSink {
        fn start(&mut self, envelope: &[u8]) -> RawStart {
            self.seen.push(envelope.to_vec());
            self.outcome
        }
    }

    #[test]
    fn single_allocator_and_context_preserve_authenticated_envelopes() {
        let core = core();
        for expected in 0..3 {
            let bytes = core.seal_legacy(b"record").unwrap();
            let opened = open(
                core.keys.message_key(core.direction),
                core.context(),
                core.direction,
                &bytes,
            )
            .unwrap();
            assert_eq!(opened.packet_no, expected);
            assert_eq!(opened.plaintext, b"record");
        }
        assert_eq!(core.next_unused(), Some(3));
    }

    #[test]
    fn close_is_irreversible_and_refused_preparation_burns_no_nonce() {
        let core = core();
        let mut observer = core.subscribe_closed();
        core.close();
        assert!(*observer.borrow_and_update());
        for _ in 0..3 {
            assert!(matches!(
                core.seal_legacy(b"record"),
                Err(SessionError::Closed)
            ));
            core.close();
        }
        assert_eq!(core.next_unused(), Some(0));
        assert!(
            !observer.has_changed().unwrap(),
            "idempotent close must not republish"
        );
    }

    #[test]
    fn concurrent_closer_completes_publication_while_first_is_paused() {
        let core = Arc::new(core());
        let mut observer = core.subscribe_closed();
        let revoked = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        let first = {
            let core = Arc::clone(&core);
            let revoked = Arc::clone(&revoked);
            let resume = Arc::clone(&resume);
            std::thread::spawn(move || {
                // Exact private steps of close(), no production callback/hook.
                core.revoke_preparation();
                revoked.wait();
                resume.wait();
                core.publish_closed();
            })
        };
        revoked.wait();
        assert!(!*observer.borrow());
        core.close();
        assert!(*observer.borrow_and_update());
        assert!(
            *core.subscribe_closed().borrow(),
            "late subscriber sees terminal"
        );
        assert_eq!(core.next_unused(), Some(0));
        resume.wait();
        first.join().unwrap();
        assert!(!observer.has_changed().unwrap(), "one publication, not two");
    }

    #[test]
    fn close_wins_gate_before_blocked_preparation() {
        let core = Arc::new(core());
        let mut sender = core.state.gate.lock().unwrap();
        let entered = Arc::new(Barrier::new(2));
        let worker = {
            let core = Arc::clone(&core);
            let entered = Arc::clone(&entered);
            std::thread::spawn(move || {
                entered.wait();
                core.seal_legacy(b"record")
            })
        };
        entered.wait();
        // Model the exact close mutation while holding the real gate. The public
        // close publishes after unlocking; this test isolates serialization.
        sender.closed = true;
        drop(sender);
        assert!(matches!(worker.join().unwrap(), Err(SessionError::Closed)));
        assert_eq!(core.next_unused(), Some(0));
    }

    #[test]
    fn preparation_winning_close_keeps_irreversible_nonce() {
        let core = core();
        let prepared = core.seal_legacy(b"record").unwrap();
        core.close();
        assert!(!prepared.is_empty());
        assert_eq!(core.next_unused(), Some(1));
        assert!(matches!(
            core.seal_legacy(b"other"),
            Err(SessionError::Closed)
        ));
        assert_eq!(core.next_unused(), Some(1));
    }

    #[tokio::test]
    async fn independent_close_observer_survives_other_receiver_drop() {
        let core = Arc::new(core());
        let outer = core.subscribe_closed();
        let mut independent = core.subscribe_closed();
        drop(outer);
        core.close();
        tokio::time::timeout(std::time::Duration::from_secs(1), independent.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*independent.borrow());
        // No strong session/queue/event ownership hides behind this observer.
        drop(core);
        assert!(independent.changed().await.is_err());
    }

    #[test]
    fn business_lane_classification_matches_the_frozen_ordering() {
        // Zero-payload business stays business: these five kinds are the ordered
        // payload lane, everything else is control with its own reserve.
        for (kind, lane) in [
            (MessageKind::Data, BusinessLane::Data),
            (MessageKind::Datagram, BusinessLane::Datagram),
            (MessageKind::Fin, BusinessLane::Fin),
            (MessageKind::OpenResult, BusinessLane::OpenResult),
            (MessageKind::Ready, BusinessLane::Ready),
        ] {
            assert_eq!(traffic_class(kind), TrafficClass::Business(lane));
        }
        assert_eq!(traffic_class(MessageKind::Progress), TrafficClass::Control);
        assert_eq!(traffic_class(MessageKind::Reset), TrafficClass::Control);
        assert_eq!(traffic_class(MessageKind::Bye), TrafficClass::Control);
        assert!(!BusinessLane::Data.is_required());
        assert!(BusinessLane::Fin.is_required());
        // The engine-side cross-check that this classification matches the frozen
        // queue lane split for every kind lives in `engine::tests`, where the
        // private `is_bulk` predicate is reachable.
    }

    #[test]
    fn business_kinds_are_ordered_and_controls_stay_independent() {
        // FIFO guard: every ordered business kind (including the zero-payload
        // Fin/OpenResult/Ready) classifies as business, and true control never
        // does. A zero-payload business record still occupies its lane.
        for kind in [
            MessageKind::Data,
            MessageKind::Datagram,
            MessageKind::Fin,
            MessageKind::OpenResult,
            MessageKind::Ready,
        ] {
            assert!(matches!(traffic_class(kind), TrafficClass::Business(_)));
        }
        for kind in [
            MessageKind::Progress,
            MessageKind::Resume,
            MessageKind::Reset,
            MessageKind::Bye,
            MessageKind::Ping,
            MessageKind::Pong,
            MessageKind::Hello,
            MessageKind::HelloOk,
            MessageKind::Open,
            MessageKind::QueryResult,
            MessageKind::CancelCandidate,
            MessageKind::PeerList,
        ] {
            assert_eq!(traffic_class(kind), TrafficClass::Control);
        }
    }

    #[test]
    fn typed_business_path_refuses_when_history_cannot_hold_one_sample() {
        let core = core();
        let record = core.budget().new_record(4);
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"x"),
            Err(SubmissionError::BusinessHistoryUnavailable)
        ));
        assert_eq!(core.next_unused(), Some(0));
    }

    #[test]
    fn definite_refusal_is_unbilled_and_retries_the_same_cached_bytes() {
        let core = business_core(8);
        let record = core.budget().new_record(1000);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let packet_no = prepared.packet_no();
        let bytes = prepared.bytes().clone();
        let mut refusing = ScriptedSink::new(RawStart::NotStarted);
        let receipt = core.start(prepared, &mut refusing);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert_eq!(receipt.charge, SubmissionCharge::default());
        assert_eq!(core.snapshot().original_payload, 0);
        assert!(!record.is_submitted());
        // The cached ciphertext and packet number are untouched: no re-seal.
        let retryable = receipt.retryable.expect("refusal keeps the instance");
        assert_eq!(retryable.bytes(), &bytes);
        assert_eq!(retryable.packet_no(), packet_no);
        // The exposure anchor did not move on a definite refusal.
        assert_eq!(core.exposure_snapshot().1, 0);
        let before = Instant::now();
        let mut accepting = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(retryable, &mut accepting);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert_eq!(accepting.seen.len(), 1);
        assert_eq!(&accepting.seen[0][..], &bytes[..]);
        // A successful retry reuses the cached identity and charges once.
        assert_eq!(core.snapshot().original_payload, 1000);
        assert!(record.is_submitted());
        assert_eq!(core.exposure_snapshot().1, packet_no + 1);
        let attempt = receipt.attempt.expect("accepted attempt");
        assert_eq!(attempt.packet_no(), packet_no);
        assert_eq!(attempt.bytes(), &bytes);
        assert_eq!(attempt.charge().original_payload, 1000);
        assert!(attempt.at() >= before, "fresh final Instant is captured");
    }

    #[test]
    fn uncertain_outcome_is_charged_once_and_recovery_keeps_original_identity() {
        let core = business_core(8);
        let record = core.budget().new_record(1000);
        let prepared = core.prepare(&record, BusinessLane::Data, b"first").unwrap();
        let first_packet = prepared.packet_no();
        let mut sink = ScriptedSink::new(RawStart::Uncertain);
        let receipt = core.start(prepared, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::Uncertain);
        assert_eq!(receipt.charge.original_payload, 1000);
        assert!(record.is_submitted());
        assert_eq!(core.snapshot().recovery_spent, 0);
        // A legal recovery spends exactly one selection and mints a NEW envelope
        // for the SAME business identity: never an arbitrary re-seal.
        let recovered = core.recover(&record, BusinessLane::Data, b"first").unwrap();
        assert!(recovered.record().unwrap().same_original(&record));
        assert_eq!(recovered.record().unwrap().id(), record.id());
        assert_ne!(recovered.packet_no(), first_packet);
        assert_ne!(&recovered.bytes()[..], &sink.seen[0][..]);
        assert_eq!(core.snapshot().recovery_spent, 1);
        let mut again = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(recovered, &mut again);
        // The recovered copy is a repeated physical submission, charged as such.
        assert_eq!(receipt.charge.original_payload, 0);
        assert_eq!(receipt.charge.repeated_payload, 1000);
        assert_eq!(
            core.snapshot().recovery_spent,
            1,
            "no refund on close/retry"
        );
    }

    /// The prepared-instance path holds its pre-reserve from `prepare` to `start`,
    /// which can cross whole windows. The start must re-classify at its own
    /// gate-held instant: a repeat whose original retired may not keep the retired
    /// window's 20% rolling share.
    #[test]
    fn a_prepared_repeat_started_after_the_window_is_classified_at_its_start() {
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        let core = business_core(8);
        let now = Instant::now();
        core.set_test_clock(Some(now));
        let record = core.budget().new_record(1000);
        // One original establishes the rolling denominator.
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"original")
            .unwrap();
        let mut first_sink = ScriptedSink::new(RawStart::Accepted);
        assert_eq!(
            core.start(prepared, &mut first_sink).outcome,
            StartOutcome::Accepted
        );
        // A repeat is PREPARED at `now`: 200 rolling + 800 lifetime.
        let repeat = core
            .prepare(&record, BusinessLane::Data, b"repeat")
            .unwrap();
        let reserved = core.snapshot();
        assert_eq!(
            (
                reserved.repeated_payload,
                reserved.rolling_used,
                reserved.initial_remaining
            ),
            (1000, 200, INITIAL_BYTES - 800)
        );
        // The instance is held a whole window before it reaches the backend.
        let final_at = now + WINDOW;
        core.set_test_clock(Some(final_at));
        let retired = core.snapshot();
        assert_eq!((retired.original_payload, retired.history_len), (0, 0));
        assert_eq!(
            retired.initial_remaining,
            INITIAL_BYTES - 800,
            "expiry is never a refund"
        );
        let mut accepting = ScriptedSink::new(RawStart::Accepted);
        assert!(accepting.seen.is_empty());
        let receipt = core.start(repeat, &mut accepting);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert_eq!(receipt.charge.original_payload, 0);
        assert_eq!(receipt.charge.repeated_payload, 1000);
        assert_eq!(
            (receipt.charge.rolling_charge, receipt.charge.initial_charge),
            (0, 1000),
            "the start's own window funds the split, not the prepare-time reserve"
        );
        let after = core.snapshot();
        assert_eq!((after.repeated_payload, after.rolling_used), (1000, 0));
        assert_eq!(
            after.initial_remaining,
            INITIAL_BYTES - 1000,
            "the whole late repeat comes from the nonreplenishing supplement"
        );
        assert_eq!(after.next_change_at, Some(final_at + WINDOW));
        assert!(record.is_submitted());
        let attempt = receipt.attempt.expect("accepted attempt");
        assert_eq!(
            attempt.at(),
            final_at,
            "the linearization instant is the gate-held start instant"
        );
    }

    /// The read-only budget observer the C3 carrier wake uses: subscribing before
    /// the query observes a real change, the next self-change instant is finite and
    /// strictly future, and neither the subscription nor the deadline grants any
    /// credit or resets the nonreplenishing supplement.
    #[test]
    fn budget_change_observer_and_finite_deadline_are_read_only_hints() {
        use crate::recovery_budget::WINDOW;

        let core = business_core(8);
        let now = Instant::now();
        core.set_test_clock(Some(now));
        // Subscribe BEFORE reading the deadline, exactly as the owning carrier does.
        let mut observer = core.subscribe_budget_change();
        assert!(!observer.has_changed().unwrap());
        assert_eq!(
            core.next_budget_change(),
            None,
            "no retained sample means no self-driven change"
        );

        let record = core.budget().new_record(1000);
        assert!(core
            .budget()
            .submit_at(std::slice::from_ref(&record), now)
            .is_ok());
        assert!(
            observer.has_changed().unwrap(),
            "a real debit publishes a change"
        );
        observer.borrow_and_update();

        // A finite, strictly future deadline: the oldest retained sample's expiry.
        let deadline = core
            .next_budget_change()
            .expect("a finite self-driven budget change");
        assert_eq!(deadline, now + WINDOW);
        assert!(deadline > now);
        let before = core.snapshot();
        assert!(before.original_payload > 0, "the deadline is not credit");

        // At its own instant the accounting expires and the waiter is woken. The
        // observer cannot refill the allowance or extend the lifetime supplement.
        core.set_test_clock(Some(deadline));
        assert_eq!(
            core.next_budget_change(),
            None,
            "the expiry was the last self-driven change"
        );
        assert!(
            observer.has_changed().unwrap(),
            "expiry publishes the wait hint"
        );
        let after = core.snapshot();
        assert_eq!((after.original_payload, after.history_len), (0, 0));
        assert_eq!(
            after.initial_remaining, before.initial_remaining,
            "expiry is not a refill or a lifetime reset"
        );
        assert_eq!(after.lifetime_cap, before.lifetime_cap);
    }

    /// A real task-level bounded control: subscribing BEFORE the wait means the
    /// waiter completes on a genuine change, it does not complete while nothing
    /// changes (no constant poll/busy spin), and the next self-change instant is a
    /// finite, strictly future deadline the owning task can select on.
    #[tokio::test]
    async fn a_budget_change_observer_wakes_a_real_waiter_on_a_real_change_only() {
        use crate::recovery_budget::WINDOW;
        use std::sync::Arc;
        use std::time::Duration;

        let core = Arc::new(business_core(8));
        let now = Instant::now();
        core.set_test_clock(Some(now));
        let mut observer = core.subscribe_budget_change();

        let waiter = tokio::spawn(async move { observer.changed().await.is_ok() });
        tokio::task::yield_now().await;
        // Give the waiter real time to register: without a change it must stay
        // parked rather than complete, so this is not a polling loop.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !waiter.is_finished(),
            "the observer must not complete without a real budget change"
        );

        let record = core.budget().new_record(1000);
        core.budget()
            .submit_at(std::slice::from_ref(&record), now)
            .expect("the debit is admitted");
        let woken = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("a real change must wake the waiter within a bounded time")
            .expect("the waiter task joins");
        assert!(woken, "the subscription observes the change");

        // A finite, strictly future deadline the owning task may select on. When no
        // self-driven change remains, the carrier falls back to the real
        // original/progress/close events instead of a fabricated refill.
        let deadline = core
            .next_budget_change()
            .expect("the retained sample schedules a finite change");
        assert_eq!(deadline, now + WINDOW);
        assert!(deadline > Instant::now());
        core.set_test_clock(Some(deadline));
        assert_eq!(
            core.next_budget_change(),
            None,
            "expiry was the last self-driven change"
        );
    }

    /// A prepared repeat whose fresh start window cannot fund the re-classified
    /// split is refused BEFORE the backend is touched: zero raw start, zero charge,
    /// released hold and a retryable identity.
    #[test]
    fn a_prepared_repeat_short_of_lifetime_is_refused_before_the_raw_start() {
        use crate::recovery_budget::{BudgetAdmissionError, WINDOW};

        let core = business_core(32);
        let now = Instant::now();
        core.set_test_clock(Some(now));
        let block = core.budget().new_record(800);
        let original = core
            .prepare(&block, BusinessLane::Data, b"original")
            .unwrap();
        let mut first_sink = ScriptedSink::new(RawStart::Accepted);
        assert_eq!(
            core.start(original, &mut first_sink).outcome,
            StartOutcome::Accepted
        );
        // The repeat is pre-reserved while the window can still fund 160 rolling.
        let repeat = core.prepare(&block, BusinessLane::Data, b"repeat").unwrap();
        // Committed repeats spend the supplement down to 96 bytes.
        for _ in 0..81 {
            core.budget()
                .submit_at(std::slice::from_ref(&block), now)
                .unwrap();
        }
        assert_eq!(core.budget().snapshot_at(now).initial_remaining, 96);

        core.set_test_clock(Some(now + WINDOW));
        let mut refusing = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(repeat, &mut refusing);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(
            refusing.seen.is_empty(),
            "the backend is never touched by a refused re-classification"
        );
        assert_eq!(receipt.charge, SubmissionCharge::default());
        assert!(matches!(
            receipt.error,
            Some(SubmissionError::Budget(
                BudgetAdmissionError::AllowanceExhausted { .. }
            ))
        ));
        assert_eq!(
            core.snapshot().initial_remaining,
            96 + 640,
            "only the refused instance's own unstarted hold is released"
        );
        let retryable = receipt.retryable.expect("refusal keeps the identity");
        assert_eq!(retryable.record().unwrap().id(), block.id());
    }

    #[test]
    fn close_winning_the_gate_prohibits_every_later_start() {
        let core = business_core(8);
        let record = core.budget().new_record(1000);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        core.close();
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(prepared, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(matches!(receipt.error, Some(SubmissionError::Closed)));
        assert_eq!(receipt.charge, SubmissionCharge::default());
        assert!(sink.seen.is_empty(), "no backend call after revocation");
        assert_eq!(core.snapshot().original_payload, 0);
        assert_eq!(core.attempts(), 0);
        // Preparation itself is refused after close, so no new identity exists.
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"later"),
            Err(SubmissionError::Closed)
        ));
    }

    #[test]
    fn completed_close_blocks_a_waiting_start() {
        let core = Arc::new(business_core(8));
        let record = core.budget().new_record(1000);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        // Hold the real gate, let a closer wait on it, then release: the closer
        // completes first, so the start that follows must be refused.
        let holder = core.state.gate.lock().unwrap();
        let closer = {
            let core = Arc::clone(&core);
            std::thread::spawn(move || core.close())
        };
        drop(holder);
        closer.join().unwrap();
        assert!(core.is_closed());
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(prepared, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(matches!(receipt.error, Some(SubmissionError::Closed)));
        assert!(
            sink.seen.is_empty(),
            "no backend call after completed close"
        );
        assert_eq!(core.attempts(), 0);
        assert_eq!(core.snapshot().original_payload, 0);
    }

    #[test]
    fn close_after_an_accepted_attempt_never_refunds_the_charge() {
        let core = business_core(8);
        let record = core.budget().new_record(1000);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let mut sink = ScriptedSink::new(RawStart::Uncertain);
        let receipt = core.start(prepared, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::Uncertain);
        let charged = core.snapshot();
        core.close();
        let after = core.snapshot();
        assert_eq!(after.original_payload, charged.original_payload);
        assert_eq!(after.initial_remaining, charged.initial_remaining);
        assert_eq!(after.rolling_used, charged.rolling_used);
        assert_eq!(after.recovery_spent, charged.recovery_spent);
        assert_eq!(core.attempts(), 1);
        let attempt = receipt.attempt.expect("charged attempt survives close");
        assert_eq!(attempt.charge().original_payload, 1000);
    }

    #[test]
    fn reentrant_sink_is_refused_instead_of_deadlocking() {
        struct Reentrant {
            core: Arc<SubmissionCore>,
        }
        impl AuditedSink for Reentrant {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                // A carrier adapter must never do this; it must be refused
                // rather than deadlock on the non-reentrant gate.
                let record = self.core.budget().new_record(1);
                assert!(matches!(
                    self.core.prepare(&record, BusinessLane::Data, b"x"),
                    Err(SubmissionError::Reentrant)
                ));
                RawStart::Accepted
            }
        }
        let core = Arc::new(business_core(8));
        let record = core.budget().new_record(100);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let mut sink = Reentrant {
            core: Arc::clone(&core),
        };
        let receipt = core.start(prepared, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
    }

    #[test]
    fn history_full_backpressures_fresh_business_without_charging() {
        let core = business_core(1);
        let first = core.budget().new_record(100);
        let prepared = core.prepare(&first, BusinessLane::Data, b"one").unwrap();
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        assert_eq!(core.snapshot().history_len, 1);
        let second = core.budget().new_record(100);
        assert!(matches!(
            core.prepare(&second, BusinessLane::Data, b"two"),
            Err(SubmissionError::Budget(
                BudgetAdmissionError::HistoryFull { .. }
            ))
        ));
        assert!(!second.is_submitted());
        assert_eq!(core.snapshot().history_len, 1, "no live sample was evicted");
        // The refused preparation consumed no packet number.
        assert_eq!(core.next_unused(), Some(1));
    }

    #[test]
    fn genesis_and_forward_gap_boundaries_are_enforced() {
        let core = business_core(8);
        let record = core.budget().new_record(1);
        let (genesis, anchor, burned) = core.exposure_snapshot();
        assert_eq!((genesis, anchor, burned), (None, 0, 0));
        let prepared = core.prepare(&record, BusinessLane::Data, b"a").unwrap();
        let (genesis, anchor, _) = core.exposure_snapshot();
        assert_eq!(genesis, Some(0), "genesis is captured before first start");
        assert_eq!(anchor, 0);
        // A definite refusal advances nothing.
        let mut refusing = ScriptedSink::new(RawStart::NotStarted);
        let receipt = core.start(prepared, &mut refusing);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert_eq!(core.exposure_snapshot().1, 0);
        drop(receipt);
        // Every control allocation is irreversible. Abandoning them without an
        // Accepted/Uncertain outcome must consume the forward gap: this is the
        // "cannot burn unlimited nonces after a failure" guard.
        while core.next_unused().unwrap() < REPLAY_MAX_FORWARD_JUMP - 1 {
            drop(core.prepare_control(b"a").unwrap());
        }
        assert_eq!(core.next_unused(), Some(REPLAY_MAX_FORWARD_JUMP - 1));
        let (_, anchor, burned) = core.exposure_snapshot();
        assert_eq!(
            anchor, 0,
            "a refused/abandoned attempt never advances exposure"
        );
        assert!(burned >= REPLAY_MAX_FORWARD_JUMP - 1);
        // One more preparation is still inside the gap...
        let recovering = core.prepare_control(b"b").unwrap();
        assert_eq!(recovering.packet_no(), REPLAY_MAX_FORWARD_JUMP - 1);
        // ...but the following one has reached the frozen maximum jump.
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"a"),
            Err(SubmissionError::ForwardGapExceeded)
        ));
        // An Accepted outcome jumps the exposure anchor over the whole gap.
        let mut accepting = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(recovering, &mut accepting);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert_eq!(
            core.exposure_snapshot().1,
            REPLAY_MAX_FORWARD_JUMP,
            "exposure anchor jumps to the accepted packet"
        );
        assert!(core.prepare(&record, BusinessLane::Data, b"a").is_ok());
    }

    #[test]
    fn protected_required_instance_stops_further_allocation_at_the_window() {
        let core = business_core(8);
        let record = core.budget().new_record(1);
        // One protected required Fin pins the span even after it started.
        let fin = core.prepare(&record, BusinessLane::Fin, b"").unwrap();
        let fin_packet = fin.packet_no();
        let mut accepting = ScriptedSink::new(RawStart::Uncertain);
        let receipt = core.start(fin, &mut accepting);
        assert_eq!(receipt.outcome, StartOutcome::Uncertain);
        let fin_attempt = receipt.attempt.expect("required attempt");
        assert_eq!(
            core.protected_instances(),
            1,
            "required instance stays pinned"
        );
        // Advance the allocation counter with control allocations that are
        // exposed, so only the required pin can refuse the next preparation.
        while core.next_unused().unwrap() < fin_packet + REPLAY_WINDOW {
            let control = core.prepare_control(b"a").unwrap();
            let mut sink = ScriptedSink::new(RawStart::Accepted);
            assert_eq!(
                core.start(control, &mut sink).outcome,
                StartOutcome::Accepted
            );
        }
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"a"),
            Err(SubmissionError::ProtectedSpanExceeded)
                | Err(SubmissionError::RequiredSpanExceeded)
        ));
        // Releasing the required instance clears the pin.
        drop(fin_attempt);
        assert_eq!(core.protected_instances(), 0);
        assert!(core.prepare(&record, BusinessLane::Data, b"a").is_ok());
    }

    #[test]
    fn prepared_instances_are_bounded_and_foreign_records_are_refused() {
        let core = business_core(64);
        let record = core.budget().new_record(1);
        let mut holders = Vec::new();
        for _ in 0..MAX_STAGED_INSTANCES {
            holders.push(core.prepare(&record, BusinessLane::Data, b"a").unwrap());
        }
        assert_eq!(core.live_instances(), MAX_STAGED_INSTANCES);
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"a"),
            Err(SubmissionError::StagingFull)
        ));
        drop(holders);
        assert_eq!(core.live_instances(), 0);
        let other = business_core(8);
        let foreign = other.budget().new_record(1);
        assert!(matches!(
            core.prepare(&foreign, BusinessLane::Data, b"a"),
            Err(SubmissionError::ForeignRecord)
        ));
    }

    #[test]
    fn freeze_post_batch_rejects_over_bound_bytes_and_record_counts() {
        let core = business_core(8);
        let record = core.budget().new_record(100);
        let too_big = Bytes::from(vec![0u8; wsnet_limits::MAX_POST_BATCH_BYTES + 1]);
        assert!(matches!(
            core.freeze_post_batch(too_big, vec![record.clone()]),
            Err(SubmissionError::FramedBodyTooLarge { .. })
        ));
        let small = Bytes::from_static(b"signed-bytes");
        let too_many = vec![record; core.state.batch_capacity + 1];
        assert!(matches!(
            core.freeze_post_batch(small.clone(), too_many),
            Err(SubmissionError::BatchTooLarge { .. })
        ));
        let batch = core
            .freeze_post_batch(small, vec![core.budget().new_record(1)])
            .unwrap();
        assert_eq!(&batch.bytes()[..], b"signed-bytes");
    }

    /// A rebind opens a fresh generation but must not reset the shared budget, the
    /// `packet_no` space or exposure/protected span.
    #[test]
    fn a_rebind_opens_a_generation_without_resetting_accounting() {
        let core = business_core(8);
        let first_generation = core.current_generation();
        let record = core.new_business_record(1000);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let packet = prepared.packet_no();
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        let charged = core.snapshot();
        let exposure = core.exposure_snapshot();
        // One capability minted in the first generation, still unstarted.
        let stale = core.prepare(&record, BusinessLane::Data, b"stale").unwrap();
        assert_eq!(stale.generation(), first_generation);
        let with_stale = core.snapshot();
        let next_before = core.next_unused();
        let second_generation = core.begin_generation();
        assert_ne!(first_generation, second_generation);
        assert_eq!(
            core.snapshot(),
            with_stale,
            "a rebind must not touch the shared budget"
        );
        assert_eq!(core.exposure_snapshot(), exposure);
        assert_eq!(core.next_unused(), next_before, "no packet number is reset");
        assert_eq!(core.exposure_snapshot().1, packet + 1);
        // Cancelling the FIRST generation refuses its waiting capability, while the
        // new generation stays usable and nothing is refunded or double charged.
        assert!(core.cancel_generation(first_generation));
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        let refused = core.start(stale, &mut sink);
        assert_eq!(refused.outcome, StartOutcome::NotStarted);
        assert!(matches!(refused.error, Some(SubmissionError::Revoked)));
        assert!(
            sink.seen.is_empty(),
            "no backend call for a revoked capability"
        );
        assert_eq!(
            core.snapshot(),
            charged,
            "the refused start refunded nothing extra"
        );
        let fresh = core.prepare(&record, BusinessLane::Data, b"fresh").unwrap();
        assert_eq!(fresh.generation(), second_generation);
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        assert_eq!(core.start(fresh, &mut sink).outcome, StartOutcome::Accepted);
        assert_eq!(core.snapshot().repeated_payload, 1000);
        assert_eq!(sink.seen.len(), 1);
    }

    #[test]
    fn generation_and_attempt_cancellation_are_monotone_and_linearized_with_start() {
        let core = business_core(8);
        let record = core.new_business_record(10);
        let first = core.prepare(&record, BusinessLane::Data, b"a").unwrap();
        let second = core.prepare(&record, BusinessLane::Data, b"b").unwrap();
        assert_ne!(first.attempt(), second.attempt());
        assert!(core.cancel_attempt(first.attempt()));
        assert!(!core.cancel_attempt(first.attempt()), "idempotent");
        let generation = core.current_generation();
        assert!(core.cancel_generation(generation));
        assert!(!core.cancel_generation(generation), "idempotent");
        // Both capabilities lose the gate and reach no backend; nothing is charged.
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        assert_eq!(
            core.start(first, &mut sink).outcome,
            StartOutcome::NotStarted
        );
        assert_eq!(
            core.start(second, &mut sink).outcome,
            StartOutcome::NotStarted
        );
        assert!(sink.seen.is_empty());
        assert_eq!(core.snapshot().original_payload, 0);
        assert_eq!(core.attempts(), 0);
        // A cancelled generation mints no new capability, business OR control.
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"c"),
            Err(SubmissionError::Revoked)
        ));
        assert!(matches!(
            core.prepare_control(b"c"),
            Err(SubmissionError::Revoked)
        ));
        let epoch = core.revocation_epoch();
        assert!(epoch >= 2);
        assert_eq!(*core.subscribe_revocation().borrow(), epoch);
    }

    #[test]
    fn a_prepared_instance_from_another_authority_is_refused() {
        let core = business_core(8);
        let other = business_core(8);
        let record = other.new_business_record(10);
        let prepared = other.prepare(&record, BusinessLane::Data, b"x").unwrap();
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(prepared, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(matches!(
            receipt.error,
            Some(SubmissionError::ForeignInstance)
        ));
        assert!(sink.seen.is_empty());
        assert_eq!(core.attempts(), 0);
        assert_eq!(core.snapshot().original_payload, 0);
    }

    /// Sixty-four live business envelopes must not block the control reserve, and
    /// control must still stage/start within its own bound without spending one
    /// byte of business credit.
    #[test]
    fn control_staging_is_independent_of_a_full_business_cache() {
        let core = business_core(64);
        let record = core.new_business_record(1);
        let mut business = Vec::new();
        for _ in 0..MAX_STAGED_INSTANCES {
            business.push(core.prepare(&record, BusinessLane::Data, b"b").unwrap());
        }
        assert_eq!(core.live_business_instances(), MAX_STAGED_INSTANCES);
        assert_eq!(core.live_instances(), MAX_STAGED_INSTANCES);
        assert!(matches!(
            core.prepare(&record, BusinessLane::Data, b"b"),
            Err(SubmissionError::StagingFull)
        ));
        let before_control = core.snapshot();
        let mut control = Vec::new();
        for _ in 0..MAX_CONTROL_STAGED_INSTANCES {
            control.push(core.prepare_control(b"c").unwrap());
        }
        assert_eq!(core.live_control_instances(), MAX_CONTROL_STAGED_INSTANCES);
        assert_eq!(
            core.live_instances(),
            MAX_STAGED_INSTANCES + MAX_CONTROL_STAGED_INSTANCES
        );
        assert!(matches!(
            core.prepare_control(b"c"),
            Err(SubmissionError::StagingFull)
        ));
        assert_eq!(
            core.snapshot(),
            before_control,
            "control stages without spending business credit"
        );
        // A control start is still admitted and charged nothing.
        let mut sink = ScriptedSink::new(RawStart::Accepted);
        let receipt = core.start(control.pop().unwrap(), &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert_eq!(receipt.charge, SubmissionCharge::default());
        assert_eq!(
            core.snapshot().original_payload,
            before_control.original_payload
        );
        assert_eq!(core.attempts(), 1);
    }

    /// An unusable business configuration is observable, not silent.
    #[test]
    fn an_unusable_business_configuration_is_observable_instead_of_silent() {
        use crate::recovery_budget::BudgetInitError;
        let sample = std::mem::size_of::<super::super::Sample>();
        let limits = SubmissionLimits {
            session_bytes: sample - 1,
            queue_bytes: sample - 1,
            control_reserve: 0,
            business_enabled: true,
            batch_capacity: MAX_ATTEMPT_RECORDS,
        };
        let degraded =
            SubmissionCore::with_limits(ctx(), keys(), Direction::ClientToServer, limits);
        assert!(!degraded.business_available());
        assert_eq!(
            degraded.initialization_error(),
            Some(BudgetInitError::EmptyBusinessHistory)
        );
        // Control is still legal in the degraded authority.
        assert!(degraded.prepare_control(b"c").is_ok());
        let record = degraded.new_business_record(4);
        assert!(matches!(
            degraded.prepare(&record, BusinessLane::Data, b"x"),
            Err(SubmissionError::BusinessHistoryUnavailable)
        ));
        // The fallible constructor reports the error instead of degrading.
        assert_eq!(
            SubmissionCore::try_with_limits(ctx(), keys(), Direction::ClientToServer, limits)
                .unwrap_err(),
            BudgetInitError::EmptyBusinessHistory
        );
        // A genuinely controls-only configuration is legal, not an error.
        let controls = SubmissionCore::new(ctx(), keys(), Direction::ClientToServer);
        assert!(!controls.business_available());
        assert_eq!(controls.initialization_error(), None);
        assert!(controls.prepare_control(b"c").is_ok());
    }
}
