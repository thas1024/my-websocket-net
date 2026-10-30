//! Shared accounting for one authenticated session's sending direction.
//!
//! This is a physical-submission authority, NOT engine retransmission admission
//! or a resident queue permit. Mint a [`BusinessRecord`] once per logical payload
//! and preserve its identity through retention, resealing, fanout and POST retries.
//! Immediately before submitting business records to a carrier, atomically admit
//! the WHOLE physical batch. A successful admission is committed accounting: do
//! not call it speculatively and abandon the body, or refund uncertain I/O errors.
//! Carrier readiness, cancellation, controls and bounded waiting belong to the
//! caller. Empty/control-only submissions do not consume this business budget.
//!
//! The frozen policy is ten seconds, twenty percent of unique original payload,
//! then one nonreplenishing 64 KiB supplement. Sample and batch capacities bound
//! implementation bookkeeping; they are not additional wire-policy thresholds.

pub mod body;
pub mod submission;
pub mod ws;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
// `std::time::Instant` panics on wasm32-unknown-unknown; this alias is the std
// type on native and a `Date.now()` stand-in on wasm32 (src/instant.rs).
use crate::instant::Instant;
use tokio::sync::watch;

const WINDOW: Duration = Duration::from_secs(10);
const INITIAL_BYTES: u64 = 64 * 1024;
const MAX_HISTORY: usize = wsnet_limits::MAX_IN_FLIGHT_RECORDS as usize;
const MAX_BATCH: usize = 64;

/// The frozen lifetime supplement: one nonreplenishing 64 KiB per direction.
///
/// It is `65536` bytes by definition, is never refilled by expiry, retry,
/// rebinding or close, and is deliberately the same number the regular debit
/// floor (`original / 5`) is measured against.
pub const RECOVERY_LIFETIME_BYTES: u64 = INITIAL_BYTES;

/// Fixed bound on live prepared instances/cached envelopes per direction.
///
/// This is the same `64` as the POST batch bound: a single attempt can never
/// carry more records than one framed POST, so the staging ring and the batch
/// bound agree instead of drifting apart.
pub const MAX_STAGED_INSTANCES: usize = MAX_BATCH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetInitError {
    HistoryCapacityExceeded,
    BatchCapacityExceeded,
    EmptyBusinessHistory,
    AllocationFailed,
}

#[derive(Clone, Debug)]
pub struct RecoveryBudget(Arc<Authority>);

#[derive(Debug)]
struct Authority {
    state: Mutex<State>,
    changed: watch::Sender<()>,
    batch_capacity: usize,
    /// Monotonic per-authority business identity counter. It never wraps and is
    /// never reset by expiry, retry or close.
    next_record_id: AtomicU64,
}

/// Opaque, shared identity of ONE logical business payload, not a sealed packet.
/// Cloning preserves its identity, first-submission flag and authority. Never mint
/// another record merely because a packet is resealed or a carrier binds again:
/// a legal Data recovery keeps this exact identity and spends a recovery
/// selection instead.
#[derive(Clone, Debug)]
pub struct BusinessRecord(Arc<Original>);

#[derive(Debug)]
struct Original {
    owner: Arc<Authority>,
    /// Stable immutable business identity, unique within one authority.
    id: u64,
    payload_bytes: u64,
    // Accessed only while owner.state is locked. AtomicBool provides interior
    // mutability without a second lock; it is not a separate admission check.
    submitted: AtomicBool,
}

impl BusinessRecord {
    /// Stable, immutable business identity. Two clones of the same original share
    /// it; a new recovery instance of the same original also shares it.
    pub fn id(&self) -> u64 {
        self.0.id
    }

    pub fn payload_bytes(&self) -> u64 {
        self.0.payload_bytes
    }

    pub fn same_original(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Whether this original has already been committed to a physical attempt.
    pub fn is_submitted(&self) -> bool {
        self.0.submitted.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubmissionCharge {
    pub original_payload: u64,
    pub repeated_payload: u64,
    pub rolling_charge: u64,
    pub initial_charge: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetAdmissionError {
    ForeignAuthority,
    BatchTooLarge,
    CounterOverflow,
    /// A recheck hint, NOT a promise that expiry will make this batch affordable.
    AllowanceExhausted {
        recheck_at: Option<Instant>,
    },
    HistoryFull {
        recheck_at: Option<Instant>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryBudgetSnapshot {
    pub original_payload: u64,
    pub repeated_payload: u64,
    pub rolling_used: u64,
    pub rolling_available: u64,
    /// Remaining nonreplenishing lifetime supplement. Starts at
    /// [`RECOVERY_LIFETIME_BYTES`] and never increases again.
    pub initial_remaining: u64,
    /// The frozen lifetime cap, echoed so a snapshot is self-describing.
    pub lifetime_cap: u64,
    pub history_len: usize,
    pub history_capacity: usize,
    /// How many recovery selections have been consumed. Monotone: no refund and
    /// no close/rebind reset exists.
    pub recovery_spent: u64,
    pub next_change_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Sample {
    at: Instant,
    original_payload: u64,
    repeated_payload: u64,
    rolling_used: u64,
    /// Subset of `original_payload` contributed by reservations that have NOT
    /// reached their final first-DATA/start classification yet.
    ///
    /// It stays inside the aggregates so a pending debit remains visible to
    /// concurrent admission (overdraw prevention), but it is excluded from every
    /// OTHER reservation's unique-original denominator: a body that was frozen and
    /// never handed to a carrier was never FIRST submitted for transmission and
    /// contributes nothing to the ten-second 20% window.
    pending_original: u64,
}

/// Initialized once. Slot storage never grows, shrinks, or reallocates on
/// admission/expiry. The allocator's capacity may exceed the logical limit.
#[derive(Debug)]
struct History {
    slots: Vec<Sample>,
    head: usize,
    len: usize,
}

impl History {
    fn try_new(capacity: usize) -> Result<Self, BudgetInitError> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| BudgetInitError::AllocationFailed)?;
        slots.resize(
            capacity,
            Sample {
                at: Instant::now(),
                original_payload: 0,
                repeated_payload: 0,
                rolling_used: 0,
                pending_original: 0,
            },
        );
        Ok(Self {
            slots,
            head: 0,
            len: 0,
        })
    }

    fn len(&self) -> usize {
        self.len
    }

    fn front(&self) -> Option<&Sample> {
        (self.len != 0).then(|| &self.slots[self.head])
    }

    fn back_index(&self) -> Option<usize> {
        (self.len != 0).then(|| (self.head + self.len - 1) % self.slots.len())
    }

    fn back(&self) -> Option<&Sample> {
        self.back_index().map(|index| &self.slots[index])
    }

    fn pop_front(&mut self) -> Option<Sample> {
        let sample = *self.front()?;
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(sample)
    }

    fn physical(&self, logical: usize) -> usize {
        (self.head + logical) % self.slots.len()
    }

    /// Locates one entry by its timestamp.
    ///
    /// Invariant: every entry has a distinct `at`. Appends require
    /// `back().at != now`, and the clock only moves forward under the accounting
    /// lock (`debug_assert!(now >= back.at)`), so two entries can never share a
    /// timestamp. That is what makes this lookup exact for an out-of-order
    /// rollback, which cannot rely on a stored slot index staying valid.
    fn position_at(&self, at: Instant) -> Option<usize> {
        (0..self.len).find(|&logical| self.slots[self.physical(logical)].at == at)
    }

    /// Removes the entry at a logical position, shifting later entries back one
    /// slot. Bounded by the ring length and allocation-free.
    fn remove_at(&mut self, logical: usize) -> Sample {
        let removed = self.slots[self.physical(logical)];
        for step in logical..self.len.saturating_sub(1) {
            let from = self.physical(step + 1);
            let to = self.physical(step);
            self.slots[to] = self.slots[from];
        }
        self.len -= 1;
        removed
    }
}

/// Only a private, exclusive borrow may cross the synchronous backend boundary.
/// No cloning, exposed ticket, callbacks, notifications or allocation in commit.
///
/// The reserved records are deliberately NOT stored here: the struct is constructed
/// by [`RecoveryBudget::stage_locked`], which already holds the slice, and only the
/// test-only whole-batch settle needs them. Carrying them as a field made the field
/// dead in non-test builds.
struct Staged<'state> {
    state: &'state mut State,
    charge: SubmissionCharge,
    original_total: u64,
    repeated_total: u64,
    rolling_total: u64,
    initial_remaining: u64,
    sample: Option<(usize, Sample, bool)>,
}

impl Staged<'_> {
    /// TEST-ONLY companion to the gate-less submit helper: production settles the
    /// pre-reserved debit through [`Reservation::reanchor`] plus
    /// [`Reservation::commit`] under the sender gate.
    #[cfg(test)]
    fn commit(self, records: &[BusinessRecord]) -> SubmissionCharge {
        if let Some((index, mut sample, append)) = self.sample {
            // This gate-less test helper commits the whole batch here, so this
            // reservation's own new originals leave the uncommitted set before the
            // entry is written. `state.pending_original` never carried them.
            sample.pending_original = sample
                .pending_original
                .saturating_sub(self.charge.original_payload);
            self.state.samples.slots[index] = sample;
            if append {
                self.state.samples.len += 1;
            }
        }
        self.state.original_payload = self.original_total;
        self.state.repeated_payload = self.repeated_total;
        self.state.rolling_used = self.rolling_total;
        self.state.initial_remaining = self.initial_remaining;
        for record in records {
            record.0.submitted.store(true, Ordering::Relaxed);
        }
        self.charge
    }

    /// Applies the pre-reserved debit immediately, without setting the
    /// first-submission flags, and returns the exact inverse needed to settle it.
    ///
    /// A physical attempt needs the reservation to be visible to *concurrent*
    /// admission before the raw backend is touched, and needs an infallible
    /// commit afterwards. Applying here is what makes both true; the flags stay
    /// `false` until the outcome is Accepted/Uncertain, so a definite pre-start
    /// refusal can roll the whole thing back and charge nothing.
    fn apply_reservation(self) -> (SubmissionCharge, SampleUndo) {
        let undo = match self.sample {
            Some((index, sample, append)) => {
                self.state.samples.slots[index] = sample;
                if append {
                    self.state.samples.len += 1;
                }
                // This reservation's own originals are uncommitted, so their debit
                // stays visible in the aggregates but is excluded from every other
                // admission's denominator until a final re-anchor settles it.
                self.state.pending_original = self
                    .state
                    .pending_original
                    .saturating_add(self.charge.original_payload);
                SampleUndo::At(sample.at)
            }
            None => SampleUndo::None,
        };
        self.state.original_payload = self.original_total;
        self.state.repeated_payload = self.repeated_total;
        self.state.rolling_used = self.rolling_total;
        self.state.initial_remaining = self.initial_remaining;
        (self.charge, undo)
    }
}

/// The timestamp of the ring entry a [`Reservation`] wrote into, so a definite
/// pre-start refusal can subtract exactly its own share.
///
/// A stored slot index would go stale: two reservations can be in flight at once
/// and roll back out of order, and an earlier removal shifts later entries. The
/// timestamp is stable and, by the ring invariant, unique.
#[derive(Clone, Copy, Debug, PartialEq)]
enum SampleUndo {
    /// No sample was created (zero-payload business or pure control).
    None,
    /// The reservation contributed its deltas to the entry at this instant.
    At(Instant),
}

/// A pre-reserved, already-applied physical debit.
///
/// It never escapes [`submission::SubmissionCore`]: there is no public staged
/// ticket, no refund method and no way to commit it twice. [`Self::reanchor`]
/// settles the final-instant classification (fallibly, before the irreversible
/// action), [`Self::commit`] then publishes the flags infallibly because the
/// reservation was validated and applied under the accounting lock, and
/// `rollback` restores a definite pre-start refusal.
#[derive(Debug)]
pub(crate) struct Reservation {
    owner: Arc<Authority>,
    charge: SubmissionCharge,
    undo: SampleUndo,
    /// Whether a successful [`Self::reanchor`] has already moved this
    /// reservation's own originals out of the uncommitted set. The promotion is
    /// bookkeeping done BEFORE the irreversible action (under the same sender
    /// gate), so [`Self::commit`] stays infallible and allocation-free.
    promoted: bool,
    /// Advisory flag: the reservation (or a normal expiry in the same call)
    /// changed what a credit waiter would observe.
    needs_publish: bool,
}

impl Reservation {
    /// Re-anchors AND re-classifies the pre-reserved debit at the fresh final
    /// `Instant` `at`, under the caller's sender gate and BEFORE the irreversible
    /// raw start / first DATA.
    ///
    /// The ten-second attribution belongs to `at`, so the rolling-vs-lifetime split
    /// must be the one the window containing `at` funds — never the split computed
    /// at reserve time. A pre-reserved repeat that crosses the window would
    /// otherwise let an original's retired 20% allowance finance a later first
    /// DATA, silently undercharging the nonreplenishing 64 KiB supplement by the
    /// rolling share.
    ///
    /// Classification is also re-derived from the CURRENT first-submission flags of
    /// `records`, not from the freeze-time snapshot: two bodies frozen for the same
    /// original may both have been classified as originals before either reached a
    /// carrier, and only the reservation whose first DATA/start actually commits is
    /// the unique original. Reclassification is monotone in the safe direction
    /// (`submitted` never clears), so credit can only disappear here, never appear.
    ///
    /// * the samples the fresh instant retires are expired first;
    /// * this reservation's own OLD share is excluded from the window's totals
    ///   (whether its entry is still live or was already retired by expiry);
    /// * the unique-original denominator counts only originals that were FIRST
    ///   submitted for transmission in `at`'s window plus THIS batch's own new
    ///   originals; another reservation's still-uncommitted originals are excluded
    ///   (their repeat debits stay visible for overdraw prevention);
    /// * the split is recomputed rolling-first, then the lifetime supplement;
    /// * a split that needs MORE lifetime than remains is refused, and nothing is
    ///   applied: the caller must roll the reservation back (zero start, zero
    ///   charge). The stale split is never retained and no credit is invented.
    /// * a split that needs LESS lifetime releases only this reservation's own
    ///   over-held, still-unstarted debit. That is not a refund of committed
    ///   consumption: expiry still never refills the supplement.
    ///
    /// Moving/re-applying never grows the ring: it coalesces with a same-instant
    /// entry, appends into a free slot, or — in the defensive case where
    /// concurrent admissions filled the ring — folds into the newest entry as a
    /// bounded, conservative debit that expires with that window.
    ///
    /// Returns whether the result is observable to a credit waiter; the caller
    /// publishes that wake only after releasing the gate.
    pub(crate) fn reanchor(
        &mut self,
        at: Instant,
        records: &[BusinessRecord],
    ) -> Result<bool, BudgetAdmissionError> {
        let (fresh_original, fresh_repeated) = classify_batch(records)?;
        if self.charge == SubmissionCharge::default() && fresh_original == 0 && fresh_repeated == 0
        {
            // Zero-debit reservation (zero-payload business or pure control): no
            // window, no split and no supplement hold to reclassify.
            return Ok(false);
        }
        // Lock order is always sender gate -> budget; the reverse never occurs.
        let mut state = self.owner.state.lock().expect("recovery budget poisoned");
        debug_assert!(state.samples.back().is_none_or(|s| at >= s.at));
        // The fresh instant may have retired samples the pre-reserve counted on.
        let expired = state.expire(at);
        let reserved_at = match self.undo {
            SampleUndo::At(reserved_at) => Some(reserved_at),
            SampleUndo::None => None,
        };
        let live = reserved_at.and_then(|reserved_at| state.samples.position_at(reserved_at));
        // Window-local totals with this reservation's own OLD share excluded.
        let (base_original, base_repeated, base_rolling) = if live.is_some() {
            (
                state
                    .original_payload
                    .saturating_sub(self.charge.original_payload),
                state
                    .repeated_payload
                    .saturating_sub(self.charge.repeated_payload),
                state
                    .rolling_used
                    .saturating_sub(self.charge.rolling_charge),
            )
        } else {
            // Expiry already removed this reservation's share from the scalars.
            (
                state.original_payload,
                state.repeated_payload,
                state.rolling_used,
            )
        };
        // Unique-original denominator: originals already FIRST submitted in this
        // window, plus only THIS batch's fresh originals. Pending originals of other
        // reservations stay visible in the aggregates but fund no rolling credit.
        let committed_base = state
            .original_payload
            .saturating_sub(state.pending_original);
        // A promoted reservation's own originals already sit in `committed_base`;
        // exclude them here and add the freshly classified count instead.
        let own_counted = if self.promoted && live.is_some() {
            self.charge.original_payload
        } else {
            0
        };
        let window_original = committed_base
            .saturating_sub(own_counted)
            .checked_add(fresh_original)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        let fresh_rolling = fresh_repeated.min((window_original / 5).saturating_sub(base_rolling));
        let fresh_initial = fresh_repeated - fresh_rolling;
        let fresh = SubmissionCharge {
            original_payload: fresh_original,
            repeated_payload: fresh_repeated,
            rolling_charge: fresh_rolling,
            initial_charge: fresh_initial,
        };
        // Every fallible check runs BEFORE any debit mutation, so a refusal leaves
        // the reservation holding exactly its original debit for the caller to roll
        // back: definite refusal, zero physical charge. Expiry above is the normal
        // consequence of observing the fresh instant, not a charge.
        let target_original = base_original
            .checked_add(fresh.original_payload)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        let target_repeated = base_repeated
            .checked_add(fresh.repeated_payload)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        let target_rolling = base_rolling
            .checked_add(fresh.rolling_charge)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        let target_initial = if fresh_initial > self.charge.initial_charge {
            let extra = fresh_initial - self.charge.initial_charge;
            if extra > state.initial_remaining {
                return Err(BudgetAdmissionError::AllowanceExhausted {
                    recheck_at: state.next_change_at(),
                });
            }
            state.initial_remaining - extra
        } else {
            state.initial_remaining + (self.charge.initial_charge - fresh_initial)
        };
        // ---- infallible from here: no allocation, no new guard, no I/O ----
        // This reservation's own claim leaves the uncommitted set as soon as its
        // final classification is settled. The irreversible action follows under
        // this same gate, and a `NotStarted` rollback undoes the promotion.
        let own_pending = if self.promoted {
            0
        } else {
            self.charge.original_payload
        };
        if let Some(logical) = live {
            detach_sample(&mut state, logical, self.charge, own_pending);
        }
        let stamped_at = insert_sample(&mut state, at, fresh, 0);
        if live.is_some() {
            state.pending_original = state.pending_original.saturating_sub(own_pending);
        }
        state.original_payload = target_original;
        state.repeated_payload = target_repeated;
        state.rolling_used = target_rolling;
        state.initial_remaining = target_initial;
        let changed = expired
            || fresh != self.charge
            || !matches!(self.undo, SampleUndo::At(previous) if previous == stamped_at);
        drop(state);
        self.charge = fresh;
        self.undo = SampleUndo::At(stamped_at);
        self.promoted = true;
        self.needs_publish |= changed;
        Ok(changed)
    }

    /// Infallible settlement of an already re-anchored reservation: publishes the
    /// first-submission flags and returns the committed charge.
    ///
    /// The caller MUST have settled the classification through [`Self::reanchor`]
    /// under the same sender gate first (for a pre-start refusal) or before the
    /// irreversible action. This step takes no lock, allocates nothing and cannot
    /// fail, which is what keeps a successful raw start billed exactly once.
    pub(crate) fn commit(self, records: &[BusinessRecord]) -> SubmissionCharge {
        for record in records {
            record.0.submitted.store(true, Ordering::Relaxed);
        }
        self.charge
    }

    /// Undoes a definite "not started" attempt. Nothing is refunded to the
    /// lifetime/rolling ledgers beyond exactly what this reservation took, and a
    /// packet number already allocated is NEVER returned (allocation is
    /// irreversible).
    ///
    /// Out-of-order safe: the ring entry is located by its timestamp, and only
    /// this reservation's own deltas are removed. If the ten-second window
    /// already retired that entry, its aggregates are already gone and nothing is
    /// subtracted.
    ///
    /// Returns whether the restoration changed what a credit waiter would observe.
    /// It NEVER publishes a wake: callers that hold the sender gate must publish
    /// only after releasing it.
    pub(crate) fn rollback(self) -> bool {
        if self.charge == SubmissionCharge::default() {
            return false;
        }
        let mut state = self.owner.state.lock().expect("recovery budget poisoned");
        // Own original claim is still uncommitted only if no final re-anchor
        // promoted it; a promoted claim already left the pending set.
        let own_pending = if self.promoted {
            0
        } else {
            self.charge.original_payload
        };
        let mut subtract_scalars = true;
        if let SampleUndo::At(at) = self.undo {
            match state.samples.position_at(at) {
                Some(logical) => {
                    let physical = state.samples.physical(logical);
                    let entry = state.samples.slots[physical];
                    if entry.original_payload == self.charge.original_payload
                        && entry.repeated_payload == self.charge.repeated_payload
                        && entry.rolling_used == self.charge.rolling_charge
                    {
                        state.samples.remove_at(logical);
                    } else {
                        // A same-instant reservation coalesced into this entry
                        // after ours; remove only our share.
                        state.samples.slots[physical] = Sample {
                            at: entry.at,
                            original_payload: entry
                                .original_payload
                                .saturating_sub(self.charge.original_payload),
                            repeated_payload: entry
                                .repeated_payload
                                .saturating_sub(self.charge.repeated_payload),
                            rolling_used: entry
                                .rolling_used
                                .saturating_sub(self.charge.rolling_charge),
                            pending_original: entry.pending_original.saturating_sub(own_pending),
                        };
                    }
                    state.pending_original = state.pending_original.saturating_sub(own_pending);
                }
                None => subtract_scalars = false,
            }
        }
        if subtract_scalars {
            state.original_payload = state
                .original_payload
                .saturating_sub(self.charge.original_payload);
            state.repeated_payload = state
                .repeated_payload
                .saturating_sub(self.charge.repeated_payload);
            state.rolling_used = state
                .rolling_used
                .saturating_sub(self.charge.rolling_charge);
        }
        // The lifetime supplement only ever decreases and is never refilled by
        // expiry, so restoring exactly this debit is unconditional.
        state.initial_remaining = state
            .initial_remaining
            .saturating_add(self.charge.initial_charge);
        true
    }
}

/// Classifies a whole physical batch from the CURRENT first-submission flags.
///
/// The first occurrence of each distinct original is an original unless it has
/// already been committed; every later alias is a repeated physical submission.
/// Both `stage_locked` (pre-reserve) and [`Reservation::reanchor`] (final gate)
/// use this one rule, so a body whose identity was committed by a sibling between
/// freeze and handoff is re-classified as a repeat instead of inventing a second
/// unique original.
fn classify_batch(records: &[BusinessRecord]) -> Result<(u64, u64), BudgetAdmissionError> {
    let mut original_payload = 0u64;
    let mut repeated_payload = 0u64;
    for (index, record) in records.iter().enumerate() {
        let first_of_its_identity = !records[..index]
            .iter()
            .any(|prior| record.same_original(prior));
        if first_of_its_identity && !record.0.submitted.load(Ordering::Relaxed) {
            original_payload = original_payload
                .checked_add(record.0.payload_bytes)
                .ok_or(BudgetAdmissionError::CounterOverflow)?;
        } else {
            repeated_payload = repeated_payload
                .checked_add(record.0.payload_bytes)
                .ok_or(BudgetAdmissionError::CounterOverflow)?;
        }
    }
    Ok((original_payload, repeated_payload))
}

/// Removes exactly one reservation's own deltas from the ring entry at `logical`.
///
/// The scalar aggregates are deliberately untouched: [`Reservation::reanchor`]
/// *moves* the charge to its final instant rather than refunding it, so only the
/// time window — not the ledger total — may change position. `pending` is the
/// reservation's still-uncommitted original share at that entry.
fn detach_sample(state: &mut State, logical: usize, charge: SubmissionCharge, pending: u64) {
    let physical = state.samples.physical(logical);
    let entry = state.samples.slots[physical];
    if entry.original_payload == charge.original_payload
        && entry.repeated_payload == charge.repeated_payload
        && entry.rolling_used == charge.rolling_charge
    {
        state.samples.remove_at(logical);
    } else {
        // A same-instant reservation coalesced into this entry after ours: remove
        // only our share.
        state.samples.slots[physical] = Sample {
            at: entry.at,
            original_payload: entry
                .original_payload
                .saturating_sub(charge.original_payload),
            repeated_payload: entry
                .repeated_payload
                .saturating_sub(charge.repeated_payload),
            rolling_used: entry.rolling_used.saturating_sub(charge.rolling_charge),
            pending_original: entry.pending_original.saturating_sub(pending),
        };
    }
}

/// Adds one reservation's deltas to the ring stamped at `at`, WITHOUT touching the
/// scalar aggregates. Allocation-free and bounded by the configured history.
///
/// `pending` is the uncommitted-original share this reservation contributes to the
/// entry. Returns the timestamp actually stamped: normally `at`, but the defensive
/// full-ring fallback folds into the newest live entry instead, and the caller
/// needs that exact instant for its rollback inverse.
fn insert_sample(
    state: &mut State,
    at: Instant,
    charge: SubmissionCharge,
    pending: u64,
) -> Instant {
    if state.samples.back().is_some_and(|s| s.at == at) {
        let index = state
            .samples
            .back_index()
            .expect("a coalescing back entry exists");
        let last = state.samples.slots[index];
        state.samples.slots[index] = Sample {
            at: last.at,
            original_payload: last
                .original_payload
                .saturating_add(charge.original_payload),
            repeated_payload: last
                .repeated_payload
                .saturating_add(charge.repeated_payload),
            rolling_used: last.rolling_used.saturating_add(charge.rolling_charge),
            pending_original: last.pending_original.saturating_add(pending),
        };
        at
    } else if state.samples.len < state.history_capacity {
        let index = state.samples.physical(state.samples.len);
        state.samples.slots[index] = Sample {
            at,
            original_payload: charge.original_payload,
            repeated_payload: charge.repeated_payload,
            rolling_used: charge.rolling_charge,
            pending_original: pending,
        };
        state.samples.len += 1;
        at
    } else if let Some(index) = state.samples.back_index() {
        // Conservative fallback: keep the accepted charge visible in the newest
        // live entry rather than losing it.
        let last = state.samples.slots[index];
        state.samples.slots[index] = Sample {
            at: last.at,
            original_payload: last
                .original_payload
                .saturating_add(charge.original_payload),
            repeated_payload: last
                .repeated_payload
                .saturating_add(charge.repeated_payload),
            rolling_used: last.rolling_used.saturating_add(charge.rolling_charge),
            pending_original: last.pending_original.saturating_add(pending),
        };
        last.at
    } else {
        // Empty ring with no capacity: unreachable for a non-zero charge (admission
        // refuses a first sample when the configured history cannot hold one).
        at
    }
}

/// One non-refundable recovery selection for a retained business original.
///
/// There is deliberately no `refund`/`cancel`/`release` method: dropping an
/// unused selection spends it rather than returning it, and nothing in the
/// budget resets the spend counter on close, rebind or retry.
#[derive(Debug)]
pub struct RecoverySelection {
    owner: Arc<Authority>,
    record_id: u64,
}

/// Evidence that one recovery selection was spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoverySpend {
    /// Identity of the retained original the selection belonged to.
    pub record_id: u64,
}

impl RecoverySelection {
    pub fn record_id(&self) -> u64 {
        self.record_id
    }

    /// Consumes the selection. Value semantics make a second consume impossible;
    /// the only accounting effect is a monotone spend counter.
    pub fn consume(self) -> RecoverySpend {
        let mut state = self.owner.state.lock().expect("recovery budget poisoned");
        state.recovery_spent = state.recovery_spent.saturating_add(1);
        RecoverySpend {
            record_id: self.record_id,
        }
    }
}

#[derive(Debug)]
struct State {
    samples: History,
    history_capacity: usize,
    original_payload: u64,
    repeated_payload: u64,
    rolling_used: u64,
    initial_remaining: u64,
    /// Sum of every live entry's `pending_original`: originals that are reserved
    /// but not yet classified by a final first-DATA/start gate. They remain in
    /// `original_payload` (visible debit) but are excluded from other admissions'
    /// unique-original denominator.
    pending_original: u64,
    /// Monotone count of consumed recovery selections.
    recovery_spent: u64,
}

impl State {
    fn expire(&mut self, now: Instant) -> bool {
        let mut changed = false;
        while self
            .samples
            .front()
            .is_some_and(|s| now.duration_since(s.at) >= WINDOW)
        {
            let sample = self.samples.pop_front().expect("front was present");
            self.original_payload -= sample.original_payload;
            self.repeated_payload -= sample.repeated_payload;
            self.rolling_used -= sample.rolling_used;
            // The uncommitted share expires with its window: it never financed a
            // handoff, so it leaves the pending set too.
            self.pending_original -= sample.pending_original;
            // Never restore initial allowance or clear Original.submitted. The
            // recovery spend counter is likewise untouched: expiry is not a refund.
            changed = true;
        }
        changed
    }

    fn next_change_at(&self) -> Option<Instant> {
        self.samples.front().and_then(|s| s.at.checked_add(WINDOW))
    }

    fn snapshot(&self) -> RecoveryBudgetSnapshot {
        RecoveryBudgetSnapshot {
            original_payload: self.original_payload,
            repeated_payload: self.repeated_payload,
            rolling_used: self.rolling_used,
            rolling_available: (self.original_payload / 5).saturating_sub(self.rolling_used),
            initial_remaining: self.initial_remaining,
            lifetime_cap: INITIAL_BYTES,
            history_len: self.samples.len(),
            history_capacity: self.history_capacity,
            recovery_spent: self.recovery_spent,
            next_change_at: self.next_change_at(),
        }
    }
}

impl RecoveryBudget {
    /// Creates one authority. Clone it across carriers and bindings; construct a
    /// new authority only for a new authenticated session/sending direction.
    pub fn new(history_capacity: usize, batch_capacity: usize) -> Self {
        Self::try_new(history_capacity, batch_capacity)
            .expect("invalid or unavailable recovery budget storage")
    }

    /// Allocate all timestamp slots before a sender can prepare/start anything.
    /// H=0 is permitted only for the low-level controls-only authority; production
    /// configuration should use `from_resident_limits` to reject unusable credit.
    pub fn try_new(
        history_capacity: usize,
        batch_capacity: usize,
    ) -> Result<Self, BudgetInitError> {
        if history_capacity > MAX_HISTORY {
            return Err(BudgetInitError::HistoryCapacityExceeded);
        }
        if batch_capacity > MAX_BATCH {
            return Err(BudgetInitError::BatchCapacityExceeded);
        }
        let samples = History::try_new(history_capacity)?;
        let (changed, _) = watch::channel(());
        Ok(Self(Arc::new(Authority {
            state: Mutex::new(State {
                samples,
                history_capacity,
                original_payload: 0,
                repeated_payload: 0,
                rolling_used: 0,
                initial_remaining: INITIAL_BYTES,
                pending_original: 0,
                recovery_spent: 0,
            }),
            changed,
            batch_capacity,
            next_record_id: AtomicU64::new(0),
        })))
    }

    /// Size from the effective data-resident allowance, not wire-window bytes.
    /// This does not reserve the engine's resident permits or wire the carriers.
    pub fn from_resident_limits(
        session_bytes: usize,
        queue_bytes: usize,
        control_reserve: usize,
        business_enabled: bool,
    ) -> Result<Self, BudgetInitError> {
        let effective = session_bytes
            .min(queue_bytes)
            .saturating_sub(control_reserve);
        let history_capacity = (effective / std::mem::size_of::<Sample>()).min(MAX_HISTORY);
        if business_enabled && history_capacity == 0 {
            return Err(BudgetInitError::EmptyBusinessHistory);
        }
        Self::try_new(history_capacity, MAX_BATCH)
    }

    /// No credit is created by minting or cloning provenance. Zero-byte business
    /// payload is valid but cannot fund recovery or create a timestamp sample.
    /// The returned identity is stable and unique for this authority.
    ///
    /// Crate-internal on purpose: business identity is minted by the session's
    /// [`submission::SubmissionCore`] (the engine's typed API), never by a carrier
    /// from bytes it happens to hold.
    pub(crate) fn new_record(&self, payload_bytes: u64) -> BusinessRecord {
        let id = self.0.next_record_id.fetch_add(1, Ordering::Relaxed);
        BusinessRecord(Arc::new(Original {
            owner: Arc::clone(&self.0),
            id,
            payload_bytes,
            submitted: AtomicBool::new(false),
        }))
    }

    /// Whether this record was minted by this authority.
    pub(crate) fn owns_record(&self, record: &BusinessRecord) -> bool {
        Arc::ptr_eq(&self.0, &record.0.owner)
    }

    /// Mints one non-refundable recovery selection for a retained original.
    ///
    /// Selection and original must belong to this authority; a foreign pair is
    /// refused rather than silently credited.
    pub fn new_recovery_selection(
        &self,
        record: &BusinessRecord,
    ) -> Result<RecoverySelection, BudgetAdmissionError> {
        if !Arc::ptr_eq(&self.0, &record.0.owner) {
            return Err(BudgetAdmissionError::ForeignAuthority);
        }
        Ok(RecoverySelection {
            owner: Arc::clone(&self.0),
            record_id: record.0.id,
        })
    }

    /// Publishes a credit-change wake. Callers that hold a synchronous sender
    /// gate MUST call this only after releasing it; the gate must never contain a
    /// wake or a permit drop.
    pub(crate) fn publish_change(&self) {
        self.0.changed.send_replace(());
    }

    /// Subscribe BEFORE checking admission. A watcher plus next_change_at and
    /// external closure/cancellation avoids lost credit wakeups or polling loops.
    /// Drop watch borrow guards before calling this authority: publication may
    /// need the watch write lock, although it never holds the authority lock.
    /// The authority starts no tasks and keeps no session or original alive.
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.0.changed.subscribe()
    }

    /// Whole-batch admission without a sender gate.
    ///
    /// TEST-ONLY: the frozen transaction is `SubmissionCore::prepare`/`start`, and a
    /// gate-less submit reachable from a carrier would let any holder of the budget
    /// commit a record with no physical backend and no gate (review F5). Gating it
    /// out of non-test builds removes that escape entirely rather than widening it.
    #[cfg(test)]
    pub(crate) fn try_submit(
        &self,
        records: &[BusinessRecord],
    ) -> Result<SubmissionCharge, BudgetAdmissionError> {
        self.submit_with_clock(records, Instant::now)
    }

    pub fn snapshot(&self) -> RecoveryBudgetSnapshot {
        self.snapshot_with_clock(Instant::now)
    }

    /// Gate-less whole-batch admission helper.
    ///
    /// TEST-ONLY: production admission is [`Self::reserve_with_clock`] plus
    /// [`Reservation::reanchor`] and [`Reservation::commit`], all driven by the
    /// sender gate. Keeping this out of non-test builds is what removes the F5
    /// escape instead of hiding it.
    #[cfg(test)]
    fn submit_with_clock(
        &self,
        records: &[BusinessRecord],
        clock: impl FnOnce() -> Instant,
    ) -> Result<SubmissionCharge, BudgetAdmissionError> {
        self.validate(records)?;
        let (result, changed) = {
            let mut state = self.0.state.lock().expect("recovery budget poisoned");
            // Capture AFTER acquiring the shared lock: concurrent callers cannot
            // insert backdated samples or age credit while waiting for admission.
            let now = clock();
            debug_assert!(state.samples.back().is_none_or(|s| now >= s.at));
            let expired = state.expire(now);
            let result = self
                .stage_locked(&mut state, records, now)
                .map(|staged| staged.commit(records));
            let changed = expired || result.as_ref().is_ok_and(|r| r.original_payload != 0);
            (result, changed)
        };
        // Never invert the authority/watch locks. Publish even when admission
        // failed after normal expiry, but only AFTER releasing the state mutex.
        if changed {
            self.0.changed.send_replace(());
        }
        result
    }

    /// Pre-reserves one physical attempt's whole batch and applies the debit
    /// immediately, returning the private inverse needed to settle it, plus
    /// whether a credit wake is due after the caller releases its gate.
    ///
    /// Unlike the gate-less test helper, this never publishes a credit wake: the
    /// caller holds a synchronous sender gate and must not wake or drop permits
    /// inside it. It calls [`Self::publish_change`] after releasing the gate when
    /// the second element is `true`.
    pub(crate) fn reserve_with_clock(
        &self,
        records: &[BusinessRecord],
        clock: impl FnOnce() -> Instant,
    ) -> (Result<Reservation, BudgetAdmissionError>, bool) {
        if let Err(error) = self.validate(records) {
            return (Err(error), false);
        }
        let mut state = self.0.state.lock().expect("recovery budget poisoned");
        // Capture AFTER acquiring the shared lock: concurrent callers cannot
        // insert backdated samples or age credit while waiting for admission.
        let now = clock();
        debug_assert!(state.samples.back().is_none_or(|s| now >= s.at));
        let expired = state.expire(now);
        let result = match self.stage_locked(&mut state, records, now) {
            Ok(staged) => {
                let (charge, undo) = staged.apply_reservation();
                let needs_publish =
                    expired || charge.original_payload != 0 || charge.repeated_payload != 0;
                Ok(Reservation {
                    owner: Arc::clone(&self.0),
                    charge,
                    undo,
                    promoted: false,
                    needs_publish,
                })
            }
            Err(error) => Err(error),
        };
        drop(state);
        // Expiry that happened under the lock is visible to waiters even when the
        // attempt itself was refused; that is a recheck hint, not a promise.
        let publish = expired || result.as_ref().is_ok_and(|r| r.needs_publish);
        (result, publish)
    }

    fn snapshot_with_clock(&self, clock: impl FnOnce() -> Instant) -> RecoveryBudgetSnapshot {
        let (snapshot, changed) = {
            let mut state = self.0.state.lock().expect("recovery budget poisoned");
            let now = clock();
            debug_assert!(state.samples.back().is_none_or(|s| now >= s.at));
            let changed = state.expire(now);
            (state.snapshot(), changed)
        };
        if changed {
            self.0.changed.send_replace(());
        }
        snapshot
    }

    fn validate(&self, records: &[BusinessRecord]) -> Result<(), BudgetAdmissionError> {
        if records.len() > self.0.batch_capacity {
            return Err(BudgetAdmissionError::BatchTooLarge);
        }
        if records.iter().any(|r| !Arc::ptr_eq(&self.0, &r.0.owner)) {
            return Err(BudgetAdmissionError::ForeignAuthority);
        }
        Ok(())
    }

    fn stage_locked<'state>(
        &self,
        state: &'state mut State,
        records: &[BusinessRecord],
        now: Instant,
    ) -> Result<Staged<'state>, BudgetAdmissionError> {
        self.validate(records)?;
        // At most 64 records: bounded prefix scans allocate nothing. All aliases
        // after the first occurrence are repeated physical business submissions.
        let (original_payload, repeated_payload) = classify_batch(records)?;
        let mut charge = SubmissionCharge {
            original_payload,
            repeated_payload,
            ..SubmissionCharge::default()
        };
        let original_total = state
            .original_payload
            .checked_add(charge.original_payload)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        let repeated_total = state
            .repeated_payload
            .checked_add(charge.repeated_payload)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        // Only originals that were FIRST submitted for transmission in this window
        // fund the repeat 20%, plus this whole batch's own new originals. Another
        // reservation's still-uncommitted original stays visible in
        // `original_payload` but must not donate rolling credit to this attempt.
        let committed_original = state
            .original_payload
            .saturating_sub(state.pending_original);
        let window_original = committed_original
            .checked_add(charge.original_payload)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        let available = (window_original / 5).saturating_sub(state.rolling_used);
        charge.rolling_charge = charge.repeated_payload.min(available);
        charge.initial_charge = charge.repeated_payload - charge.rolling_charge;
        if charge.initial_charge > state.initial_remaining {
            return Err(BudgetAdmissionError::AllowanceExhausted {
                recheck_at: state.next_change_at(),
            });
        }
        let has_sample = charge.original_payload != 0 || charge.repeated_payload != 0;
        let coalesces = state.samples.back().is_some_and(|s| s.at == now);
        if has_sample && !coalesces && state.samples.len() >= state.history_capacity {
            return Err(BudgetAdmissionError::HistoryFull {
                recheck_at: state.next_change_at(),
            });
        }
        let rolling_total = state
            .rolling_used
            .checked_add(charge.rolling_charge)
            .ok_or(BudgetAdmissionError::CounterOverflow)?;
        // Validate the exact destination and every scalar BEFORE backend start.
        // Exclusive ownership of State prevents expiry/another start invalidating
        // this plan. Dropping it has no debit, flag, notification or Drop hook.
        let sample = if !has_sample {
            None
        } else if coalesces {
            let index = state
                .samples
                .back_index()
                .expect("coalescing existing sample");
            let last = state.samples.slots[index];
            Some((
                index,
                Sample {
                    at: now,
                    original_payload: last
                        .original_payload
                        .checked_add(charge.original_payload)
                        .ok_or(BudgetAdmissionError::CounterOverflow)?,
                    repeated_payload: last
                        .repeated_payload
                        .checked_add(charge.repeated_payload)
                        .ok_or(BudgetAdmissionError::CounterOverflow)?,
                    rolling_used: last
                        .rolling_used
                        .checked_add(charge.rolling_charge)
                        .ok_or(BudgetAdmissionError::CounterOverflow)?,
                    pending_original: last
                        .pending_original
                        .checked_add(charge.original_payload)
                        .ok_or(BudgetAdmissionError::CounterOverflow)?,
                },
                false,
            ))
        } else {
            let index = (state.samples.head + state.samples.len) % state.samples.slots.len();
            Some((
                index,
                Sample {
                    at: now,
                    original_payload: charge.original_payload,
                    repeated_payload: charge.repeated_payload,
                    rolling_used: charge.rolling_charge,
                    pending_original: charge.original_payload,
                },
                true,
            ))
        };
        let initial_remaining = state.initial_remaining - charge.initial_charge;
        Ok(Staged {
            state,
            charge,
            original_total,
            repeated_total,
            rolling_total,
            initial_remaining,
            sample,
        })
    }

    #[cfg(test)]
    fn submit_at(
        &self,
        records: &[BusinessRecord],
        now: Instant,
    ) -> Result<SubmissionCharge, BudgetAdmissionError> {
        self.submit_with_clock(records, || now)
    }

    #[cfg(test)]
    fn snapshot_at(&self, now: Instant) -> RecoveryBudgetSnapshot {
        self.snapshot_with_clock(|| now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const B: u64 = INITIAL_BYTES;

    #[test]
    fn rolling_first_then_once_only_initial_and_no_clone_or_expiry_reset() {
        let budget = RecoveryBudget::new(32, 32);
        let bound_again = budget.clone();
        let now = Instant::now();
        let warmup = budget.new_record(4 * B);
        let block = budget.new_record(B);
        let repeated = block.clone();
        assert!(block.same_original(&repeated));
        assert_eq!(
            budget
                .submit_at(&[warmup, block.clone()], now)
                .unwrap()
                .original_payload,
            5 * B
        );
        let first = bound_again
            .submit_at(std::slice::from_ref(&repeated), now)
            .unwrap();
        assert_eq!((first.rolling_charge, first.initial_charge), (B, 0));
        assert_eq!(budget.snapshot_at(now).initial_remaining, B);
        let second = budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        assert_eq!((second.rolling_charge, second.initial_charge), (0, B));
        let before = budget.snapshot_at(now);
        assert!(matches!(
            budget.submit_at(&[repeated], now),
            Err(BudgetAdmissionError::AllowanceExhausted { .. })
        ));
        assert_eq!(budget.snapshot_at(now), before);
        let expired = now + WINDOW;
        let after = bound_again.snapshot_at(expired);
        assert_eq!(
            (
                after.original_payload,
                after.repeated_payload,
                after.initial_remaining
            ),
            (0, 0, 0)
        );
        assert!(matches!(
            budget.submit_at(&[block], expired),
            Err(BudgetAdmissionError::AllowanceExhausted { .. })
        ));
        assert_eq!(budget.snapshot_at(expired).original_payload, 0);
        let fresh = budget.new_record(B);
        budget
            .submit_at(std::slice::from_ref(&fresh), expired)
            .unwrap();
        assert!(matches!(
            budget.submit_at(std::slice::from_ref(&fresh), expired),
            Err(BudgetAdmissionError::AllowanceExhausted { .. })
        ));
        budget
            .submit_at(&[budget.new_record(4 * B)], expired)
            .unwrap();
        let receipt = budget.submit_at(&[fresh], expired).unwrap();
        assert_eq!((receipt.rolling_charge, receipt.initial_charge), (B, 0));
    }

    #[test]
    fn exact_expiry_does_not_clear_later_regular_debits_or_refill_initial() {
        let budget = RecoveryBudget::new(32, 32);
        let now = Instant::now();
        let block = budget.new_record(1000);
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        let receipt = budget
            .submit_at(std::slice::from_ref(&block), now + Duration::from_secs(1))
            .unwrap();
        assert_eq!((receipt.rolling_charge, receipt.initial_charge), (200, 800));
        let almost = budget.snapshot_at(now + WINDOW - Duration::from_nanos(1));
        assert_eq!((almost.original_payload, almost.rolling_used), (1000, 200));
        let boundary = budget.snapshot_at(now + WINDOW);
        assert_eq!(
            (
                boundary.original_payload,
                boundary.rolling_used,
                boundary.rolling_available
            ),
            (0, 200, 0)
        );
        assert_eq!(boundary.repeated_payload, 1000);
        assert_eq!(boundary.initial_remaining, B - 800);
        let drained = budget.snapshot_at(now + Duration::from_secs(11));
        assert_eq!(
            (
                drained.history_len,
                drained.rolling_used,
                drained.initial_remaining
            ),
            (0, 0, B - 800)
        );
        assert_eq!(drained.repeated_payload, 0);
        let old = budget
            .submit_at(&[block], now + Duration::from_secs(11))
            .unwrap();
        assert_eq!((old.original_payload, old.initial_charge), (0, 1000));
        // A repeat admitted AFTER the original's ten-second window retired it must
        // draw nothing from that retired 20% allowance: the whole charge comes from
        // the one-time supplement, and the classification (not just a moved
        // timestamp) is observable here.
        assert_eq!(
            (old.rolling_charge, old.initial_charge),
            (0, 1000),
            "an expired original may not finance a later repeat"
        );
        assert_eq!(
            budget
                .snapshot_at(now + Duration::from_secs(11))
                .initial_remaining,
            B - 800 - 1000,
            "the late repeat spends only the nonreplenishing supplement"
        );
    }

    #[test]
    fn startup_funded_bytes_are_not_charged_again_against_new_regular_credit() {
        let budget = RecoveryBudget::new(16, 16);
        let now = Instant::now();
        let block = budget.new_record(1000);
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        let first = budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        assert_eq!((first.rolling_charge, first.initial_charge), (200, 800));
        budget.submit_at(&[budget.new_record(4000)], now).unwrap();
        let second = budget.submit_at(&[block], now).unwrap();
        assert_eq!((second.rolling_charge, second.initial_charge), (800, 200));
        let state = budget.snapshot_at(now);
        assert_eq!(
            (
                state.repeated_payload,
                state.rolling_used,
                state.initial_remaining
            ),
            (2000, 1000, B - 1000)
        );
    }

    #[test]
    fn same_record_aliases_inside_one_batch_are_extra() {
        let budget = RecoveryBudget::new(4, 4);
        let now = Instant::now();
        let block = budget.new_record(B);
        let charge = budget.submit_at(&[block.clone(), block], now).unwrap();
        assert_eq!(
            charge,
            SubmissionCharge {
                original_payload: B,
                repeated_payload: B,
                rolling_charge: B / 5,
                initial_charge: B - B / 5,
            }
        );
        assert_eq!(budget.snapshot_at(now).history_len, 1);
    }

    #[test]
    fn unaffordable_mixed_batch_neither_credits_original_nor_spends_allowance() {
        let budget = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        let old = budget.new_record(10 * B);
        budget.submit_at(std::slice::from_ref(&old), now).unwrap();
        let fresh = budget.new_record(1);
        let before = budget.snapshot_at(now);
        assert!(matches!(
            budget.submit_at(&[fresh.clone(), old], now),
            Err(BudgetAdmissionError::AllowanceExhausted { .. })
        ));
        assert_eq!(budget.snapshot_at(now), before);
        assert!(!fresh.0.submitted.load(Ordering::Relaxed));
        assert_eq!(budget.submit_at(&[fresh], now).unwrap().original_payload, 1);
    }

    #[test]
    fn bounded_history_rejects_without_marking_or_discarding_live_samples() {
        let budget = RecoveryBudget::new(1, 8);
        let now = Instant::now();
        budget.submit_at(&[budget.new_record(100)], now).unwrap();
        let fresh = budget.new_record(200);
        let later = now + Duration::from_secs(1);
        let before = budget.snapshot_at(later);
        for _ in 0..100 {
            assert_eq!(
                budget.submit_at(std::slice::from_ref(&fresh), later),
                Err(BudgetAdmissionError::HistoryFull {
                    recheck_at: Some(now + WINDOW)
                })
            );
        }
        assert_eq!(budget.snapshot_at(later), before);
        assert!(!fresh.0.submitted.load(Ordering::Relaxed));
        assert_eq!(
            budget
                .submit_at(&[fresh], now + WINDOW)
                .unwrap()
                .original_payload,
            200
        );
        assert_eq!(budget.snapshot_at(now + WINDOW).history_len, 1);
    }

    #[test]
    fn foreign_direction_oversized_batch_and_overflow_are_atomic_errors() {
        let outgoing = RecoveryBudget::new(8, 2);
        let incoming = RecoveryBudget::new(8, 2);
        let now = Instant::now();
        let foreign = incoming.new_record(1000);
        let own = outgoing.new_record(1);
        let before = outgoing.snapshot_at(now);
        assert_eq!(
            outgoing.submit_at(&[own.clone(), foreign], now),
            Err(BudgetAdmissionError::ForeignAuthority)
        );
        assert_eq!(
            outgoing.submit_at(&[own.clone(), own.clone(), own.clone()], now),
            Err(BudgetAdmissionError::BatchTooLarge)
        );
        let huge = outgoing.new_record(u64::MAX);
        assert_eq!(
            outgoing.submit_at(&[huge.clone(), own.clone()], now),
            Err(BudgetAdmissionError::CounterOverflow)
        );
        assert_eq!(outgoing.snapshot_at(now), before);
        assert!(!own.0.submitted.load(Ordering::Relaxed));
        assert!(!huge.0.submitted.load(Ordering::Relaxed));
    }

    #[test]
    fn opposite_direction_originals_cannot_fund_repeats() {
        let outgoing = RecoveryBudget::new(8, 8);
        let incoming = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        let block = outgoing.new_record(B);
        outgoing
            .submit_at(std::slice::from_ref(&block), now)
            .unwrap();
        incoming
            .submit_at(&[incoming.new_record(4 * B)], now)
            .unwrap();
        let charge = outgoing
            .submit_at(std::slice::from_ref(&block), now)
            .unwrap();
        assert_eq!(
            (charge.rolling_charge, charge.initial_charge),
            (B / 5, B - B / 5)
        );
        assert!(matches!(
            outgoing.submit_at(&[block], now),
            Err(BudgetAdmissionError::AllowanceExhausted { .. })
        ));
        assert_eq!(outgoing.snapshot_at(now).original_payload, B);
        assert_eq!(incoming.snapshot_at(now).original_payload, 4 * B);
    }

    #[test]
    fn private_stage_drop_is_not_a_submission_and_commit_is_whole_batch() {
        let budget = RecoveryBudget::new(2, 4);
        let now = Instant::now();
        let original = budget.new_record(1000);
        let records = [original.clone(), original.clone()];
        let mut state = budget.0.state.lock().unwrap();
        let before = state.snapshot();
        {
            let stage = budget.stage_locked(&mut state, &records, now).unwrap();
            assert_eq!(stage.charge.original_payload, 1000);
            assert_eq!(stage.charge.repeated_payload, 1000);
            // A definitely unstarted path leaves this scope, without any refund.
        }
        assert_eq!(state.snapshot(), before);
        assert!(!original.0.submitted.load(Ordering::Relaxed));
        let charge = budget
            .stage_locked(&mut state, &records, now)
            .unwrap()
            .commit(&records);
        assert_eq!((charge.rolling_charge, charge.initial_charge), (200, 800));
        assert!(original.0.submitted.load(Ordering::Relaxed));
        assert_eq!(state.samples.len(), 1);
        assert_eq!(state.initial_remaining, INITIAL_BYTES - 800);
        // This is accounting-core evidence, not an actual socket/body start test.
    }

    #[test]
    fn expiry_between_preflight_and_final_stage_can_deny_without_new_flags() {
        let budget = RecoveryBudget::new(4, 4);
        let now = Instant::now();
        let repeated = budget.new_record(1000);
        budget
            .submit_at(&[budget.new_record(5000), repeated.clone()], now)
            .unwrap();
        let fresh = budget.new_record(200);
        let records = [repeated, fresh.clone()];
        let mut state = budget.0.state.lock().unwrap();
        // Model a lifetime supplement already exhausted by earlier submissions.
        state.initial_remaining = 0;
        let before = state.snapshot();
        {
            let _preflight = budget.stage_locked(&mut state, &records, now).unwrap();
        }
        assert_eq!(state.snapshot(), before);
        assert!(!fresh.0.submitted.load(Ordering::Relaxed));
        let later = now + WINDOW;
        assert!(state.expire(later));
        assert!(matches!(
            budget.stage_locked(&mut state, &records, later),
            Err(BudgetAdmissionError::AllowanceExhausted { .. })
        ));
        assert!(!fresh.0.submitted.load(Ordering::Relaxed));
        assert_eq!((state.original_payload, state.initial_remaining), (0, 0));
    }

    #[test]
    fn initialized_ring_wraps_without_reallocation_or_live_eviction() {
        let budget = RecoveryBudget::new(2, 4);
        let now = Instant::now();
        let (pointer, capacity) = {
            let state = budget.0.state.lock().unwrap();
            assert_eq!(state.samples.slots.len(), 2);
            (
                state.samples.slots.as_ptr() as usize,
                state.samples.slots.capacity(),
            )
        };
        budget.submit_at(&[budget.new_record(10)], now).unwrap();
        budget
            .submit_at(&[budget.new_record(11)], now + Duration::from_secs(1))
            .unwrap();
        assert!(matches!(
            budget.submit_at(&[budget.new_record(12)], now + Duration::from_secs(2)),
            Err(BudgetAdmissionError::HistoryFull { .. })
        ));
        budget
            .submit_at(&[budget.new_record(12)], now + WINDOW)
            .unwrap();
        {
            let state = budget.0.state.lock().unwrap();
            assert_eq!(state.samples.head, 1);
            assert_eq!(state.samples.front().unwrap().original_payload, 11);
            assert_eq!(state.samples.back().unwrap().original_payload, 12);
            assert_eq!(state.original_payload, 23);
            assert_eq!(
                (
                    state.samples.slots.as_ptr() as usize,
                    state.samples.slots.capacity()
                ),
                (pointer, capacity)
            );
        }
        budget
            .submit_at(&[budget.new_record(13)], now + WINDOW)
            .unwrap();
        {
            let state = budget.0.state.lock().unwrap();
            assert_eq!(state.samples.len(), 2);
            assert_eq!(state.samples.head, 1);
            assert_eq!(state.samples.back_index(), Some(0));
            assert_eq!(state.samples.back().unwrap().original_payload, 25);
            assert_eq!(state.original_payload, 36);
        }
        let empty = budget.snapshot_at(now + WINDOW + WINDOW);
        assert_eq!(
            (
                empty.history_len,
                empty.original_payload,
                empty.initial_remaining
            ),
            (0, 0, INITIAL_BYTES)
        );
        budget
            .submit_at(&[budget.new_record(14)], now + WINDOW + WINDOW)
            .unwrap();
        let state = budget.0.state.lock().unwrap();
        assert_eq!((state.samples.head, state.samples.len()), (1, 1));
        assert_eq!(state.samples.front().unwrap().original_payload, 14);
        assert_eq!(state.samples.back().unwrap().original_payload, 14);
        assert_eq!(
            (
                state.samples.slots.as_ptr() as usize,
                state.samples.slots.capacity()
            ),
            (pointer, capacity)
        );
        println!("Sample={} History={} State={} Staged={} logical_slots=2 allocated_slots={} slot_bytes={}",
            std::mem::size_of::<Sample>(), std::mem::size_of::<History>(),
            std::mem::size_of::<State>(), std::mem::size_of::<Staged<'_>>(),
            capacity, capacity * std::mem::size_of::<Sample>());
    }

    #[test]
    fn checked_init_bounds_and_effective_resident_sizing() {
        assert_eq!(
            RecoveryBudget::try_new(MAX_HISTORY + 1, 1).unwrap_err(),
            BudgetInitError::HistoryCapacityExceeded
        );
        assert_eq!(
            RecoveryBudget::try_new(1, MAX_BATCH + 1).unwrap_err(),
            BudgetInitError::BatchCapacityExceeded
        );
        let sample_bytes = std::mem::size_of::<Sample>();
        let sized = RecoveryBudget::from_resident_limits(
            100 * sample_bytes,
            4 * sample_bytes,
            sample_bytes,
            true,
        )
        .unwrap();
        assert_eq!(sized.snapshot().history_capacity, 3);
        let capped = RecoveryBudget::from_resident_limits(usize::MAX, usize::MAX, 0, true).unwrap();
        assert_eq!(capped.snapshot().history_capacity, MAX_HISTORY);
        assert_eq!(
            RecoveryBudget::from_resident_limits(sample_bytes - 1, sample_bytes - 1, 0, true)
                .unwrap_err(),
            BudgetInitError::EmptyBusinessHistory
        );
        assert_eq!(
            RecoveryBudget::from_resident_limits(1, 1, 2, false)
                .unwrap()
                .snapshot()
                .history_capacity,
            0
        );
        assert_eq!(
            RecoveryBudget::from_resident_limits(1, 1, 2, true).unwrap_err(),
            BudgetInitError::EmptyBusinessHistory
        );
        // Exercise the checked slot reservation's error mapping without OOM or
        // allocating huge storage. Whole-authority OOM recovery is NOT proved.
        assert!(matches!(
            History::try_new(usize::MAX),
            Err(BudgetInitError::AllocationFailed)
        ));
        let controls = RecoveryBudget::from_resident_limits(0, 0, 0, false).unwrap();
        controls
            .submit_at(&[controls.new_record(0)], Instant::now())
            .unwrap();
        assert_eq!(controls.snapshot().history_len, 0);
    }

    #[test]
    fn full_history_can_coalesce_only_at_the_same_exact_timestamp() {
        let budget = RecoveryBudget::new(1, 8);
        let now = Instant::now();
        let first = budget.new_record(100);
        budget.submit_at(std::slice::from_ref(&first), now).unwrap();
        budget.submit_at(&[budget.new_record(200)], now).unwrap();
        let repeated = budget.submit_at(&[first], now).unwrap();
        assert_eq!((repeated.rolling_charge, repeated.initial_charge), (60, 40));
        let state = budget.snapshot_at(now);
        assert_eq!(
            (
                state.history_len,
                state.original_payload,
                state.repeated_payload
            ),
            (1, 300, 100)
        );
        let later = now + Duration::from_nanos(1);
        let blocked = budget.new_record(300);
        assert!(matches!(
            budget.submit_at(std::slice::from_ref(&blocked), later),
            Err(BudgetAdmissionError::HistoryFull { .. })
        ));
        assert_eq!(budget.snapshot_at(later), state);
        assert!(!blocked.0.submitted.load(Ordering::Relaxed));
    }

    #[test]
    fn overflow_of_live_total_does_not_mark_a_later_original() {
        let budget = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        budget
            .submit_at(&[budget.new_record(u64::MAX)], now)
            .unwrap();
        let fresh = budget.new_record(1);
        let before = budget.snapshot_at(now);
        assert_eq!(
            budget.submit_at(std::slice::from_ref(&fresh), now),
            Err(BudgetAdmissionError::CounterOverflow)
        );
        assert_eq!(budget.snapshot_at(now), before);
        assert!(!fresh.0.submitted.load(Ordering::Relaxed));
    }

    #[test]
    fn expiry_notifies_even_when_the_following_submission_is_denied() {
        let budget = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        let mut receiver = budget.subscribe();
        let block = budget.new_record(10 * B);
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        receiver.borrow_and_update();
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(
            budget.submit_at(&[block], now + WINDOW),
            Err(BudgetAdmissionError::AllowanceExhausted { recheck_at: None })
        );
        assert!(receiver.has_changed().unwrap());
        assert_eq!(budget.snapshot_at(now + WINDOW).history_len, 0);
    }

    #[test]
    fn original_handle_keeps_only_its_authority_alive_without_a_cycle() {
        let budget = RecoveryBudget::new(8, 8);
        let receiver = budget.subscribe();
        let original = budget.new_record(1000);
        drop(budget);
        assert!(!receiver.has_changed().unwrap());
        drop(original);
        assert!(receiver.has_changed().is_err());
    }

    #[test]
    fn watch_publication_never_holds_the_accounting_mutex() {
        use std::sync::mpsc;
        use std::thread;
        let budget = RecoveryBudget::new(8, 8);
        let receiver = budget.subscribe();
        let watch_guard = receiver.borrow();
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let writer_budget = budget.clone();
        let original = budget.new_record(1000);
        let writer = thread::spawn(move || {
            writer_budget.submit_with_clock(&[original], || {
                // This handshake runs under the accounting mutex, before commit.
                started_tx.send(()).unwrap();
                Instant::now()
            })
        });
        if started_rx.recv_timeout(Duration::from_secs(2)).is_err() {
            drop(watch_guard);
            drop(started_rx);
            let _ = writer.join();
            panic!("writer did not enter the accounting mutex before timeout");
        }
        let (snapshot_tx, snapshot_rx) = mpsc::sync_channel(1);
        let reader_budget = budget.clone();
        let reader = thread::spawn(move || snapshot_tx.send(reader_budget.snapshot()).unwrap());
        let observed = snapshot_rx.recv_timeout(Duration::from_secs(2));
        // Always unblock and join both workers, even if the lock-inversion
        // discriminator timed out. A failure must not leak or hang the suite.
        drop(watch_guard);
        assert!(writer.join().unwrap().is_ok());
        reader.join().unwrap();
        assert_eq!(
            observed
                .expect("watch publication retained accounting mutex")
                .original_payload,
            1000
        );
    }

    #[test]
    fn zero_payload_and_empty_batch_create_no_credit_or_history() {
        let budget = RecoveryBudget::new(0, 2);
        let now = Instant::now();
        let zero = budget.new_record(0);
        assert_eq!(
            budget.submit_at(&[zero.clone(), zero], now),
            Ok(SubmissionCharge::default())
        );
        assert_eq!(budget.submit_at(&[], now), Ok(SubmissionCharge::default()));
        let state = budget.snapshot_at(now);
        assert_eq!(
            (
                state.history_len,
                state.original_payload,
                state.initial_remaining
            ),
            (0, 0, B)
        );
    }

    #[test]
    fn credit_notification_is_subscribable_before_check_without_a_background_task() {
        let budget = RecoveryBudget::new(8, 8);
        let mut receiver = budget.subscribe();
        assert!(!receiver.has_changed().unwrap());
        let block = budget.new_record(1000);
        budget.try_submit(std::slice::from_ref(&block)).unwrap();
        assert!(receiver.has_changed().unwrap());
        receiver.borrow_and_update();
        budget.try_submit(&[block]).unwrap();
        assert!(!receiver.has_changed().unwrap());
        drop(budget);
        assert!(receiver.has_changed().is_err());
    }

    #[test]
    fn concurrent_physical_copies_credit_once_and_cannot_overdraw() {
        use std::thread;
        let budget = RecoveryBudget::new(64, 64);
        let block = budget.new_record(B);
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let ledger = budget.clone();
            let copy = block.clone();
            let start = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                start.wait();
                ledger.try_submit(&[copy])
            }));
        }
        let mut accepted = Vec::new();
        for worker in threads {
            match worker.join().unwrap() {
                Ok(charge) => accepted.push(charge),
                Err(error) => assert!(matches!(
                    error,
                    BudgetAdmissionError::AllowanceExhausted { .. }
                )),
            }
        }
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted.iter().map(|r| r.original_payload).sum::<u64>(), B);
        assert_eq!(accepted.iter().map(|r| r.repeated_payload).sum::<u64>(), B);
        let state = budget.snapshot();
        assert_eq!(
            (
                state.original_payload,
                state.repeated_payload,
                state.rolling_used,
                state.initial_remaining
            ),
            (B, B, B / 5, B / 5)
        );
        assert!((1..=2).contains(&state.history_len));
    }

    #[test]
    fn business_identity_is_stable_unique_and_commits_on_acceptance() {
        let budget = RecoveryBudget::new(8, 8);
        let first = budget.new_record(100);
        let second = budget.new_record(100);
        assert_ne!(first.id(), second.id(), "each original gets its own id");
        let clone = first.clone();
        assert_eq!(clone.id(), first.id());
        assert!(!first.is_submitted());
        let now = Instant::now();
        let (reservation, publish) =
            budget.reserve_with_clock(std::slice::from_ref(&first), || now);
        let reservation = reservation.unwrap();
        assert!(publish);
        // The identity survives a reservation, a rollback and a fresh attempt.
        reservation.rollback();
        assert!(!first.is_submitted());
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&clone), || now);
        let mut reservation = reservation.unwrap();
        reservation
            .reanchor(now, std::slice::from_ref(&clone))
            .expect("the pre-reserve instant is the final instant");
        let charge = reservation.commit(std::slice::from_ref(&clone));
        assert_eq!(charge.original_payload, 100);
        assert!(first.is_submitted());
        // A committed original is a repeat, never a second original.
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&first), || now);
        let mut reservation = reservation.unwrap();
        reservation
            .reanchor(now, std::slice::from_ref(&first))
            .expect("the pre-reserve instant is the final instant");
        let repeat = reservation.commit(std::slice::from_ref(&first));
        assert_eq!((repeat.original_payload, repeat.repeated_payload), (0, 100));
    }

    #[test]
    fn definite_not_started_reservation_restores_the_exact_ledger() {
        let budget = RecoveryBudget::new(4, 8);
        let now = Instant::now();
        let original = budget.new_record(4 * B);
        let before = budget.snapshot_at(now);
        let (reservation, publish) =
            budget.reserve_with_clock(std::slice::from_ref(&original), || now);
        let reservation = reservation.unwrap();
        assert!(publish);
        // The debit is visible while the attempt is in flight, so a concurrent
        // admission cannot spend the same credit.
        assert_eq!(budget.snapshot_at(now).original_payload, 4 * B);
        reservation.rollback();
        assert_eq!(budget.snapshot_at(now), before);
        assert!(!original.is_submitted());
        assert_eq!(budget.snapshot_at(now).initial_remaining, B);
    }

    #[test]
    fn rollback_after_expiry_does_not_subtract_a_live_sample() {
        let budget = RecoveryBudget::new(4, 8);
        let now = Instant::now();
        let in_flight = budget.new_record(1000);
        let other = budget.new_record(2000);
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&in_flight), || now);
        let reservation = reservation.unwrap();
        assert_eq!(budget.snapshot_at(now).original_payload, 1000);
        reservation.rollback();
        assert!(!in_flight.is_submitted());
        assert_eq!(budget.snapshot_at(now).original_payload, 0);
        // The refused attempt never became a first submission, so this is still
        // an original rather than a repeat.
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&in_flight), || now);
        let mut reservation = reservation.unwrap();
        reservation
            .reanchor(now, std::slice::from_ref(&in_flight))
            .expect("the pre-reserve instant is the final instant");
        let charge = reservation.commit(std::slice::from_ref(&in_flight));
        assert_eq!(
            (charge.original_payload, charge.repeated_payload),
            (1000, 0)
        );
        // A live sample is never subtracted by a rollback that arrives after the
        // window closed: expiry already removed it.
        let (reservation, _) =
            budget.reserve_with_clock(std::slice::from_ref(&other), || now + WINDOW);
        let reservation = reservation.unwrap();
        let after_expiry = budget.snapshot_at(now + WINDOW);
        assert_eq!(after_expiry.original_payload, 2000);
        reservation.rollback();
        let restored = budget.snapshot_at(now + WINDOW);
        assert_eq!(restored.original_payload, 0);
        assert_eq!(
            restored.initial_remaining, B,
            "a first original only builds the rolling denominator; the 64 KiB \
             supplement is spent by repeats, so this rollback removes no lifetime"
        );
    }

    #[test]
    fn accepted_after_expiry_is_still_charged_at_its_final_instant() {
        let budget = RecoveryBudget::new(4, 8);
        let now = Instant::now();
        let record = budget.new_record(1000);
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&record), || now);
        let reservation = reservation.unwrap();
        // A slow synchronous start: the ten-second window retires the reservation's
        // own entry before the outcome arrives.
        assert_eq!(budget.snapshot_at(now + WINDOW).original_payload, 0);
        let mut reservation = reservation;
        reservation
            .reanchor(now + WINDOW, std::slice::from_ref(&record))
            .expect("an original needs no lifetime supplement");
        let charge = reservation.commit(std::slice::from_ref(&record));
        assert_eq!(charge.original_payload, 1000);
        let after = budget.snapshot_at(now + WINDOW);
        // The accepted attempt is charged at its linearization point, not lost.
        assert_eq!(after.original_payload, 1000);
        assert_eq!(after.history_len, 1);
        assert_eq!(
            after.initial_remaining, B,
            "an original spends no lifetime supplement, even at its final instant"
        );
        assert_eq!(
            after.next_change_at,
            Some(now + WINDOW + WINDOW),
            "the ten-second window is anchored at the fresh final Instant"
        );
        assert!(record.is_submitted());
        // Because the original is attributed to `now + WINDOW`, the rolling
        // denominator exists there too: a repeat at that instant spends the regular
        // 20% plus the 64 KiB supplement. If the final-instant charge had been lost
        // this would have to draw the whole 1000 from the lifetime supplement.
        let repeat = budget
            .submit_at(std::slice::from_ref(&record), now + WINDOW)
            .unwrap();
        assert_eq!((repeat.rolling_charge, repeat.initial_charge), (200, 800));
        assert_eq!(budget.snapshot_at(now + WINDOW).initial_remaining, B - 800);
    }

    /// The repeat-quota window must belong to the FRESH final `Instant`, not to the
    /// pre-reserve that prevented a double spend. This is the discriminating case
    /// the original-only expiry test cannot prove.
    #[test]
    fn repeated_charge_crossing_the_window_is_attributed_to_the_final_instant() {
        let budget = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        let block = budget.new_record(1000);
        // One original establishes the ten-second denominator.
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        // A repeat is pre-reserved at `now`: 200 rolling + 800 lifetime.
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&block), || now);
        let reservation = reservation.unwrap();
        let reserved = budget.snapshot_at(now);
        assert_eq!(
            (
                reserved.repeated_payload,
                reserved.rolling_used,
                reserved.initial_remaining
            ),
            (1000, 200, B - 800)
        );
        // A slow synchronous start: the window retires the pre-reserved entry,
        // taking the original denominator and the rolling share with it.
        let final_at = now + WINDOW;
        let retired = budget.snapshot_at(final_at);
        assert_eq!((retired.original_payload, retired.history_len), (0, 0));
        assert_eq!(retired.initial_remaining, B - 800, "expiry is not a refund");
        // Committing the REPEAT charges at the fresh final Instant, and the split
        // must be the one THAT window funds. `original_payload == 0` proves this
        // record was already a repeat, so this is genuinely the repeat-quota
        // deadline rather than the original case.
        let mut reservation = reservation;
        reservation
            .reanchor(final_at, std::slice::from_ref(&block))
            .expect("the retired 20% is still affordable from the supplement");
        let charge = reservation.commit(std::slice::from_ref(&block));
        assert_eq!(
            (charge.original_payload, charge.repeated_payload),
            (0, 1000)
        );
        assert_eq!(
            (charge.rolling_charge, charge.initial_charge),
            (0, 1000),
            "the retired original's 20% may not finance a later first DATA"
        );
        let after = budget.snapshot_at(final_at);
        assert_eq!(
            (after.repeated_payload, after.rolling_used),
            (1000, 0),
            "no rolling credit is inherited from the pre-reserve's window"
        );
        assert_eq!(
            after.original_payload, 0,
            "a repeat never re-establishes an original denominator"
        );
        assert_eq!(after.next_change_at, Some(final_at + WINDOW));
        assert_eq!(
            after.initial_remaining,
            B - 1000,
            "the whole late repeat is charged to the nonreplenishing supplement"
        );
        // Anchored at the commit: still live a tick before the final instant's own
        // window closes, gone exactly one window after it.
        let still_live = budget.snapshot_at(final_at + WINDOW - Duration::from_nanos(1));
        assert_eq!(
            (still_live.repeated_payload, still_live.rolling_used),
            (1000, 0)
        );
        let gone = budget.snapshot_at(final_at + WINDOW);
        assert_eq!((gone.repeated_payload, gone.rolling_used), (0, 0));
    }

    #[test]
    fn recovery_selections_are_spend_only_and_close_never_resets_them() {
        let budget = RecoveryBudget::new(8, 8);
        let record = budget.new_record(1000);
        assert_eq!(budget.snapshot().recovery_spent, 0);
        let selection = budget.new_recovery_selection(&record).unwrap();
        assert_eq!(selection.record_id(), record.id());
        assert_eq!(selection.consume().record_id, record.id());
        assert_eq!(budget.snapshot().recovery_spent, 1);
        // There is no refund API and no reset: expiry, retry and a second mint
        // only move this counter forward.
        let second = budget.new_recovery_selection(&record).unwrap();
        second.consume();
        let expired = budget.snapshot_at(Instant::now() + WINDOW);
        assert_eq!(expired.recovery_spent, 2);
        assert_eq!(expired.lifetime_cap, RECOVERY_LIFETIME_BYTES);
        let foreign = RecoveryBudget::new(8, 8).new_record(1);
        assert_eq!(
            budget.new_recovery_selection(&foreign).unwrap_err(),
            BudgetAdmissionError::ForeignAuthority
        );
    }

    #[test]
    fn lifetime_supplement_is_a_nonreplenishing_65536_cap() {
        let budget = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        assert_eq!(budget.snapshot().lifetime_cap, 65_536);
        assert_eq!(budget.snapshot().initial_remaining, 65_536);
        let block = budget.new_record(B);
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        let spent = budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        assert_eq!(
            (spent.rolling_charge, spent.initial_charge),
            (B / 5, B - B / 5)
        );
        assert_eq!(budget.snapshot_at(now).initial_remaining, B / 5);
        let expired = budget.snapshot_at(now + WINDOW);
        assert_eq!(expired.initial_remaining, B / 5);
        assert_eq!(expired.lifetime_cap, RECOVERY_LIFETIME_BYTES);
    }

    /// A repeat pre-reserved and settled inside the SAME window is charged exactly
    /// once with the same split: re-anchoring must neither double-debit nor
    /// reclassify it.
    #[test]
    fn same_window_settlement_keeps_the_split_without_extra_debit() {
        let budget = RecoveryBudget::new(8, 8);
        let now = Instant::now();
        let block = budget.new_record(1000);
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        let (reservation, publish) =
            budget.reserve_with_clock(std::slice::from_ref(&block), || now);
        let mut reservation = reservation.unwrap();
        assert!(publish);
        assert_eq!(budget.snapshot_at(now).initial_remaining, B - 800);
        let settled_at = now + Duration::from_secs(1);
        reservation
            .reanchor(settled_at, std::slice::from_ref(&block))
            .expect("the same window funds the same split");
        let charge = reservation.commit(std::slice::from_ref(&block));
        assert_eq!(
            (charge.original_payload, charge.repeated_payload),
            (0, 1000)
        );
        assert_eq!((charge.rolling_charge, charge.initial_charge), (200, 800));
        let after = budget.snapshot_at(settled_at);
        assert_eq!((after.repeated_payload, after.rolling_used), (1000, 200));
        assert_eq!(
            after.initial_remaining,
            B - 800,
            "an in-window settlement must not debit the supplement again"
        );
        assert_eq!(
            after.original_payload, 1000,
            "the original's own ring entry is not displaced by the move"
        );
        assert_eq!(
            after.history_len, 2,
            "the repeat moved to its own entry; the charge was not duplicated"
        );
        assert_eq!(
            after.next_change_at,
            Some(now + WINDOW),
            "the oldest live sample still anchors the next change"
        );
    }

    /// The fresh final instant may need more of the nonreplenishing supplement than
    /// concurrent admission left. The stale split must then NOT be reused: the
    /// re-anchor refuses, the pre-reserve is released, and already-committed
    /// consumption is never refunded.
    #[test]
    fn insufficient_lifetime_at_the_final_instant_refuses_before_any_start() {
        let budget = RecoveryBudget::new(32, 64);
        let now = Instant::now();
        let block = budget.new_record(800);
        // One original establishes the 20% denominator in the reserve window.
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        // Pre-reserved at `now`: 160 rolling + 640 supplement.
        let (reservation, _) = budget.reserve_with_clock(std::slice::from_ref(&block), || now);
        let mut reservation = reservation.unwrap();
        // Committed repeats spend the rest of the supplement down to 96 bytes while
        // the rolling quota stays saturated at 160.
        for _ in 0..81 {
            budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        }
        assert_eq!(budget.snapshot_at(now).initial_remaining, 96);
        // A whole window later the original's denominator has retired, so the whole
        // 800-byte repeat must come from the supplement: 160 more than the
        // pre-reserve held.
        let final_at = now + WINDOW;
        assert_eq!(
            budget.snapshot_at(final_at).initial_remaining,
            96,
            "expiry is not a refill"
        );
        assert_eq!(
            reservation.reanchor(final_at, std::slice::from_ref(&block)),
            Err(BudgetAdmissionError::AllowanceExhausted { recheck_at: None }),
            "the retired window's 20% may not finance the fresh window"
        );
        // Nothing was applied: the ledger is exactly what the refusal left behind.
        let refused = budget.snapshot_at(final_at);
        assert_eq!(
            (
                refused.original_payload,
                refused.repeated_payload,
                refused.rolling_used
            ),
            (0, 0, 0)
        );
        assert_eq!(refused.initial_remaining, 96);
        assert!(reservation.rollback());
        // Releasing this reservation's own unstarted 640 is not a refund of the
        // 64800 bytes already committed: they stay spent.
        let after = budget.snapshot_at(final_at);
        assert_eq!(after.initial_remaining, 96 + 640);
        assert_eq!(after.initial_remaining, B - 81 * 800);
    }

    /// A multi-record physical batch is refused ATOMICALLY: when the fresh final
    /// instant cannot fund the batch's re-classified split, no member of the batch
    /// is flagged submitted and the whole pre-reserve is released together.
    #[test]
    fn a_multi_record_batch_crossing_the_window_is_refused_all_or_none() {
        let budget = RecoveryBudget::new(32, 64);
        let now = Instant::now();
        // Two committed originals build a 1600-byte denominator in the reserve
        // window, so the batch's repeats can borrow their 20% (320 bytes).
        let first = budget.new_record(800);
        let second = budget.new_record(800);
        budget.submit_at(std::slice::from_ref(&first), now).unwrap();
        budget
            .submit_at(std::slice::from_ref(&second), now)
            .unwrap();
        // The zero-payload third member is the batch's ONLY unsubmitted original:
        // it must stay unflaggged when the batch is refused.
        let fin = budget.new_record(0);
        let batch = [first.clone(), second.clone(), fin.clone()];
        // Pre-reserved as one batch: 320 rolling + 1280 supplement.
        let (reservation, _) = budget.reserve_with_clock(&batch, || now);
        let mut reservation = reservation.unwrap();
        assert_eq!(budget.snapshot_at(now).initial_remaining, B - 1280);
        // 80 committed single-record repeats spend the supplement down to 256.
        for _ in 0..80 {
            budget.submit_at(std::slice::from_ref(&first), now).unwrap();
        }
        assert_eq!(budget.snapshot_at(now).initial_remaining, 256);
        // A whole window later BOTH denominators this batch could borrow from have
        // retired; the batch's own zero-payload member funds no rolling share, so
        // all 1600 repeated bytes must come from the supplement: 320 more than the
        // pre-reserve held.
        let final_at = now + WINDOW;
        assert!(
            reservation.reanchor(final_at, &batch).is_err(),
            "the 1600-byte supplement need exceeds the 256 bytes left"
        );
        assert_eq!(
            budget.snapshot_at(final_at).initial_remaining,
            256,
            "a refused batch applies no partial debit"
        );
        assert!(!fin.is_submitted(), "no member is flagged on refusal");
        assert!(reservation.rollback());
        // The whole 1280-byte hold comes back; the 64000 already committed does not.
        assert_eq!(budget.snapshot_at(final_at).initial_remaining, 256 + 1280);
        assert_eq!(budget.snapshot_at(final_at).initial_remaining, B - 80 * 800);
        // The batch really is all-or-none: a later single original is still admitted.
        let later = budget.new_record(800);
        budget
            .submit_at(std::slice::from_ref(&later), final_at)
            .unwrap();
        assert!(later.is_submitted());
    }

    /// An exhausted supplement must not become a blanket ban on repeats: a repeat
    /// that the CURRENT window's regular rolling quota can pay in full is still
    /// admitted and classified as rolling.
    #[test]
    fn rolling_credit_still_funds_a_repeat_when_the_supplement_is_exhausted() {
        let budget = RecoveryBudget::new(32, 64);
        let now = Instant::now();
        let block = budget.new_record(800);
        budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        let (target, _) = budget.reserve_with_clock(std::slice::from_ref(&block), || now);
        let target = target.unwrap();
        for _ in 0..81 {
            budget.submit_at(std::slice::from_ref(&block), now).unwrap();
        }
        assert_eq!(budget.snapshot_at(now).initial_remaining, 96);
        // Fresh originals in the same window restore regular rolling headroom
        // without restoring any supplement.
        budget
            .submit_at(std::slice::from_ref(&budget.new_record(10_000)), now)
            .unwrap();
        let small = budget.new_record(1000);
        budget.submit_at(std::slice::from_ref(&small), now).unwrap();
        let repeat = budget.submit_at(std::slice::from_ref(&small), now).unwrap();
        assert_eq!(
            (repeat.rolling_charge, repeat.initial_charge),
            (1000, 0),
            "a fully rolling-funded repeat stays admissible at zero supplement"
        );
        assert_eq!(budget.snapshot_at(now).initial_remaining, 96);
        target.rollback();
    }
}
