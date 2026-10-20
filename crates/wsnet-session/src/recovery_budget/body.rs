//! Immutable signed POST bytes plus the whole-batch charge point.
//!
//! A caller encodes a bounded batch, signs it once, and hands the exact bytes to
//! [`FrozenPostBatch`]. The body never prunes, re-encodes or modifies those
//! bytes. The FIRST DATA handoff commits the entire surviving business batch
//! exactly once; a batch whose origins became terminal before that handoff
//! reports [`SubmissionBodyError::StaleBatch`] with zero start and zero charge,
//! and a batch whose fresh handoff window cannot fund its re-classified split
//! reports [`SubmissionBodyError::AllowanceExhausted`] with the same zero DATA and
//! zero charge. The caller rebuilds/re-signs outside the body.
//!
//! Cancellation state is owned by the body itself (a `watch` receiver plus the
//! private reservation), so it survives the outer request future being dropped.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use tokio::sync::watch;

use super::submission::{AttemptId, CoreState, FirstDataRefusal, SenderGeneration};
use super::{BusinessRecord, Reservation, SubmissionCharge};

/// Errors a signed POST body can report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionBodyError {
    /// Origins became terminal before the first DATA handoff: nothing started and
    /// nothing was charged. This is not a network-backoff attempt.
    StaleBatch,
    /// The generation or attempt was cancelled before the first DATA handoff. Also
    /// zero start and zero charge, but reported separately so a carrier can tell a
    /// completed revocation from an ordinary terminal close.
    Revoked,
    /// The first DATA handoff's fresh final instant cannot fund the whole batch's
    /// re-classified split from the nonreplenishing lifetime supplement. Nothing
    /// started, nothing was charged and no DATA frame may be written; the stale
    /// pre-reserve split is never reused to hide the shortage.
    AllowanceExhausted,
}

impl std::fmt::Display for SubmissionBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SubmissionBodyError::StaleBatch => {
                write!(f, "batch became stale before its first DATA handoff")
            }
            SubmissionBodyError::Revoked => {
                write!(f, "batch was cancelled before its first DATA handoff")
            }
            SubmissionBodyError::AllowanceExhausted => {
                write!(
                    f,
                    "batch needs more lifetime recovery allowance than remains at its first DATA handoff"
                )
            }
        }
    }
}

impl std::error::Error for SubmissionBodyError {}

/// Already-signed immutable POST bytes together with the charge point that the
/// first DATA handoff commits exactly once.
#[derive(Debug)]
pub struct FrozenPostBatch {
    bytes: Bytes,
    records: Vec<BusinessRecord>,
    reservation: Option<Reservation>,
    terminal: watch::Receiver<bool>,
    /// The SAME sender-gate authority a physical start uses: the first DATA
    /// handoff must win that gate, so an unguarded `is_stale()`-then-commit race
    /// does not exist.
    core: Arc<CoreState>,
    /// The generation this batch was frozen in; cancelling it refuses the handoff.
    generation: SenderGeneration,
    /// The cancellable capability id of this batch.
    attempt: AttemptId,
}

impl FrozenPostBatch {
    pub(crate) fn new(
        bytes: Bytes,
        records: Vec<BusinessRecord>,
        reservation: Reservation,
        terminal: watch::Receiver<bool>,
        core: Arc<CoreState>,
        generation: SenderGeneration,
        attempt: AttemptId,
    ) -> Self {
        Self {
            bytes,
            records,
            reservation: Some(reservation),
            terminal,
            core,
            generation,
            attempt,
        }
    }

    /// The exact signed bytes. Identical for the body's whole life.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The sender generation this batch was frozen in. Cancelling that generation
    /// refuses its first DATA handoff, however long the carrier holds the body.
    pub fn generation(&self) -> SenderGeneration {
        self.generation
    }

    /// The cancellable capability id of this batch.
    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// ADVISORY only: a cheap read of the terminal watch. The authoritative check
    /// runs under the sender gate at the first DATA handoff, because a terminal
    /// close can win between this read and the commit.
    pub fn is_stale(&self) -> bool {
        *self.terminal.borrow()
    }

    /// Consumes the batch into a one-shot streaming body.
    pub fn consume(self) -> AccountedPostBody {
        self.into_body()
    }

    /// The exact owned body API a POST carrier takes: `FrozenPostBatch::bytes`
    /// then `into_body()`, with no copy and no callback registration.
    pub fn into_body(self) -> AccountedPostBody {
        AccountedPostBody {
            batch: self,
            sent: false,
            finished: false,
        }
    }

    /// The authoritative first-DATA transaction: stale/revocation check, fresh
    /// final `Instant`, re-classification of the whole-batch pre-reserve and the
    /// commit, all under the sender gate.
    fn authorize_first_data(&mut self) -> Result<SubmissionCharge, SubmissionBodyError> {
        self.core
            .authorize_first_data(
                &mut self.reservation,
                &self.records,
                self.generation,
                self.attempt,
            )
            .map_err(|refusal| match refusal {
                FirstDataRefusal::Revoked => SubmissionBodyError::Revoked,
                FirstDataRefusal::AllowanceExhausted => SubmissionBodyError::AllowanceExhausted,
                FirstDataRefusal::Closed | FirstDataRefusal::Reentrant => {
                    SubmissionBodyError::StaleBatch
                }
            })
    }

    fn rollback(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            // Definitely never started: no charge, no exposure. The gate is NOT
            // held here (the refusal path released it, `Drop` never had it), so the
            // credit wake is published outside it.
            if reservation.rollback() {
                self.core.budget().publish_change();
            }
        }
    }
}

impl Drop for FrozenPostBatch {
    fn drop(&mut self) {
        // A body dropped before its first DATA handoff definitely never started.
        self.rollback();
    }
}

/// One-shot HTTP body over immutable signed bytes.
///
/// Implemented structurally so it is `Send + Sync + 'static`: it holds only
/// `Bytes`, the retained identities, the private reservation and a `watch`
/// receiver. There is no session/engine/queue back-reference.
#[derive(Debug)]
pub struct AccountedPostBody {
    batch: FrozenPostBatch,
    sent: bool,
    finished: bool,
}

impl AccountedPostBody {
    /// The exact signed bytes, before or after polling.
    pub fn bytes(&self) -> &Bytes {
        &self.batch.bytes
    }
}

impl Body for AccountedPostBody {
    type Data = Bytes;
    type Error = SubmissionBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, SubmissionBodyError>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        if !this.sent {
            // The stale/revocation check and the whole-batch commit are ONE
            // transaction under the sender gate. There is no unguarded
            // `is_stale()`-then-commit window in which a completed close or
            // cancellation could still be charged.
            match this.batch.authorize_first_data() {
                Ok(_) => this.sent = true,
                Err(error) => {
                    // Nothing started: release the pre-reserve and wake credit
                    // waiters (the gate is already released).
                    this.batch.rollback();
                    this.finished = true;
                    return Poll::Ready(Some(Err(error)));
                }
            }
        }
        this.finished = true;
        Poll::Ready(Some(Ok(Frame::data(this.batch.bytes.clone()))))
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_exact(if self.finished {
            0
        } else {
            self.batch.bytes.len() as u64
        });
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_budget::submission::{SubmissionCore, SubmissionLimits};
    use std::sync::Arc;
    use wsnet_crypto::{Direction, EnvelopeContext, Psk, SessionKeys};

    fn body_core(history: usize) -> SubmissionCore {
        let sample = std::mem::size_of::<crate::recovery_budget::Sample>();
        let bytes = sample.saturating_mul(history);
        SubmissionCore::with_limits(
            EnvelopeContext::new("hub", [1; 16], [2; 16]),
            SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok"),
            Direction::ClientToServer,
            SubmissionLimits {
                session_bytes: bytes,
                queue_bytes: bytes,
                control_reserve: 0,
                business_enabled: true,
                batch_capacity: 64,
            },
        )
    }

    /// Polls once and reduces the frame to "did data arrive".
    ///
    /// The body is fully synchronous by construction, so a `Pending` result is a
    /// contract violation rather than a scheduling outcome.
    fn poll_once(body: &mut AccountedPostBody) -> Result<bool, SubmissionBodyError> {
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        match Pin::new(body).poll_frame(&mut context) {
            Poll::Ready(Some(Ok(frame))) => Ok(frame.into_data().is_ok()),
            Poll::Ready(Some(Err(error))) => Err(error),
            Poll::Ready(None) => Ok(false),
            Poll::Pending => panic!("the accounted body never returns Pending"),
        }
    }

    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    #[test]
    fn accounted_post_body_is_send_sync_and_static() {
        assert_send_sync_static::<AccountedPostBody>();
        assert_send_sync_static::<FrozenPostBatch>();
        assert_send_sync_static::<SubmissionBodyError>();
    }

    #[test]
    fn first_data_handoff_charges_the_whole_batch_exactly_once() {
        let core = body_core(8);
        let first = core.budget().new_record(100);
        let second = core.budget().new_record(250);
        let bytes = Bytes::from_static(b"signed-batch-bytes");
        let batch = core
            .freeze_post_batch(bytes.clone(), vec![first.clone(), second.clone()])
            .unwrap();
        assert_eq!(batch.bytes(), &bytes);
        assert_eq!(batch.len(), bytes.len());
        // The reservation is applied before the first handoff, so the debit is
        // visible to concurrent admission; the flags are not yet committed.
        assert_eq!(core.snapshot().original_payload, 350);
        assert!(!first.is_submitted() && !second.is_submitted());
        let mut body = batch.consume();
        assert!(poll_once(&mut body).unwrap());
        // Whole-batch original account charged once, at the first DATA handoff.
        let snapshot = core.snapshot();
        assert_eq!(snapshot.original_payload, 350);
        assert_eq!(snapshot.history_len, 1);
        assert!(first.is_submitted() && second.is_submitted());
        // Later polls return end, and the transport error that may follow cannot
        // refund anything.
        assert!(!poll_once(&mut body).unwrap());
        assert_eq!(core.snapshot().original_payload, 350);
        assert!(body.is_end_stream());
        assert_eq!(body.bytes(), &bytes, "signed bytes were never modified");
    }

    #[test]
    fn stale_batch_reports_typed_error_with_zero_start_and_zero_charge() {
        let core = body_core(8);
        let record = core.budget().new_record(1000);
        let bytes = Bytes::from_static(b"stale-signed-bytes");
        let batch = core
            .freeze_post_batch(bytes.clone(), vec![record.clone()])
            .unwrap();
        let mut body = batch.consume();
        core.close();
        assert_eq!(
            poll_once(&mut body).unwrap_err(),
            SubmissionBodyError::StaleBatch
        );
        assert_eq!(core.snapshot().original_payload, 0);
        assert_eq!(core.attempts(), 0);
        assert!(!record.is_submitted());
        assert_eq!(body.bytes(), &bytes);
        assert!(!poll_once(&mut body).unwrap());
        assert_eq!(core.snapshot().original_payload, 0);
    }

    #[test]
    fn dropping_an_unpolled_body_charges_nothing() {
        let core = body_core(8);
        let record = core.budget().new_record(4096);
        let batch = core
            .freeze_post_batch(Bytes::from_static(b"never-sent"), vec![record.clone()])
            .unwrap();
        assert_eq!(core.snapshot().original_payload, 4096);
        drop(batch);
        assert_eq!(core.snapshot().original_payload, 0);
        assert!(!record.is_submitted());
    }

    #[test]
    fn freezing_refuses_over_bound_batches_without_touching_signed_bytes() {
        let core = body_core(8);
        let record = core.budget().new_record(1);
        let oversized = Bytes::from(vec![7u8; wsnet_limits::MAX_POST_BATCH_BYTES + 8]);
        let copy = oversized.clone();
        assert!(matches!(
            core.freeze_post_batch(oversized, vec![record]),
            Err(crate::recovery_budget::submission::SubmissionError::FramedBodyTooLarge { .. })
        ));
        assert_eq!(
            copy,
            Bytes::from(vec![7u8; wsnet_limits::MAX_POST_BATCH_BYTES + 8])
        );
    }

    #[test]
    fn frozen_batch_survives_the_outer_request_future_being_dropped() {
        let core = Arc::new(body_core(8));
        let record = core.budget().new_record(64);
        let batch = core
            .freeze_post_batch(Bytes::from_static(b"owned"), vec![record.clone()])
            .unwrap();
        // The body owns its own cancellation state: dropping the core's outer
        // handle does not cancel the charge point.
        let body = batch.consume();
        assert_eq!(&body.bytes()[..], b"owned");
        drop(core);
        assert_eq!(&body.bytes()[..], b"owned");
    }

    /// The generation is cancelled after the body was frozen: the first DATA
    /// handoff must be refused under the gate, with zero bytes and zero charge.
    #[test]
    fn cancelled_generation_refuses_the_first_data_with_zero_charge() {
        let core = body_core(8);
        let record = core.budget().new_record(1000);
        let bytes = Bytes::from_static(b"cancelled-signed-bytes");
        let batch = core
            .freeze_post_batch(bytes.clone(), vec![record.clone()])
            .unwrap();
        assert!(core.cancel_generation(batch.generation()));
        assert!(core.is_revoked(batch.generation(), batch.attempt()));
        let mut body = batch.consume();
        assert_eq!(
            poll_once(&mut body).unwrap_err(),
            SubmissionBodyError::Revoked,
            "cancellation must be reported, not silently charged or dropped"
        );
        assert_eq!(core.snapshot().original_payload, 0);
        assert_eq!(core.attempts(), 0);
        assert!(!record.is_submitted());
        assert_eq!(body.bytes(), &bytes, "signed bytes stay untouched");
        assert!(
            !poll_once(&mut body).unwrap(),
            "no DATA frame is ever produced"
        );
        assert_eq!(core.snapshot().original_payload, 0);
    }

    /// Cancelling one capability id refuses exactly that body, not a sibling.
    #[test]
    fn cancelled_attempt_refuses_only_that_body() {
        let core = body_core(8);
        let cancelled = core.budget().new_record(1000);
        let live = core.budget().new_record(1000);
        let first = core
            .freeze_post_batch(Bytes::from_static(b"first"), vec![cancelled.clone()])
            .unwrap();
        let second = core
            .freeze_post_batch(Bytes::from_static(b"second"), vec![live.clone()])
            .unwrap();
        assert!(core.cancel_attempt(first.attempt()));
        assert!(!core.cancel_attempt(first.attempt()), "idempotent");
        let mut first_body = first.consume();
        assert_eq!(
            poll_once(&mut first_body).unwrap_err(),
            SubmissionBodyError::Revoked
        );
        assert!(!cancelled.is_submitted());
        let mut second_body = second.consume();
        assert!(poll_once(&mut second_body).unwrap());
        assert!(live.is_submitted());
        assert_eq!(core.snapshot().original_payload, 1000);
    }

    /// A commit that wins the gate is never refunded by a later cancellation.
    #[test]
    fn a_committed_first_data_is_not_refunded_by_a_later_cancellation() {
        let core = body_core(8);
        let record = core.budget().new_record(1000);
        let batch = core
            .freeze_post_batch(Bytes::from_static(b"committed"), vec![record.clone()])
            .unwrap();
        let generation = batch.generation();
        let attempt = batch.attempt();
        let mut body = batch.consume();
        assert!(poll_once(&mut body).unwrap(), "the first DATA handoff wins");
        let charged = core.snapshot();
        assert_eq!(charged.original_payload, 1000);
        assert!(record.is_submitted());
        assert!(core.cancel_generation(generation));
        assert!(core.cancel_attempt(attempt));
        let after = core.snapshot();
        assert_eq!(after.original_payload, charged.original_payload);
        assert_eq!(after.repeated_payload, charged.repeated_payload);
        assert_eq!(after.rolling_used, charged.rolling_used);
        assert_eq!(after.initial_remaining, charged.initial_remaining);
        assert!(after.recovery_spent >= charged.recovery_spent);
    }

    /// The first-DATA commit must use the fresh final `Instant`, so a REPEAT batch
    /// whose handoff crosses the ten-second window is attributed to the handoff and
    /// not to the pre-reserve. The test clock makes the crossing deterministic.
    #[test]
    fn first_data_crossing_the_window_is_attributed_to_the_final_instant() {
        use crate::recovery_budget::submission::{BusinessLane, RawStart, StartOutcome};
        use crate::recovery_budget::WINDOW;

        struct Accepting;
        impl crate::recovery_budget::submission::AuditedSink for Accepting {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                RawStart::Accepted
            }
        }

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));
        let record = core.budget().new_record(1000);
        // One original at `now` establishes the rolling denominator.
        let prepared = core.prepare(&record, BusinessLane::Data, b"first").unwrap();
        let mut sink = Accepting;
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        // A REPEAT batch is pre-reserved at `now`: 200 rolling + 800 lifetime.
        let batch = core
            .freeze_post_batch(Bytes::from_static(b"repeat"), vec![record.clone()])
            .unwrap();
        let reserved = core.snapshot();
        assert_eq!(
            (reserved.repeated_payload, reserved.rolling_used),
            (1000, 200)
        );
        // The POST is finally handed over a whole window later.
        let final_at = now + WINDOW;
        core.set_test_clock(Some(final_at));
        let mut body = batch.consume();
        assert!(poll_once(&mut body).unwrap());
        let after = core.snapshot();
        assert_eq!(
            (after.original_payload, after.repeated_payload),
            (0, 1000),
            "the repeat charge is live at the handoff instant"
        );
        assert_eq!(
            after.rolling_used, 0,
            "the retired original's 20% may not finance the handoff window"
        );
        assert_eq!(
            after.next_change_at,
            Some(final_at + WINDOW),
            "the window is anchored at the handoff, not at the pre-reserve"
        );
        assert_eq!(
            after.initial_remaining,
            super::super::INITIAL_BYTES - 1000,
            "the whole late repeat is charged to the nonreplenishing supplement"
        );
    }

    /// The mirrored case, and the one a moved timestamp could not fake: when the
    /// original's window has retired before the repeat is even admitted, the late
    /// first DATA must be classified as a repeat funded only by the one-time
    /// supplement. The retired original's 20% rolling allowance may not finance it.
    #[test]
    fn a_late_repeat_after_the_original_window_cannot_spend_the_retired_allowance() {
        use crate::recovery_budget::submission::{BusinessLane, RawStart, StartOutcome};
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        struct Accepting;
        impl crate::recovery_budget::submission::AuditedSink for Accepting {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                RawStart::Accepted
            }
        }

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));
        let record = core.budget().new_record(1000);
        // The original establishes the rolling denominator at `now`.
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"original")
            .unwrap();
        let mut sink = Accepting;
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        assert_eq!(core.snapshot().original_payload, 1000);

        // A whole window later that contribution is retired, and nothing was
        // pre-reserved: the repeat's admission happens entirely after the expiry.
        let late = now + WINDOW;
        core.set_test_clock(Some(late));
        let retired = core.snapshot();
        assert_eq!((retired.original_payload, retired.history_len), (0, 0));
        assert_eq!(
            retired.initial_remaining, INITIAL_BYTES,
            "expiry is never a refill"
        );

        let batch = core
            .freeze_post_batch(Bytes::from_static(b"late-repeat"), vec![record.clone()])
            .unwrap();
        let reserved = core.snapshot();
        assert_eq!(
            reserved.original_payload, 0,
            "a repeat never re-establishes an original denominator"
        );
        assert_eq!(
            reserved.rolling_used, 0,
            "the retired original funds no rolling share for the late repeat"
        );
        assert_eq!(reserved.initial_remaining, INITIAL_BYTES - 1000);

        let mut body = batch.consume();
        assert!(poll_once(&mut body).unwrap());
        let after = core.snapshot();
        assert_eq!(after.repeated_payload, 1000);
        assert_eq!(
            after.rolling_used, 0,
            "no rolling credit was invented for a repeat admitted after expiry"
        );
        assert_eq!(
            after.initial_remaining,
            INITIAL_BYTES - 1000,
            "the whole late repeat came from the nonreplenishing supplement"
        );
        assert_eq!(after.next_change_at, Some(late + WINDOW));
        assert!(record.is_submitted());
    }

    /// When the handoff's fresh window needs more of the one-time supplement than
    /// remains, the batch is refused BEFORE any DATA frame: zero bytes, zero charge,
    /// and the unstarted pre-reserve is released without refunding what committed
    /// attempts already spent. The stale pre-reserve split is never reused.
    #[test]
    fn a_handoff_short_of_lifetime_emits_no_data_and_charges_nothing() {
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        let core = body_core(32);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));
        let block = core.budget().new_record(800);
        core.budget()
            .submit_at(std::slice::from_ref(&block), now)
            .unwrap();
        let bytes = Bytes::from_static(b"late-repeat");
        let batch = core
            .freeze_post_batch(bytes.clone(), vec![block.clone()])
            .unwrap();
        // Committed repeats drain the supplement to 96 bytes while the frozen
        // batch's own pre-reserve holds another 640.
        for _ in 0..81 {
            core.budget()
                .submit_at(std::slice::from_ref(&block), now)
                .unwrap();
        }
        assert_eq!(core.budget().snapshot_at(now).initial_remaining, 96);

        core.set_test_clock(Some(now + WINDOW));
        let mut body = batch.consume();
        assert_eq!(
            poll_once(&mut body).unwrap_err(),
            SubmissionBodyError::AllowanceExhausted
        );
        assert!(
            !poll_once(&mut body).unwrap(),
            "no DATA frame is ever produced for a refused batch"
        );
        assert_eq!(body.bytes(), &bytes, "signed bytes stay untouched");
        assert_eq!(
            core.snapshot().initial_remaining,
            96 + 640,
            "the refused handoff released its own unstarted hold only"
        );
        assert_eq!(
            core.snapshot().initial_remaining + 81 * 800,
            INITIAL_BYTES,
            "already-committed supplement consumption is never refunded"
        );
        assert_eq!(core.snapshot().original_payload, 0);
        assert!(
            block.is_submitted(),
            "the refused handoff neither charges nor un-flags the existing original"
        );
    }

    /// B5 confirmed-safety discriminator (other-identity pending original).
    ///
    /// `freeze_post_batch` applies an unstarted original's debit to the shared
    /// denominator before its first DATA. The frozen contract counts unique
    /// business payload bytes FIRST submitted for transmission, and a body not
    /// polled contributes nothing; so a different original B that is frozen and
    /// never handed off may not fund A's late repeat.
    ///
    /// This case reaches the REAL public first-DATA handoff of A's repeat body
    /// (`freeze_post_batch` + `AccountedPostBody::poll_frame`) instead of stopping
    /// at a pre-handoff snapshot. The FINAL settled split catches the defect: the
    /// pre-repair source charges rolling 200 / initial 800 and leaves a phantom
    /// `rolling_used == 200` after B is released, where the contract requires
    /// rolling 0 / initial 1000 and no phantom rolling.
    #[test]
    fn pending_original_never_polled_cannot_fund_a_late_repeat_first_data() {
        use crate::recovery_budget::submission::{BusinessLane, RawStart, StartOutcome};
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        struct Accepting;
        impl crate::recovery_budget::submission::AuditedSink for Accepting {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                RawStart::Accepted
            }
        }

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        // A: the unique original, ACCEPTED as a real first DATA handoff.
        let a = core.budget().new_record(1000);
        let prepared = core.prepare(&a, BusinessLane::Data, b"a-original").unwrap();
        let mut sink = Accepting;
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        assert!(a.is_submitted(), "A's first DATA was accepted");

        // The ten-second window retires A entirely: the qualifying denominator is
        // now zero.
        let late = now + WINDOW;
        core.set_test_clock(Some(late));
        let retired = core.snapshot();
        assert_eq!((retired.original_payload, retired.history_len), (0, 0));

        // B: a DIFFERENT business identity, frozen but never polled. Its
        // reservation stays visible for overdraw prevention, yet it is not
        // "first submitted for transmission" and must contribute nothing to the
        // denominator.
        let b = core.budget().new_record(1000);
        assert_ne!(a.id(), b.id(), "B is a different business identity");
        let held_b = core
            .freeze_post_batch(Bytes::from_static(b"b-never-polled"), vec![b.clone()])
            .unwrap();
        assert!(!b.is_submitted(), "B was never handed to a carrier");
        // Deliberately NOT asserted here: the pre-repair source already exposes the
        // unstarted original in the denominator, and an early assertion would stop
        // the test before A's repeat body actually reaches first DATA. The
        // discriminating verdict is the settled split below.
        let observed_pending_original = core.snapshot().original_payload;

        // A's repeat is a real signed body whose first DATA is actually polled.
        let repeat_bytes = Bytes::from_static(b"a-late-repeat");
        let repeat = core
            .freeze_post_batch(repeat_bytes.clone(), vec![a.clone()])
            .unwrap();
        let mut body = repeat.consume();
        assert!(
            poll_once(&mut body).unwrap(),
            "the repeat's first DATA is actually handed off"
        );
        assert_eq!(body.bytes(), &repeat_bytes, "signed bytes are unchanged");

        let at_handoff = core.snapshot();
        drop(held_b);
        let after_release = core.snapshot();

        assert_eq!(
            (
                at_handoff.rolling_used,
                at_handoff.initial_remaining,
                after_release.rolling_used,
                after_release.initial_remaining,
                after_release.original_payload,
            ),
            (0, INITIAL_BYTES - 1000, 0, INITIAL_BYTES - 1000, 0),
            "the unstarted original B (observed in the pre-handoff denominator as \
             {observed_pending_original}) may not fund A's late repeat: expected \
             rolling 0 / initial {} at the first DATA and no phantom rolling after \
             B is released, observed rolling {} / initial {} at handoff and rolling \
             {} / initial {} after release",
            INITIAL_BYTES - 1000,
            at_handoff.rolling_used,
            at_handoff.initial_remaining,
            after_release.rolling_used,
            after_release.initial_remaining,
        );
        assert!(a.is_submitted(), "the accepted original stays submitted");
        assert!(
            !b.is_submitted(),
            "the never-polled original stays unsubmitted"
        );
    }

    /// B5 confirmed-safety discriminator (irreversible start).
    ///
    /// With only 800 lifetime bytes remaining, a repeat of A must be refused
    /// before its first DATA (AllowanceExhausted, zero DATA frame, zero charge).
    /// An unstarted, never-polled original B may not donate a denominator that
    /// makes 800 bytes look affordable and let an irreversible first DATA start.
    ///
    /// The pre-repair source admits the freeze and actually emits DATA. The test
    /// really polls that handoff; a corrected core may legitimately refuse either
    /// at the freeze or at the handoff, and both refusals are accepted here as
    /// long as no DATA and no charge result.
    #[test]
    fn pending_original_cannot_fund_the_low_initial_repeat_first_data() {
        use crate::recovery_budget::submission::{
            BusinessLane, RawStart, StartOutcome, SubmissionError,
        };
        use crate::recovery_budget::{BudgetAdmissionError, WINDOW};

        struct Accepting;
        impl crate::recovery_budget::submission::AuditedSink for Accepting {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                RawStart::Accepted
            }
        }

        let core = body_core(32);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        let a = core.budget().new_record(1000);
        let prepared = core.prepare(&a, BusinessLane::Data, b"a-original").unwrap();
        let mut sink = Accepting;
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        assert!(a.is_submitted());

        let late = now + WINDOW;
        core.set_test_clock(Some(late));

        let b = core.budget().new_record(1000);
        assert_ne!(a.id(), b.id(), "B is a different business identity");
        let held_b = core
            .freeze_post_batch(Bytes::from_static(b"b-never-polled"), vec![b.clone()])
            .unwrap();
        assert!(!b.is_submitted(), "B was never handed to a carrier");

        // Existing test-private fixture precedent: model a supplement already
        // spent down to 800 bytes. This is a fixture, not a production hook.
        {
            let mut state = core
                .budget()
                .0
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.initial_remaining = 800;
        }

        let repeat = core.freeze_post_batch(Bytes::from_static(b"a-late-repeat"), vec![a.clone()]);
        let mut refused_at_freeze = false;
        let mut frames = 0usize;
        let mut body_error = None;
        match repeat {
            Ok(frozen) => {
                let mut body = frozen.consume();
                match poll_once(&mut body) {
                    Ok(true) => frames += 1,
                    Ok(false) => {}
                    Err(error) => body_error = Some(error),
                }
            }
            Err(SubmissionError::Budget(BudgetAdmissionError::AllowanceExhausted { .. })) => {
                refused_at_freeze = true;
            }
            Err(other) => panic!("unexpected repeat freeze error: {other:?}"),
        }

        let charged = core.snapshot();
        drop(held_b);
        let settled = core.snapshot();

        assert!(
            (refused_at_freeze && frames == 0 && body_error.is_none())
                || (!refused_at_freeze
                    && frames == 0
                    && body_error == Some(SubmissionBodyError::AllowanceExhausted)),
            "with only 800 lifetime bytes and a different unstarted original, A's \
             repeat must produce no DATA frame and no charge: \
             refused_at_freeze={refused_at_freeze}, frames={frames}, \
             body_error={body_error:?}, charged rolling {} / initial {}, settled \
             rolling {} / initial {}",
            charged.rolling_used,
            charged.initial_remaining,
            settled.rolling_used,
            settled.initial_remaining,
        );
        assert_eq!(
            (
                settled.rolling_used,
                settled.initial_remaining,
                settled.repeated_payload,
                a.is_submitted(),
                b.is_submitted(),
            ),
            (0, 800, 0, true, false),
            "releasing B is the only unstarted undo: the low 800-byte supplement \
             must survive the refused repeat, A stays the accepted original and B \
             was never handed to a carrier"
        );
    }

    /// B5 authorized same-identity cross-check. The public API permits two frozen
    /// bodies for the SAME `BusinessRecord` (an explicit POST retry keeps the
    /// original records but gets a fresh body/proof), and each frozen body holds
    /// its own reservation.
    ///
    /// The first body's first DATA is the unique original submission; the second
    /// is a repeated physical submission and must be charged as such. The frozen
    /// contract's unique-once attribution plus fresh final classification require
    /// the denominator to stay 1000 (not 2000) and the retry to charge rolling
    /// 200 / initial 800.
    #[test]
    fn pending_original_same_identity_second_body_is_a_repeat_not_a_second_original() {
        use crate::recovery_budget::INITIAL_BYTES;

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        let a = core.budget().new_record(1000);
        let first_bytes = Bytes::from_static(b"a-first-body");
        let retry_bytes = Bytes::from_static(b"a-retry-body");
        let first = core
            .freeze_post_batch(first_bytes.clone(), vec![a.clone()])
            .unwrap();
        let retry = core
            .freeze_post_batch(retry_bytes.clone(), vec![a.clone()])
            .unwrap();
        assert!(
            !a.is_submitted(),
            "neither frozen body has handed DATA to a carrier yet"
        );

        let mut first_body = first.consume();
        assert!(poll_once(&mut first_body).unwrap());
        assert!(
            a.is_submitted(),
            "the first body's first DATA is the original"
        );
        let after_first = core.snapshot();

        let mut retry_body = retry.consume();
        assert!(
            poll_once(&mut retry_body).unwrap(),
            "the explicit retry really starts"
        );
        let after_retry = core.snapshot();

        assert_eq!(
            (
                after_retry.original_payload,
                after_retry.repeated_payload,
                after_retry.rolling_used,
                after_retry.initial_remaining,
            ),
            (1000, 1000, 200, INITIAL_BYTES - 800),
            "the second frozen body of the SAME original is a repeated submission, \
             not a second unique original: expected original 1000 / repeated 1000 / \
             rolling 200 / initial {}; observed original {} after the first handoff \
             and original {} / repeated {} / rolling {} / initial {} after the retry",
            INITIAL_BYTES - 800,
            after_first.original_payload,
            after_retry.original_payload,
            after_retry.repeated_payload,
            after_retry.rolling_used,
            after_retry.initial_remaining,
        );
    }

    /// Positive control for the confirmed defect's boundary: releasing the
    /// unstarted original BEFORE the repeat's first DATA already settles the
    /// required rolling 0 / initial 1000 with no phantom rolling. A repair that
    /// isolates pending originals must keep this path correct and must not
    /// double-release the pending debit.
    #[test]
    fn pending_original_dropped_before_the_repeat_first_data_leaves_no_phantom_credit() {
        use crate::recovery_budget::submission::{BusinessLane, RawStart, StartOutcome};
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        struct Accepting;
        impl crate::recovery_budget::submission::AuditedSink for Accepting {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                RawStart::Accepted
            }
        }

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        let a = core.budget().new_record(1000);
        let prepared = core.prepare(&a, BusinessLane::Data, b"a-original").unwrap();
        let mut sink = Accepting;
        assert_eq!(
            core.start(prepared, &mut sink).outcome,
            StartOutcome::Accepted
        );
        assert!(a.is_submitted());

        let late = now + WINDOW;
        core.set_test_clock(Some(late));

        let b = core.budget().new_record(1000);
        assert_ne!(a.id(), b.id(), "B is a different business identity");
        let held_b = core
            .freeze_post_batch(Bytes::from_static(b"b-never-polled"), vec![b.clone()])
            .unwrap();
        assert!(!b.is_submitted(), "B was never handed to a carrier");

        let repeat = core
            .freeze_post_batch(Bytes::from_static(b"a-late-repeat"), vec![a.clone()])
            .unwrap();
        // B is definitely never handed off: its unstarted hold is released before
        // the repeat's first DATA.
        drop(held_b);
        let mut body = repeat.consume();
        assert!(
            poll_once(&mut body).unwrap(),
            "the repeat's first DATA is actually handed off"
        );

        let after = core.snapshot();
        assert_eq!(
            (
                after.original_payload,
                after.repeated_payload,
                after.rolling_used,
                after.initial_remaining,
                a.is_submitted(),
                b.is_submitted(),
            ),
            (0, 1000, 0, INITIAL_BYTES - 1000, true, false),
            "releasing the unstarted original before the handoff must leave the \
             required rolling 0 / initial {} and no phantom rolling",
            INITIAL_BYTES - 1000,
        );
    }

    /// B5 narrow coverage: excluding another reservation's uncommitted original
    /// must not become a blanket ban on rolling recovery. A committed original that
    /// is still inside the window keeps funding its own repeat, while the pending
    /// sibling's debit stays visible in the aggregates.
    #[test]
    fn pending_original_other_reservation_is_excluded_but_committed_credit_still_funds_repeats() {
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        // A is a real committed FIRST submission at `now`; its 1000 bytes are the
        // only qualifying denominator in this window.
        let a = core.budget().new_record(1000);
        core.budget()
            .submit_at(std::slice::from_ref(&a), now)
            .unwrap();
        assert!(a.is_submitted());

        // B is a different identity, frozen and never handed off. Its debit is
        // visible, but it must not add rolling credit.
        let b = core.budget().new_record(1000);
        assert_ne!(a.id(), b.id());
        let held_b = core
            .freeze_post_batch(Bytes::from_static(b"b-never-polled"), vec![b.clone()])
            .unwrap();
        let with_pending = core.snapshot();
        assert_eq!(
            with_pending.original_payload, 2000,
            "the pending debit stays visible in the aggregate"
        );

        // A's repeat is a real signed body and really reaches first DATA.
        let repeat = core
            .freeze_post_batch(Bytes::from_static(b"a-repeat"), vec![a.clone()])
            .unwrap();
        let reserved = core.snapshot();
        assert_eq!(
            (reserved.rolling_used, reserved.initial_remaining),
            (200, INITIAL_BYTES - 800),
            "A's own committed 20% still funds the repeat"
        );
        let mut body = repeat.consume();
        assert!(poll_once(&mut body).unwrap());

        let after = core.snapshot();
        assert_eq!(
            (
                after.original_payload,
                after.repeated_payload,
                after.rolling_used,
                after.initial_remaining,
            ),
            (2000, 1000, 200, INITIAL_BYTES - 800),
            "the pending sibling neither funds nor is spent by the repeat"
        );

        // Releasing the never-handoff body removes only its own uncommitted share.
        drop(held_b);
        let settled = core.snapshot();
        assert_eq!(
            (
                settled.original_payload,
                settled.repeated_payload,
                settled.rolling_used,
                settled.initial_remaining,
            ),
            (1000, 1000, 200, INITIAL_BYTES - 800),
            "the committed repeat keeps its split when the pending body is released"
        );
        assert!(a.is_submitted() && !b.is_submitted());
        assert_eq!(
            settled.next_change_at,
            Some(now + WINDOW),
            "the committed entries still anchor the window"
        );
    }

    /// B5 narrow coverage: unique-once attribution follows the PHYSICAL commit, not
    /// a permanent freeze-time flag. A body that was frozen and then dropped never
    /// submitted anything, so a later body of the same original is the unique
    /// original and spends no lifetime supplement.
    #[test]
    fn pending_original_classification_follows_the_physical_commit_not_the_freeze() {
        use crate::recovery_budget::INITIAL_BYTES;

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        let x = core.budget().new_record(1000);
        let first = core
            .freeze_post_batch(Bytes::from_static(b"never-sent"), vec![x.clone()])
            .unwrap();
        assert_eq!(core.snapshot().original_payload, 1000);
        drop(first);
        assert_eq!(core.snapshot().original_payload, 0);
        assert!(!x.is_submitted(), "a dropped body submitted nothing");

        // The retry of the SAME identity is now the unique original, not a repeat.
        let retry = core
            .freeze_post_batch(Bytes::from_static(b"retry"), vec![x.clone()])
            .unwrap();
        let mut body = retry.consume();
        assert!(poll_once(&mut body).unwrap());
        let after = core.snapshot();
        assert_eq!(
            (
                after.original_payload,
                after.repeated_payload,
                after.rolling_used,
                after.initial_remaining,
            ),
            (1000, 0, 0, INITIAL_BYTES),
            "the surviving body is the original: no repeat charge and no supplement"
        );
        assert!(x.is_submitted());
    }

    /// B5 narrow coverage: a pending original that expires (or is dropped after its
    /// entry retired) leaves no phantom credit behind, and a later committed
    /// original still funds its own repeat normally.
    #[test]
    fn pending_original_expiry_and_drop_leave_no_phantom_credit_for_a_later_repeat() {
        use crate::recovery_budget::{INITIAL_BYTES, WINDOW};

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        // A committed original plus a never-polled sibling, both in the first
        // window; when that window retires, the uncommitted share must retire too.
        let a = core.budget().new_record(1000);
        core.budget()
            .submit_at(std::slice::from_ref(&a), now)
            .unwrap();
        let b = core.budget().new_record(1000);
        let held_b = core
            .freeze_post_batch(Bytes::from_static(b"b-never-polled"), vec![b.clone()])
            .unwrap();

        let late = now + WINDOW;
        // Keep the core test clock on the same monotonic instant as the explicit
        // late-time helpers below; otherwise the gate-level freeze backdates its
        // sample behind the already-late ring entry and trips the core's
        // non-decreasing-clock assertion instead of exercising the accounting.
        core.set_test_clock(Some(late));
        let retired = core.budget().snapshot_at(late);
        assert_eq!((retired.original_payload, retired.history_len), (0, 0));

        // A fresh committed original after the window closure must still finance
        // its own repeat's 20%: the retired pending share may not shadow it.
        let c = core.budget().new_record(1000);
        core.budget()
            .submit_at(std::slice::from_ref(&c), late)
            .unwrap();
        let repeat = core
            .freeze_post_batch(Bytes::from_static(b"c-repeat"), vec![c.clone()])
            .unwrap();
        let mut body = repeat.consume();
        assert!(poll_once(&mut body).unwrap());

        let after = core.snapshot();
        assert_eq!(
            (
                after.original_payload,
                after.repeated_payload,
                after.rolling_used,
                after.initial_remaining,
            ),
            (1000, 1000, 200, INITIAL_BYTES - 800),
            "the retired pending original left no phantom denominator"
        );

        // Dropping the retired body rolls back nothing live and changes no scalar.
        drop(held_b);
        assert_eq!(core.snapshot(), after);
        assert!(a.is_submitted() && !b.is_submitted() && c.is_submitted());
    }

    /// B5 narrow coverage: a single all-or-none batch that carries a NEW original
    /// may still fund its own repeat from that new original's 20%, and the original
    /// is attributed exactly once (never twice).
    #[test]
    fn pending_original_own_batch_new_original_funds_its_own_repeat_once() {
        use crate::recovery_budget::INITIAL_BYTES;

        let core = body_core(8);
        let now = std::time::Instant::now();
        core.set_test_clock(Some(now));

        let x = core.budget().new_record(1000);
        let batch = core
            .freeze_post_batch(Bytes::from_static(b"own-batch"), vec![x.clone(), x.clone()])
            .unwrap();
        let reserved = core.snapshot();
        assert_eq!(
            (
                reserved.original_payload,
                reserved.repeated_payload,
                reserved.rolling_used,
                reserved.initial_remaining,
            ),
            (1000, 1000, 200, INITIAL_BYTES - 800),
            "the batch's own new original funds its own repeat under the pre-reserve"
        );

        let mut body = batch.consume();
        assert!(poll_once(&mut body).unwrap());
        let after = core.snapshot();
        assert_eq!(
            (
                after.original_payload,
                after.repeated_payload,
                after.rolling_used,
                after.initial_remaining,
            ),
            (1000, 1000, 200, INITIAL_BYTES - 800),
            "the original is attributed exactly once and the in-batch repeat keeps \
             its rolling-funded split"
        );
        assert_eq!(after.history_len, 1);
        assert!(x.is_submitted());
    }
}
