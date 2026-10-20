//! Owned audited WebSocket sink wrapper, applied BEFORE `split()`.
//!
//! The accounting boundary is the point of this module: a carrier builds the
//! wrapper around its whole (unsplit) socket, and every sealed frame reaches the
//! wire only through [`OwnedAuditedWsSink::submit`], which hands the cached bytes
//! to the core's private stage → start → commit transaction.
//!
//! The wrapper is deliberately NOT a callback registry: [`AuditedFrameTarget`]
//! can only write already-authorized bytes and classify the raw result. It cannot
//! charge, refund, advance exposure, prepare an instance or obtain a staged
//! ticket. The concrete `tokio-tungstenite` split-sink adapter and its locked
//! 0.24 error-enum classification belong to the Hub carrier task; this slice
//! fixes only the owned seam and the raw-outcome contract, so a bare legacy
//! carrier must not be reported as physically accounted.

use std::sync::Arc;

use super::submission::{AuditedSink, PreparedInstance, RawStart, StartReceipt, SubmissionCore};

/// A carrier-owned frame target for one unsplit sink.
///
/// Implementations write one authorized frame and report
/// [`RawStart::NotStarted`] only when the bytes definitely never left the
/// process; a write that may have happened is [`RawStart::Uncertain`].
pub trait AuditedFrameTarget {
    /// Hands one already-authorized frame to the carrier.
    fn start_frame(&mut self, frame: &[u8]) -> RawStart;
}

/// Adapter that lets an [`AuditedFrameTarget`] act as the core's raw-outcome
/// [`AuditedSink`] without a blanket impl (a blanket impl would collide with the
/// direct sink implementations the core's own tests use).
#[derive(Debug)]
struct FrameSink<'a, T>(&'a mut T);

impl<T: AuditedFrameTarget> AuditedSink for FrameSink<'_, T> {
    fn start(&mut self, envelope: &[u8]) -> RawStart {
        self.0.start_frame(envelope)
    }
}

/// Owned wrapper around one whole (unsplit) carrier sink.
#[derive(Debug)]
pub struct OwnedAuditedWsSink<T> {
    core: Arc<SubmissionCore>,
    target: T,
}

impl<T> OwnedAuditedWsSink<T> {
    /// Wraps the unsplit sink. `core` is the session's per-direction authority.
    pub fn new(core: Arc<SubmissionCore>, target: T) -> Self {
        Self { core, target }
    }

    /// The authority this wrapper authorizes against.
    pub fn core(&self) -> &SubmissionCore {
        &self.core
    }

    /// Returns the wrapped sink, for a carrier that has to hand it to another
    /// owner after the accounting path is drained.
    pub fn into_inner(self) -> T {
        self.target
    }
}

impl<T: AuditedFrameTarget> OwnedAuditedWsSink<T> {
    /// Authorizes and starts one prepared instance.
    ///
    /// The sender gate is held across the raw frame write, so a completed close
    /// can never be followed by a start, and no budget/cache guard is held while
    /// the carrier writes.
    pub fn submit(&mut self, instance: PreparedInstance) -> StartReceipt {
        self.core.start(instance, &mut FrameSink(&mut self.target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_budget::submission::{BusinessLane, SubmissionLimits};
    use wsnet_crypto::{Direction, EnvelopeContext, Psk, SessionKeys};

    #[derive(Debug, Default)]
    struct RecordingTarget {
        frames: Vec<Vec<u8>>,
        outcome: Option<RawStart>,
    }

    impl AuditedFrameTarget for RecordingTarget {
        fn start_frame(&mut self, frame: &[u8]) -> RawStart {
            self.frames.push(frame.to_vec());
            self.outcome.unwrap_or(RawStart::Accepted)
        }
    }

    fn core() -> Arc<SubmissionCore> {
        let sample = std::mem::size_of::<crate::recovery_budget::Sample>();
        let bytes = sample * 8;
        Arc::new(SubmissionCore::with_limits(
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
        ))
    }

    #[test]
    fn wrapping_before_split_handles_the_authorized_bytes_only() {
        let core = core();
        let record = core.budget().new_record(32);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let expected = prepared.bytes().clone();
        let mut sink = OwnedAuditedWsSink::new(Arc::clone(&core), RecordingTarget::default());
        let receipt = sink.submit(prepared);
        assert_eq!(
            receipt.outcome,
            crate::recovery_budget::submission::StartOutcome::Accepted
        );
        let target = sink.into_inner();
        assert_eq!(target.frames.len(), 1);
        assert_eq!(&target.frames[0][..], &expected[..]);
        assert_eq!(core.snapshot().original_payload, 32);
        assert_eq!(core.attempts(), 1);
    }

    #[test]
    fn a_refusing_target_keeps_the_instance_retryable_and_unbilled() {
        let core = core();
        let record = core.budget().new_record(32);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let mut sink = OwnedAuditedWsSink::new(
            Arc::clone(&core),
            RecordingTarget {
                frames: Vec::new(),
                outcome: Some(RawStart::NotStarted),
            },
        );
        let receipt = sink.submit(prepared);
        assert_eq!(
            receipt.outcome,
            crate::recovery_budget::submission::StartOutcome::NotStarted
        );
        assert!(receipt.retryable.is_some());
        assert_eq!(core.snapshot().original_payload, 0);
        assert_eq!(core.attempts(), 0);
    }

    /// Holding an old wrapper cannot revive a cancelled capability: the
    /// cancellation linearizes with the start under the same gate, so the frame is
    /// never written and nothing is charged.
    #[test]
    fn a_cancelled_generation_is_not_revived_by_holding_the_sink() {
        use crate::recovery_budget::submission::{StartOutcome, SubmissionError};
        let core = core();
        let record = core.budget().new_record(32);
        let prepared = core
            .prepare(&record, BusinessLane::Data, b"payload")
            .unwrap();
        let generation = prepared.generation();
        let attempt = prepared.attempt();
        assert!(core.cancel_generation(generation));
        // The wrapper (an old, still-live sink owner) tries to start it anyway.
        let mut sink = OwnedAuditedWsSink::new(Arc::clone(&core), RecordingTarget::default());
        let receipt = sink.submit(prepared);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert!(matches!(receipt.error, Some(SubmissionError::Revoked)));
        let target = sink.into_inner();
        assert!(
            target.frames.is_empty(),
            "no authorized bytes may reach the carrier after cancellation"
        );
        assert_eq!(core.snapshot().original_payload, 0);
        assert_eq!(core.attempts(), 0);
        assert!(!record.is_submitted());
        // A rebind opens a fresh generation that is NOT cancelled, and it does not
        // reset the shared budget or the packet-number space.
        assert!(!core.is_revoked(core.begin_generation(), attempt));
    }
}
