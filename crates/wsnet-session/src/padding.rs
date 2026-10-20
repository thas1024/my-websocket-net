//! R15: the bounded, default-off padding producer (DESIGN.md section 6.8).
//!
//! Section 6.8 makes padding an *option with a producer*, not a wire field nobody
//! fills: "padding 默认关闭，可在 0–1 KiB 有界字节区间采样". The wire format already
//! carries [`wsnet_protocol::Record::padding_len`], so nothing here changes the
//! protocol, the AEAD, the nonce, the replay window, or any budget: this module
//! only decides **how many** padding bytes a newly sealed record gets.
//!
//! The sample is discrete and bounded. It is drawn from the operating system RNG
//! rather than from a seedable generator, so a recorded workload seed can never
//! reproduce (and therefore never predict) the padding of a real session; the
//! measurement contract records the *workload* timing seed separately.
//!
//! Padding is charged against the session-independent extra-byte budget of
//! section 6.8 by the seal path, never against credit, the 10 s / 20 % recovery
//! window, the 64 KiB burst, or the control reserve.

use rand::RngCore;
use std::sync::atomic::{AtomicU64, Ordering};
use wsnet_limits::MAX_PADDING;

/// One session's padding policy.
///
/// `max_bytes == 0` is the disabled default and produces exactly the bytes the
/// previous builds produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingPolicy {
    max_bytes: u16,
}

impl PaddingPolicy {
    /// A policy that adds nothing.
    pub const fn disabled() -> Self {
        PaddingPolicy { max_bytes: 0 }
    }

    /// A policy bounded by `max_bytes`, clamped to [`MAX_PADDING`].
    ///
    /// Clamping rather than refusing keeps a document that asks for more than the
    /// protocol can carry from becoming a load-time failure; the config layer
    /// already rejects such a document, so reaching the clamp means the caller
    /// bypassed the schema.
    pub fn bounded(max_bytes: u16) -> Self {
        let cap = MAX_PADDING.min(u16::MAX as usize) as u16;
        PaddingPolicy {
            max_bytes: max_bytes.min(cap),
        }
    }

    /// The largest sample this policy may draw.
    pub const fn max_bytes(&self) -> u16 {
        self.max_bytes
    }

    /// Whether this policy can add anything at all.
    pub const fn is_enabled(&self) -> bool {
        self.max_bytes > 0
    }

    /// Draws one padding length from the closed range `0..=max_bytes`.
    ///
    /// Uniform over the range: the four random bytes are reduced modulo
    /// `max_bytes + 1`, so the modulo bias is bounded by `2^-22` for the largest
    /// legal bound (1024) and is not a distinguishing feature at that order.
    pub fn sample(&self) -> u16 {
        if self.max_bytes == 0 {
            return 0;
        }
        let span = self.max_bytes as u32 + 1;
        let mut bytes = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        (u32::from_le_bytes(bytes) % span) as u16
    }
}

/// A bounded, read-only record of what one session's seal path really produced.
///
/// It exists because DESIGN.md section 6.8's claim is about a *producer*: the
/// measurement gate reports "the padding the producer added", and the honest way to
/// read that is from the producer rather than from the configuration that asked for
/// it. The handle is optional and `None` on every production path, so nothing
/// accumulates unless a caller asked; where it is installed it holds two atomic
/// counters, grants nothing, and cannot change a decision, a budget, a deadline, a
/// route or a byte.
#[derive(Debug, Default)]
pub struct PaddingObservation {
    produced_bytes: AtomicU64,
    padded_records: AtomicU64,
    unfunded_samples: AtomicU64,
}

impl PaddingObservation {
    /// An observation with nothing counted yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one padded record of `bytes` padding bytes.
    pub fn record(&self, bytes: u16) {
        if bytes > 0 {
            self.produced_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
            self.padded_records.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a sample the shared extra-byte budget could not fund.
    pub fn record_unfunded(&self) {
        self.unfunded_samples.fetch_add(1, Ordering::Relaxed);
    }

    /// Padding bytes this session's seal path added.
    pub fn produced_bytes(&self) -> u64 {
        self.produced_bytes.load(Ordering::Relaxed)
    }

    /// How many records carried padding.
    pub fn padded_records(&self) -> u64 {
        self.padded_records.load(Ordering::Relaxed)
    }

    /// How many samples the extra-byte budget refused (each produced zero padding).
    pub fn unfunded_samples(&self) -> u64 {
        self.unfunded_samples.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_policy_never_pads() {
        let policy = PaddingPolicy::disabled();
        assert!(!policy.is_enabled());
        for _ in 0..64 {
            assert_eq!(policy.sample(), 0);
        }
    }

    #[test]
    fn bounded_policy_stays_inside_its_range() {
        let policy = PaddingPolicy::bounded(1024);
        assert!(policy.is_enabled());
        assert_eq!(policy.max_bytes(), 1024);
        for _ in 0..512 {
            let sample = policy.sample();
            assert!(sample <= 1024, "sample {sample} exceeded the bound");
        }
    }

    #[test]
    fn a_bound_above_the_protocol_cap_is_clamped() {
        let policy = PaddingPolicy::bounded(u16::MAX);
        assert_eq!(policy.max_bytes() as usize, MAX_PADDING);
        for _ in 0..512 {
            assert!(policy.sample() as usize <= MAX_PADDING);
        }
    }

    #[test]
    fn a_nonzero_bound_can_draw_more_than_one_value() {
        // Not a distribution claim: only that the producer is not stuck on a
        // constant, which is what would make the "producer" a field default.
        let policy = PaddingPolicy::bounded(1024);
        let first = policy.sample();
        let varied = (0..256).any(|_| policy.sample() != first);
        assert!(varied, "the padding producer never varied");
    }

    #[test]
    fn the_observation_counts_only_real_production() {
        let observation = PaddingObservation::new();
        assert_eq!(observation.produced_bytes(), 0);
        assert_eq!(observation.padded_records(), 0);
        observation.record(0);
        assert_eq!(
            observation.produced_bytes(),
            0,
            "a zero sample is not production"
        );
        observation.record(400);
        observation.record(24);
        assert_eq!(observation.produced_bytes(), 424);
        assert_eq!(observation.padded_records(), 2);
        observation.record_unfunded();
        assert_eq!(observation.unfunded_samples(), 1);
    }
}
