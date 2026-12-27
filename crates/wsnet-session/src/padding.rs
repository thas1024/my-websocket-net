//! R15: the bounded, default-on padding producer (DESIGN.md section 6.8).
//!
//! Section 6.8 makes padding an *option with a producer*, not a wire field nobody
//! fills: padding ships on by default (`transport.padding_max_bytes = 512`, an
//! explicit `0` disables it) and samples in a bounded 0..=512 byte range. The wire
//! format already carries [`wsnet_protocol::Record::padding_len`], so nothing here
//! changes the protocol, the AEAD, the nonce, the replay window, or any budget:
//! this module only decides **how many** padding bytes a newly sealed record gets.
//!
//! The padding bytes are part of `Record::encode()`'s plaintext, and that whole
//! plaintext (including `payload_len` / `padding_len` / the zero bytes) is then
//! sealed by `seal_legacy()` into the ChaCha20-Poly1305 envelope. An observer that
//! only terminates TLS sees the envelope length (`HEADER + plaintext_len + TAG`),
//! never these fields, and cannot strip the padding back off.
//!
//! Shapes, because "how much" and "toward what" are different questions:
//!
//! * [`PaddingShape::Uniform`] — the original `0..=max` sample. Cheap, and it does
//!   what the design asked for literally, but it produces a flat length
//!   distribution, which is not what any real traffic looks like.
//! * [`PaddingShape::WebRecords`] — aims at the two peaks of real web traffic,
//!   about one MSS and one full TLS record. See [`PaddingShape`] for why the
//!   middle is deliberately left alone.
//! * Optional grouped lengths use the common output interval of nearby sizes.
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

/// How a policy chooses the length it aims for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PaddingShape {
    /// A uniform sample from `0..=max_bytes`.
    #[default]
    Uniform,
    /// Aim at the two peaks of real web traffic.
    ///
    /// A page load is not made of evenly-sized records: it is a large population of
    /// records just under one MSS (small resources, control, ack-sized writes) and a
    /// second population of full 16 KiB records (images, fonts, script bundles),
    /// with comparatively little in between. A deployment whose records are all
    /// 200 B–2 KiB and never reach a full record is a deployment that is not
    /// downloading a web page, whatever its HTTP surface claims.
    ///
    /// So: records below one MSS are padded up to it, records already large are
    /// padded up to a full record, and the middle band is left exactly as it is —
    /// growing a 4 KiB record to 16 KiB would spend 12 KiB to move it from a sparse
    /// band to a peak, which is a bad trade for bytes that are real user data.
    WebRecords,
    /// Equal output length distributions within one group, when funded.
    #[cfg(feature = "length-privacy")]
    Grouped,
}

/// The target for a small record: one Ethernet MSS, minus the TLS and TCP headers
/// a real one would carry. Real small records cluster just under this.
const MSS_TARGET: usize = 1_400;

/// The target for a large record: a full TLS record.
const FULL_RECORD_TARGET: usize = 16_384;

/// Above this, a record is "large" and is padded to a full record. Below it, a
/// record is either small (padded to one MSS) or in the sparse middle (left alone).
const LARGE_THRESHOLD: usize = 8_192;

/// How far a small record's target may drift, so the peak is a cluster rather than
/// a spike at exactly 1 400.
const SMALL_JITTER: u16 = 32;

/// One session's padding policy.
///
/// `max_bytes == 0` is the disabled default and produces exactly the bytes the
/// previous builds produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingPolicy {
    max_bytes: u16,
    shape: PaddingShape,
}

impl PaddingPolicy {
    /// A policy that adds nothing.
    pub const fn disabled() -> Self {
        PaddingPolicy {
            max_bytes: 0,
            shape: PaddingShape::Uniform,
        }
    }

    /// A policy bounded by `max_bytes`, clamped to [`MAX_PADDING`].
    ///
    /// Clamping rather than refusing keeps a document that asks for more than the
    /// protocol can carry from becoming a load-time failure; the config layer
    /// already rejects such a document, so reaching the clamp means the caller
    /// bypassed the schema.
    pub fn bounded(max_bytes: u16) -> Self {
        PaddingPolicy::bounded_with(max_bytes, PaddingShape::Uniform)
    }

    /// Reject an explicit request if the optional implementation was omitted.
    /// The regular build must never silently replace it with uniform padding.
    pub fn grouped(max_bytes: u16) -> Result<Self, &'static str> {
        #[cfg(feature = "length-privacy")]
        {
            Ok(Self::bounded_with(max_bytes, PaddingShape::Grouped))
        }
        #[cfg(not(feature = "length-privacy"))]
        {
            let _ = max_bytes;
            Err("grouped padding requires the length-privacy build feature")
        }
    }

    /// A policy bounded by `max_bytes` and shaped by `shape`.
    pub fn bounded_with(max_bytes: u16, shape: PaddingShape) -> Self {
        let cap = MAX_PADDING.min(u16::MAX as usize) as u16;
        PaddingPolicy {
            max_bytes: max_bytes.min(cap),
            shape,
        }
    }

    /// The largest sample this policy may draw.
    pub const fn max_bytes(&self) -> u16 {
        self.max_bytes
    }

    /// The shape this policy aims at.
    pub const fn shape(&self) -> PaddingShape {
        self.shape
    }

    /// Whether this policy can add anything at all.
    pub const fn is_enabled(&self) -> bool {
        self.max_bytes > 0
    }

    /// Draws one padding length for a record whose encoded length is `base_len`.
    ///
    /// `base_len` is what the record would be without padding, including its own
    /// header. The envelope, carrier and TLS layer add their own framing.
    pub fn sample_for(&self, base_len: usize) -> u16 {
        if self.max_bytes == 0 {
            return 0;
        }
        match self.shape {
            PaddingShape::Uniform => self.uniform(),
            PaddingShape::WebRecords => self.web_records(base_len),
            #[cfg(feature = "length-privacy")]
            PaddingShape::Grouped => {
                use rand::Rng as _;
                rand::rngs::OsRng.gen_range(wsnet_length_privacy::padding_range(
                    base_len,
                    self.max_bytes,
                ))
            }
        }
    }

    /// Draws one padding length without reference to a record's size.
    ///
    /// Prefer `sample_for` for every size-dependent policy.
    pub fn sample(&self) -> u16 {
        self.sample_for(0)
    }

    /// Uniform over the range: the four random bytes are reduced modulo
    /// `max_bytes + 1`, so the modulo bias is bounded by `2^-22` for the largest
    /// legal bound and is not a distinguishing feature at that order.
    fn uniform(&self) -> u16 {
        let span = self.max_bytes as u32 + 1;
        (self.random_u32() % span) as u16
    }

    fn web_records(&self, base_len: usize) -> u16 {
        let want = if base_len >= LARGE_THRESHOLD {
            // Already large: grow it into the full-record peak, or leave it alone if
            // it is there already.
            FULL_RECORD_TARGET.saturating_sub(base_len)
        } else if base_len <= MSS_TARGET {
            // Small: grow it into the MSS peak, with a little drift so the peak is a
            // cluster and not a spike.
            let jitter = (self.random_u32() % (u32::from(SMALL_JITTER) + 1)) as usize;
            MSS_TARGET + jitter - base_len
        } else {
            // The sparse middle. Real traffic has this band too, and paying 12 KiB
            // to move a real 4 KiB of user data out of it is not a trade this
            // producer makes.
            return 0;
        };
        // A ceiling too low to reach the peak is not a reason to spend a partial
        // amount: bytes that land the record in the middle of the distribution buy
        // nothing at all, and the budget they consume is the same budget background
        // requests draw on. So an unreachable peak produces no padding.
        if want > self.max_bytes as usize {
            return 0;
        }
        want as u16
    }

    fn random_u32(&self) -> u32 {
        let mut bytes = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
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

    /// A small record is grown to one MSS, and a large one to a full record.
    #[test]
    fn the_web_shape_aims_at_the_two_peaks() {
        let policy = PaddingPolicy::bounded_with(MAX_PADDING as u16, PaddingShape::WebRecords);
        for base in [0usize, 40, 200, 900, 1_399] {
            let sample = policy.sample_for(base) as usize;
            let total = base + sample;
            assert!(
                (MSS_TARGET..=MSS_TARGET + SMALL_JITTER as usize).contains(&total),
                "base {base} + {sample} = {total} is not at the MSS peak"
            );
        }
        for base in [9_000usize, 12_000, 16_000] {
            let sample = policy.sample_for(base) as usize;
            assert_eq!(base + sample, FULL_RECORD_TARGET, "base {base}");
        }
        // Already at or past the full-record target: nothing to add.
        assert_eq!(policy.sample_for(FULL_RECORD_TARGET), 0);
    }

    /// The middle band is left alone rather than paid for.
    #[test]
    fn the_web_shape_does_not_promote_the_sparse_middle() {
        let policy = PaddingPolicy::bounded_with(MAX_PADDING as u16, PaddingShape::WebRecords);
        for base in [1_401usize, 2_000, 4_096, 8_191] {
            assert_eq!(
                policy.sample_for(base),
                0,
                "base {base} sits between the peaks and must not be grown"
            );
        }
    }

    /// A ceiling too low to reach a peak produces nothing at all.
    #[test]
    fn the_web_shape_spends_nothing_on_an_unreachable_peak() {
        let policy = PaddingPolicy::bounded_with(600, PaddingShape::WebRecords);
        for _ in 0..64 {
            assert_eq!(
                policy.sample_for(200),
                0,
                "600 bytes cannot reach the MSS peak, so it must not spend 600 trying"
            );
        }
        assert_eq!(policy.sample_for(12_000), 0, "600 cannot reach 16 KiB");
    }

    /// Uniform keeps sampling without regard to size, so the old behaviour is
    /// still selectable and still flat.
    #[test]
    fn the_uniform_shape_ignores_the_record_size() {
        let policy = PaddingPolicy::bounded_with(1_024, PaddingShape::Uniform);
        for base in [0usize, 200, 9_000, 16_000] {
            assert!(policy.sample_for(base) <= 1_024);
        }
    }
}
