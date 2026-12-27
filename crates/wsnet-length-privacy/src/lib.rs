#![forbid(unsafe_code)]
//! Length privacy for one application record. No networking, clocks, randomness
//! or session state. The caller samples uniformly and retains all budget checks.

use std::ops::RangeInclusive;

/// Return the padding interval shared in *output length* by a whole group.
///
/// Each input n can reach [n, n + cap]. For inputs a..=b the intersection
/// is [b, a + cap]. Sample the same final length distribution for every
/// member by shifting that intersection back by n. Reserve about a quarter
/// of the cap for grouping and leave the rest for within-group variation.
/// Different groups, budget exhaustion and message counts can still leak size.
pub fn padding_range(encoded_len: usize, cap: u16) -> RangeInclusive<u16> {
    let width = cap.div_ceil(4).max(1);
    let offset = (encoded_len % usize::from(width)) as u16;
    (width - 1 - offset)..=(cap - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_size_in_a_group_has_the_same_output_interval() {
        for cap in [0, 1, 8, 9, 127, 128, 255, 512, 1024, 16384, u16::MAX] {
            let width = usize::from(cap.div_ceil(4).max(1));
            for start in [0, width, 40 * width] {
                for base in start..start + width {
                    let (lo, hi) = padding_range(base, cap).into_inner();
                    assert!(lo <= hi && hi <= cap);
                    assert_eq!(base + usize::from(lo), start + width - 1);
                    assert_eq!(base + usize::from(hi), start + usize::from(cap));
                }
            }
        }
    }

    #[test]
    fn groups_hide_differences_within_a_group_only() {
        let outputs = |base: usize| {
            padding_range(base, 512)
                .map(|n| base + usize::from(n))
                .collect::<Vec<_>>()
        };
        assert_eq!(outputs(28), outputs(127));
        assert_ne!(outputs(127), outputs(128));
        assert_eq!(padding_range(usize::MAX, 0), 0..=0);
        assert!(padding_range(usize::MAX, 512).end() <= &512);
    }
}
