//! Bounded duplicate suppression for datagrams (DESIGN.md §7.4).
//!
//! §7.4 makes `datagram_id` the unit of duplicate suppression *within one epoch*, and
//! it is explicit that the window is bounded:
//!
//! > `datagram_id` 只用于同 epoch 的有界重复抑制
//!
//! so a duplicate that has fallen out of the window is admitted again. That is a
//! deliberate trade — remembering every id for the life of a session is unbounded
//! memory spent on a protocol that promises no delivery in the first place — and it is
//! why this is a small window rather than a perfect memory.
//!
//! This type exists because the rule has to hold at *every* place a datagram arrives,
//! and there is more than one: a node terminating a route, a Hub terminating one, and
//! both directions of a relay bridge. Three copies of "a set plus a queue that evicts
//! the oldest" is three chances for one of them to be forgotten or to drift; one type
//! is a single place to be right. It is deliberately transport-free and allocation-light
//! enough to sit next to a route.
//!
//! The window is per **route**, not per session: §7.4 scopes the id to one association,
//! and two routes have two independent id spaces, so one shared window would let a
//! datagram on route A suppress an unrelated one on route B.

use std::collections::{HashSet, VecDeque};

use wsnet_limits::DATAGRAM_DEDUP_WINDOW;

/// A bounded window of recently admitted `datagram_id`s (§7.4).
///
/// The order of operations inside [`Self::admit`] matters and is worth stating: the id
/// is remembered **only** when it is admitted, and eviction happens immediately after.
/// A caller that used this to decide before queueing must therefore treat a `true` as
/// "this id is now spent", which is what the protocol needs — a duplicate is refused
/// whether or not the original was ultimately delivered.
#[derive(Debug, Clone)]
pub struct DatagramWindow {
    /// The ids inside the window.
    seen: HashSet<u64>,
    /// The same ids in admission order, so the window can evict the oldest.
    order: VecDeque<u64>,
    /// How many ids were refused as duplicates.
    dropped: u64,
    /// How many ids the window holds before eviction starts.
    window: usize,
}

impl Default for DatagramWindow {
    /// The design's default window (§7.4, [`DATAGRAM_DEDUP_WINDOW`]).
    fn default() -> Self {
        DatagramWindow::new()
    }
}

impl DatagramWindow {
    /// A window sized by the design's constant.
    pub fn new() -> Self {
        DatagramWindow::with_window(DATAGRAM_DEDUP_WINDOW)
    }

    /// A window of `window` ids, for a test that needs to observe eviction cheaply.
    ///
    /// A `window` of zero is treated as one: an empty window would admit every
    /// datagram and make the rule vacuous, which is never what a caller means.
    pub fn with_window(window: usize) -> Self {
        DatagramWindow {
            seen: HashSet::new(),
            order: VecDeque::new(),
            dropped: 0,
            window: window.max(1),
        }
    }

    /// Admits one `datagram_id`, returning `false` if it is a duplicate.
    ///
    /// A `true` means the id is now spent: the caller may still drop the datagram for
    /// its own reasons (an expired TTL, a full queue), and that must not make the id
    /// reusable — §4.1 forbids reusing one, so a later claim of the same id is a
    /// duplicate either way.
    pub fn admit(&mut self, datagram_id: u64) -> bool {
        if !self.seen.insert(datagram_id) {
            self.dropped += 1;
            return false;
        }
        self.order.push_back(datagram_id);
        while self.order.len() > self.window {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        true
    }

    /// How many ids were refused as duplicates.
    pub fn duplicates_dropped(&self) -> u64 {
        self.dropped
    }

    /// How many ids the window currently holds.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether the window holds nothing.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// The configured window size.
    pub fn capacity(&self) -> usize {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A duplicate inside the window is refused, and only an exact id is refused.
    #[test]
    fn an_id_inside_the_window_is_admitted_once() {
        let mut window = DatagramWindow::with_window(4);
        assert!(window.admit(7), "the first claim of an id is admitted");
        assert!(
            !window.admit(7),
            "a second claim of the same id is a duplicate"
        );
        assert_eq!(window.duplicates_dropped(), 1);
        // A different id is unrelated, and the window's identity is the id itself
        // rather than the payload or the arrival order.
        assert!(window.admit(8));
        assert!(window.admit(9));
        assert_eq!(window.duplicates_dropped(), 1);
        assert_eq!(window.len(), 3);
    }

    /// The window is bounded: an id that fell out is admitted again.
    ///
    /// This is the half of §7.4 a naive "remember every id" implementation would get
    /// wrong in the other direction, and it is asserted rather than assumed because it
    /// is the *design's* choice rather than an accident.
    #[test]
    fn an_id_that_fell_out_of_the_window_is_admitted_again() {
        let mut window = DatagramWindow::with_window(2);
        assert!(window.admit(1));
        assert!(window.admit(2));
        assert!(window.admit(3), "admitting 3 evicts 1");
        assert_eq!(window.len(), 2, "the window never exceeds its size");
        assert!(window.admit(1), "an evicted id is no longer remembered");
        assert_eq!(
            window.duplicates_dropped(),
            0,
            "re-admitting an evicted id is not a duplicate"
        );
    }

    /// The default window is the design's constant, not an arbitrary number.
    #[test]
    fn the_default_window_is_the_design_constant() {
        let mut window = DatagramWindow::new();
        assert_eq!(window.capacity(), DATAGRAM_DEDUP_WINDOW);
        for id in 0..DATAGRAM_DEDUP_WINDOW as u64 {
            assert!(window.admit(id));
        }
        assert!(
            !window.admit(0),
            "the oldest id is still inside the design's window"
        );
        assert_eq!(window.len(), DATAGRAM_DEDUP_WINDOW);
    }
}
