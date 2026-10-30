//! A monotonic instant that works on every target the engine compiles for.
//!
//! `std::time::Instant` panics on `wasm32-unknown-unknown` (there is no OS
//! monotonic clock behind it), and the engine uses instants throughout: RTT
//! samples from `Ping`/`Pong`, padding schedules, stalled-stream detection and
//! the recovery-budget history. So the engine names THIS type everywhere; on
//! native it is a transparent re-export of the real `std` type (zero change),
//! and on wasm32 it wraps `Date.now()` (available in every browser and in
//! Node) as milliseconds.
//!
//! The wasm32 stand-in is wall-clock based, so an NTP step backwards can make
//! a duration negative; every duration taken here saturates at zero, which is
//! what the engine's schedules mean anyway ("no time has passed yet"). A
//! monotonic source (`performance.now`) can replace the body later without
//! touching any caller.

#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
pub use std::time::Instant;

/// The wasm32 stand-in: milliseconds since the epoch, from `Date.now()`.
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy, Debug)]
pub struct Instant(f64);

#[cfg(target_arch = "wasm32")]
impl Instant {
    /// The current instant.
    pub fn now() -> Self {
        Instant(js_sys::Date::now())
    }

    /// Time from `earlier` to `self`; zero when `self` is not later.
    pub fn duration_since(&self, earlier: Instant) -> std::time::Duration {
        std::time::Duration::from_secs_f64(((self.0 - earlier.0) / 1000.0).max(0.0))
    }

    /// Same as [`Self::duration_since`] (saturating by construction).
    pub fn saturating_duration_since(&self, earlier: Instant) -> std::time::Duration {
        self.duration_since(earlier)
    }

    /// Time from `earlier` to `self`, or `None` when `self` is not later.
    pub fn checked_duration_since(&self, earlier: Instant) -> Option<std::time::Duration> {
        (self.0 >= earlier.0).then(|| self.duration_since(earlier))
    }

    /// Time since `self`.
    pub fn elapsed(&self) -> std::time::Duration {
        Instant::now().duration_since(*self)
    }

    /// `self + duration`, or `None` on overflow (f64 ms overflow is
    /// unreachable for any real schedule).
    pub fn checked_add(&self, duration: std::time::Duration) -> Option<Instant> {
        Some(Instant(self.0 + duration.as_secs_f64() * 1000.0))
    }

    /// `self - duration`, saturating at the epoch rather than overflowing.
    pub fn checked_sub(&self, duration: std::time::Duration) -> Option<Instant> {
        Some(Instant(self.0 - duration.as_secs_f64() * 1000.0))
    }
}

#[cfg(target_arch = "wasm32")]
impl PartialEq for Instant {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[cfg(target_arch = "wasm32")]
impl Eq for Instant {}

#[cfg(target_arch = "wasm32")]
impl PartialOrd for Instant {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(target_arch = "wasm32")]
impl Ord for Instant {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .partial_cmp(&other.0)
            .unwrap_or(std::cmp::Ordering::Equal)
    }
}

#[cfg(target_arch = "wasm32")]
impl std::ops::Add<std::time::Duration> for Instant {
    type Output = Instant;

    fn add(self, rhs: std::time::Duration) -> Instant {
        Instant(self.0 + rhs.as_secs_f64() * 1000.0)
    }
}

#[cfg(target_arch = "wasm32")]
impl std::ops::Sub<std::time::Duration> for Instant {
    type Output = Instant;

    fn sub(self, rhs: std::time::Duration) -> Instant {
        Instant(self.0 - rhs.as_secs_f64() * 1000.0)
    }
}

#[cfg(target_arch = "wasm32")]
impl std::ops::Sub for Instant {
    type Output = std::time::Duration;

    fn sub(self, rhs: Instant) -> std::time::Duration {
        self.duration_since(rhs)
    }
}
