//! Host clock abstraction.
//!
//! The Auth message carries a `ts` and the 1 Hz responsibility proof needs a
//! millisecond clock (docs/RESEARCH-BROWSER-CLIENT.md §6: background-tab
//! throttling can delay the proof, but the *source* of time is the host clock).
//! On wasm the browser exposes `Date`/`performance` rather than `SystemTime`,
//! so the source is swapped per target while the trait stays stable.

/// A monotonic-ish wall clock the handshake and liability loop read from.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch (used for `Auth.ts`).
    fn now_unix_secs(&self) -> i64;
    /// Milliseconds since the Unix epoch (used for the 1 Hz proof tick).
    fn now_ms(&self) -> u64;
}

/// Host clock backed by `std::time::SystemTime` — used by tests and any
/// non-browser embedder.
pub struct StdClock;

impl Clock for StdClock {
    fn now_unix_secs(&self) -> i64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn now_ms(&self) -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Browser clock. Only compiled for the wasm target; reads `Date.now()` via
/// `js-sys` because `wasm32-unknown-unknown` has no `SystemTime`.
#[cfg(target_arch = "wasm32")]
pub struct WasmClock;

#[cfg(target_arch = "wasm32")]
impl Clock for WasmClock {
    fn now_unix_secs(&self) -> i64 {
        (js_sys::Date::now() / 1000.0) as i64
    }

    fn now_ms(&self) -> u64 {
        js_sys::Date::now() as u64
    }
}
