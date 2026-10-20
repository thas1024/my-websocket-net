//! R15: the shared, session-independent extra-byte budget (DESIGN.md section 6.8).
//!
//! Section 6.8 makes padding and background requests share one bound:
//! "padding 加背景请求合计不得超过配置额外预算". It is deliberately **not** the
//! recovery budget, not credit, and not the session window: spending extra bytes
//! may never reduce the 10 s / 20 % recovery allowance, the 64 KiB initial burst,
//! the control reserve, or a stream's credit. A caller that cannot fund an extra
//! byte simply produces none — the seal path then pads zero and the background
//! producer skips its round — so business traffic is never delayed or refused on
//! account of the extra budget.
//!
//! One instance belongs to one node process and is shared by every Hub session and
//! every session id of that process, which is what makes the bound *global*
//! (DESIGN.md section 6.4: "最多 4 KiB/s/全局独立预算") rather than per session.
//! Each background round additionally needs its own session's slot, capped at
//! [`wsnet_limits::BACKGROUND_MAX_PER_SESSION`], so one session cannot spend the
//! shared allowance on its own.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use wsnet_limits::BACKGROUND_MAX_PER_SESSION;

/// The fixed window the rate is measured over.
const WINDOW: Duration = Duration::from_secs(1);

/// One process-wide extra-byte budget.
#[derive(Debug)]
pub struct ExtraBudget {
    /// Bytes any window may spend, on padding plus background together.
    per_sec_bytes: u64,
    /// Bytes allowed for one background round, before its own reads are charged.
    max_background_bytes_per_round: u64,
    /// Sliding window state; see [`BudgetWindow`].
    window: Mutex<BudgetWindow>,
    /// Session ids currently running one background round.
    background_sessions: Mutex<BTreeMap<[u8; 16], u32>>,
}

impl ExtraBudget {
    /// Builds a budget with `per_sec_bytes` per second.
    ///
    /// `per_sec_bytes` is clamped to at least 1 so a zero from a bypassed schema
    /// cannot make every extra byte illegal *and* silently look like the disabled
    /// default; the configuration layer refuses a zero, and the disabled state is
    /// expressed by the callers not asking.
    pub fn new(per_sec_bytes: u64) -> Self {
        let per_sec_bytes = per_sec_bytes.max(1);
        ExtraBudget {
            per_sec_bytes,
            max_background_bytes_per_round: per_sec_bytes,
            window: Mutex::new(BudgetWindow::new(per_sec_bytes)),
            background_sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// The configured rate, in bytes per second.
    pub fn limit_bytes_per_sec(&self) -> u64 {
        self.per_sec_bytes
    }

    /// Bytes the current window has already spent.
    pub fn spent_in_window(&self) -> u64 {
        let mut window = lock(&self.window);
        window.refill(Instant::now(), self.per_sec_bytes);
        window.spent
    }

    /// Bytes the current window can still spend.
    pub fn available_in_window(&self) -> u64 {
        self.per_sec_bytes.saturating_sub(self.spent_in_window())
    }

    /// Charges `bytes` to the shared budget, or refuses.
    ///
    /// A refusal is never an error a caller must propagate: the contract is that
    /// the extra byte is simply not produced.
    pub fn try_charge(&self, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut window = lock(&self.window);
        window.refill(Instant::now(), self.per_sec_bytes);
        if window.spent.saturating_add(bytes) > self.per_sec_bytes {
            return false;
        }
        window.spent += bytes;
        true
    }

    /// The largest body one background round may read right now.
    ///
    /// Bounded by both the round cap and what the current window still has, so a
    /// round can never read more than the shared allowance even if the reads
    /// themselves are charged later.
    pub fn background_read_allowance(&self) -> u64 {
        self.max_background_bytes_per_round
            .min(self.available_in_window())
    }

    /// Claims this session's one background slot, if it has none.
    ///
    /// The returned permit releases the slot on drop, so a cancelled or panicking
    /// round cannot leak the session's only slot. `BACKGROUND_MAX_PER_SESSION` is
    /// 1; the counter exists so a future change to that constant is enforced in
    /// one place rather than restated at the call site.
    pub fn try_begin_background(&self, session_id: [u8; 16]) -> Option<BackgroundPermit<'_>> {
        let mut sessions = lock(&self.background_sessions);
        let held = sessions.entry(session_id).or_insert(0);
        if *held as usize >= BACKGROUND_MAX_PER_SESSION {
            return None;
        }
        *held += 1;
        Some(BackgroundPermit {
            budget: self,
            session_id,
        })
    }

    /// How many background rounds are running for `session_id`.
    pub fn background_in_flight(&self, session_id: &[u8; 16]) -> u32 {
        lock(&self.background_sessions)
            .get(session_id)
            .copied()
            .unwrap_or(0)
    }

    fn end_background(&self, session_id: [u8; 16]) {
        let mut sessions = lock(&self.background_sessions);
        if let Some(held) = sessions.get_mut(&session_id) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                sessions.remove(&session_id);
            }
        }
    }
}

/// The right to run one background round for one session.
///
/// Holds no bytes and grants no execution right: it only keeps the session's
/// single slot taken while the round is in flight.
#[derive(Debug)]
pub struct BackgroundPermit<'a> {
    budget: &'a ExtraBudget,
    session_id: [u8; 16],
}

impl BackgroundPermit<'_> {
    /// The session this permit belongs to.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }
}

impl Drop for BackgroundPermit<'_> {
    fn drop(&mut self) {
        self.budget.end_background(self.session_id);
    }
}

/// The fixed one-second window.
#[derive(Debug)]
struct BudgetWindow {
    /// When the current window began.
    started: Instant,
    /// Bytes spent in it.
    spent: u64,
}

impl BudgetWindow {
    fn new(_per_sec_bytes: u64) -> Self {
        BudgetWindow {
            started: Instant::now(),
            spent: 0,
        }
    }

    /// Rolls the window forward to `now`.
    ///
    /// The window is a fixed wall-clock second rather than a token bucket: the
    /// contract is a rate bound the measurement can restate as "bytes per second",
    /// and a bucket would let one burst exceed it for an instant.
    fn refill(&mut self, now: Instant, _per_sec_bytes: u64) {
        let elapsed = now.saturating_duration_since(self.started);
        if elapsed >= WINDOW {
            // Advance by whole windows so a long idle period does not accumulate
            // credit: only the current window may be spent.
            let windows = elapsed.as_secs() / WINDOW.as_secs().max(1);
            self.started += WINDOW * windows as u32;
            self.spent = 0;
        }
    }
}

/// Locks a bookkeeping mutex, recovering the value if an unrelated task panicked.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_charge_over_the_window_is_refused_and_spending_nothing_always_succeeds() {
        let budget = ExtraBudget::new(1024);
        assert!(budget.try_charge(0));
        assert!(budget.try_charge(1024));
        assert_eq!(budget.spent_in_window(), 1024);
        assert!(!budget.try_charge(1));
        assert_eq!(budget.available_in_window(), 0);
    }

    #[test]
    fn a_zero_rate_is_clamped_so_the_budget_is_never_silently_disabled() {
        let budget = ExtraBudget::new(0);
        assert_eq!(budget.limit_bytes_per_sec(), 1);
        assert!(budget.try_charge(1));
    }

    #[test]
    fn the_window_rolls_and_frees_the_allowance() {
        let budget = ExtraBudget::new(64);
        assert!(budget.try_charge(64));
        assert!(!budget.try_charge(1));
        {
            // Roll the window by hand rather than sleeping a second.
            let mut window = lock(&budget.window);
            window.started -= WINDOW;
            window.refill(Instant::now(), 64);
            assert_eq!(window.spent, 0);
        }
        assert!(budget.try_charge(64));
    }

    #[test]
    fn one_session_gets_at_most_one_background_round() {
        let budget = ExtraBudget::new(4096);
        let sid = [7u8; 16];
        let first = budget.try_begin_background(sid).expect("the first round");
        assert_eq!(first.session_id(), sid);
        assert_eq!(budget.background_in_flight(&sid), 1);
        assert!(
            budget.try_begin_background(sid).is_none(),
            "a second concurrent round on the same session must be refused"
        );
        // A different session has its own slot.
        assert!(budget.try_begin_background([8u8; 16]).is_some());
        drop(first);
        assert_eq!(budget.background_in_flight(&sid), 0);
        assert!(budget.try_begin_background(sid).is_some());
    }

    #[test]
    fn the_background_allowance_shrinks_with_what_the_window_already_spent() {
        let budget = ExtraBudget::new(1024);
        assert_eq!(budget.background_read_allowance(), 1024);
        assert!(budget.try_charge(1000));
        assert_eq!(budget.background_read_allowance(), 24);
        assert!(budget.try_charge(24));
        assert_eq!(budget.background_read_allowance(), 0);
    }
}
