//! R15: the default-off background producer (DESIGN.md sections 6.4, 6.8).
//!
//! DESIGN.md section 6.4 bounds background requests tightly: they go only to
//! resources the deployment itself owns or explicitly authorises ("背景请求仅发往
//! 自有或明确授权的同站资源，不默认访问第三方"), they are off by default, they jitter
//! inside 2–15 s, at most one per session, inside one independent global budget of
//! 4 KiB/s, they pause on a weak network, and the peer's JavaScript is never
//! executed. Section 6.8 adds that padding and background requests share that one
//! configured extra budget.
//!
//! This module is the producer. It is deliberately small and deliberately holds no
//! strong reference back into the node: `Weak<HubSession>` plus the node's shutdown
//! watch, so a background round can neither keep a finished session alive nor
//! outlive the process's own stop.
//!
//! What it does *not* do, by construction:
//!
//! * it never sends an authentication field, a `request_id`, a credit value, or any
//!   business record — the request is a plain bounded GET of a configured URL;
//! * it never follows a redirect (`Policy::none`), so a permitted origin cannot
//!   forward it to a third party;
//! * it reads at most the shared budget's remaining allowance, charging each chunk
//!   as it arrives, so there is no unbounded body read and no way to spend more
//!   than the budget;
//! * it never evaluates or parses what it reads — the bytes are counted and dropped.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use rand::RngCore;
use reqwest::header::HeaderValue;
use reqwest::{Client, Url};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use wsnet_limits::{BACKGROUND_JITTER_MAX_SECS, BACKGROUND_JITTER_MIN_SECS};
use wsnet_session::ExtraBudget;

use crate::hub::HubSession;
use crate::node::NodeError;
use crate::tls::TrustConfig;
use crate::transport_policy::user_agent_value;

/// How long one background request may take before it is abandoned.
///
/// The same order as the handshake deadline the carriers use: a background request
/// is never allowed to be the slowest thing in the process.
const BACKGROUND_TIMEOUT: Duration = Duration::from_secs(10);

/// How many recent rounds the observation keeps for the report.
const OBSERVED_ROUNDS: usize = 64;

/// One finished background round, as the producer saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundRound {
    /// Configured origin the round targeted.
    pub origin: String,
    /// Jitter the round waited, in milliseconds.
    pub jitter_ms: u64,
    /// Wall-clock duration of the request, in milliseconds.
    pub duration_ms: u64,
    /// HTTP status, when a response arrived.
    pub status: Option<u16>,
    /// Bytes actually read and charged.
    pub bytes_read: u64,
    /// Whether the shared budget refused a chunk and ended the read early.
    pub budget_rejected: bool,
    /// Whether the request itself failed.
    pub failed: bool,
}

/// Bounded, read-only record of what the background producer really did.
///
/// Counters plus a fixed-size ring of the most recent rounds, so the measurement
/// reports the producer's own numbers without a process-wide traffic statistic.
#[derive(Debug)]
pub struct BackgroundObservation {
    rounds_started: AtomicU64,
    rounds_skipped_not_ready: AtomicU64,
    rounds_skipped_no_permit: AtomicU64,
    rounds_skipped_no_budget: AtomicU64,
    bytes_read: AtomicU64,
    budget_rejections: AtomicU64,
    failures: AtomicU64,
    recent: Mutex<Vec<BackgroundRound>>,
}

impl Default for BackgroundObservation {
    fn default() -> Self {
        BackgroundObservation {
            rounds_started: AtomicU64::new(0),
            rounds_skipped_not_ready: AtomicU64::new(0),
            rounds_skipped_no_permit: AtomicU64::new(0),
            rounds_skipped_no_budget: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            budget_rejections: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            recent: Mutex::new(Vec::new()),
        }
    }
}

impl BackgroundObservation {
    /// An observation with nothing counted yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Rounds that issued a request.
    pub fn rounds_started(&self) -> u64 {
        self.rounds_started.load(Ordering::Relaxed)
    }

    /// Rounds skipped because the session was not `Ready`.
    pub fn rounds_skipped_not_ready(&self) -> u64 {
        self.rounds_skipped_not_ready.load(Ordering::Relaxed)
    }

    /// Rounds skipped because the session's one slot was taken.
    pub fn rounds_skipped_no_permit(&self) -> u64 {
        self.rounds_skipped_no_permit.load(Ordering::Relaxed)
    }

    /// Rounds skipped because the shared extra budget had nothing left.
    pub fn rounds_skipped_no_budget(&self) -> u64 {
        self.rounds_skipped_no_budget.load(Ordering::Relaxed)
    }

    /// Bytes actually read from the configured resources.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    /// Chunks the shared budget refused.
    pub fn budget_rejections(&self) -> u64 {
        self.budget_rejections.load(Ordering::Relaxed)
    }

    /// Requests that failed.
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// The most recent rounds, oldest first.
    pub fn recent(&self) -> Vec<BackgroundRound> {
        lock(&self.recent).clone()
    }

    fn note_round(&self, round: BackgroundRound) {
        let mut recent = lock(&self.recent);
        if recent.len() == OBSERVED_ROUNDS {
            recent.remove(0);
        }
        recent.push(round);
    }
}

/// Everything the background producer needs, or `None` when it is off.
#[derive(Debug)]
pub(crate) struct BackgroundSettings {
    /// Jitter bounds, from `[decoy]`.
    jitter_min: Duration,
    /// Upper jitter bound.
    jitter_max: Duration,
    /// The configured, already-validated resource URLs.
    origins: Vec<Url>,
    /// The shared extra-byte budget.
    budget: Arc<ExtraBudget>,
    /// The bounded observation, when measurement asked for one.
    observation: Option<Arc<BackgroundObservation>>,
    /// The same stable application identifier the carriers send.
    user_agent: HeaderValue,
    /// The HTTP client, built with the same trust configuration as the carriers.
    client: Client,
}

impl BackgroundSettings {
    /// Builds the settings for one node, or `None` when the section is disabled.
    ///
    /// Returns an error rather than a partially configured producer: an origin that
    /// cannot be parsed is a document whose intent cannot be honoured.
    pub(crate) fn from_config(
        decoy: &wsnet_config::DecoySection,
        trust: &TrustConfig,
        configured_user_agent: Option<&str>,
        budget: Arc<ExtraBudget>,
        observation: Option<Arc<BackgroundObservation>>,
    ) -> Result<Option<Self>, NodeError> {
        if !decoy.enabled {
            return Ok(None);
        }
        let mut origins = Vec::with_capacity(decoy.allowed_origins.len());
        for origin in &decoy.allowed_origins {
            let url = Url::parse(origin).map_err(|error| {
                NodeError::Transport(format!(
                    "background origin `{origin}` is not a URL: {error}"
                ))
            })?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(NodeError::Transport(format!(
                    "background origin `{origin}` is not an absolute http(s) resource"
                )));
            }
            origins.push(url);
        }
        if origins.is_empty() {
            return Err(NodeError::Transport(
                "decoy.enabled requires at least one allowed origin".to_string(),
            ));
        }
        let user_agent = user_agent_value(configured_user_agent)?;
        // The same additional roots the carriers trust: a same-site resource behind
        // the deployment's own CA has to be reachable, and nothing here weakens
        // verification to achieve that.
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent.clone())
            .timeout(BACKGROUND_TIMEOUT);
        for pem in trust.extra_ca_pem() {
            let certificate = reqwest::Certificate::from_pem(pem).map_err(|error| {
                NodeError::Transport(format!("unusable background root certificate: {error}"))
            })?;
            builder = builder.add_root_certificate(certificate);
        }
        let client = builder.build().map_err(|error| {
            NodeError::Transport(format!("cannot build the background client: {error}"))
        })?;
        let jitter_min = Duration::from_secs(
            decoy
                .interval_min_secs
                .clamp(BACKGROUND_JITTER_MIN_SECS, BACKGROUND_JITTER_MAX_SECS),
        );
        let jitter_max = Duration::from_secs(
            decoy
                .interval_max_secs
                .clamp(decoy.interval_min_secs, BACKGROUND_JITTER_MAX_SECS),
        );
        Ok(Some(BackgroundSettings {
            jitter_min,
            jitter_max: jitter_max.max(jitter_min),
            origins,
            budget,
            observation,
            user_agent,
            client,
        }))
    }

    /// The configured resource origins.
    pub(crate) fn origins(&self) -> &[Url] {
        &self.origins
    }
}

/// Spawns one session's background producer.
///
/// The task holds a `Weak` handle on the session and the node's shutdown receiver,
/// so it ends with either. `session_id` is the engine's session id, which is what
/// the per-session background slot is keyed by.
pub(crate) fn spawn(
    settings: Arc<BackgroundSettings>,
    session: Weak<HubSession>,
    session_id: [u8; 16],
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run(settings, session, session_id, shutdown))
}

/// The producer loop.
async fn run(
    settings: Arc<BackgroundSettings>,
    session: Weak<HubSession>,
    session_id: [u8; 16],
    mut shutdown: watch::Receiver<bool>,
) {
    let mut next_origin = 0usize;
    loop {
        let jitter = sample_jitter(settings.jitter_min, settings.jitter_max);
        let waited = Instant::now();
        tokio::select! {
            _ = tokio::time::sleep(jitter) => {}
            changed = shutdown.changed() => {
                // A closed sender is the node going away; either way, stop.
                let _ = changed;
                return;
            }
        }
        if *shutdown.borrow() {
            return;
        }
        let jitter_ms = waited.elapsed().as_millis() as u64;

        let Some(session) = session.upgrade() else {
            // The session is gone: the producer ends with it rather than keeping a
            // finished session alive.
            return;
        };
        let state = session.state();
        if is_terminal(state) {
            return;
        }
        if !session.is_ready() {
            // Weak network or a session still binding: background traffic pauses
            // and business keeps its own deadlines.
            if let Some(observation) = settings.observation.as_ref() {
                observation
                    .rounds_skipped_not_ready
                    .fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }

        // At most one background round per session at a time.
        let Some(permit) = settings.budget.try_begin_background(session_id) else {
            if let Some(observation) = settings.observation.as_ref() {
                observation
                    .rounds_skipped_no_permit
                    .fetch_add(1, Ordering::Relaxed);
            }
            continue;
        };

        if settings.budget.background_read_allowance() == 0 {
            // Section 6.8: an insufficient budget skips background entirely and
            // leaves business untouched — it never borrows from credit or recovery.
            if let Some(observation) = settings.observation.as_ref() {
                observation
                    .rounds_skipped_no_budget
                    .fetch_add(1, Ordering::Relaxed);
            }
            drop(permit);
            continue;
        }

        let origin = settings.origins[next_origin % settings.origins().len()].clone();
        next_origin = next_origin.wrapping_add(1);
        let round = one_round(&settings, &origin, jitter_ms).await;
        if let Some(observation) = settings.observation.as_ref() {
            observation
                .bytes_read
                .fetch_add(round.bytes_read, Ordering::Relaxed);
            if round.budget_rejected {
                observation
                    .budget_rejections
                    .fetch_add(1, Ordering::Relaxed);
            }
            if round.failed {
                observation.failures.fetch_add(1, Ordering::Relaxed);
            }
            observation.rounds_started.fetch_add(1, Ordering::Relaxed);
            observation.note_round(round);
        }
        drop(permit);
        // The session is released between rounds so a finished session is never
        // held across a sleep, and a re-bind cannot inherit a stale strong handle.
        drop(session);
    }
}

/// One request, bounded by what the shared budget still allows.
async fn one_round(settings: &BackgroundSettings, origin: &Url, jitter_ms: u64) -> BackgroundRound {
    let started = Instant::now();
    let mut round = BackgroundRound {
        origin: origin.as_str().to_string(),
        jitter_ms,
        duration_ms: 0,
        status: None,
        bytes_read: 0,
        budget_rejected: false,
        failed: false,
    };
    // A plain GET of a configured resource: no authentication header, no
    // request id, no credit, no business record, and no redirect follow.
    let request = settings
        .client
        .get(origin.clone())
        .header(reqwest::header::ACCEPT, "*/*")
        .header(reqwest::header::USER_AGENT, settings.user_agent.clone());
    let response = match request.send().await {
        Ok(response) => response,
        Err(_) => {
            round.failed = true;
            round.duration_ms = started.elapsed().as_millis() as u64;
            return round;
        }
    };
    round.status = Some(response.status().as_u16());
    let mut response = response;
    loop {
        let allowance = settings.budget.background_read_allowance();
        if allowance == 0 {
            // Nothing left to spend: stop reading rather than borrow from business.
            break;
        }
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let len = chunk.len() as u64;
                if !settings.budget.try_charge(len) {
                    round.budget_rejected = true;
                    break;
                }
                round.bytes_read += len;
                // The bytes are counted and dropped: never parsed, never executed.
            }
            Ok(None) => break,
            Err(_) => {
                round.failed = true;
                break;
            }
        }
    }
    round.duration_ms = started.elapsed().as_millis() as u64;
    round
}

/// Whether a session state means the producer should end rather than pause.
fn is_terminal(state: wsnet_session::SessionState) -> bool {
    matches!(
        state,
        wsnet_session::SessionState::Closed | wsnet_session::SessionState::Offline
    )
}

/// A uniformly sampled jitter inside `[min, max]`.
fn sample_jitter(min: Duration, max: Duration) -> Duration {
    let min_ms = min.as_millis();
    let max_ms = max.as_millis().max(min_ms);
    if max_ms <= min_ms {
        return min;
    }
    let span = max_ms - min_ms + 1;
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    // The span is at most `BACKGROUND_JITTER_MAX_SECS` in milliseconds, far inside
    // `u64`, so this modulus can never be zero and the cast cannot truncate a real
    // value. `u128` is the type `Duration::as_millis` returns.
    let draw = u64::from_le_bytes(bytes) % (span as u64);
    Duration::from_millis((min_ms + u128::from(draw)) as u64)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_inside_the_configured_range() {
        let min = Duration::from_secs(BACKGROUND_JITTER_MIN_SECS);
        let max = Duration::from_secs(BACKGROUND_JITTER_MAX_SECS);
        for _ in 0..512 {
            let sample = sample_jitter(min, max);
            assert!(
                sample >= min && sample <= max,
                "{sample:?} outside {min:?}..={max:?}"
            );
        }
    }

    #[test]
    fn a_degenerate_range_is_that_value() {
        let only = Duration::from_secs(3);
        assert_eq!(sample_jitter(only, only), only);
        assert_eq!(sample_jitter(only, Duration::from_secs(1)), only);
    }

    #[test]
    fn terminal_states_end_the_producer_and_the_others_only_pause_it() {
        use wsnet_session::SessionState;
        assert!(is_terminal(SessionState::Closed));
        assert!(is_terminal(SessionState::Offline));
        for state in [
            SessionState::Ready,
            SessionState::Degraded,
            SessionState::Binding,
            SessionState::HelloPending,
        ] {
            assert!(!is_terminal(state), "{state:?} must pause, not end");
        }
    }

    #[test]
    fn the_observation_keeps_a_bounded_recent_window() {
        let observation = BackgroundObservation::new();
        for index in 0..(OBSERVED_ROUNDS + 10) {
            observation.note_round(BackgroundRound {
                origin: format!("https://site.test/{index}"),
                jitter_ms: 2000,
                duration_ms: 5,
                status: Some(200),
                bytes_read: 16,
                budget_rejected: false,
                failed: false,
            });
        }
        let recent = observation.recent();
        assert_eq!(recent.len(), OBSERVED_ROUNDS);
        assert_eq!(
            recent.last().unwrap().origin,
            format!("https://site.test/{}", OBSERVED_ROUNDS + 9)
        );
    }
}
