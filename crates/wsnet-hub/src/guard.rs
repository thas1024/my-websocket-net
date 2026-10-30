//! Connection, body, and response budgets (DESIGN.md section 9.2).
//!
//! Section 9.2 fixes two per-source-IP budgets that must be enforced by the
//! application as well as by nginx:
//!
//! > 每 IP 20 个未认证连接、5 次认证/秒（burst10）、握手超时5秒
//!
//! The source address is the *socket* peer address. Section 9.2 is explicit that
//! `X-Real-IP`/`X-Forwarded-For` must not be trusted ("不信任外部伪造 X-Real-IP/
//! X-Forwarded-For"), so no header is ever consulted here.
//!
//! Both budgets answer a refusal with the deployment's ordinary failure
//! appearance: section 9.2 asks for "普通过载响应/关闭", not for a distinctive
//! error that would be a more useful signal to an attacker than to an operator.
//!
//! # R13: the entries that own a resource before it exists
//!
//! R13 adds an **independent entry-resource policy** ([`EntryLimits`]) whose
//! defaults are new defaults, not DESIGN constants and not recovery credit:
//! 64 concurrent body reads / 64 MiB of aggregated body bytes, 512 accepted
//! connections, 1024 tracked source buckets, and 64 concurrent normal-site and
//! 64 concurrent failure-appearance responses, each measured against the shipped
//! per-resource caps ([`MAX_HTTP_BODY`], [`MAX_SITE_RESOURCE`],
//! [`FAILURE_MAX_BODY`]).
//!
//! Two properties are load-bearing:
//!
//! * **Charge before owning, release on every exit.** A permit is taken before
//!   the bytes or the response exist and is returned by `Drop`, so a refusal, a
//!   deadline, a cancelled task or a dropped socket cannot leak budget. The
//!   accepted-connection budget follows the same rule one step earlier: the slot
//!   is *reserved before `accept()`* ([`EntryAdmission::reserve_accept`]), so a
//!   socket that never sends a header is charged, and a socket is never owned
//!   uncharged. Because one reservation is outstanding while the accept loop
//!   waits, an idle loop reports a reservation that is **not** a socket owner:
//!   [`PreauthSnapshot::accept_reservations_current`] and
//!   [`PreauthSnapshot::accepted_connections_current`] are therefore separate
//!   numbers. Their sum is the hard `max_accepted_connections` bound, so the
//!   number of sockets the process owns can never exceed it.
//! * **One boundary per process.** The new global budgets live in
//!   [`EntryAdmission::process_shared`], so several Hubs or listeners in one
//!   process share one 64-slot body budget instead of each claiming to be the
//!   process hard limit. The per-source table ([`DosGuards`]) stays per Hub — it
//!   carries the pre-existing 20-per-IP / 5-per-second semantics — and its
//!   cardinality is hard-capped so the table cannot grow without bound.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use wsnet_limits::{
    AUTH_BURST, AUTH_RATE_PER_SEC, FAILURE_MAX_BODY, MAX_HTTP_BODY, MAX_SITE_RESOURCE,
    MAX_UNAUTH_CONNECTIONS_PER_IP,
};

/// The hard cardinality of one Hub's tracked-source table (R13 policy default).
pub(crate) const DEFAULT_MAX_SOURCE_BUCKETS: usize = 1024;
/// The process-wide concurrent body-read budget (R13 policy default).
pub(crate) const DEFAULT_MAX_BODY_READS: usize = 64;
/// The process-wide aggregated body-byte budget (R13 policy default): 64 whole
/// [`MAX_HTTP_BODY`] reservations.
pub(crate) const DEFAULT_MAX_BODY_BYTES: usize = 64 * MAX_HTTP_BODY;
/// The process-wide accepted-connection budget (R13 policy default).
pub(crate) const DEFAULT_MAX_ACCEPTED_CONNECTIONS: usize = 512;
/// The process-wide normal-site response budget (R13 policy default).
pub(crate) const DEFAULT_MAX_SITE_RESPONSES: usize = 64;
/// The process-wide failure-appearance response budget (R13 policy default).
pub(crate) const DEFAULT_MAX_FAILURE_RESPONSES: usize = 64;
/// The process-wide budget for the Hub's own embedded assets (portal, wasm,
/// downloads).
///
/// Small on purpose: these bodies are `Bytes::from_static` over data already in
/// the binary, so a response costs a socket, not a copy. The bound is there to
/// stop a download flood from pinning every accepted connection to one 12 MiB
/// write, not to bound memory.
pub(crate) const DEFAULT_MAX_ASSET_RESPONSES: usize = 8;

/// Why a request was refused before authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardError {
    /// The source already holds the maximum number of unauthenticated
    /// connections.
    TooManyConnections,
    /// The source exceeded its authentication rate.
    RateLimited,
    /// The tracked-source table is at its hard cardinality and holds no entry
    /// that may be reclaimed, so a new source cannot be tracked.
    TooManySources,
}

/// Why a new global entry-resource charge was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryRefusal {
    /// The global accepted-connection budget is full, so this accept loop takes
    /// no socket at all.
    Connections,
    /// The global concurrent body-read budget is full.
    BodyReads,
    /// The global aggregated body-byte budget is full.
    BodyBytes,
    /// The global normal-site response budget is full.
    SiteResponses,
    /// The global failure-appearance response budget is full.
    FailureResponses,
    /// The global embedded-asset response budget is full.
    AssetResponses,
}

/// The R13 entry-resource policy.
///
/// These are **new defaults chosen for R13**, independent of DESIGN's shipped
/// thresholds and of the R06 recovery budget. The body, site and failure byte
/// bounds are stated as the number of whole per-resource reservations they can
/// hold, which is what "charge the maximum the holder may own, before it owns
/// it" produces:
///
/// * one body read reserves [`MAX_HTTP_BODY`], so 64 of them are 64 MiB;
/// * one normal-site response reserves [`MAX_SITE_RESOURCE`];
/// * one failure-appearance response reserves [`FAILURE_MAX_BODY`].
///
/// `max_accepted_connections` is enforced where it has to be: the accept loop
/// reserves a slot *before* it accepts, so a real socket that has not sent a
/// single header is inside the bound (see [`AcceptPermit`] and
/// `Hub::serve`). The reservation is a policy slot, not a socket owner, which is
/// why the snapshot reports reservations and owned connections separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryLimits {
    /// Maximum concurrent body reads charged to the process.
    pub max_body_reads: usize,
    /// Maximum aggregated body bytes charged to the process.
    pub max_body_bytes: usize,
    /// Maximum sockets one process may own at once, enforced before `accept()`.
    pub max_accepted_connections: usize,
    /// Maximum distinct sources one Hub's table may track.
    pub max_source_buckets: usize,
    /// Maximum concurrent normal-site responses charged to the process.
    pub max_site_responses: usize,
    /// Maximum aggregated normal-site response bytes charged to the process.
    pub max_site_bytes: usize,
    /// Maximum concurrent failure-appearance responses charged to the process.
    pub max_failure_responses: usize,
    /// Maximum aggregated failure-appearance bytes charged to the process.
    pub max_failure_bytes: usize,
    /// Maximum concurrent embedded-asset responses charged to the process.
    ///
    /// There is no matching byte budget: an asset body is a `&'static [u8]` in
    /// the binary, handed to the response as `Bytes::from_static`, so a response
    /// owns no bytes of its own to charge.
    pub max_asset_responses: usize,
}

impl Default for EntryLimits {
    fn default() -> Self {
        EntryLimits {
            max_body_reads: DEFAULT_MAX_BODY_READS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_accepted_connections: DEFAULT_MAX_ACCEPTED_CONNECTIONS,
            max_source_buckets: DEFAULT_MAX_SOURCE_BUCKETS,
            max_site_responses: DEFAULT_MAX_SITE_RESPONSES,
            max_site_bytes: DEFAULT_MAX_SITE_RESPONSES * MAX_SITE_RESOURCE,
            max_failure_responses: DEFAULT_MAX_FAILURE_RESPONSES,
            max_failure_bytes: DEFAULT_MAX_FAILURE_RESPONSES * FAILURE_MAX_BODY,
            max_asset_responses: DEFAULT_MAX_ASSET_RESPONSES,
        }
    }
}

/// A read-only, purely numeric snapshot of the R13 entry budgets.
///
/// Every field is an owner count, a byte reservation, a capacity or a cumulative
/// refusal/timeout count. Nothing here exposes a secret, a nonce, a ticket, a
/// permit, an engine `Inner` or a callback, and reading it grants, reserves,
/// refunds and advances nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreauthSnapshot {
    /// The policy the numbers were measured against.
    pub limits: EntryLimits,
    /// Sockets currently owned by a connection task, counted from the moment the
    /// socket was accepted (before any header is read) until its task released
    /// the charge.
    pub accepted_connections_current: usize,
    /// High-water mark of [`Self::accepted_connections_current`].
    ///
    /// Only *owned sockets* are counted here: a reservation that has not been
    /// turned into a socket is not a socket owner.
    pub accepted_connections_peak: usize,
    /// Slots reserved before `accept()` but not yet bound to a socket.
    ///
    /// An idle accept loop holds one of these, which is exactly why it is
    /// reported separately from [`Self::accepted_connections_current`]: the
    /// difference is the gauge/owner distinction, and the sum of the two is the
    /// hard `max_accepted_connections` bound.
    pub accept_reservations_current: usize,
    /// Reservations refused because the accepted-connection budget was full
    /// (cumulative).
    ///
    /// A refusal means the loop accepted **nothing**: the pending connection
    /// stays in the kernel accept queue (or is dropped by the kernel when that
    /// queue is full), no HTTP bytes are written, and — because no request
    /// exists at that point — no stage response or 404 is produced for it.
    pub accepted_refused: u64,
    /// Connection tasks that reached the end of their own IO and released the
    /// charge (cumulative).
    pub accepted_retired: u64,
    /// Connection tasks that were cancelled while they still held the charge —
    /// for example because `serve` was aborted and its task set was dropped
    /// (cumulative).
    pub accepted_cancelled: u64,
    /// Concurrent body reads currently charged to the process.
    pub body_reads_current: usize,
    /// High-water mark of [`Self::body_reads_current`].
    pub body_reads_peak: usize,
    /// Body bytes currently reserved in whole per-body units.
    pub body_bytes_current: usize,
    /// High-water mark of [`Self::body_bytes_current`].
    pub body_bytes_peak: usize,
    /// Body reads refused by either global body budget (cumulative).
    pub body_refused: u64,
    /// Body reads that ended at the existing 5 s handshake deadline (cumulative).
    pub body_timeouts: u64,
    /// Distinct sources currently tracked by this Hub's source table.
    pub source_buckets: usize,
    /// Unauthenticated charges currently held (limit x rate-limit state).
    pub unauthenticated_current: usize,
    /// High-water mark of [`Self::unauthenticated_current`].
    pub unauthenticated_peak: usize,
    /// Source admissions refused by the hard cardinality (cumulative).
    pub source_refused: u64,
    /// Concurrent normal-site responses currently charged to the process.
    pub site_responses_current: usize,
    /// High-water mark of [`Self::site_responses_current`].
    pub site_responses_peak: usize,
    /// Normal-site response bytes currently reserved.
    pub site_bytes_current: usize,
    /// High-water mark of [`Self::site_bytes_current`].
    pub site_bytes_peak: usize,
    /// Normal-site responses refused by their budget (cumulative).
    pub site_refused: u64,
    /// Concurrent failure responses currently charged to the process.
    pub failure_responses_current: usize,
    /// High-water mark of [`Self::failure_responses_current`].
    pub failure_responses_peak: usize,
    /// Failure-response bytes currently reserved.
    pub failure_bytes_current: usize,
    /// High-water mark of [`Self::failure_bytes_current`].
    pub failure_bytes_peak: usize,
    /// Failure responses refused by their budget (cumulative).
    pub failure_refused: u64,
    /// Concurrent embedded-asset responses currently charged to the process.
    pub asset_responses_current: usize,
    /// High-water mark of [`Self::asset_responses_current`].
    pub asset_responses_peak: usize,
    /// Embedded-asset responses refused by their budget (cumulative).
    pub asset_refused: u64,
}

/// The occupied counters behind the global entry budgets.
#[derive(Debug, Default)]
struct EntryState {
    /// Sockets currently owned by a connection task.
    accepted_connections: usize,
    /// High-water mark of `accepted_connections` (owned sockets only).
    accepted_connections_peak: usize,
    /// Slots reserved before `accept()` that no socket owns yet.
    accept_reservations: usize,
    body_reads: usize,
    body_bytes: usize,
    body_reads_peak: usize,
    body_bytes_peak: usize,
    site_responses: usize,
    site_bytes: usize,
    site_responses_peak: usize,
    site_bytes_peak: usize,
    failure_responses: usize,
    failure_bytes: usize,
    failure_responses_peak: usize,
    failure_bytes_peak: usize,
    asset_responses: usize,
    asset_responses_peak: usize,
}

/// The process-wide entry-resource boundary.
///
/// One instance backs every Hub in a process unless a Hub is built with an
/// explicit [`EntryLimits`], so the numbers here are a real process bound rather
/// than a per-request or per-listener quota wearing that name.
#[derive(Debug)]
pub(crate) struct EntryAdmission {
    limits: EntryLimits,
    state: Mutex<EntryState>,
    accepted_refused: AtomicU64,
    accepted_retired: AtomicU64,
    accepted_cancelled: AtomicU64,
    body_refused: AtomicU64,
    body_timeouts: AtomicU64,
    site_refused: AtomicU64,
    failure_refused: AtomicU64,
    asset_refused: AtomicU64,
}

impl EntryAdmission {
    /// A boundary with explicit limits.
    pub(crate) fn new(limits: EntryLimits) -> Self {
        EntryAdmission {
            limits,
            state: Mutex::new(EntryState::default()),
            accepted_refused: AtomicU64::new(0),
            accepted_retired: AtomicU64::new(0),
            accepted_cancelled: AtomicU64::new(0),
            body_refused: AtomicU64::new(0),
            body_timeouts: AtomicU64::new(0),
            site_refused: AtomicU64::new(0),
            failure_refused: AtomicU64::new(0),
            asset_refused: AtomicU64::new(0),
        }
    }

    /// The one boundary every default Hub in this process shares.
    ///
    /// A second Hub or listener therefore consumes the *same* 64 body slots and
    /// the same site/failure response budgets; nothing here is rebuilt per
    /// request or per source.
    pub(crate) fn process_shared() -> Arc<Self> {
        static SHARED: OnceLock<Arc<EntryAdmission>> = OnceLock::new();
        Arc::clone(SHARED.get_or_init(|| Arc::new(EntryAdmission::new(EntryLimits::default()))))
    }

    /// The policy this boundary enforces.
    #[cfg(test)]
    pub(crate) fn limits(&self) -> EntryLimits {
        self.limits
    }

    /// Reserves one accepted-connection slot **before** a socket is accepted.
    ///
    /// The reservation exists so the bound is a real socket bound rather than a
    /// handler-side count: the accept loop takes this first, then calls
    /// `accept()`, so a peer that connects and never sends a header still owns a
    /// charged slot, and a socket is never owned uncharged. While the loop waits
    /// for a connection it holds one reservation that owns no socket; that is why
    /// the snapshot reports `accept_reservations_current` next to
    /// `accepted_connections_current` and why only the latter is the socket
    /// gauge. `reservations + owned connections <= max_accepted_connections` is
    /// the invariant that makes the socket bound exact.
    pub(crate) fn reserve_accept(self: &Arc<Self>) -> Result<AcceptPermit, EntryRefusal> {
        let mut state = self.state.lock().expect("guard mutex");
        let over = state
            .accept_reservations
            .saturating_add(state.accepted_connections)
            .saturating_add(1)
            > self.limits.max_accepted_connections;
        if over {
            drop(state);
            self.accepted_refused.fetch_add(1, Ordering::SeqCst);
            return Err(EntryRefusal::Connections);
        }
        state.accept_reservations += 1;
        drop(state);
        Ok(AcceptPermit {
            admission: Arc::clone(self),
            bound: false,
            outcome: Arc::new(AcceptOutcome::new(Arc::clone(self))),
        })
    }

    /// Charges one body read before the first body byte is collected.
    pub(crate) fn begin_body_read(self: &Arc<Self>) -> Result<BodyReadPermit, EntryRefusal> {
        let reserve = MAX_HTTP_BODY;
        let mut state = self.state.lock().expect("guard mutex");
        let over_slots = state.body_reads + 1 > self.limits.max_body_reads;
        let over_bytes = state.body_bytes.saturating_add(reserve) > self.limits.max_body_bytes;
        if over_slots || over_bytes {
            drop(state);
            self.body_refused.fetch_add(1, Ordering::SeqCst);
            return Err(if over_slots {
                EntryRefusal::BodyReads
            } else {
                EntryRefusal::BodyBytes
            });
        }
        state.body_reads += 1;
        state.body_bytes += reserve;
        state.body_reads_peak = state.body_reads_peak.max(state.body_reads);
        state.body_bytes_peak = state.body_bytes_peak.max(state.body_bytes);
        drop(state);
        Ok(BodyReadPermit {
            admission: Arc::clone(self),
            bytes: reserve,
        })
    }

    /// Charges one normal-site response before the response is built.
    pub(crate) fn begin_site_response(self: &Arc<Self>) -> Result<ResponsePermit, EntryRefusal> {
        self.begin_response(ResponseKind::Site)
    }

    /// Charges one failure-appearance response before the response is built.
    pub(crate) fn begin_failure_response(self: &Arc<Self>) -> Result<ResponsePermit, EntryRefusal> {
        self.begin_response(ResponseKind::Failure)
    }

    /// Charges one embedded-asset response before the response is built.
    ///
    /// Only a slot is charged: the body is already in the binary, so the permit
    /// guards how many asset writes may be in flight, never how many bytes they
    /// own.
    pub(crate) fn begin_asset_response(self: &Arc<Self>) -> Result<ResponsePermit, EntryRefusal> {
        self.begin_response(ResponseKind::Asset)
    }

    fn begin_response(
        self: &Arc<Self>,
        kind: ResponseKind,
    ) -> Result<ResponsePermit, EntryRefusal> {
        let (max_responses, max_bytes, reserve, refusal) = match kind {
            ResponseKind::Site => (
                self.limits.max_site_responses,
                self.limits.max_site_bytes,
                MAX_SITE_RESOURCE,
                EntryRefusal::SiteResponses,
            ),
            ResponseKind::Failure => (
                self.limits.max_failure_responses,
                self.limits.max_failure_bytes,
                FAILURE_MAX_BODY,
                EntryRefusal::FailureResponses,
            ),
            // Zero bytes, zero reserve: an asset body is `Bytes::from_static`
            // over the binary's own pages, so the response owns nothing that
            // could be charged. The slot bound is the whole policy.
            ResponseKind::Asset => (
                self.limits.max_asset_responses,
                0,
                0,
                EntryRefusal::AssetResponses,
            ),
        };
        let mut state = self.state.lock().expect("guard mutex");
        let (responses, bytes) = match kind {
            ResponseKind::Site => (state.site_responses, state.site_bytes),
            ResponseKind::Failure => (state.failure_responses, state.failure_bytes),
            ResponseKind::Asset => (state.asset_responses, 0),
        };
        if responses + 1 > max_responses || bytes.saturating_add(reserve) > max_bytes {
            drop(state);
            self.refusal_counter(kind).fetch_add(1, Ordering::SeqCst);
            return Err(refusal);
        }
        match kind {
            ResponseKind::Site => {
                state.site_responses += 1;
                state.site_bytes += reserve;
                state.site_responses_peak = state.site_responses_peak.max(state.site_responses);
                state.site_bytes_peak = state.site_bytes_peak.max(state.site_bytes);
            }
            ResponseKind::Failure => {
                state.failure_responses += 1;
                state.failure_bytes += reserve;
                state.failure_responses_peak =
                    state.failure_responses_peak.max(state.failure_responses);
                state.failure_bytes_peak = state.failure_bytes_peak.max(state.failure_bytes);
            }
            ResponseKind::Asset => {
                state.asset_responses += 1;
                state.asset_responses_peak =
                    state.asset_responses_peak.max(state.asset_responses);
            }
        }
        drop(state);
        Ok(ResponsePermit {
            admission: Arc::clone(self),
            kind,
            bytes: reserve,
        })
    }

    fn refusal_counter(&self, kind: ResponseKind) -> &AtomicU64 {
        match kind {
            ResponseKind::Site => &self.site_refused,
            ResponseKind::Failure => &self.failure_refused,
            ResponseKind::Asset => &self.asset_refused,
        }
    }

    /// Records that one body read ended at the existing handshake deadline.
    pub(crate) fn note_body_timeout(&self) {
        self.body_timeouts.fetch_add(1, Ordering::SeqCst);
    }

    /// The combined read-only snapshot for this boundary and one source table.
    pub(crate) fn snapshot_with(&self, guards: &DosGuards) -> PreauthSnapshot {
        let mut out = PreauthSnapshot {
            limits: self.limits,
            ..PreauthSnapshot::default()
        };
        self.fill(&mut out);
        guards.fill(&mut out);
        out
    }

    fn fill(&self, out: &mut PreauthSnapshot) {
        let state = self.state.lock().expect("guard mutex");
        out.accepted_connections_current = state.accepted_connections;
        out.accepted_connections_peak = state.accepted_connections_peak;
        out.accept_reservations_current = state.accept_reservations;
        out.body_reads_current = state.body_reads;
        out.body_reads_peak = state.body_reads_peak;
        out.body_bytes_current = state.body_bytes;
        out.body_bytes_peak = state.body_bytes_peak;
        out.site_responses_current = state.site_responses;
        out.site_responses_peak = state.site_responses_peak;
        out.site_bytes_current = state.site_bytes;
        out.site_bytes_peak = state.site_bytes_peak;
        out.failure_responses_current = state.failure_responses;
        out.failure_responses_peak = state.failure_responses_peak;
        out.failure_bytes_current = state.failure_bytes;
        out.failure_bytes_peak = state.failure_bytes_peak;
        out.asset_responses_current = state.asset_responses;
        out.asset_responses_peak = state.asset_responses_peak;
        drop(state);
        out.accepted_refused = self.accepted_refused.load(Ordering::SeqCst);
        out.accepted_retired = self.accepted_retired.load(Ordering::SeqCst);
        out.accepted_cancelled = self.accepted_cancelled.load(Ordering::SeqCst);
        out.body_refused = self.body_refused.load(Ordering::SeqCst);
        out.body_timeouts = self.body_timeouts.load(Ordering::SeqCst);
        out.site_refused = self.site_refused.load(Ordering::SeqCst);
        out.failure_refused = self.failure_refused.load(Ordering::SeqCst);
        out.asset_refused = self.asset_refused.load(Ordering::SeqCst);
    }
}

/// Which response budget a permit belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseKind {
    /// The deployment site's own content.
    Site,
    /// The deployment's ordinary pre-authentication failure appearance.
    Failure,
    /// One of the Hub's own embedded assets: the portal, its wasm core, the
    /// client binary, the extension archive.
    Asset,
}

/// One charged body read; releases its slot and bytes when dropped.
#[derive(Debug)]
pub(crate) struct BodyReadPermit {
    admission: Arc<EntryAdmission>,
    bytes: usize,
}

impl Drop for BodyReadPermit {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock().expect("guard mutex");
        state.body_reads = state.body_reads.saturating_sub(1);
        state.body_bytes = state.body_bytes.saturating_sub(self.bytes);
    }
}

/// One charged response; releases its slot and bytes when the body owner drops.
#[derive(Debug)]
pub(crate) struct ResponsePermit {
    admission: Arc<EntryAdmission>,
    kind: ResponseKind,
    bytes: usize,
}

impl Drop for ResponsePermit {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock().expect("guard mutex");
        match self.kind {
            ResponseKind::Site => {
                state.site_responses = state.site_responses.saturating_sub(1);
                state.site_bytes = state.site_bytes.saturating_sub(self.bytes);
            }
            ResponseKind::Failure => {
                state.failure_responses = state.failure_responses.saturating_sub(1);
                state.failure_bytes = state.failure_bytes.saturating_sub(self.bytes);
            }
            ResponseKind::Asset => {
                state.asset_responses = state.asset_responses.saturating_sub(1);
            }
        }
    }
}

/// What happened to one connection task, shared with the socket's own charge.
///
/// The charge and the task have different lifetimes once a connection is
/// upgraded: hyper hands the socket (and therefore the charge) to the upgraded
/// protocol's owner, while the HTTP task has already returned. Classifying the
/// release on the *task* side keeps that honest — a task that reached its own end
/// is `retired`, a task that was cancelled (the `serve` task set was dropped) is
/// `cancelled` — and leaves `accepted_connections_current` measuring live sockets
/// whatever the socket was upgraded to.
#[derive(Debug)]
pub(crate) struct AcceptOutcome {
    admission: Arc<EntryAdmission>,
    finished: std::sync::atomic::AtomicBool,
}

impl AcceptOutcome {
    fn new(admission: Arc<EntryAdmission>) -> Self {
        AcceptOutcome {
            admission,
            finished: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Records that the connection task reached the end of its own IO.
    pub(crate) fn finished(&self) {
        self.finished.store(true, Ordering::SeqCst);
    }
}

/// One connection task's classification handle.
///
/// Exactly one is created per accepted connection, so `retired` and `cancelled`
/// are counted once per task even though a task may have spawned the upgrade that
/// keeps the charge alive.
#[derive(Debug)]
pub(crate) struct AcceptTaskToken {
    outcome: Arc<AcceptOutcome>,
}

impl AcceptTaskToken {
    /// The token for one connection task.
    pub(crate) fn new(outcome: Arc<AcceptOutcome>) -> Self {
        AcceptTaskToken { outcome }
    }

    /// Records that the task reached the end of its own IO rather than being
    /// cancelled.
    pub(crate) fn finished(&self) {
        self.outcome.finished();
    }
}

impl Drop for AcceptTaskToken {
    fn drop(&mut self) {
        if self.outcome.finished.load(Ordering::SeqCst) {
            self.outcome
                .admission
                .accepted_retired
                .fetch_add(1, Ordering::SeqCst);
        } else {
            self.outcome
                .admission
                .accepted_cancelled
                .fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// One accepted-connection charge: a slot reserved before `accept()`, then bound
/// to the socket that was accepted.
///
/// While `bound` is false this is a *reservation*: it holds capacity but owns no
/// socket, so it counts in `accept_reservations_current` and not in
/// `accepted_connections_current`. `bind` turns it into a real connection charge.
/// The permit is held by the socket's own IO wrapper (see `ChargedStream` in
/// `hub.rs`), not by the connection task, so the charge follows the socket even
/// when hyper hands it to an upgraded protocol: an upgraded connection stays
/// inside the accepted-connection bound for as long as its socket is open. Either
/// way `Drop` returns the charge, so a cancelled task, an I/O error and a clean
/// EOF all resolve to the same released state.
#[derive(Debug)]
pub(crate) struct AcceptPermit {
    admission: Arc<EntryAdmission>,
    bound: bool,
    outcome: Arc<AcceptOutcome>,
}

impl AcceptPermit {
    /// Binds this reservation to the socket that has just been accepted.
    pub(crate) fn bind(mut self) -> Self {
        if !self.bound {
            let mut state = self.admission.state.lock().expect("guard mutex");
            state.accept_reservations = state.accept_reservations.saturating_sub(1);
            state.accepted_connections += 1;
            state.accepted_connections_peak = state
                .accepted_connections_peak
                .max(state.accepted_connections);
            self.bound = true;
        }
        self
    }

    /// The classification handle for the task that owns this socket.
    pub(crate) fn task_token(&self) -> AcceptTaskToken {
        AcceptTaskToken::new(Arc::clone(&self.outcome))
    }
}

impl Drop for AcceptPermit {
    fn drop(&mut self) {
        if !self.bound {
            // No socket was ever accepted under this reservation (the accept
            // call failed, or the loop was cancelled while waiting): only the
            // capacity comes back, and nothing is classified as a connection.
            let mut state = self.admission.state.lock().expect("guard mutex");
            state.accept_reservations = state.accept_reservations.saturating_sub(1);
            return;
        }
        let mut state = self.admission.state.lock().expect("guard mutex");
        state.accepted_connections = state.accepted_connections.saturating_sub(1);
    }
}

/// One tracked source's own counters.
#[derive(Debug)]
struct SourceEntry {
    /// Unauthenticated charges currently held for this source.
    connections: usize,
    tokens: f64,
    last_ms: u64,
}

/// One Hub's tracked-source table.
#[derive(Debug, Default)]
struct SourceTable {
    entries: HashMap<IpAddr, SourceEntry>,
    connections: usize,
    connections_peak: usize,
}

/// The rate allowance this entry *would* have at `now_ms`, capped at the burst.
fn refilled_tokens(entry: &SourceEntry, now_ms: u64) -> f64 {
    let elapsed_ms = now_ms.saturating_sub(entry.last_ms);
    (entry.tokens + elapsed_ms as f64 / 1_000.0 * AUTH_RATE_PER_SEC as f64).min(AUTH_BURST as f64)
}

/// Whether this entry may be reclaimed with zero semantic change.
///
/// Reclaiming is allowed only when no request is holding it *and* its allowance
/// has refilled to the full burst: such an entry is bit-for-bit what a fresh
/// entry would be, so dropping it cannot hand anyone an extra token. An entry
/// with an outstanding deficit is never reclaimed — that would reset the 5/s
/// limit — and neither is one with an active holder.
fn reclaimable(entry: &SourceEntry, now_ms: u64) -> bool {
    entry.connections == 0 && refilled_tokens(entry, now_ms) >= AUTH_BURST as f64
}

/// Per-source budgets shared by every carrier of one Hub.
#[derive(Debug)]
pub(crate) struct DosGuards {
    /// Hard cardinality of the tracked-source table.
    max_sources: usize,
    sources: Mutex<SourceTable>,
    source_refused: AtomicU64,
}

impl Default for DosGuards {
    /// An empty budget set with the R13 default source cardinality.
    fn default() -> Self {
        DosGuards::with_source_cap(DEFAULT_MAX_SOURCE_BUCKETS)
    }
}

impl DosGuards {
    /// An empty budget set with the R13 default source cardinality.
    ///
    /// Only the unit cases build a default-cap table directly; every Hub goes
    /// through [`DosGuards::with_source_cap`] so the policy is always explicit.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        DosGuards::with_source_cap(DEFAULT_MAX_SOURCE_BUCKETS)
    }

    /// An empty budget set with an explicit source cardinality.
    pub(crate) fn with_source_cap(max_sources: usize) -> Self {
        DosGuards {
            max_sources,
            sources: Mutex::new(SourceTable::default()),
            source_refused: AtomicU64::new(0),
        }
    }

    /// Returns this source's entry, creating it when the hard cardinality allows.
    ///
    /// When the table is full, entries that are idle *and* fully refilled are
    /// reclaimed first; if none qualifies, the new source is refused rather than
    /// growing the table or evicting a live or deficient one.
    fn source_entry<'a>(
        &self,
        table: &'a mut SourceTable,
        ip: IpAddr,
        now_ms: u64,
    ) -> Result<&'a mut SourceEntry, GuardError> {
        if !table.entries.contains_key(&ip) {
            if table.entries.len() >= self.max_sources {
                table.entries.retain(|_, entry| !reclaimable(entry, now_ms));
                if table.entries.len() >= self.max_sources {
                    self.source_refused.fetch_add(1, Ordering::SeqCst);
                    return Err(GuardError::TooManySources);
                }
            }
            table.entries.insert(
                ip,
                SourceEntry {
                    connections: 0,
                    // A new source starts with a full burst allowance.
                    tokens: AUTH_BURST as f64,
                    last_ms: now_ms,
                },
            );
        }
        Ok(table
            .entries
            .get_mut(&ip)
            .expect("the source entry was just checked or inserted"))
    }

    /// Charges one unauthenticated connection to `ip`.
    ///
    /// The returned guard releases the charge on drop, so a connection that is
    /// closed abruptly cannot leak budget. Once a connection authenticates, the
    /// caller drops the guard: section 9.2's budget is about *unauthenticated*
    /// connections, not about sessions.
    ///
    /// The entry itself is *not* removed here even at zero: it carries the rate
    /// allowance, and dropping it would hand the source a fresh burst.
    pub(crate) fn begin_unauthenticated(
        self: &Arc<Self>,
        ip: IpAddr,
        now_ms: u64,
    ) -> Result<UnauthenticatedConnection, GuardError> {
        let mut table = self.sources.lock().expect("guard mutex");
        {
            let entry = self.source_entry(&mut table, ip, now_ms)?;
            if entry.connections >= MAX_UNAUTH_CONNECTIONS_PER_IP {
                return Err(GuardError::TooManyConnections);
            }
            entry.connections += 1;
        }
        table.connections += 1;
        table.connections_peak = table.connections_peak.max(table.connections);
        drop(table);
        Ok(UnauthenticatedConnection {
            guards: Arc::clone(self),
            ip,
        })
    }

    /// Spends one authentication token for `ip`.
    pub(crate) fn spend_auth_token(&self, ip: IpAddr, now_ms: u64) -> Result<(), GuardError> {
        let mut table = self.sources.lock().expect("guard mutex");
        let entry = self.source_entry(&mut table, ip, now_ms)?;
        let refilled = refilled_tokens(entry, now_ms);
        entry.tokens = refilled;
        entry.last_ms = now_ms;
        if entry.tokens < 1.0 {
            return Err(GuardError::RateLimited);
        }
        entry.tokens -= 1.0;
        Ok(())
    }

    /// Number of unauthenticated connections currently charged to `ip`.
    #[cfg(test)]
    pub(crate) fn unauthenticated_for(&self, ip: IpAddr) -> usize {
        self.sources
            .lock()
            .expect("guard mutex")
            .entries
            .get(&ip)
            .map(|entry| entry.connections)
            .unwrap_or(0)
    }

    /// Number of distinct sources currently tracked.
    #[cfg(test)]
    pub(crate) fn tracked_sources(&self) -> usize {
        self.sources.lock().expect("guard mutex").entries.len()
    }

    fn fill(&self, out: &mut PreauthSnapshot) {
        let table = self.sources.lock().expect("guard mutex");
        out.source_buckets = table.entries.len();
        out.unauthenticated_current = table.connections;
        out.unauthenticated_peak = table.connections_peak;
        drop(table);
        out.source_refused = self.source_refused.load(Ordering::SeqCst);
    }
}

/// A charged unauthenticated connection; releases the charge when dropped.
#[derive(Debug)]
pub(crate) struct UnauthenticatedConnection {
    guards: Arc<DosGuards>,
    ip: IpAddr,
}

impl Drop for UnauthenticatedConnection {
    fn drop(&mut self) {
        let mut table = self.guards.sources.lock().expect("guard mutex");
        if let Some(entry) = table.entries.get_mut(&self.ip) {
            entry.connections = entry.connections.saturating_sub(1);
        }
        table.connections = table.connections.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    fn ip_n(index: usize) -> IpAddr {
        // 127.0.0.0/8 gives the unit cases plenty of distinct real sources.
        let second = index / 65_536 + 1;
        let third = (index / 256) % 256;
        let fourth = index % 256;
        format!("127.{second}.{third}.{fourth}").parse().unwrap()
    }

    fn tight_limits(body_reads: usize, body_bytes: usize) -> EntryLimits {
        EntryLimits {
            max_body_reads: body_reads,
            max_body_bytes: body_bytes,
            ..EntryLimits::default()
        }
    }

    /// Section 9.2: the per-IP unauthenticated connection cap is enforced, and
    /// closing a connection returns its budget.
    #[test]
    fn the_unauthenticated_connection_cap_is_charged_and_released() {
        let guards = Arc::new(DosGuards::new());
        let mut held = Vec::new();
        for _ in 0..MAX_UNAUTH_CONNECTIONS_PER_IP {
            held.push(guards.begin_unauthenticated(ip(), 1_000).unwrap());
        }
        assert_eq!(
            guards.unauthenticated_for(ip()),
            MAX_UNAUTH_CONNECTIONS_PER_IP
        );
        assert_eq!(
            guards.begin_unauthenticated(ip(), 1_000).unwrap_err(),
            GuardError::TooManyConnections
        );

        // A different source has its own budget.
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(guards.begin_unauthenticated(other, 1_000).is_ok());

        held.pop();
        assert!(guards.begin_unauthenticated(ip(), 1_000).is_ok());
    }

    /// Section 9.2: 5 authentications per second with a burst of 10.
    #[test]
    fn the_authentication_rate_is_a_token_bucket() {
        let guards = DosGuards::new();
        for i in 0..AUTH_BURST {
            assert!(
                guards.spend_auth_token(ip(), 1_000).is_ok(),
                "burst token {i} was refused"
            );
        }
        assert_eq!(
            guards.spend_auth_token(ip(), 1_000).unwrap_err(),
            GuardError::RateLimited
        );

        // A second of elapsed time refills exactly the sustained rate.
        for i in 0..AUTH_RATE_PER_SEC {
            assert!(
                guards.spend_auth_token(ip(), 2_000).is_ok(),
                "refilled token {i} was refused"
            );
        }
        assert_eq!(
            guards.spend_auth_token(ip(), 2_000).unwrap_err(),
            GuardError::RateLimited
        );

        // Long idle time must not accumulate more than the burst allowance.
        for _ in 0..AUTH_BURST {
            assert!(guards.spend_auth_token(ip(), 60_000).is_ok());
        }
        assert!(guards.spend_auth_token(ip(), 60_000).is_err());
    }

    #[test]
    fn budgets_are_per_source() {
        let guards = DosGuards::new();
        for _ in 0..AUTH_BURST {
            guards.spend_auth_token(ip(), 1_000).unwrap();
        }
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(guards.spend_auth_token(other, 1_000).is_ok());
    }

    /// R13: the body-read budget is charged before the read and returned by the
    /// permit, with current/peak/refused all observable.
    #[test]
    fn body_read_slots_are_charged_released_and_counted() {
        let admission = Arc::new(EntryAdmission::new(tight_limits(2, 2 * MAX_HTTP_BODY)));
        let first = admission.begin_body_read().unwrap();
        let second = admission.begin_body_read().unwrap();
        let after_two = admission.snapshot_with(&DosGuards::new());
        assert_eq!(after_two.body_reads_current, 2);
        assert_eq!(after_two.body_bytes_current, 2 * MAX_HTTP_BODY);
        assert_eq!(after_two.body_reads_peak, 2);

        assert_eq!(
            admission.begin_body_read().unwrap_err(),
            EntryRefusal::BodyReads
        );
        assert_eq!(admission.snapshot_with(&DosGuards::new()).body_refused, 1);
        // The refusal allocated nothing.
        assert_eq!(
            admission
                .snapshot_with(&DosGuards::new())
                .body_reads_current,
            2
        );

        drop(second);
        assert_eq!(
            admission
                .snapshot_with(&DosGuards::new())
                .body_reads_current,
            1
        );
        assert!(admission.begin_body_read().is_ok());
        drop(first);
        let all_released = admission.snapshot_with(&DosGuards::new());
        assert_eq!(all_released.body_reads_current, 0);
        assert_eq!(all_released.body_bytes_current, 0);
        // The peak is sticky across the release.
        assert_eq!(all_released.body_reads_peak, 2);
    }

    /// R13: the byte budget is enforced independently of the slot budget, so a
    /// holder is charged the maximum it may own before it owns it.
    #[test]
    fn body_bytes_are_a_separate_ceiling_from_body_slots() {
        let admission = Arc::new(EntryAdmission::new(tight_limits(8, MAX_HTTP_BODY)));
        let held = admission.begin_body_read().unwrap();
        assert_eq!(
            admission.begin_body_read().unwrap_err(),
            EntryRefusal::BodyBytes
        );
        let snapshot = admission.snapshot_with(&DosGuards::new());
        assert_eq!(snapshot.body_reads_current, 1);
        assert_eq!(snapshot.body_bytes_current, MAX_HTTP_BODY);
        drop(held);
        assert_eq!(
            admission
                .snapshot_with(&DosGuards::new())
                .body_bytes_current,
            0
        );
    }

    /// R13: the site and failure budgets are independent of each other and of
    /// the body budget.
    #[test]
    fn site_and_failure_response_budgets_are_independent() {
        let admission = Arc::new(EntryAdmission::new(EntryLimits {
            max_site_responses: 1,
            max_site_bytes: MAX_SITE_RESOURCE,
            max_failure_responses: 1,
            max_failure_bytes: FAILURE_MAX_BODY,
            ..EntryLimits::default()
        }));

        let site = admission.begin_site_response().unwrap();
        assert_eq!(
            admission.begin_site_response().unwrap_err(),
            EntryRefusal::SiteResponses
        );
        // The failure budget is untouched by a full site budget.
        let failure = admission.begin_failure_response().unwrap();
        assert_eq!(
            admission.begin_failure_response().unwrap_err(),
            EntryRefusal::FailureResponses
        );

        let snapshot = admission.snapshot_with(&DosGuards::new());
        assert_eq!(snapshot.site_responses_current, 1);
        assert_eq!(snapshot.site_bytes_current, MAX_SITE_RESOURCE);
        assert_eq!(snapshot.site_responses_peak, 1);
        assert_eq!(snapshot.site_refused, 1);
        assert_eq!(snapshot.failure_responses_current, 1);
        assert_eq!(snapshot.failure_bytes_current, FAILURE_MAX_BODY);
        assert_eq!(snapshot.failure_refused, 1);
        assert_eq!(snapshot.body_reads_current, 0);

        drop(site);
        drop(failure);
        let released = admission.snapshot_with(&DosGuards::new());
        assert_eq!(released.site_responses_current, 0);
        assert_eq!(released.site_bytes_current, 0);
        assert_eq!(released.failure_responses_current, 0);
        assert_eq!(released.failure_bytes_current, 0);
        assert!(admission.begin_site_response().is_ok());
        assert!(admission.begin_failure_response().is_ok());
    }

    /// R13: the source cardinality is a hard key cap. An active holder and a
    /// source with an unspent deficit are never reclaimed; an idle, fully
    /// refilled entry is (which is zero semantic change).
    #[test]
    fn the_source_table_is_hard_capped_and_never_resets_a_deficit() {
        let guards = Arc::new(DosGuards::with_source_cap(2));
        let active = guards.begin_unauthenticated(ip_n(1), 1_000).unwrap();
        // ip_n(2) spends one token at the same instant, so it holds a deficit.
        guards.spend_auth_token(ip_n(2), 1_000).unwrap();

        assert_eq!(
            guards.begin_unauthenticated(ip_n(3), 1_000).unwrap_err(),
            GuardError::TooManySources
        );
        assert_eq!(guards.tracked_sources(), 2);

        // Closing the active holder makes room: its allowance was never spent,
        // so it is bit-for-bit a fresh entry.
        drop(active);
        assert!(guards.begin_unauthenticated(ip_n(3), 1_000).is_ok());
        assert_eq!(guards.tracked_sources(), 2);

        // The deficient source is still tracked and still rate limited: a newer
        // entry at the same instant is a fresh burst, but the *same* source is
        // refused exactly where its own allowance ran out.
        let snapshot = Arc::new(EntryAdmission::new(EntryLimits::default())).snapshot_with(&guards);
        assert_eq!(snapshot.source_refused, 1);
        assert_eq!(snapshot.source_buckets, 2);
        for _ in 0..(AUTH_BURST - 1) {
            guards.spend_auth_token(ip_n(2), 1_000).unwrap();
        }
        assert_eq!(
            guards.spend_auth_token(ip_n(2), 1_000).unwrap_err(),
            GuardError::RateLimited
        );
        // A source that has been idle long enough refills, and may then be
        // reclaimed as effectively empty.
        assert!(guards.spend_auth_token(ip_n(2), 60_000).is_ok());
        assert!(guards.begin_unauthenticated(ip_n(4), 60_000).is_ok());
        assert!(guards.tracked_sources() <= 2);
    }

    /// R13: the process boundary is one instance, so several Hubs — and several
    /// listeners — share it instead of each claiming the process hard limit.
    #[test]
    fn the_process_admission_is_one_shared_instance() {
        let first = EntryAdmission::process_shared();
        let second = EntryAdmission::process_shared();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.limits(), EntryLimits::default());
        let held = first.begin_body_read().unwrap();
        let observed = second.snapshot_with(&DosGuards::new());
        assert!(observed.body_reads_current >= 1);
        drop(held);
    }

    /// R13: an accepted-connection slot is reserved *before* the socket exists,
    /// so a reservation is capacity without a socket owner, the socket bound is
    /// exact, and every exit classifies and releases the charge.
    #[test]
    fn accept_slots_are_reserved_before_the_socket_and_released_on_every_exit() {
        assert_eq!(
            EntryLimits::default().max_accepted_connections,
            DEFAULT_MAX_ACCEPTED_CONNECTIONS
        );
        let admission = Arc::new(EntryAdmission::new(EntryLimits {
            max_accepted_connections: 2,
            ..EntryLimits::default()
        }));

        // The accept loop holds one reservation while it waits: that is capacity
        // but not a socket owner, and the two numbers must stay distinct.
        let waiting = admission.reserve_accept().unwrap();
        let snapshot = admission.snapshot_with(&DosGuards::new());
        assert_eq!(snapshot.accept_reservations_current, 1);
        assert_eq!(snapshot.accepted_connections_current, 0);
        assert_eq!(snapshot.accepted_connections_peak, 0);

        let first = admission.reserve_accept().unwrap();
        let two_reserved = admission.snapshot_with(&DosGuards::new());
        assert_eq!(two_reserved.accept_reservations_current, 2);
        assert_eq!(
            admission.reserve_accept().unwrap_err(),
            EntryRefusal::Connections,
            "reservations count against the same hard bound as owned sockets"
        );
        assert_eq!(
            admission.snapshot_with(&DosGuards::new()).accepted_refused,
            1
        );

        // Binding turns a reservation into an owned socket; the bound still holds.
        let first = first.bind();
        let first_task = first.task_token();
        let bound = admission.snapshot_with(&DosGuards::new());
        assert_eq!(bound.accept_reservations_current, 1);
        assert_eq!(bound.accepted_connections_current, 1);
        assert_eq!(bound.accepted_connections_peak, 1);
        assert_eq!(
            admission.reserve_accept().unwrap_err(),
            EntryRefusal::Connections
        );

        // A reservation that never became a socket (accept error / loop cancel)
        // returns capacity and is not classified as a connection at all.
        drop(waiting);
        let unbound = admission.reserve_accept().unwrap();
        drop(unbound);
        let after_unbound = admission.snapshot_with(&DosGuards::new());
        assert_eq!(after_unbound.accept_reservations_current, 0);
        assert_eq!(after_unbound.accepted_cancelled, 0);
        assert_eq!(after_unbound.accepted_retired, 0);

        let second = admission.reserve_accept().unwrap().bind();
        let second_task = second.task_token();
        let both = admission.snapshot_with(&DosGuards::new());
        assert_eq!(both.accepted_connections_current, 2);
        assert_eq!(both.accepted_connections_peak, 2);
        assert_eq!(both.accept_reservations_current, 0);
        assert_eq!(
            admission.reserve_accept().unwrap_err(),
            EntryRefusal::Connections,
            "two owned sockets fill a two-socket bound"
        );

        // Cancelled (aborted task) vs retired (task reached its own end of IO).
        // The charge is released with the socket; the task's token classifies it.
        drop(first);
        drop(first_task);
        let cancelled = admission.snapshot_with(&DosGuards::new());
        assert_eq!(cancelled.accepted_connections_current, 1);
        assert_eq!(cancelled.accepted_cancelled, 1);
        assert_eq!(cancelled.accepted_retired, 0);
        second_task.finished();
        drop(second_task);
        drop(second);
        let retired = admission.snapshot_with(&DosGuards::new());
        assert_eq!(retired.accepted_connections_current, 0);
        assert_eq!(retired.accept_reservations_current, 0);
        assert_eq!(retired.accepted_retired, 1);
        assert_eq!(retired.accepted_cancelled, 1);
        assert_eq!(
            retired.accepted_connections_peak, 2,
            "the peak is sticky and only counts sockets"
        );
        // The capacity really came back.
        let again = admission.reserve_accept().unwrap();
        assert_eq!(
            admission
                .snapshot_with(&DosGuards::new())
                .accept_reservations_current,
            1
        );
        drop(again);
    }
}
