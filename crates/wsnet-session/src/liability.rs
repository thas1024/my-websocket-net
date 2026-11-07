//! R06 approved liability contract: typed transport-responsibility proof.
//!
//! This module is the product implementation of the 2026-10-18 approved R06
//! contract (PAGE/COMMIT/UNAVAILABLE shapes, challenge/round/snapshot identity,
//! two independent clocks, the single 256 responsibility pool and the bounded
//! snapshot staging window). It is transport-free typed data plus deterministic
//! clocks; carrier wiring lives in the node/hub crates.
//!
//! Deliberate differences from the stage-0 model (never copied):
//!
//! * u64 fields are canonical decimal strings, not JSON integers, because
//!   `Canonical` rejects integers outside `i64`.
//! * No 30 s/40 s ACK, takeover or application-idle deadline exists. A terminal
//!   responsibility is held — bounded by the 256 pool — until the peer's settled
//!   cut acknowledges it; a full pool refuses new `Open`s instead of closing the
//!   session or silently forgetting an obligation.
//! * The proof clock and the debt clock are separate: the 2 s due/12 s expiry
//!   round only gates new admissions and closes on expiry; the 10 s debt window
//!   starts from the first complete proof that shows an undelivered obligation
//!   and is refreshed only by contiguous same-stream prefix progress.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rand::RngCore;
use wsnet_limits::{
    KEEPALIVE_INTERVAL_SECS, MAX_STREAMS_PER_SESSION, NO_CONTROL_PROGRESS_DEGRADED_MS,
    RECOVERY_WINDOW_SECS,
};
use wsnet_protocol::Canonical;

/// Existing control-queue bound, re-exported so the liability byte accounting is
/// expressed against the same constant the rest of the session uses.
pub const CONTROL_QUEUE_BYTES: usize = wsnet_limits::CONTROL_QUEUE_BYTES;
/// Existing control reserve, re-exported (a snapshot must leave it untouched).
pub const CONTROL_RESERVE_BYTES: usize = wsnet_limits::CONTROL_RESERVE_BYTES;
/// Existing metadata bound, re-exported (one liability record must fit it).
pub const MAX_METADATA: usize = wsnet_limits::MAX_METADATA;

// ---------------------------------------------------------------------------
// Approved numeric bounds (existing limit values re-used; no budget widened)
// ---------------------------------------------------------------------------

/// Single responsibility pool per endpoint and session; one slot per id.
pub const POOL_CAP: usize = MAX_STREAMS_PER_SESSION;
/// Independent proof round due: 2 s without a complete proof enters `Degraded`.
pub const PROOF_DUE_MS: u64 = NO_CONTROL_PROGRESS_DEGRADED_MS;
/// Original recovery grace (one episode) retained; never extended by the proof.
pub const PROOF_GRACE_MS: u64 = RECOVERY_WINDOW_SECS * 1_000;
/// Total independent-proof bound: 2 s due + original 10 s grace.
pub const PROOF_EXPIRY_MS: u64 = PROOF_DUE_MS + PROOF_GRACE_MS;
/// First full debt window from the first complete proof showing delivery debt.
pub const DEBT_WINDOW_MS: u64 = RECOVERY_WINDOW_SECS * 1_000;
/// Staged control instances in total (unchanged).
pub const CONTROL_STAGED_TOTAL: usize = 16;
/// PAGE/COMMIT/UNAVAILABLE share this single staged-instance window.
pub const SNAPSHOT_STAGED_INSTANCES_MAX: usize = 2;
/// Ordinary control keeps the remaining classification slots; a category bound,
/// not a claim that these are free.
pub const ORDINARY_CONTROL_RESERVE_SLOTS: usize =
    CONTROL_STAGED_TOTAL - SNAPSHOT_STAGED_INSTANCES_MAX;
/// One frozen cut can contain at most one row per pool id.
pub const MAX_SNAPSHOT_ROWS: usize = POOL_CAP;
/// A page carries at least one row, so page count is bounded by the row bound.
pub const MAX_SNAPSHOT_PAGES: usize = POOL_CAP;
/// Resident candidate bytes (one candidate snapshot) per receiver.
pub const RECEIVER_CANDIDATE_BYTES_MAX: usize = 24 * 1024;
/// Bounded retention of discharged terminal ids after a complete proof applied them.
pub const TRACKED_TERMINAL_CAP: usize = POOL_CAP;
/// Prompt round minimum spacing (same order of magnitude as the recovery retry).
pub const PROMPT_MIN_MS: u64 = 1_000;
/// Keepalive spacing (existing value; not changed by this contract).
pub const KEEPALIVE_MS: u64 = KEEPALIVE_INTERVAL_SECS * 1_000;
/// R2: how long a session must see no *business* activity before the liability
/// clock enters the idle phase. Control records deliberately do not count —
/// see [`LiabilityPhaseTracker`]. Counting a peer's keepalive would re-arm the
/// 1 Hz proof cadence that the idle phase exists to remove.
pub const IDLE_ENTER_MS: u64 = 5_000;
/// R2 idle keepalive jitter bounds, in seconds (median 60 s). The 45–75 s
/// range mirrors the real Chromium baseline `max_idle 59–60 s`; it is **not**
/// derived from any verdict threshold (CAMO plan §4 R2, loop-round3 §3-B).
pub const IDLE_PING_MIN_SECS: u64 = 45;
/// Upper bound of the R2 idle keepalive jitter, in seconds.
pub const IDLE_PING_MAX_SECS: u64 = 75;
/// Bounded retention of applied (round, cut) proof receipts.
pub const PROOF_CONSUMED_RETAIN: usize = 256;
/// Bounded retention of debt-clock history (active debts are pool-bounded).
pub const DEBT_CLOCK_RETAIN: usize = 2 * POOL_CAP;
/// Bounded retention of emitted cut history per sender (diagnostics only).
pub const SENDER_CUT_RETAIN: usize = 64;

/// Wire schema discriminator for a responsibility row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RowKind {
    /// Stream is live and the peer claims delivery of `offset` bytes.
    LiveOpen,
    /// Stream is live with `fin_sent` latched; `offset` is the Fin position.
    LiveFin,
    /// Terminal Fin tombstone.
    TermFin,
    /// Terminal Reset tombstone.
    TermReset,
}

impl RowKind {
    /// Wire code.
    pub const fn code(self) -> &'static str {
        match self {
            RowKind::LiveOpen => "0",
            RowKind::LiveFin => "1",
            RowKind::TermFin => "2",
            RowKind::TermReset => "3",
        }
    }

    const fn parse(text: &str) -> Option<RowKind> {
        match text.as_bytes() {
            b"0" => Some(RowKind::LiveOpen),
            b"1" => Some(RowKind::LiveFin),
            b"2" => Some(RowKind::TermFin),
            b"3" => Some(RowKind::TermReset),
            _ => None,
        }
    }

    /// Whether this row is a terminal (Fin/Reset) responsibility.
    pub const fn is_terminal(self) -> bool {
        matches!(self, RowKind::TermFin | RowKind::TermReset)
    }
}

/// One transport-responsibility row: a typed claim, never a bare byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiabRow {
    /// Stream id inside the session epoch.
    pub stream_id: u64,
    /// Data prefix the peer claims responsibility for (Fin position for Fin rows).
    pub offset: u64,
    /// Typed responsibility kind.
    pub kind: RowKind,
}

impl LiabRow {
    /// Builds a row.
    pub const fn new(stream_id: u64, offset: u64, kind: RowKind) -> Self {
        LiabRow {
            stream_id,
            offset,
            kind,
        }
    }
}

/// Complete receiver-side obligation for one stream: the data-prefix component
/// and the terminal component are separate and both must be fulfilled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvOb {
    /// What the applied complete proof claimed for this id.
    pub kind: RowKind,
    /// Highest data prefix the peer claimed responsibility for.
    pub frontier: u64,
    /// True only after the terminal row was actually applied by a complete proof
    /// (a reliable bounded takeover), never inferred from a data prefix.
    pub terminal_applied: bool,
    /// True only after the **local stream driver consumed** the terminal this
    /// takeover named (its reader saw the half-close/abort and was released).
    ///
    /// A claimed terminal is not a delivered one: a data prefix that happens to
    /// reach the terminal offset must never discharge the obligation on its own,
    /// because only the consumer can say it processed the end. Until this flips,
    /// the id stays tracked and the obligation is not satisfied; there is no
    /// time-based takeover deadline, so the bounded hold is the pool itself.
    pub terminal_consumed: bool,
}

/// Typed satisfaction: every component the obligation carries must be fulfilled.
pub fn recv_obligation_satisfied(ob: &RecvOb, local_received: u64) -> bool {
    let data_ok = local_received >= ob.frontier;
    match ob.kind {
        RowKind::LiveOpen => data_ok,
        RowKind::LiveFin | RowKind::TermFin => {
            data_ok && ob.terminal_applied && ob.terminal_consumed
        }
        RowKind::TermReset => ob.terminal_applied && ob.terminal_consumed,
    }
}

/// Whether the applied obligation needs its terminal actually consumed.
pub fn obligation_awaits_terminal(ob: &RecvOb) -> bool {
    ob.kind.is_terminal() && ob.terminal_applied && !ob.terminal_consumed
}

/// Whether the *network* responsibility of one obligation is met by the
/// contiguous local receive prefix.
///
/// This is the only quantity a transport delivery-debt clock may measure. A
/// terminal that was taken over but has not been consumed yet does not make the
/// bytes missing, so a slow local application must never arm or refresh a
/// network timeout; that hold is bounded by the responsibility pool instead.
pub fn data_responsibility_met(ob: &RecvOb, local_received: u64) -> bool {
    match ob.kind {
        RowKind::LiveOpen | RowKind::LiveFin | RowKind::TermFin => local_received >= ob.frontier,
        RowKind::TermReset => true,
    }
}

/// Typed wire error: authentic-ish shape problems are reported, never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LiabilityError {
    /// The metadata does not match the strict shape; the reason is a stable tag.
    #[error("liability wire shape is malformed: {0}")]
    Malformed(&'static str),
    /// The dual capability gate failed; the peer must be rejected, not downgraded.
    #[error("peer does not support the liability contract: {0}")]
    Unavailable(&'static str),
}

type LResult<T> = Result<T, LiabilityError>;

fn bad(reason: &'static str) -> LiabilityError {
    LiabilityError::Malformed(reason)
}

// ---------------------------------------------------------------------------
// Challenge / snapshot identity
// ---------------------------------------------------------------------------

const ZERO16: [u8; 16] = [0u8; 16];

/// A 128-bit proof challenge.
///
/// The private bytes are never printed: `Debug` is redacted, there is no
/// `Display`, and the wire encoder is the only way out. It is not a key and it
/// does not enter the AEAD nonce, AAD or the replay identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Challenge([u8; 16]);

impl Challenge {
    /// Fresh 128-bit challenge from the OS CSPRNG.
    pub fn fresh() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Challenge(bytes)
    }

    /// Deterministic constructor for tests and for echo paths that already hold
    /// the bytes; the caller must treat it as opaque.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Challenge(bytes)
    }

    /// Whether this is the all-zero identity (never valid on the wire).
    pub fn is_zero(&self) -> bool {
        self.0 == ZERO16
    }

    /// Lower-case hex form; wire encoding only, never log or label metrics.
    pub fn hex(&self) -> String {
        hex16(&self.0)
    }

    /// Parses exactly 32 lower-case hex characters.
    pub fn from_hex(text: &str) -> LResult<Self> {
        parse_hex16(text, "bad_challenge").map(Challenge)
    }
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Challenge(<redacted>)")
    }
}

/// Identity of one frozen responsibility snapshot.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId([u8; 16]);

impl SnapshotId {
    /// Fresh 128-bit snapshot identity for one emission.
    pub fn fresh() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        SnapshotId(bytes)
    }

    /// Deterministic constructor for tests.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        SnapshotId(bytes)
    }

    /// Whether this is the all-zero identity (never valid on the wire).
    pub fn is_zero(&self) -> bool {
        self.0 == ZERO16
    }

    /// Lower-case hex form.
    pub fn hex(&self) -> String {
        hex16(&self.0)
    }

    /// Parses exactly 32 lower-case hex characters.
    pub fn from_hex(text: &str) -> LResult<Self> {
        parse_hex16(text, "bad_sid").map(SnapshotId)
    }
}

impl fmt::Debug for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SnapshotId({})", self.hex())
    }
}

fn hex16(bytes: &[u8; 16]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_hex16(text: &str, reason: &'static str) -> LResult<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return Err(bad(reason));
    }
    let mut out = [0u8; 16];
    for (index, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = lower_hex_digit(chunk[0]).ok_or(bad(reason))?;
        let lo = lower_hex_digit(chunk[1]).ok_or(bad(reason))?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn lower_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Strict canonical decode helpers
// ---------------------------------------------------------------------------

fn object<'a>(
    value: &'a Canonical,
    reason: &'static str,
    allowed: &[&str],
) -> LResult<&'a BTreeMap<String, Canonical>> {
    let map = value.as_object().ok_or(bad(reason))?;
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(bad("unknown_key"));
        }
    }
    Ok(map)
}

fn field<'a>(map: &'a BTreeMap<String, Canonical>, key: &'static str) -> LResult<&'a Canonical> {
    map.get(key).ok_or(bad("missing_field"))
}

fn decimal_u64(value: &Canonical, reason: &'static str) -> LResult<u64> {
    let text = match value {
        Canonical::Str(text) => text.as_str(),
        _ => return Err(bad(reason)),
    };
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(reason));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(bad(reason));
    }
    text.parse::<u64>().map_err(|_| bad(reason))
}

fn hex16_field(map: &BTreeMap<String, Canonical>, key: &'static str) -> LResult<[u8; 16]> {
    let value = field(map, key)?;
    match value {
        Canonical::Str(text) => parse_hex16(text, "bad_hex16"),
        _ => Err(bad("bad_hex16")),
    }
}

fn str_field<'a>(map: &'a BTreeMap<String, Canonical>, key: &'static str) -> LResult<&'a str> {
    match field(map, key)? {
        Canonical::Str(text) => Ok(text.as_str()),
        _ => Err(bad("bad_string")),
    }
}

fn u64_value(value: u64) -> Canonical {
    Canonical::u64_decimal(value)
}

// ---------------------------------------------------------------------------
// Ping / PAGE / COMMIT / UNAVAILABLE strict shapes
// ---------------------------------------------------------------------------

/// Challenger → attestor proof request metadata carried on `Ping`.
///
/// `cut` is the receiver's last applied complete cut; `seen` is its settled cut:
/// every obligation in cuts at or below `seen` has been actually delivered (or
/// taken over), so the attestor may retire terminal responsibilities up to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingFields {
    /// Per-round 128-bit challenge; the attestor echoes it in COMMIT/UNAVAILABLE.
    pub challenge: Challenge,
    /// Monotone proof round number (starts at 1).
    pub round: u64,
    /// Receiver's applied complete cut.
    pub cut: u64,
    /// Receiver's settled cut (retirement watermark, `<= cut`).
    pub seen: u64,
}

impl PingFields {
    /// Canonical metadata for one `Ping`.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("ch", Canonical::str(self.challenge.hex())),
            ("cut", u64_value(self.cut)),
            ("rnd", u64_value(self.round)),
            ("seen", u64_value(self.seen)),
        ])
    }

    /// Strict decode of a liability `Ping`; `{}` is legacy keepalive and is
    /// reported as `None`, never as evidence.
    pub fn decode(value: &Canonical) -> LResult<Option<Self>> {
        if value.as_object().map(|map| map.is_empty()).unwrap_or(false) {
            return Ok(None);
        }
        let map = object(value, "ping_shape", &["ch", "cut", "rnd", "seen"])?;
        let challenge = Challenge(hex16_field(map, "ch")?);
        if challenge.is_zero() {
            return Err(bad("zero_challenge"));
        }
        let round = decimal_u64(field(map, "rnd")?, "bad_round")?;
        if round == 0 {
            return Err(bad("bad_round"));
        }
        let cut = decimal_u64(field(map, "cut")?, "bad_cut")?;
        let seen = decimal_u64(field(map, "seen")?, "bad_seen")?;
        if seen > cut {
            return Err(bad("seen_exceeds_cut"));
        }
        Ok(Some(PingFields {
            challenge,
            round,
            cut,
            seen,
        }))
    }
}

/// One PAGE shape: the durable row set of a frozen cut, split by real encoding
/// length into `pages` pieces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageFields {
    /// Snapshot identity shared by all pages and the matching COMMIT.
    pub sid: SnapshotId,
    /// Frozen cut this page belongs to.
    pub cut: u64,
    /// Zero-based page index.
    pub page: u64,
    /// Total page count (`>= 1`).
    pub pages: u64,
    /// Typed responsibility rows of this page (non-empty).
    pub rows: Vec<LiabRow>,
}

const PAGE_KEYS: &[&str] = &["c", "cut", "k", "np", "pg", "rows", "sid"];

impl PageFields {
    /// Canonical metadata for one PAGE.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("k", Canonical::str("p")),
            ("sid", Canonical::str(self.sid.hex())),
            ("cut", u64_value(self.cut)),
            ("pg", u64_value(self.page)),
            ("np", u64_value(self.pages)),
            ("c", u64_value(self.rows.len() as u64)),
            (
                "rows",
                Canonical::Array(self.rows.iter().map(row_canonical).collect()),
            ),
        ])
    }

    /// Canonical byte length of this record's metadata.
    pub fn encoded_len(&self) -> usize {
        self.to_canonical().to_string().len()
    }

    /// Strict decode.
    pub fn decode(value: &Canonical) -> LResult<Self> {
        let map = object(value, "page_shape", PAGE_KEYS)?;
        if str_field(map, "k")? != "p" {
            return Err(bad("page_discriminator"));
        }
        let sid = SnapshotId(hex16_field(map, "sid")?);
        if sid.is_zero() {
            return Err(bad("zero_sid"));
        }
        let cut = decimal_u64(field(map, "cut")?, "bad_cut")?;
        if cut == 0 {
            return Err(bad("bad_cut"));
        }
        let page = decimal_u64(field(map, "pg")?, "bad_page_index")?;
        let pages = decimal_u64(field(map, "np")?, "bad_pages")?;
        if pages == 0 || pages > MAX_SNAPSHOT_PAGES as u64 || page >= pages {
            return Err(bad("bad_pages"));
        }
        let rows_value = field(map, "rows")?;
        let rows_array = match rows_value {
            Canonical::Array(rows) => rows,
            _ => return Err(bad("page_rows")),
        };
        if rows_array.is_empty() {
            return Err(bad("empty_page"));
        }
        let count = decimal_u64(field(map, "c")?, "bad_count")?;
        if count != rows_array.len() as u64 {
            return Err(bad("row_count_mismatch"));
        }
        let mut rows = Vec::with_capacity(rows_array.len());
        let mut seen = BTreeSet::new();
        for value in rows_array {
            let row = decode_row(value)?;
            if !seen.insert(row.stream_id) {
                return Err(bad("duplicate_row"));
            }
            rows.push(row);
        }
        let fields = PageFields {
            sid,
            cut,
            page,
            pages,
            rows,
        };
        if fields.encoded_len() > MAX_METADATA {
            return Err(bad("page_too_large"));
        }
        Ok(fields)
    }
}

/// COMMIT: binds a complete pg/np set to the round challenge and total identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitFields {
    /// Snapshot identity; must match every PAGE and the UNAVAILABLE shape.
    pub sid: SnapshotId,
    /// Round challenge echoed from the triggering `Ping`.
    pub challenge: Challenge,
    /// Proof round number.
    pub round: u64,
    /// Frozen cut.
    pub cut: u64,
    /// Total page count (`0` means an empty snapshot with `count == 0`).
    pub pages: u64,
    /// Total typed row count across all pages.
    pub count: u64,
}

const COMMIT_KEYS: &[&str] = &["c", "ch", "cut", "k", "np", "rnd", "sid"];

impl CommitFields {
    /// Canonical metadata for one COMMIT.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("k", Canonical::str("c")),
            ("sid", Canonical::str(self.sid.hex())),
            ("ch", Canonical::str(self.challenge.hex())),
            ("rnd", u64_value(self.round)),
            ("cut", u64_value(self.cut)),
            ("np", u64_value(self.pages)),
            ("c", u64_value(self.count)),
        ])
    }

    /// Canonical byte length.
    pub fn encoded_len(&self) -> usize {
        self.to_canonical().to_string().len()
    }

    /// Strict decode.
    pub fn decode(value: &Canonical) -> LResult<Self> {
        let map = object(value, "commit_shape", COMMIT_KEYS)?;
        if str_field(map, "k")? != "c" {
            return Err(bad("commit_discriminator"));
        }
        let sid = SnapshotId(hex16_field(map, "sid")?);
        let challenge = Challenge(hex16_field(map, "ch")?);
        if sid.is_zero() || challenge.is_zero() {
            return Err(bad("commit_empty_identity"));
        }
        let round = decimal_u64(field(map, "rnd")?, "bad_round")?;
        if round == 0 {
            return Err(bad("bad_round"));
        }
        let cut = decimal_u64(field(map, "cut")?, "bad_cut")?;
        if cut == 0 {
            return Err(bad("bad_cut"));
        }
        let pages = decimal_u64(field(map, "np")?, "bad_pages")?;
        if pages > MAX_SNAPSHOT_PAGES as u64 {
            return Err(bad("bad_pages"));
        }
        let count = decimal_u64(field(map, "c")?, "bad_count")?;
        if pages == 0 && count != 0 {
            return Err(bad("empty_commit_with_rows"));
        }
        if count > MAX_SNAPSHOT_ROWS as u64 {
            return Err(bad("bad_count"));
        }
        Ok(CommitFields {
            sid,
            challenge,
            round,
            cut,
            pages,
            count,
        })
    }
}

/// UNAVAILABLE: the attestor cannot provide a complete proof for this round.
/// It is itself a real staged record; it is never a free fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnavailableFields {
    /// Snapshot identity the attestor attempted but did not complete.
    pub sid: SnapshotId,
    /// Round challenge echoed from the triggering `Ping`.
    pub challenge: Challenge,
    /// Proof round number.
    pub round: u64,
    /// Frozen cut the attestor could not prove.
    pub cut: u64,
}

const UNAVAILABLE_KEYS: &[&str] = &["ch", "cut", "k", "rnd", "sid"];

impl UnavailableFields {
    /// Canonical metadata for one UNAVAILABLE.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("k", Canonical::str("u")),
            ("sid", Canonical::str(self.sid.hex())),
            ("ch", Canonical::str(self.challenge.hex())),
            ("rnd", u64_value(self.round)),
            ("cut", u64_value(self.cut)),
        ])
    }

    /// Canonical byte length.
    pub fn encoded_len(&self) -> usize {
        self.to_canonical().to_string().len()
    }

    /// Strict decode.
    pub fn decode(value: &Canonical) -> LResult<Self> {
        let map = object(value, "unavailable_shape", UNAVAILABLE_KEYS)?;
        if str_field(map, "k")? != "u" {
            return Err(bad("unavailable_discriminator"));
        }
        let sid = SnapshotId(hex16_field(map, "sid")?);
        let challenge = Challenge(hex16_field(map, "ch")?);
        if sid.is_zero() || challenge.is_zero() {
            return Err(bad("unavailable_empty_identity"));
        }
        let round = decimal_u64(field(map, "rnd")?, "bad_round")?;
        if round == 0 {
            return Err(bad("bad_round"));
        }
        let cut = decimal_u64(field(map, "cut")?, "bad_cut")?;
        if cut == 0 {
            return Err(bad("bad_cut"));
        }
        Ok(UnavailableFields {
            sid,
            challenge,
            round,
            cut,
        })
    }
}

/// The three strict liability shapes plus the legacy empty keepalive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PongFields {
    /// Empty metadata from a non-liability peer; legal but never evidence.
    Legacy,
    /// One PAGE of a frozen-cut responsibility snapshot.
    Page(PageFields),
    /// The committing final record of a complete snapshot.
    Commit(CommitFields),
    /// The attestor explicitly could not prove this round.
    Unavailable(UnavailableFields),
}

impl PongFields {
    /// Canonical metadata of this record.
    pub fn to_canonical(&self) -> Canonical {
        match self {
            PongFields::Legacy => Canonical::empty_object(),
            PongFields::Page(page) => page.to_canonical(),
            PongFields::Commit(commit) => commit.to_canonical(),
            PongFields::Unavailable(unavailable) => unavailable.to_canonical(),
        }
    }

    /// Canonical byte length.
    pub fn encoded_len(&self) -> usize {
        match self {
            PongFields::Legacy => 2,
            PongFields::Page(page) => page.encoded_len(),
            PongFields::Commit(commit) => commit.encoded_len(),
            PongFields::Unavailable(unavailable) => unavailable.encoded_len(),
        }
    }

    /// Strict decode of liability metadata carried on `Pong`.
    pub fn decode(value: &Canonical) -> LResult<Self> {
        if value.as_object().map(|map| map.is_empty()).unwrap_or(false) {
            return Ok(PongFields::Legacy);
        }
        let map = value.as_object().ok_or(bad("pong_shape"))?;
        let kind = map
            .get("k")
            .and_then(|value| match value {
                Canonical::Str(text) => Some(text.as_str()),
                _ => None,
            })
            .ok_or(bad("pong_discriminator"))?;
        match kind {
            "p" => PageFields::decode(value).map(PongFields::Page),
            "c" => CommitFields::decode(value).map(PongFields::Commit),
            "u" => UnavailableFields::decode(value).map(PongFields::Unavailable),
            _ => Err(bad("pong_discriminator")),
        }
    }
}

fn row_canonical(row: &LiabRow) -> Canonical {
    Canonical::object([
        ("i", u64_value(row.stream_id)),
        ("s", u64_value(row.offset)),
        ("k", Canonical::str(row.kind.code())),
    ])
}

const ROW_KEYS: &[&str] = &["i", "k", "s"];

fn decode_row(value: &Canonical) -> LResult<LiabRow> {
    let map = object(value, "row_shape", ROW_KEYS)?;
    let stream_id = decimal_u64(field(map, "i")?, "bad_row_id")?;
    let offset = decimal_u64(field(map, "s")?, "bad_row_offset")?;
    let kind = RowKind::parse(str_field(map, "k")?).ok_or(bad("bad_row_kind"))?;
    Ok(LiabRow {
        stream_id,
        offset,
        kind,
    })
}

/// Split a frozen-cut row set into pages by **actual canonical encoded length**
/// (never by a hard-coded row count). Returns page end indices.
pub fn pack_page_bounds(
    sid: &SnapshotId,
    cut: u64,
    rows: &[LiabRow],
) -> Result<Vec<usize>, LiabilityError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut hinted_pages: u64 = 1;
    for _ in 0..8 {
        let mut ends: Vec<usize> = Vec::new();
        let mut start = 0usize;
        let mut page: u64 = 0;
        let mut index = 0usize;
        while index < rows.len() {
            let candidate = PageFields {
                sid: *sid,
                cut,
                page,
                pages: hinted_pages.max(1),
                rows: rows[start..=index].to_vec(),
            };
            if candidate.encoded_len() > MAX_METADATA {
                if index == start {
                    return Err(bad("row_too_large"));
                }
                ends.push(index);
                start = index;
                page += 1;
            } else {
                index += 1;
            }
        }
        ends.push(rows.len());
        let total = ends.len() as u64;
        if total == hinted_pages {
            return Ok(ends);
        }
        hinted_pages = total;
    }
    Err(bad("page_pack_unstable"))
}

/// Encoded byte upper bound of the complete snapshot (all pages + COMMIT) for a
/// frozen row set; used by tests and by the emitter before reserving bytes.
pub fn snapshot_wire_len(
    sid: &SnapshotId,
    cut: u64,
    rows: &[LiabRow],
) -> Result<usize, LiabilityError> {
    let ends = pack_page_bounds(sid, cut, rows)?;
    let pages = ends.len() as u64;
    let mut total = 0usize;
    let mut start = 0usize;
    for (page, end) in ends.iter().enumerate() {
        let fields = PageFields {
            sid: *sid,
            cut,
            page: page as u64,
            pages,
            rows: rows[start..*end].to_vec(),
        };
        total = total.saturating_add(fields.encoded_len());
        start = *end;
    }
    let commit = CommitFields {
        sid: *sid,
        challenge: Challenge::from_bytes([1u8; 16]),
        round: 1,
        cut,
        pages,
        count: rows.len() as u64,
    };
    Ok(total.saturating_add(commit.encoded_len()))
}

// ---------------------------------------------------------------------------
// Independent proof clock (challenger side)
// ---------------------------------------------------------------------------

/// Why a proof round was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueKind {
    /// Prompt round after a complete snapshot/explicit user of the path.
    Prompt,
    /// Regular keepalive round.
    Keepalive,
}

#[derive(Clone, Copy, Debug)]
struct ProofSlot {
    challenge: Challenge,
    round: u64,
    due_at: u64,
    expiry_at: u64,
}

/// Challenger-side independent proof clock.
///
/// Every now-carrying method calls [`ProofClock::advance`] first, so tick/event
/// order cannot change the outcome: the 2 s due downgrade and the 12 s expiry are
/// absolute and no Data/other-stream/partial/retransmit/rebind may extend them.
#[derive(Clone, Debug)]
pub struct ProofClock {
    /// Session epoch this clock belongs to.
    pub epoch: u64,
    /// Last issued round number.
    pub round: u64,
    current: Option<ProofSlot>,
    /// Highest cut a complete proof has applied.
    pub applied_cut: u64,
    /// Last observed time (monotone).
    pub last_now: u64,
    /// Last issued round start (gate for keepalive/prompt spacing).
    pub last_issue_at: Option<u64>,
    /// A complete proof is current.
    pub healthy: bool,
    /// The current round is past due (2 s) without a complete proof.
    pub degraded: bool,
    /// The current round expired (12 s): the session must close.
    pub expired: bool,
    /// Counts.
    pub expired_rounds: u64,
    pub late_rounds: u64,
    pub stale_proofs: u64,
    pub completed_rounds: u64,
}

impl ProofClock {
    /// New clock for one epoch.
    pub fn new(epoch: u64) -> Self {
        ProofClock {
            epoch,
            round: 0,
            current: None,
            applied_cut: 0,
            last_now: 0,
            last_issue_at: None,
            healthy: false,
            degraded: false,
            expired: false,
            expired_rounds: 0,
            late_rounds: 0,
            stale_proofs: 0,
            completed_rounds: 0,
        }
    }

    /// Issues a new round: due = now + 2 s, expiry = now + 12 s.
    pub fn issue_round(
        &mut self,
        now: u64,
        challenge: Challenge,
        kind: IssueKind,
    ) -> Result<u64, LiabilityError> {
        self.advance(now);
        let now = self.last_now;
        if self.current.is_some() {
            return Err(bad("round_in_flight"));
        }
        if self.expired {
            return Err(bad("proof_expired"));
        }
        if let Some(last) = self.last_issue_at {
            let gate = match kind {
                IssueKind::Prompt => PROMPT_MIN_MS,
                IssueKind::Keepalive => KEEPALIVE_MS,
            };
            if now < last.saturating_add(gate) {
                return Err(bad("issue_gate"));
            }
        }
        self.round = self.round.saturating_add(1);
        self.current = Some(ProofSlot {
            challenge,
            round: self.round,
            due_at: now.saturating_add(PROOF_DUE_MS),
            expiry_at: now.saturating_add(PROOF_EXPIRY_MS),
        });
        self.last_issue_at = Some(now);
        self.healthy = false;
        self.degraded = false;
        Ok(self.round)
    }

    /// Current round metadata: `(round, challenge, due_at, expiry_at)`.
    pub fn current_meta(&self) -> Option<(u64, Challenge, u64, u64)> {
        self.current
            .as_ref()
            .map(|slot| (slot.round, slot.challenge, slot.due_at, slot.expiry_at))
    }

    /// Withdraws the round that was just issued but whose challenge could not even
    /// be queued on this endpoint's own control lane.
    ///
    /// A proof deadline measures whether the *peer* answered. A challenge that
    /// never reached the wire proves nothing about the peer, so arming the 2 s/12 s
    /// clock for it would expire a healthy session because of local backpressure.
    /// The withdrawal keeps the round counter monotone, leaves every expiry counter
    /// untouched, and lets the next driver tick issue a fresh challenge.
    pub fn abort_unsent_round(&mut self) {
        self.current = None;
        self.healthy = false;
        self.degraded = false;
    }

    /// Current round number, if any.
    pub fn current_round(&self) -> Option<u64> {
        self.current.as_ref().map(|slot| slot.round)
    }

    /// Advances the clock: due → `Degraded`; expiry → `expired` (first). Returns
    /// `true` when this call expired the round, so the driver must close.
    pub fn advance(&mut self, now: u64) -> bool {
        let now = now.max(self.last_now);
        self.last_now = now;
        if self.expired {
            return true;
        }
        let slot = match self.current {
            Some(slot) => slot,
            None => return false,
        };
        if now >= slot.due_at {
            self.degraded = true;
            self.healthy = false;
        }
        if now >= slot.expiry_at {
            self.current = None;
            self.expired = true;
            self.expired_rounds = self.expired_rounds.saturating_add(1);
            // The clock is expired; until a new epoch, new proofs/open are refused.
            self.round = 0;
            return true;
        }
        false
    }

    /// Re-issues the current round on a new attachment. The challenge rotates but
    /// the absolute due/expiry do **not** move; the old challenge is abandoned.
    pub fn on_attachment_change(&mut self, new_challenge: Challenge) -> bool {
        if let Some(slot) = self.current.as_mut() {
            slot.challenge = new_challenge;
            true
        } else {
            false
        }
    }

    /// Applies one complete proof: validates epoch/round/challenge/expiry/cut
    /// identity and monotonicity, then consumes the round.
    pub fn apply_complete(
        &mut self,
        now: u64,
        epoch: u64,
        challenge: &Challenge,
        round: u64,
        cut: u64,
    ) -> Result<u64, LiabilityError> {
        if self.advance(now) {
            return Err(bad("expired"));
        }
        if epoch != self.epoch {
            return Err(bad("epoch_mismatch"));
        }
        let slot = match self.current {
            Some(slot) => slot,
            None => {
                self.stale_proofs = self.stale_proofs.saturating_add(1);
                return Err(bad("no_round"));
            }
        };
        if round != slot.round {
            self.stale_proofs = self.stale_proofs.saturating_add(1);
            return Err(bad("stale_round"));
        }
        if slot.challenge != *challenge {
            self.stale_proofs = self.stale_proofs.saturating_add(1);
            return Err(bad("challenge_mismatch"));
        }
        if cut <= self.applied_cut {
            self.stale_proofs = self.stale_proofs.saturating_add(1);
            return Err(bad("stale_cut"));
        }
        self.current = None;
        self.applied_cut = cut;
        self.completed_rounds = self.completed_rounds.saturating_add(1);
        if self.last_now > slot.due_at {
            self.late_rounds = self.late_rounds.saturating_add(1);
        }
        self.healthy = true;
        self.degraded = false;
        Ok(slot.round)
    }

    /// Whether the proof state blocks NEW `Open`s. Accepted rows and data are
    /// never wiped by the due downgrade; expiry closes the session separately.
    pub fn blocks_new_open(&self) -> bool {
        if self.expired {
            return true;
        }
        if self.degraded {
            return true;
        }
        match self.current {
            Some(slot) => self.last_now >= slot.due_at,
            None => false,
        }
    }

    /// Ends the clock scope (session close): no state is resurrected.
    pub fn fail_scope(&mut self) {
        self.current = None;
        self.expired = true;
        self.healthy = false;
        self.degraded = true;
        self.round = 0;
    }
}

// ---------------------------------------------------------------------------
// Debt clock: first full window, contiguous-prefix refresh only
// ---------------------------------------------------------------------------

/// One stream's delivery-debt clock.
#[derive(Clone, Debug)]
pub struct DebtClock {
    /// First complete proof that showed an undelivered obligation.
    pub first_debt_at: u64,
    /// Latest contiguous prefix progress anchor (same stream/direction only).
    pub last_contiguous_at: u64,
    /// Cut that first observed the debt.
    pub armed_cut: u64,
    /// Explicitly expired.
    pub expired: bool,
    /// Discharged by fulfilment.
    pub cleared: bool,
    /// Number of legitimate contiguous-prefix refreshes.
    pub refreshes: u64,
}

impl DebtClock {
    /// Absolute deadline: first debt anchored window, only prefix progress moves it.
    pub fn deadline(&self) -> u64 {
        self.first_debt_at
            .max(self.last_contiguous_at)
            .saturating_add(DEBT_WINDOW_MS)
    }

    /// Whether this clock is due now.
    pub fn expired_at(&self, now: u64) -> bool {
        !self.expired && !self.cleared && now >= self.deadline()
    }
}

/// Per-stream debt clocks for one endpoint.
#[derive(Clone, Debug, Default)]
pub struct DebtBook {
    clocks: BTreeMap<u64, DebtClock>,
    /// Counts (observation only).
    pub created_total: u64,
    pub expired_total: u64,
    pub cleared_total: u64,
    pub refresh_total: u64,
}

impl DebtBook {
    /// Empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clock for one stream.
    pub fn clock(&self, stream_id: u64) -> Option<&DebtClock> {
        self.clocks.get(&stream_id)
    }

    /// Number of tracked clocks (active and retained history).
    pub fn len(&self) -> usize {
        self.clocks.len()
    }

    /// True when no debt is tracked.
    pub fn is_empty(&self) -> bool {
        self.clocks.is_empty()
    }

    /// Observes an undelivered obligation: the **first** complete proof fixes a
    /// full absolute window; later observations never move it. At/after the
    /// deadline the old episode is expired first and a fresh observation is a new
    /// episode, never a renewal.
    pub fn observe_debt(&mut self, stream_id: u64, now: u64, cut: u64) {
        if let Some(clock) = self.clocks.get_mut(&stream_id) {
            if !clock.expired && !clock.cleared {
                if now < clock.deadline() {
                    return;
                }
                clock.expired = true;
                self.expired_total = self.expired_total.saturating_add(1);
            }
        }
        self.clocks.insert(
            stream_id,
            DebtClock {
                first_debt_at: now,
                last_contiguous_at: now,
                armed_cut: cut,
                expired: false,
                cleared: false,
                refreshes: 0,
            },
        );
        self.created_total = self.created_total.saturating_add(1);
        self.prune_history();
    }

    /// Only a contiguous same-stream prefix advance may refresh the anchor; at or
    /// after the absolute deadline the expiry judgement wins and no refresh is
    /// accepted, so event/tick order cannot extend the window.
    pub fn on_contiguous_progress(&mut self, stream_id: u64, now: u64) {
        if let Some(clock) = self.clocks.get_mut(&stream_id) {
            if !clock.expired && !clock.cleared {
                if now >= clock.deadline() {
                    return;
                }
                clock.last_contiguous_at = clock.last_contiguous_at.max(now);
                clock.refreshes = clock.refreshes.saturating_add(1);
                self.refresh_total = self.refresh_total.saturating_add(1);
            }
        }
    }

    /// Explicitly fails every active debt (proof expiry / epoch change).
    pub fn fail_all_active(&mut self) -> Vec<u64> {
        let failed: Vec<u64> = self
            .clocks
            .iter()
            .filter(|(_, clock)| !clock.expired && !clock.cleared)
            .map(|(id, _)| *id)
            .collect();
        for id in &failed {
            if let Some(clock) = self.clocks.get_mut(id) {
                clock.expired = true;
            }
            self.expired_total = self.expired_total.saturating_add(1);
        }
        self.prune_history();
        failed
    }

    /// Clears a debt only when the typed obligation is satisfied or the stream
    /// ended locally; an omission or another stream's progress never clears it.
    pub fn clear(&mut self, stream_id: u64) {
        if let Some(clock) = self.clocks.get_mut(&stream_id) {
            if !clock.expired && !clock.cleared {
                clock.cleared = true;
                self.cleared_total = self.cleared_total.saturating_add(1);
            }
        }
    }

    /// Expires due clocks; returns the ids whose deadline actually fired.
    pub fn tick(&mut self, now: u64) -> Vec<u64> {
        let expired: Vec<u64> = self
            .clocks
            .iter()
            .filter(|(_, clock)| clock.expired_at(now))
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            if let Some(clock) = self.clocks.get_mut(id) {
                clock.expired = true;
            }
            self.expired_total = self.expired_total.saturating_add(1);
        }
        self.prune_history();
        expired
    }

    /// Active (not yet expired/cleared) ids.
    pub fn active_ids(&self) -> Vec<u64> {
        self.clocks
            .iter()
            .filter(|(_, clock)| !clock.expired && !clock.cleared)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Bounded-history assertion helper.
    pub fn check_bounds(&self) {
        assert!(
            self.clocks.len() <= DEBT_CLOCK_RETAIN,
            "debt clock history must stay bounded, got {}",
            self.clocks.len()
        );
    }

    fn prune_history(&mut self) {
        if self.clocks.len() <= DEBT_CLOCK_RETAIN {
            return;
        }
        let excess = self.clocks.len() - DEBT_CLOCK_RETAIN;
        let victims: Vec<u64> = self
            .clocks
            .iter()
            .filter(|(_, clock)| clock.expired || clock.cleared)
            .map(|(id, _)| *id)
            .take(excess)
            .collect();
        for id in victims {
            self.clocks.remove(&id);
        }
    }
}

// ---------------------------------------------------------------------------
// Single 256 responsibility pool (one slot per stream id)
// ---------------------------------------------------------------------------

/// Lifecycle state of one pool entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResState {
    /// A local or peer `Open` is admitted but the stream is not active yet.
    Opening,
    /// Stream is active in both directions.
    Active,
    /// A local terminal/Fin path began; the stream is closing.
    Closing,
    /// A terminal was committed out and awaits peer acknowledgment.
    TerminalAck,
}

/// Which direction admitted the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Init {
    /// This endpoint opened it.
    Local,
    /// The peer opened it.
    Peer,
}

/// Live responsibility representation: committed sent prefix and Fin latch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveRep {
    /// Committed sent prefix (only after seal+reserve+retain+enqueue committed).
    pub sent: u64,
    /// Whether Fin was latched out.
    pub fin: bool,
}

/// Terminal responsibility representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermRep {
    /// Terminal kind.
    pub kind: RowKind,
    /// End offset (Fin position; Reset carries the sent prefix for identity).
    pub end: u64,
    /// The first cut that must contain this terminal.
    pub pending_cut: u64,
    /// Observation time.
    pub created_at: u64,
}

/// One responsibility slot; every state of one id shares this single entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResEntry {
    /// Stream id.
    pub id: u64,
    /// Who admitted it.
    pub initiator: Init,
    /// Lifecycle state.
    pub state: ResState,
    /// Live responsibility, if not yet terminal.
    pub live: Option<LiveRep>,
    /// Terminal responsibility, if committed out.
    pub term: Option<TermRep>,
}

/// Why a pool admission was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenErr {
    /// The id already occupies the single slot.
    Duplicate,
    /// Wrong stream-id parity for the admitted side.
    WrongParity,
    /// All 256 slots are held; the new Open is refused and existing holds kept.
    Capacity,
    /// The independent proof state forbids new Open admission.
    ProofUnavailable,
    /// The named id is not in a state that allows the transition.
    BadState,
}

/// Unified responsibility pool: local pending Open, incoming Open, active,
/// closing and unacknowledged terminal all share one 256-entry table with one
/// slot per stream id. A full pool refuses new Opens; it never drops an existing
/// responsibility and never closes the whole session by itself.
#[derive(Clone, Debug)]
pub struct ResponsibilityPool {
    entries: BTreeMap<u64, ResEntry>,
    /// Counts (observation only).
    pub retired: u64,
    pub open_local_rejects: u64,
    pub open_peer_rejects: u64,
    pub local_pending_cancelled: u64,
    pub failed_unresolved: u64,
    pub capacity_peak: usize,
}

impl Default for ResponsibilityPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponsibilityPool {
    /// Empty pool.
    pub fn new() -> Self {
        ResponsibilityPool {
            entries: BTreeMap::new(),
            retired: 0,
            open_local_rejects: 0,
            open_peer_rejects: 0,
            local_pending_cancelled: 0,
            failed_unresolved: 0,
            capacity_peak: 0,
        }
    }

    /// Current occupancy.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no responsibility is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// One slot.
    pub fn get(&self, stream_id: u64) -> Option<&ResEntry> {
        self.entries.get(&stream_id)
    }

    /// Iterates slots.
    pub fn iter_entries(&self) -> impl Iterator<Item = (&u64, &ResEntry)> {
        self.entries.iter()
    }

    /// Durable responsibility rows of the current frozen cut: one row per held
    /// id; live rows only when `sent > 0 || fin_sent` (a `sent == 0` stream carries
    /// no transport responsibility and must not become a false debt). All held
    /// terminal tombstones are always listed until acknowledged/retired.
    pub fn rows(&self) -> Vec<LiabRow> {
        let mut rows = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            if let Some(term) = entry.term {
                rows.push(LiabRow::new(entry.id, term.end, term.kind));
            } else if let Some(live) = entry.live {
                if live.fin {
                    rows.push(LiabRow::new(entry.id, live.sent, RowKind::LiveFin));
                } else if live.sent > 0 {
                    rows.push(LiabRow::new(entry.id, live.sent, RowKind::LiveOpen));
                }
            }
        }
        rows
    }

    /// Admits a locally initiated Open.
    pub fn local_open(&mut self, stream_id: u64, parity_ok: bool) -> Result<(), OpenErr> {
        if !parity_ok {
            return Err(OpenErr::WrongParity);
        }
        if self.entries.contains_key(&stream_id) {
            return Err(OpenErr::Duplicate);
        }
        if self.entries.len() >= POOL_CAP {
            self.open_local_rejects = self.open_local_rejects.saturating_add(1);
            return Err(OpenErr::Capacity);
        }
        self.entries.insert(
            stream_id,
            ResEntry {
                id: stream_id,
                initiator: Init::Local,
                state: ResState::Opening,
                live: Some(LiveRep {
                    sent: 0,
                    fin: false,
                }),
                term: None,
            },
        );
        self.capacity_peak = self.capacity_peak.max(self.entries.len());
        Ok(())
    }

    /// Admits (or idempotently re-accepts) a peer-initiated Open.
    pub fn recv_open(&mut self, stream_id: u64, parity_ok: bool) -> Result<(), OpenErr> {
        if !parity_ok {
            return Err(OpenErr::WrongParity);
        }
        if let Some(entry) = self.entries.get(&stream_id) {
            if entry.initiator == Init::Peer
                && matches!(
                    entry.state,
                    ResState::Opening | ResState::Active | ResState::Closing
                )
            {
                return Ok(());
            }
            return Err(OpenErr::Duplicate);
        }
        if self.entries.len() >= POOL_CAP {
            self.open_peer_rejects = self.open_peer_rejects.saturating_add(1);
            return Err(OpenErr::Capacity);
        }
        self.entries.insert(
            stream_id,
            ResEntry {
                id: stream_id,
                initiator: Init::Peer,
                state: ResState::Opening,
                live: Some(LiveRep {
                    sent: 0,
                    fin: false,
                }),
                term: None,
            },
        );
        self.capacity_peak = self.capacity_peak.max(self.entries.len());
        Ok(())
    }

    /// Opening → Active.
    pub fn activate(&mut self, stream_id: u64) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(entry) if entry.state == ResState::Opening => {
                entry.state = ResState::Active;
                true
            }
            _ => false,
        }
    }

    /// Active → Closing.
    pub fn begin_closing(&mut self, stream_id: u64) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(entry) if entry.state == ResState::Active => {
                entry.state = ResState::Closing;
                true
            }
            _ => false,
        }
    }

    /// Cancels a still-pending local Open (only that state is removable).
    pub fn cancel_local_pending(&mut self, stream_id: u64) -> bool {
        let removable = matches!(
            self.entries.get(&stream_id),
            Some(entry) if entry.initiator == Init::Local && entry.state == ResState::Opening
        );
        if removable {
            self.entries.remove(&stream_id);
            self.local_pending_cancelled = self.local_pending_cancelled.saturating_add(1);
            self.retired = self.retired.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Commits a sent prefix (only the committed amount may be claimed).
    pub fn commit_live_sent(&mut self, stream_id: u64, bytes: u64) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(entry) if matches!(entry.state, ResState::Active | ResState::Closing) => {
                match entry.live.as_mut() {
                    Some(live) => match live.sent.checked_add(bytes) {
                        Some(next) => {
                            live.sent = next;
                            true
                        }
                        None => false,
                    },
                    None => false,
                }
            }
            _ => false,
        }
    }

    /// Latches Fin on the live representation (Closes the sending half).
    pub fn latch_fin(&mut self, stream_id: u64) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(entry) if entry.state == ResState::Active => {
                entry.state = ResState::Closing;
                match entry.live.as_mut() {
                    Some(live) => {
                        live.fin = true;
                        true
                    }
                    None => false,
                }
            }
            _ => false,
        }
    }

    /// Moves a live or closing responsibility into an unacknowledged terminal.
    pub fn move_to_terminal(
        &mut self,
        stream_id: u64,
        kind: RowKind,
        end: u64,
        now: u64,
        pending_cut: u64,
    ) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(entry) if entry.term.is_none() && entry.live.is_some() => {
                let state_ok = match kind {
                    RowKind::TermFin => entry.state == ResState::Closing,
                    RowKind::TermReset => {
                        matches!(entry.state, ResState::Active | ResState::Closing)
                    }
                    _ => false,
                };
                if !state_ok {
                    return false;
                }
                entry.term = Some(TermRep {
                    kind,
                    end,
                    pending_cut,
                    created_at: now,
                });
                entry.live = None;
                entry.state = ResState::TerminalAck;
                true
            }
            _ => false,
        }
    }

    /// Retires one acknowledged terminal; only `TerminalAck` may retire and only
    /// the peer's settled cut may drive this.
    pub fn retire(&mut self, stream_id: u64) -> bool {
        let removable = matches!(
            self.entries.get(&stream_id),
            Some(entry) if entry.state == ResState::TerminalAck
        );
        if removable {
            self.entries.remove(&stream_id);
            self.retired = self.retired.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Explicitly fails one responsibility (proof expiry / epoch change). Never
    /// counted as retirement.
    pub fn fail_entry(&mut self, stream_id: u64) -> bool {
        if self.entries.remove(&stream_id).is_some() {
            self.failed_unresolved = self.failed_unresolved.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Explicitly fails every outstanding responsibility and returns the ids.
    pub fn fail_all_explicit(&mut self) -> Vec<u64> {
        let ids: Vec<u64> = self.entries.keys().copied().collect();
        self.entries.clear();
        self.failed_unresolved = self.failed_unresolved.saturating_add(ids.len() as u64);
        ids
    }

    /// Bounded invariant assertions for tests and debug builds.
    pub fn check(&self) {
        assert!(self.entries.len() <= POOL_CAP);
        for (id, entry) in &self.entries {
            assert_eq!(*id, entry.id);
            assert!(
                !(entry.live.is_some() && entry.term.is_some()),
                "id {id} is both live and terminal in one pool"
            );
            match entry.state {
                ResState::Opening => {
                    let live = entry.live.expect("opening must be live");
                    assert!(!live.fin);
                    assert!(entry.term.is_none());
                }
                ResState::Active | ResState::Closing => {
                    assert!(entry.live.is_some());
                    assert!(entry.term.is_none());
                }
                ResState::TerminalAck => {
                    assert!(entry.live.is_none());
                    assert!(entry.term.is_some());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Staged control window: shared <=2 snapshot instances, 16 total, 14 ordinary
// ---------------------------------------------------------------------------

/// Which classification slot an in-flight control record occupies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StagedClass {
    /// PAGE/COMMIT/UNAVAILABLE; shares the single <=2 instance window.
    Snapshot,
    /// Ordinary control; classification bound 14, not a free-reservation claim.
    Ordinary,
}

#[derive(Clone, Copy, Debug)]
struct StagedSlot {
    class: StagedClass,
    refs: u32,
    generation: u64,
}

/// Pending control-staging table. A slot is freed only when its last real
/// carrier/queue reference is released, so an exhausted window is `WouldBlock`
/// rather than a silent drop or a fake free fallback.
#[derive(Clone, Debug)]
pub struct SnapshotStaging {
    slots: Vec<Option<StagedSlot>>,
}

impl Default for SnapshotStaging {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotStaging {
    /// Empty 16-slot table.
    pub fn new() -> Self {
        SnapshotStaging {
            slots: vec![None; CONTROL_STAGED_TOTAL],
        }
    }

    /// Occupied snapshot instances (PAGE+COMMIT+UNAVAILABLE share this count).
    pub fn snapshot_used(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Some(slot) if slot.class == StagedClass::Snapshot))
            .count()
    }

    /// Occupied ordinary instances.
    pub fn ordinary_used(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Some(slot) if slot.class == StagedClass::Ordinary))
            .count()
    }

    /// Total occupied slots.
    pub fn occupied(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    /// Acquires one shared snapshot instance.
    pub fn acquire_snapshot(&mut self, generation: u64) -> Result<StagedLease, &'static str> {
        if self.snapshot_used() >= SNAPSHOT_STAGED_INSTANCES_MAX {
            return Err("snapshot_instance_cap");
        }
        let index = self.free_index().ok_or("control_staged_full")?;
        self.slots[index] = Some(StagedSlot {
            class: StagedClass::Snapshot,
            refs: 1,
            generation,
        });
        Ok(StagedLease {
            slot: index,
            bytes: 0,
        })
    }

    /// Acquires one ordinary control instance.
    pub fn acquire_ordinary(&mut self) -> Result<StagedLease, &'static str> {
        if self.ordinary_used() >= ORDINARY_CONTROL_RESERVE_SLOTS {
            return Err("ordinary_instance_cap");
        }
        let index = self.free_index().ok_or("control_staged_full")?;
        self.slots[index] = Some(StagedSlot {
            class: StagedClass::Ordinary,
            refs: 1,
            generation: 0,
        });
        Ok(StagedLease {
            slot: index,
            bytes: 0,
        })
    }

    /// Adds another real reference (e.g. a second carrier holds the record).
    pub fn add_ref(&mut self, lease: &StagedLease) {
        if let Some(Some(slot)) = self.slots.get_mut(lease.slot) {
            slot.refs = slot.refs.saturating_add(1);
        }
    }

    /// Drops one reference; the slot frees at the true last release.
    pub fn release(&mut self, lease: StagedLease) {
        if let Some(Some(slot)) = self.slots.get_mut(lease.slot) {
            if slot.refs <= 1 {
                self.slots[lease.slot] = None;
            } else {
                slot.refs -= 1;
            }
        }
    }

    /// Generation of an occupied slot (diagnostics/tests).
    pub fn generation(&self, lease: &StagedLease) -> Option<u64> {
        match self.slots.get(lease.slot) {
            Some(Some(slot)) => Some(slot.generation),
            _ => None,
        }
    }

    fn free_index(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_none)
    }
}

/// A lease on one staged control instance; release when the real carrier drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedLease {
    slot: usize,
    bytes: usize,
}

impl StagedLease {
    /// Slot index (diagnostics only).
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// Charged queue bytes for this record.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Associates the record's actual encoded queue size with this lease.
    pub fn set_bytes(&mut self, bytes: usize) {
        self.bytes = bytes;
    }
}

/// Shared control-lane byte accounting. A liability record may only be staged
/// when it fits while leaving the existing 8 KiB control reserve untouched.
#[derive(Clone, Debug, Default)]
pub struct ControlByteBudget {
    queued: usize,
}

impl ControlByteBudget {
    /// Empty accounting.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current charged bytes.
    pub fn queued(&self) -> usize {
        self.queued
    }

    /// Bytes available for snapshot records while preserving the reserve.
    pub fn snapshot_available(&self) -> usize {
        CONTROL_QUEUE_BYTES
            .saturating_sub(CONTROL_RESERVE_BYTES)
            .saturating_sub(self.queued)
    }

    /// Charges one queued record; snapshot records must keep the 8 KiB reserve.
    pub fn charge(&mut self, bytes: usize, snapshot: bool) -> Result<(), &'static str> {
        if bytes > MAX_METADATA {
            return Err("record_oversize");
        }
        let limit = if snapshot {
            CONTROL_QUEUE_BYTES.saturating_sub(CONTROL_RESERVE_BYTES)
        } else {
            CONTROL_QUEUE_BYTES
        };
        if self.queued.saturating_add(bytes) > limit {
            return Err(if snapshot {
                "snapshot_queue_reserve"
            } else {
                "control_queue_full"
            });
        }
        self.queued = self.queued.saturating_add(bytes);
        Ok(())
    }

    /// Releases charged bytes when a record leaves the real queue.
    pub fn release(&mut self, bytes: usize) {
        self.queued = self.queued.saturating_sub(bytes);
    }
}

// ---------------------------------------------------------------------------
// Frozen-cut snapshot sender
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ActiveSnapshot {
    generation: u64,
    sid: SnapshotId,
    cut: u64,
    rows: Vec<LiabRow>,
    /// Measured page end row indices (never page row vectors / encoded bodies).
    page_ends: Vec<usize>,
    next_page: u64,
    pages: u64,
}

/// Source of the typed rows for one emission: the attestor's single pool.
pub trait LiabilityRows {
    /// Current frozen-cut rows (live committed prefixes + held terminal tombstones).
    fn liability_rows(&self) -> Vec<LiabRow>;
}

impl LiabilityRows for ResponsibilityPool {
    fn liability_rows(&self) -> Vec<LiabRow> {
        self.rows()
    }
}

/// Attestor-side snapshot sender: exactly one in-flight frozen cut, one record
/// staged at a time; PAGE/COMMIT share the <=2 staged window and no page bodies
/// are retained beyond the single record buffer.
#[derive(Clone, Debug)]
pub struct SnapshotSender {
    next_cut: u64,
    active: Option<ActiveSnapshot>,
    /// Emitted cuts (diagnostics, bounded).
    pub cuts: Vec<u64>,
    pub unavailable_total: u64,
    pub unavailable_would_block: u64,
    /// Peak single-record encode buffer (never a whole-snapshot buffer).
    pub peak_encode_buffer_bytes: usize,
}

/// Read-only numeric sample of the attestor sender's own bounded state.
///
/// Every field is a value the sender already keeps: reading this type advances no
/// cursor, freezes no cut, stages no record and releases no staged instance. It is
/// the evidence shape for "no third cut was allocated and no fake record was
/// emitted" without exposing the sender itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SenderProbe {
    /// The next cut that would be frozen if the window allowed one.
    pub next_cut: u64,
    /// Emitted cuts retained in the bounded diagnostic ring.
    pub cuts_len: usize,
    /// The most recently emitted cut (`0` when none).
    pub last_cut: u64,
    /// The cut currently being staged, if any.
    pub active_cut: Option<u64>,
    /// Real UNAVAILABLE records staged so far.
    pub unavailable_total: u64,
    /// UNAVAILABLE attempts that had to wait for a slot/byte.
    pub unavailable_would_block: u64,
}

impl Default for SnapshotSender {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotSender {
    /// New sender; cuts start at 1.
    pub fn new() -> Self {
        SnapshotSender {
            next_cut: 1,
            active: None,
            cuts: Vec::new(),
            unavailable_total: 0,
            unavailable_would_block: 0,
            peak_encode_buffer_bytes: 0,
        }
    }

    /// The cut currently being emitted.
    pub fn active_cut(&self) -> Option<u64> {
        self.active.as_ref().map(|active| active.cut)
    }

    /// Identity of the active emission.
    pub fn active_sid(&self) -> Option<SnapshotId> {
        self.active.as_ref().map(|active| active.sid)
    }

    /// Number of pages of the active emission.
    pub fn active_pages(&self) -> Option<u64> {
        self.active.as_ref().map(|active| active.pages)
    }

    /// The next cut that would be emitted.
    pub fn next_cut(&self) -> u64 {
        self.next_cut
    }

    /// Read-only numeric sample of this sender's own state (evidence only).
    pub fn probe(&self) -> SenderProbe {
        SenderProbe {
            next_cut: self.next_cut,
            cuts_len: self.cuts.len(),
            last_cut: self.cuts.last().copied().unwrap_or(0),
            active_cut: self.active_cut(),
            unavailable_total: self.unavailable_total,
            unavailable_would_block: self.unavailable_would_block,
        }
    }

    /// Freezes the supplied rows at a new cut. Refused while a cursor is in
    /// flight or while any earlier staged snapshot lease is still held.
    pub fn begin(
        &mut self,
        rows: Vec<LiabRow>,
        staging: &SnapshotStaging,
    ) -> Result<u64, &'static str> {
        if self.active.is_some() {
            return Err("snapshot_in_flight");
        }
        if staging.snapshot_used() > 0 {
            return Err("snapshot_lease_held");
        }
        if rows.len() > MAX_SNAPSHOT_ROWS {
            return Err("snapshot_too_many_rows");
        }
        let generation = self.next_cut;
        let sid = SnapshotId::fresh();
        let cut = self.next_cut;
        self.next_cut = self.next_cut.saturating_add(1);
        let page_ends = pack_page_bounds(&sid, cut, &rows).map_err(|error| {
            let _ = error;
            "snapshot_page_pack"
        })?;
        let pages = page_ends.len() as u64;
        self.active = Some(ActiveSnapshot {
            generation,
            sid,
            cut,
            rows,
            page_ends,
            next_page: 0,
            pages,
        });
        Ok(cut)
    }

    /// Stages exactly one record (one PAGE, then the COMMIT). The returned lease
    /// is the real staged-instance reference: release it only when the true
    /// carrier/queue has flushed the record.
    pub fn stage_next(
        &mut self,
        staging: &mut SnapshotStaging,
        budget: &mut ControlByteBudget,
        challenge: &Challenge,
        round: u64,
    ) -> Result<(PongFields, StagedLease), &'static str> {
        let (generation, sid, cut, page, pages) = match self.active.as_ref() {
            Some(active) => (
                active.generation,
                active.sid,
                active.cut,
                active.next_page,
                active.pages,
            ),
            None => return Err("no_active_snapshot"),
        };
        if page < pages {
            let rows = {
                let active = self.active.as_ref().ok_or("no_active_snapshot")?;
                let start = if page == 0 {
                    0
                } else {
                    active.page_ends[page as usize - 1]
                };
                let end = active.page_ends[page as usize];
                active.rows[start..end].to_vec()
            };
            let fields = PageFields {
                sid,
                cut,
                page,
                pages,
                rows,
            };
            let encoded = fields.encoded_len();
            self.peak_encode_buffer_bytes = self.peak_encode_buffer_bytes.max(encoded);
            if encoded > MAX_METADATA {
                return Err("page_oversize");
            }
            let mut lease = staging.acquire_snapshot(generation)?;
            if let Err(reason) = budget.charge(encoded, true) {
                staging.release(lease);
                return Err(reason);
            }
            lease.bytes = encoded;
            let active = self.active.as_mut().ok_or("no_active_snapshot")?;
            active.next_page += 1;
            Ok((PongFields::Page(fields), lease))
        } else {
            let count = self.active.as_ref().ok_or("no_active_snapshot")?.rows.len() as u64;
            let fields = CommitFields {
                sid,
                challenge: *challenge,
                round,
                cut,
                pages,
                count,
            };
            let encoded = fields.encoded_len();
            self.peak_encode_buffer_bytes = self.peak_encode_buffer_bytes.max(encoded);
            if encoded > MAX_METADATA {
                return Err("commit_oversize");
            }
            let mut lease = staging.acquire_snapshot(generation)?;
            if let Err(reason) = budget.charge(encoded, true) {
                staging.release(lease);
                return Err(reason);
            }
            lease.bytes = encoded;
            let _ = self.active.take();
            self.cuts.push(cut);
            if self.cuts.len() > SENDER_CUT_RETAIN {
                let excess = self.cuts.len() - SENDER_CUT_RETAIN;
                self.cuts.drain(0..excess);
            }
            Ok((PongFields::Commit(fields), lease))
        }
    }

    /// Aborts an in-flight emission with an explicit UNAVAILABLE record for the
    /// same frozen cut. It is a real staged record in the same shared window and
    /// byte budget; if it does not fit, nothing is sent (`WouldBlock`), the cursor
    /// is kept for a later retry and no fake fallback is produced.
    pub fn abort(
        &mut self,
        staging: &mut SnapshotStaging,
        budget: &mut ControlByteBudget,
        challenge: &Challenge,
        round: u64,
    ) -> Result<(PongFields, StagedLease), &'static str> {
        let (sid, cut) = match self.active.as_ref() {
            Some(active) => (active.sid, active.cut),
            None => return Err("no_active_snapshot"),
        };
        let fields = UnavailableFields {
            sid,
            challenge: *challenge,
            round,
            cut,
        };
        let encoded = fields.encoded_len();
        let mut lease =
            match staging.acquire_snapshot(self.active.as_ref().map_or(0, |a| a.generation)) {
                Ok(lease) => lease,
                Err(reason) => {
                    self.unavailable_would_block = self.unavailable_would_block.saturating_add(1);
                    return Err(reason);
                }
            };
        if let Err(reason) = budget.charge(encoded, true) {
            staging.release(lease);
            self.unavailable_would_block = self.unavailable_would_block.saturating_add(1);
            return Err(reason);
        }
        lease.bytes = encoded;
        let _ = self.active.take();
        self.unavailable_total = self.unavailable_total.saturating_add(1);
        Ok((PongFields::Unavailable(fields), lease))
    }
}

// ---------------------------------------------------------------------------
// Challenger-side snapshot receiver
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CandidatePage {
    rows: Vec<LiabRow>,
}

#[derive(Clone, Debug)]
struct Candidate {
    sid: SnapshotId,
    cut: u64,
    pages: u64,
    page_map: BTreeMap<u64, CandidatePage>,
    typed_rows: usize,
    bytes: usize,
    created_at: u64,
}

/// Result of one PAGE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageVerdict {
    /// Stored into the single candidate.
    Accepted,
    /// Duplicate of an already-stored page with identical typed rows.
    Idempotent,
    /// Rejected; no candidate state was changed.
    Rejected(&'static str),
}

/// Result of one COMMIT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitVerdict {
    /// The complete snapshot was validated and atomically applied.
    Applied {
        /// Applied proof round.
        round: u64,
        /// Applied cut.
        cut: u64,
    },
    /// The commit matched a candidate but pages are missing; nothing applied.
    MatchedIncomplete {
        /// Number of missing pages.
        missing: usize,
    },
    /// Rejected; no applied state changed.
    Rejected(&'static str),
}

/// Result of one UNAVAILABLE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableVerdict {
    /// Recorded; no responsibility was discharged.
    Recorded,
    /// Rejected (stale/other epoch/unknown candidate).
    Rejected(&'static str),
}

/// Challenger-side receiver of the attestor's responsibility snapshots.
///
/// It keeps exactly one candidate; a snapshot is applied only when the identity
/// and page set are complete and every page decodes strictly. Apply is atomic:
/// typed obligations are merged, absent-but-unfulfilled obligations are retained
/// (a new cut never silently discharges them), regressions and over-capacity
/// unions are rejected before any state moves.
#[derive(Clone, Debug)]
pub struct SnapshotReceiver {
    epoch: u64,
    /// True only after the dual capability gate activated liability on this session.
    liability_active: bool,
    candidate: Option<Candidate>,
    /// Last fully applied cut.
    pub applied_cut: u64,
    /// Applied cut per proof round (bounded retention).
    pub proof_consumed: BTreeMap<u64, u64>,
    /// Locally delivered contiguous prefix per stream (the only progress authority).
    pub delivered_end: BTreeMap<u64, u64>,
    /// Terminal ids held by a real applied takeover until the responsibility is
    /// acknowledged/retired; bounded by the pool and never forgotten by a cut.
    pub tracked_terms: BTreeSet<u64>,
    /// Applied terminal kind per id (regression discriminator).
    pub applied_term_kind: BTreeMap<u64, RowKind>,
    /// Typed obligations of the last applied cut.
    pub applied: BTreeMap<u64, RecvOb>,
    /// Obligation-armed cut per id, for the settled-cut watermark.
    pub applied_at_cut: BTreeMap<u64, u64>,
    /// Bounded retained responsibility for ids that an earlier complete snapshot
    /// listed and a later complete snapshot omitted while still unfulfilled.
    pub retained_absent: BTreeMap<u64, RecvOb>,
    /// Armed cut of one retained absence.
    pub retained_at_cut: BTreeMap<u64, u64>,
    /// Ids that ever carried a responsibility in this epoch (bounded GC root).
    known_ids: BTreeSet<u64>,
    /// Rejection counters by reason (observation only).
    pub rejects: BTreeMap<&'static str, u64>,
    pub matched_incomplete: u64,
    pub applied_total: u64,
    pub idempotent_pages: u64,
    pub candidate_stale: u64,
    pub candidate_expired: u64,
    pub unavailable_total: u64,
}

/// Numeric sizes of a [`SnapshotReceiver`]'s bounded tables (read-only evidence).
///
/// Every field is a length or watermark of a table the receiver already owns: no
/// key, obligation, credit or permit is reachable through this type, no table is
/// created or dropped by reading it, and no engine decision consults it. It exists
/// so a natural-GC claim can name the bounded tables (`known_ids`, applied/
/// retained obligations, terminal takedowns that await consumption) instead of
/// inferring emptiness from byte/count snapshots that can read the same for other
/// reasons. It also makes the honest nonzero case printable without unbounded
/// collection: a table that does not settle is reported by its size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiverTableSizes {
    /// Ids that ever carried a responsibility in this epoch (bounded GC root).
    pub known_ids: usize,
    /// Typed obligations of the last applied cut.
    pub applied: usize,
    /// Retained unfulfilled obligations omitted by a later complete cut.
    pub retained_absent: usize,
    /// Terminal ids held by an applied takeover until locally consumed.
    pub tracked_terms: usize,
    /// Per-stream delivered prefixes retained for obligation satisfaction.
    pub delivered_end: usize,
    /// Applied terminal kind per id (regression discriminator).
    pub applied_term_kind: usize,
    /// Applied cut per proof round (bounded retention).
    pub proof_consumed: usize,
    /// Last fully applied cut.
    pub applied_cut: u64,
    /// Settled cut: every obligation armed at or below it is fulfilled.
    pub settled_cut: u64,
}

impl SnapshotReceiver {
    /// New receiver for an epoch; liability stays inactive until the gate passes.
    pub fn new(epoch: u64) -> Self {
        SnapshotReceiver {
            epoch,
            liability_active: false,
            candidate: None,
            applied_cut: 0,
            proof_consumed: BTreeMap::new(),
            delivered_end: BTreeMap::new(),
            tracked_terms: BTreeSet::new(),
            applied_term_kind: BTreeMap::new(),
            applied: BTreeMap::new(),
            applied_at_cut: BTreeMap::new(),
            retained_absent: BTreeMap::new(),
            retained_at_cut: BTreeMap::new(),
            known_ids: BTreeSet::new(),
            rejects: BTreeMap::new(),
            matched_incomplete: 0,
            applied_total: 0,
            idempotent_pages: 0,
            candidate_stale: 0,
            candidate_expired: 0,
            unavailable_total: 0,
        }
    }

    /// Activates liability after the dual capability gate.
    pub fn activate(&mut self, liability_active: bool) {
        self.liability_active = liability_active;
    }

    /// Whether liability is active.
    pub fn liability_active(&self) -> bool {
        self.liability_active
    }

    /// Record local delivery progress (contiguous prefix actually delivered to the
    /// local stream); this is the only progress authority for typed obligations.
    pub fn note_delivered(&mut self, stream_id: u64, contiguous_end: u64) {
        let slot = self.delivered_end.entry(stream_id).or_insert(0);
        *slot = (*slot).max(contiguous_end);
        self.settle(stream_id);
    }

    fn settle(&mut self, stream_id: u64) {
        if let Some(ob) = self.applied.get(&stream_id) {
            if recv_obligation_satisfied(ob, self.delivered(stream_id)) {
                self.applied_at_cut.remove(&stream_id);
            }
        }
        if let Some(ob) = self.retained_absent.get(&stream_id) {
            if recv_obligation_satisfied(ob, self.delivered(stream_id)) {
                let terminal = ob.kind.is_terminal();
                self.retained_absent.remove(&stream_id);
                self.retained_at_cut.remove(&stream_id);
                if terminal && !self.applied.contains_key(&stream_id) {
                    self.known_ids.remove(&stream_id);
                }
            }
        }
    }

    fn delivered(&self, stream_id: u64) -> u64 {
        self.delivered_end.get(&stream_id).copied().unwrap_or(0)
    }

    /// Settled cut: every held obligation armed at or below it is fulfilled; the
    /// attestor may retire terminal responsibilities up to it. `<= applied_cut`.
    pub fn settled_cut(&self) -> u64 {
        let mut settled = self.applied_cut;
        for (stream_id, ob) in &self.applied {
            if !recv_obligation_satisfied(ob, self.delivered(*stream_id)) {
                if let Some(cut) = self.applied_at_cut.get(stream_id) {
                    settled = settled.min(cut.saturating_sub(1));
                }
            }
        }
        for (stream_id, ob) in &self.retained_absent {
            if !recv_obligation_satisfied(ob, self.delivered(*stream_id)) {
                if let Some(cut) = self.retained_at_cut.get(stream_id) {
                    settled = settled.min(cut.saturating_sub(1));
                }
            }
        }
        settled
    }

    /// Advance-based expiry of the single resident candidate: a candidate may not
    /// outlive the approved 12 s proof scope. No terminal deadline is derived here.
    pub fn advance(&mut self, now: u64) -> bool {
        let expired = match self.candidate.as_ref() {
            Some(candidate) => now >= candidate.created_at.saturating_add(PROOF_EXPIRY_MS),
            None => false,
        };
        if expired {
            self.candidate = None;
            self.candidate_expired = self.candidate_expired.saturating_add(1);
        }
        expired
    }

    fn reject(&mut self, reason: &'static str) -> PageVerdict {
        *self.rejects.entry(reason).or_insert(0) += 1;
        PageVerdict::Rejected(reason)
    }

    fn reject_commit(&mut self, reason: &'static str) -> CommitVerdict {
        *self.rejects.entry(reason).or_insert(0) += 1;
        CommitVerdict::Rejected(reason)
    }

    /// Accepts one PAGE into the single candidate (bounded, idempotent).
    pub fn on_page(&mut self, now: u64, epoch: u64, page: &PageFields) -> PageVerdict {
        self.advance(now);
        if epoch != self.epoch {
            return self.reject("epoch_mismatch");
        }
        if !self.liability_active {
            return self.reject("liability_inactive");
        }
        if page.cut <= self.applied_cut {
            self.candidate_stale = self.candidate_stale.saturating_add(1);
            return self.reject("stale_cut");
        }
        let encoded = page.encoded_len();
        if encoded > MAX_METADATA {
            return self.reject("page_too_large");
        }
        let mut reset = false;
        if let Some(candidate) = self.candidate.as_ref() {
            if candidate.sid != page.sid || candidate.cut != page.cut {
                if page.cut <= candidate.cut {
                    self.candidate_stale = self.candidate_stale.saturating_add(1);
                    return self.reject("stale_candidate");
                }
                reset = true;
            } else if candidate.pages != page.pages {
                return self.reject("page_count_mismatch");
            }
        }
        if reset {
            self.candidate = None;
        }
        if self.candidate.is_none() {
            self.candidate = Some(Candidate {
                sid: page.sid,
                cut: page.cut,
                pages: page.pages,
                page_map: BTreeMap::new(),
                typed_rows: 0,
                bytes: 0,
                created_at: now,
            });
        }
        let candidate = match self.candidate.as_mut() {
            Some(candidate) => candidate,
            None => return self.reject("candidate_missing"),
        };
        if let Some(existing) = candidate.page_map.get(&page.page) {
            if existing.rows == page.rows {
                self.idempotent_pages = self.idempotent_pages.saturating_add(1);
                return PageVerdict::Idempotent;
            }
            return self.reject("page_conflict");
        }
        if candidate.page_map.len() as u64 >= candidate.pages {
            return self.reject("too_many_pages");
        }
        if candidate.typed_rows.saturating_add(page.rows.len()) > MAX_SNAPSHOT_ROWS {
            return self.reject("snapshot_too_many_rows");
        }
        let prospective = candidate.bytes.saturating_add(encoded);
        if prospective > RECEIVER_CANDIDATE_BYTES_MAX {
            return self.reject("candidate_bytes");
        }
        candidate.page_map.insert(
            page.page,
            CandidatePage {
                rows: page.rows.clone(),
            },
        );
        candidate.typed_rows += page.rows.len();
        candidate.bytes = prospective;
        PageVerdict::Accepted
    }

    /// Applies a COMMIT when its candidate is complete and every identity field
    /// matches; otherwise nothing is applied.
    pub fn on_commit(&mut self, now: u64, epoch: u64, commit: &CommitFields) -> CommitVerdict {
        self.advance(now);
        if epoch != self.epoch {
            return self.reject_commit("epoch_mismatch");
        }
        if !self.liability_active {
            return self.reject_commit("liability_inactive");
        }
        if commit.cut <= self.applied_cut {
            self.candidate_stale = self.candidate_stale.saturating_add(1);
            return self.reject_commit("stale_cut");
        }
        // An empty snapshot is a complete claim with no rows: its COMMIT carries the
        // whole identity (non-zero sid/challenge, round, monotone cut), so it needs
        // no page candidate. Absent-but-unfulfilled obligations are still retained.
        if commit.pages == 0 {
            if let Some(candidate) = self.candidate.as_ref() {
                if candidate.cut >= commit.cut {
                    self.candidate_stale = self.candidate_stale.saturating_add(1);
                    return self.reject_commit("stale_candidate");
                }
            }
            if let Err(reason) = self.validate_merge(commit.cut, &[]) {
                return self.reject_commit(reason);
            }
            self.candidate = None;
            self.apply_rows(commit.cut, &[]);
            return self.finish_apply(commit.round, commit.cut);
        }
        let candidate = match self.candidate.as_ref() {
            Some(candidate) => candidate,
            None => return self.reject_commit("no_candidate"),
        };
        if candidate.sid != commit.sid || candidate.cut != commit.cut {
            self.candidate_stale = self.candidate_stale.saturating_add(1);
            return self.reject_commit("snapshot_identity_mismatch");
        }
        if candidate.pages != commit.pages {
            return self.reject_commit("page_count_mismatch");
        }
        let missing = (0..commit.pages)
            .filter(|index| !candidate.page_map.contains_key(index))
            .count();
        if missing > 0 {
            self.matched_incomplete = self.matched_incomplete.saturating_add(1);
            return CommitVerdict::MatchedIncomplete { missing };
        }
        let mut rows: Vec<LiabRow> = Vec::with_capacity(candidate.typed_rows);
        for index in 0..commit.pages {
            match candidate.page_map.get(&index) {
                Some(page) => rows.extend_from_slice(&page.rows),
                None => return self.reject_commit("missing_page"),
            }
        }
        if rows.len() as u64 != commit.count {
            return self.reject_commit("row_count_mismatch");
        }
        // Dry-run the full merge before touching any state.
        if let Err(reason) = self.validate_merge(commit.cut, &rows) {
            return self.reject_commit(reason);
        }
        self.apply_rows(commit.cut, &rows);
        self.candidate = None;
        self.finish_apply(commit.round, commit.cut)
    }

    fn finish_apply(&mut self, round: u64, cut: u64) -> CommitVerdict {
        self.applied_cut = cut;
        self.proof_consumed.insert(round, cut);
        while self.proof_consumed.len() > PROOF_CONSUMED_RETAIN {
            let oldest = *self
                .proof_consumed
                .keys()
                .next()
                .expect("non-empty proof-consumed map");
            self.proof_consumed.remove(&oldest);
        }
        self.applied_total = self.applied_total.saturating_add(1);
        CommitVerdict::Applied { round, cut }
    }

    /// Records an explicit UNAVAILABLE. It discharges nothing; a partial candidate
    /// for the same cut is dropped so a later cut starts cleanly.
    pub fn on_unavailable(
        &mut self,
        now: u64,
        epoch: u64,
        fields: &UnavailableFields,
    ) -> UnavailableVerdict {
        self.advance(now);
        if epoch != self.epoch {
            return UnavailableVerdict::Rejected("epoch_mismatch");
        }
        if !self.liability_active {
            return UnavailableVerdict::Rejected("liability_inactive");
        }
        if fields.cut <= self.applied_cut {
            self.candidate_stale = self.candidate_stale.saturating_add(1);
            return UnavailableVerdict::Rejected("stale_cut");
        }
        if matches!(
            self.candidate.as_ref(),
            Some(candidate) if candidate.cut == fields.cut && candidate.sid == fields.sid
        ) {
            self.candidate = None;
        }
        self.unavailable_total = self.unavailable_total.saturating_add(1);
        UnavailableVerdict::Recorded
    }

    fn validate_merge(&mut self, cut: u64, rows: &[LiabRow]) -> Result<(), &'static str> {
        let mut prospective: BTreeSet<u64> = self.known_ids.clone();
        let present: BTreeSet<u64> = rows.iter().map(|row| row.stream_id).collect();
        for stream_id in self.applied.keys().chain(self.retained_absent.keys()) {
            let ob = self.obligation_at(*stream_id);
            let satisfied = ob
                .map(|ob| recv_obligation_satisfied(&ob, self.delivered(*stream_id)))
                .unwrap_or(true);
            if !satisfied && !present.contains(stream_id) {
                prospective.insert(*stream_id);
            }
        }
        for row in rows {
            prospective.insert(row.stream_id);
        }
        if prospective.len() > POOL_CAP {
            return Err("pool_capacity");
        }
        for row in rows {
            if let Some(old) = self.obligation_at(row.stream_id) {
                if self.obligation_regresses(&old, row) {
                    return Err("obligation_regression");
                }
            }
            if let Some(kind) = self.applied_term_kind.get(&row.stream_id) {
                if !row.kind.is_terminal() {
                    // A live row after an applied terminal would downgrade it.
                    return Err("terminal_kind_regression");
                }
                if *kind != row.kind {
                    return Err("terminal_kind_conflict");
                }
            }
        }
        let _ = cut;
        Ok(())
    }

    fn obligation_at(&self, stream_id: u64) -> Option<RecvOb> {
        self.applied
            .get(&stream_id)
            .copied()
            .or_else(|| self.retained_absent.get(&stream_id).copied())
    }

    fn obligation_regresses(&self, old: &RecvOb, row: &LiabRow) -> bool {
        // A held responsibility may never lose components or lower its frontier.
        let old_terminal = old.kind.is_terminal();
        let new_terminal = row.kind.is_terminal();
        if old_terminal {
            if !new_terminal {
                return true;
            }
            if old.kind != row.kind {
                return true;
            }
        }
        if old.kind == RowKind::LiveFin && row.kind == RowKind::LiveOpen {
            return true;
        }
        if row.offset < old.frontier {
            return true;
        }
        false
    }

    fn apply_rows(&mut self, cut: u64, rows: &[LiabRow]) {
        let mut present: BTreeMap<u64, LiabRow> = BTreeMap::new();
        for row in rows {
            present.insert(row.stream_id, *row);
        }
        // Retain unfulfilled obligations omitted by this complete cut; an omission
        // is never a discharge and never refreshes the original window. A complete
        // proof may repeat an already-consumed terminal identity, but that must
        // not turn local consumption back into an outstanding takeover.
        let previous_applied = std::mem::take(&mut self.applied);
        let previous_terminal_consumed = previous_applied
            .iter()
            .filter_map(|(stream_id, ob)| {
                (ob.kind.is_terminal() && ob.terminal_consumed)
                    .then_some((*stream_id, (ob.kind, ob.frontier)))
            })
            .collect::<BTreeMap<_, _>>();
        let previous_cut = std::mem::take(&mut self.applied_at_cut);
        for (stream_id, ob) in previous_applied {
            let armed_cut = previous_cut.get(&stream_id).copied().unwrap_or(cut);
            if present.contains_key(&stream_id) {
                continue;
            }
            if recv_obligation_satisfied(&ob, self.delivered(stream_id)) {
                self.applied_term_kind.remove(&stream_id);
                // Only a completed terminal omitted by a newer complete cut has
                // both been acknowledged and left no future live obligation.
                if ob.kind.is_terminal() {
                    self.known_ids.remove(&stream_id);
                }
                continue;
            }
            let entry_cut = self
                .retained_at_cut
                .get(&stream_id)
                .copied()
                .unwrap_or(armed_cut);
            self.retained_absent.insert(stream_id, ob);
            self.retained_at_cut.entry(stream_id).or_insert(entry_cut);
        }
        let mut previous_retained = std::mem::take(&mut self.retained_absent);
        let mut previous_retained_cut = std::mem::take(&mut self.retained_at_cut);
        let mut completed_retained = Vec::new();
        previous_retained.retain(|stream_id, ob| {
            let is_present = present.contains_key(stream_id);
            if is_present || recv_obligation_satisfied(ob, self.delivered(*stream_id)) {
                previous_retained_cut.remove(stream_id);
                self.applied_term_kind.remove(stream_id);
                if !is_present && ob.kind.is_terminal() {
                    completed_retained.push(*stream_id);
                }
                false
            } else {
                if let Some(cut) = previous_retained_cut.remove(stream_id) {
                    self.retained_at_cut.insert(*stream_id, cut);
                }
                true
            }
        });
        for stream_id in completed_retained {
            self.known_ids.remove(&stream_id);
        }
        for (stream_id, ob) in previous_retained {
            self.retained_absent.insert(stream_id, ob);
        }
        for (stream_id, row) in present {
            let terminal_applied = row.kind.is_terminal();
            let terminal_consumed = previous_terminal_consumed
                .get(&stream_id)
                .map(|(kind, frontier)| *kind == row.kind && *frontier == row.offset)
                .unwrap_or(false);
            let ob = RecvOb {
                kind: row.kind,
                frontier: row.offset,
                terminal_applied,
                // A repeated, identical complete-proof row cannot undo a prior
                // local consume. A changed terminal identity starts unconsumed.
                terminal_consumed,
            };
            if terminal_applied {
                self.applied_term_kind.insert(stream_id, row.kind);
                self.tracked_terms.insert(stream_id);
                if self.tracked_terms.len() > TRACKED_TERMINAL_CAP {
                    if let Some(oldest) = self.tracked_terms.iter().next().copied() {
                        if !self
                            .obligation_at(oldest)
                            .map(|ob| !recv_obligation_satisfied(&ob, self.delivered(oldest)))
                            .unwrap_or(false)
                        {
                            self.tracked_terms.remove(&oldest);
                        }
                    }
                }
            }
            if !recv_obligation_satisfied(&ob, self.delivered(stream_id)) {
                self.applied_at_cut.insert(stream_id, cut);
            }
            self.known_ids.insert(stream_id);
            self.applied.insert(stream_id, ob);
        }
        // Bounded epoch-scope id GC: only ids that hold no obligation anywhere.
        if self.known_ids.len() > 3 * POOL_CAP {
            let keep: BTreeSet<u64> = self
                .applied
                .keys()
                .chain(self.retained_absent.keys())
                .copied()
                .collect();
            self.known_ids = keep;
        }
        // A settled terminal track is no longer a takeover obligation.
        let settled_terms: Vec<u64> = self
            .tracked_terms
            .iter()
            .filter(|id| {
                self.obligation_at(**id)
                    .map(|ob| recv_obligation_satisfied(&ob, self.delivered(**id)))
                    .unwrap_or(true)
            })
            .copied()
            .collect();
        for id in settled_terms {
            self.tracked_terms.remove(&id);
        }
    }

    /// Builds the ACK metadata carried on the next `Ping`.
    pub fn ack_fields(&self, challenge: Challenge, round: u64) -> PingFields {
        PingFields {
            challenge,
            round,
            cut: self.applied_cut,
            seen: self.settled_cut(),
        }
    }

    /// Terminals that a complete proof took over and whose local driver has not
    /// consumed them yet: `(stream_id, kind, frontier)`, bounded by the receiver.
    /// A missing `TermFin` prefix stays in this same bounded slot until Data
    /// progress makes the frontier available or the existing debt/proof scope
    /// explicitly fails it. Reset remains an immediate explicit peer failure.
    /// Only after driver delivery/failure does it call
    /// [`Self::mark_terminal_consumed`]; a later cut is not a discharge.
    pub fn takeover_terminals(&self) -> Vec<(u64, RowKind, u64)> {
        let mut out = Vec::new();
        for stream_id in &self.tracked_terms {
            if let Some(ob) = self.obligation_at(*stream_id) {
                if obligation_awaits_terminal(&ob) {
                    out.push((*stream_id, ob.kind, ob.frontier));
                }
            }
        }
        out
    }

    /// Records that the local driver really consumed one applied terminal.
    ///
    /// Only after this does the terminal component count as satisfied; the
    /// obligation is then discharged through the normal satisfaction path (the
    /// data prefix still has to have arrived for a Fin).
    pub fn mark_terminal_consumed(&mut self, stream_id: u64) {
        if let Some(ob) = self.applied.get_mut(&stream_id) {
            ob.terminal_consumed = true;
        }
        if let Some(ob) = self.retained_absent.get_mut(&stream_id) {
            ob.terminal_consumed = true;
        }
        let satisfied = self
            .obligation_at(stream_id)
            .map(|ob| recv_obligation_satisfied(&ob, self.delivered(stream_id)))
            .unwrap_or(true);
        if satisfied {
            self.tracked_terms.remove(&stream_id);
            self.applied_at_cut.remove(&stream_id);
            self.retained_at_cut.remove(&stream_id);
        }
        // Consumption can complete an obligation that was already absent from a
        // later complete cut. Reconcile the maps now, not only on byte progress or
        // the next snapshot, so a fulfilled retained terminal does not remain held.
        self.settle(stream_id);
    }

    /// The numeric sizes of this receiver's bounded tables (read-only).
    ///
    /// It grants nothing, refunds nothing, resumes nothing and changes no table:
    /// every value is read from structures the receiver already holds.
    pub fn table_sizes(&self) -> ReceiverTableSizes {
        ReceiverTableSizes {
            known_ids: self.known_ids.len(),
            applied: self.applied.len(),
            retained_absent: self.retained_absent.len(),
            tracked_terms: self.tracked_terms.len(),
            delivered_end: self.delivered_end.len(),
            applied_term_kind: self.applied_term_kind.len(),
            proof_consumed: self.proof_consumed.len(),
            applied_cut: self.applied_cut,
            settled_cut: self.settled_cut(),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_state_counts(&self) -> String {
        format!(
            "known_ids={} applied={} retained_absent={} tracked_terms={} delivered_end={} rejects={:?}",
            self.known_ids.len(),
            self.applied.len(),
            self.retained_absent.len(),
            self.tracked_terms.len(),
            self.delivered_end.len(),
            self.rejects
        )
    }
}

// ---------------------------------------------------------------------------
// R2 dual clocks: liability phase
// ---------------------------------------------------------------------------

/// Which liability clock is running on one session.
///
/// `Active` keeps every existing constant and deadline (`PROOF_DUE_MS`,
/// `PROOF_EXPIRY_MS`, `PROMPT_MIN_MS`, the 250 ms driver tick) unchanged.
/// `Idle` issues no proof round at all: [`ProofClock::advance`] is already a
/// no-op while `current == None`, so no 2 s / 12 s boundary is armed. Both
/// endpoints must enter `Idle` together — a peer that still issues rounds would
/// trigger this endpoint's *attestor* answers and keep the 1 Hz cadence alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiabilityPhase {
    /// Business is flowing; the original 2 s failure detection is worth its cost.
    Active,
    /// No observable business activity; keep the session with a jittered
    /// lightweight Ping instead of periodic proof rounds.
    Idle,
}

/// The shared activity criterion for [`LiabilityPhase`].
///
/// Both endpoints hold their own instance and call the same `phase_at`; there is
/// no negotiation, no wire message and no protocol version bump. The criterion
/// is deliberately **not** `liability_active()` (that is only the dual-capability
/// gate) and deliberately excludes control records: `Ping`, `Pong`, `Progress`
/// and the liability PAGE/COMMIT records are not business activity, or a peer's
/// keepalive would continually reset the phase and re-open the issuance gate.
///
/// An event-only criterion is not sufficient, though: a session can be quiet for
/// arbitrarily long while still owing real delivery. Zero-credit backpressure is
/// the concrete shape — a live stream, `credit = 0`, received-but-unconsumed
/// bytes queued, `consumed_offset` frozen, and *zero* new `SessionEvent`s. The
/// peer still owes a typed responsibility, so the proof clock must stay Active.
/// `business_state_active` carries that typed STATE (live responsibility pool /
/// active delivery debt) alongside the event timestamps. See R06 regression in
/// `crates/wsnet-node/tests/recovery.rs::zero_credit_backpressure_is_not_missing_data`.
#[derive(Clone, Debug)]
pub struct LiabilityPhaseTracker {
    /// Last millisecond at which a business record / stream edge / delivery
    /// debt change was observed. Monotone with the liability clock.
    last_business_ms: u64,
    /// A proof round is in flight; idle must wait until it completes.
    outstanding_round: bool,
    /// An undecided control message is pending; idle must wait until it clears.
    pending_control: bool,
    /// R2 fix (R06): typed business state that outlives any single event. A live
    /// responsibility in the pool or an active delivery debt means the peer
    /// still owes real delivery, so Idle is not admissible regardless of how
    /// long the event stream has been quiet.
    business_state_active: bool,
    /// Test-only override used by the R2 C0 counterexample to build a session
    /// whose two endpoints run *different* policies. `None` in production.
    forced: Option<LiabilityPhase>,
}

impl Default for LiabilityPhaseTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LiabilityPhaseTracker {
    /// A fresh tracker starts in `Active` with "business now", so a session
    /// cannot begin life idle before its first real activity is observed.
    pub fn new() -> Self {
        LiabilityPhaseTracker {
            last_business_ms: 0,
            outstanding_round: false,
            pending_control: false,
            business_state_active: false,
            forced: None,
        }
    }

    /// Records one observable business event at `now_ms`.
    pub fn note_business(&mut self, now_ms: u64) {
        self.last_business_ms = self.last_business_ms.max(now_ms);
    }

    /// Whether a proof round is currently outstanding.
    pub fn set_outstanding_round(&mut self, outstanding: bool) {
        self.outstanding_round = outstanding;
    }

    /// Whether an undecided control message is pending.
    pub fn set_pending_control(&mut self, pending: bool) {
        self.pending_control = pending;
    }

    /// Refreshes the typed business-state predicate from the engine's real
    /// responsibility pool / debt book. This is STATE, not an event: it stays
    /// true for as long as the peer owes delivery and must not be reset by a
    /// timer. Set on every liability tick and on every phase read.
    pub fn set_business_state_active(&mut self, active: bool) {
        self.business_state_active = active;
    }

    /// Read-only diagnostic for the typed business-state predicate.
    pub fn business_state_active(&self) -> bool {
        self.business_state_active
    }

    /// Installs (or clears) the C0 test override. Documented as hidden because
    /// production code must never call it: a forced phase on one endpoint only
    /// is precisely the broken deployment the counterexample preserves.
    #[doc(hidden)]
    pub fn force(&mut self, phase: Option<LiabilityPhase>) {
        self.forced = phase;
    }

    /// The read-only override, for diagnostics.
    #[doc(hidden)]
    pub fn forced(&self) -> Option<LiabilityPhase> {
        self.forced
    }

    /// Computes the phase at `now_ms`. Zero hysteresis: any business event
    /// switches back to `Active` immediately; entering `Idle` requires
    /// `IDLE_ENTER_MS` of quiet **and** no outstanding round / pending control
    /// **and** no live typed business state (responsibility pool / active debt).
    /// The state check comes first because a backpressured live stream emits no
    /// events at all — an event-only criterion would silently stop the proof
    /// rounds that the application is still waiting on (R06 regression).
    pub fn phase_at(&self, now_ms: u64) -> LiabilityPhase {
        if let Some(phase) = self.forced {
            return phase;
        }
        if self.business_state_active {
            return LiabilityPhase::Active;
        }
        let quiet = now_ms.saturating_sub(self.last_business_ms) >= IDLE_ENTER_MS;
        if quiet && !self.outstanding_round && !self.pending_control {
            LiabilityPhase::Idle
        } else {
            LiabilityPhase::Active
        }
    }

    /// Last observed business millisecond (read-only diagnostic).
    pub fn last_business_ms(&self) -> u64 {
        self.last_business_ms
    }
}

#[cfg(test)]
mod phase_tests {
    use super::*;

    #[test]
    fn starts_active_and_enters_idle_only_after_a_full_quiet_window() {
        let t = LiabilityPhaseTracker::new();
        assert_eq!(t.phase_at(0), LiabilityPhase::Active);
        assert_eq!(t.phase_at(IDLE_ENTER_MS - 1), LiabilityPhase::Active);
        assert_eq!(t.phase_at(IDLE_ENTER_MS), LiabilityPhase::Idle);
    }

    #[test]
    fn any_business_event_returns_to_active_with_zero_hysteresis() {
        let mut t = LiabilityPhaseTracker::new();
        assert_eq!(t.phase_at(IDLE_ENTER_MS), LiabilityPhase::Idle);
        t.note_business(IDLE_ENTER_MS + 1);
        // Quiet is now 0 ms, so Active; on the very next millisecond of the
        // quiet window it is still Active, and Idle only after a full window.
        assert_eq!(t.phase_at(IDLE_ENTER_MS + 1), LiabilityPhase::Active);
        assert_eq!(t.phase_at(2 * IDLE_ENTER_MS), LiabilityPhase::Active);
        assert_eq!(t.phase_at(2 * IDLE_ENTER_MS + 1), LiabilityPhase::Idle);
    }

    #[test]
    fn an_outstanding_round_or_pending_control_blocks_idle() {
        let mut t = LiabilityPhaseTracker::new();
        t.set_outstanding_round(true);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Active);
        t.set_outstanding_round(false);
        t.set_pending_control(true);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Active);
        t.set_pending_control(false);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Idle);
    }

    #[test]
    fn the_forced_override_is_the_only_way_to_desynchronise_two_endpoints() {
        let mut client = LiabilityPhaseTracker::new();
        let hub = LiabilityPhaseTracker::new();
        client.force(Some(LiabilityPhase::Idle));
        assert_eq!(client.phase_at(0), LiabilityPhase::Idle);
        assert_eq!(hub.phase_at(0), LiabilityPhase::Active);
        client.force(None);
        assert_eq!(client.phase_at(0), LiabilityPhase::Active);
    }

    #[test]
    fn the_idle_ping_range_matches_the_chromium_baseline() {
        assert_eq!(IDLE_PING_MIN_SECS, 45);
        assert_eq!(IDLE_PING_MAX_SECS, 75);
        assert_eq!((IDLE_PING_MIN_SECS + IDLE_PING_MAX_SECS) / 2, 60);
    }

    /// R06 regression: zero-credit backpressure is a live stream with queued
    /// unconsumed bytes and NO business events for an arbitrarily long time.
    /// An event-only tracker would enter Idle and stop the proof rounds that
    /// the application is still waiting on.
    #[test]
    fn live_business_state_pins_active_through_an_arbitrarily_long_quiet_window() {
        let mut t = LiabilityPhaseTracker::new();
        // No events at all: with no live state, a long quiet window is Idle.
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 100), LiabilityPhase::Idle);
        t.set_business_state_active(true);
        assert!(t.business_state_active());
        // ... but a live responsibility keeps the proof clock Active no matter
        // how long the event stream has been silent.
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 100), LiabilityPhase::Active);
        assert_eq!(t.phase_at(u64::MAX), LiabilityPhase::Active);
        // Clearing the typed state (stream retired / debt settled) is what
        // finally permits Idle; no synthetic "note_business" is needed.
        t.set_business_state_active(false);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 100), LiabilityPhase::Idle);
    }

    #[test]
    fn business_state_does_not_weaken_the_existing_idle_blockers() {
        let mut t = LiabilityPhaseTracker::new();
        t.set_business_state_active(false);
        t.set_outstanding_round(true);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Active);
        t.set_outstanding_round(false);
        t.set_pending_control(true);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Active);
        t.set_pending_control(false);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Idle);
        // A business event still wins over a cleared state.
        t.note_business(IDLE_ENTER_MS * 3);
        assert_eq!(t.phase_at(IDLE_ENTER_MS * 3), LiabilityPhase::Active);
    }

    #[test]
    fn the_c0_override_still_wins_over_live_business_state() {
        let mut t = LiabilityPhaseTracker::new();
        t.set_business_state_active(true);
        assert_eq!(t.phase_at(u64::MAX), LiabilityPhase::Active);
        t.force(Some(LiabilityPhase::Idle));
        assert_eq!(t.phase_at(u64::MAX), LiabilityPhase::Idle);
    }
}

// ---------------------------------------------------------------------------
// Capability gate: dual capability before business Ready, no silent legacy
// ---------------------------------------------------------------------------

/// The two mandatory caps for the liability contract.
pub const LIABILITY_REQUIRED_CAPABILITIES: [&str; 2] = [
    crate::message::CAPABILITY_RECOVERY_CHALLENGE,
    crate::message::CAPABILITY_TRANSPORT_LIABILITY,
];

/// Whether one capability list carries both mandatory caps.
pub fn has_liability_capabilities(capabilities: &[String]) -> bool {
    LIABILITY_REQUIRED_CAPABILITIES
        .iter()
        .all(|required| capabilities.iter().any(|offered| offered == required))
}

/// Ready-gate state derived from the negotiated accepted capability lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiabilityGate {
    /// Capability list accepted from AuthOk.
    pub authok_capabilities: Vec<String>,
    /// Capability list accepted from HelloOk.
    pub hello_capabilities: Vec<String>,
}

impl LiabilityGate {
    /// Gate over the two accepted lists.
    pub fn new(authok_capabilities: Vec<String>, hello_capabilities: Vec<String>) -> Self {
        LiabilityGate {
            authok_capabilities,
            hello_capabilities,
        }
    }

    /// Liability is active only when **both** accepted lists carry both caps.
    pub fn liability_active(&self) -> bool {
        has_liability_capabilities(&self.authok_capabilities)
            && has_liability_capabilities(&self.hello_capabilities)
    }

    /// Strict mode: business Ready is refused for a peer lacking the caps; the
    /// peer is rejected explicitly, never downgraded to the legacy path.
    pub fn require_liability(&self) -> Result<(), LiabilityError> {
        if self.liability_active() {
            Ok(())
        } else {
            Err(LiabilityError::Unavailable("missing_capability"))
        }
    }

    /// Whether business Ready may proceed (strict mode).
    pub fn business_ready_allowed(&self) -> bool {
        self.liability_active()
    }
}

// ---------------------------------------------------------------------------
// Peer acknowledgement / sender retirement (no total terminal deadline)
// ---------------------------------------------------------------------------

/// Peer acknowledgment carried by a liability `Ping`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAck {
    /// Session epoch of the acknowledging peer.
    pub epoch: u64,
    /// Last applied complete cut.
    pub cut: u64,
    /// Settled cut: every obligation at or below it was actually delivered.
    pub seen: u64,
}

/// Retires terminal responsibilities acknowledged by the peer. Retirement needs
/// the peer's settled cut to cover the terminal's first cut; a bare applied cut
/// and a time-based takeover deadline are both explicitly insufficient. There is
/// no 30 s/40 s ACK deadline: unacknowledged terminals stay in the bounded pool
/// and new Open admission is refused when the pool is full.
pub fn try_retire_terminals(pool: &mut ResponsibilityPool, ack: &PeerAck) -> Vec<u64> {
    let mut candidates = Vec::new();
    for (stream_id, entry) in pool.iter_entries() {
        if entry.state != ResState::TerminalAck {
            continue;
        }
        if let Some(term) = entry.term {
            if ack.seen >= term.pending_cut {
                candidates.push(*stream_id);
            }
        }
    }
    let mut retired = Vec::new();
    for stream_id in candidates {
        if pool.retire(stream_id) {
            retired.push(stream_id);
        }
    }
    retired
}
