// R16 seeded-mutation harness, shared by the three R16 integration-test targets.
//
// It is included with `include!("../../../tools/r16/harness.rs")` inside an
// `#[allow(dead_code)] mod`, so every item here is also compiled into test
// targets that do not use all of it.
//
// SCOPE AND HONESTY NOTES (DESIGN.md section 4.3, T20, DEVELOPMENT-PLAN R16):
//   * This is a *seeded mutation* harness. There is no coverage instrumentation,
//     no libFuzzer, no ASAN/sanitizer: the workspace has only the stable GNU
//     toolchain and adds no dependency (the RNG and SHA-256 below are in-file).
//   * `max_input` is a bound on what the harness feeds, never a proof of bounded
//     memory. Peak memory is sampled out-of-process by `tools/r16/run.ps1`
//     (Windows `PeakWorkingSet64`); it is a process working-set peak, not a
//     Linux kernel RSS figure and not a per-case measurement.
//   * Cases are reconstructible from `(group, seed, caseIndex)`. Persisting every
//     case would be unbounded, so the harness persists a capped sample plus a
//     manifest, and `R16_REPRO=<group>:<seed>:<caseIndex>` regenerates exactly
//     one case byte-for-byte.
//   * A case that hangs is not "a crash" and not "a pass": the in-process
//     watchdog records the hung input and exits with `R16_MONITORED_KILL_EXIT`
//     so the runner can classify it separately from a natural test failure.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Exit code used when the in-process watchdog declares a case hung.
pub const R16_MONITORED_KILL_EXIT: i32 = 86;
/// Per-group corpus persistence cap (64 MiB), per the fixed R16 budget.
pub const R16_CORPUS_CAP_BYTES: u64 = 64 * 1024 * 1024;
/// Marker the runner greps for to collect one group's counters.
pub const R16_SUMMARY_PREFIX: &str = "R16_SUMMARY ";

/// splitmix64: the whole reason the harness needs no dependency.
#[derive(Debug, Clone)]
pub struct Rng {
    state: u64,
}

impl Rng {
    /// Seeds the generator. Splitmix64 has no weak-seed handling, so any seed is
    /// usable; the runner records the seed it chose.
    pub fn new(seed: u64) -> Self {
        Rng { state: seed }
    }

    /// One splitmix64 step.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n` (`0` when `n == 0`).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % (n as u64)) as usize
        }
    }

    /// A value in `lo..=hi` (`lo` when the range is empty).
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            lo
        } else {
            lo + self.below(hi - lo + 1)
        }
    }

    /// One byte.
    pub fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }

    /// A biased coin: `true` with probability `pct`/100.
    pub fn chance(&mut self, pct: u32) -> bool {
        (self.next_u64() % 100) < u64::from(pct)
    }

    /// Picks one element, or panics on an empty slice (a harness bug, not a case).
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (in-file: protocol/transport test targets have no sha2 dependency)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Standard SHA-256, lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in message.as_chunks::<64>().0.iter() {
        let mut w = [0u32; 64];
        for (index, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                chunk[index * 4],
                chunk[index * 4 + 1],
                chunk[index * 4 + 2],
                chunk[index * 4 + 3],
            ]);
        }
        for index in 16..64 {
            let x = w[index - 15];
            let y = w[index - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = String::with_capacity(64);
    for word in state {
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// Lowercase hex of `data`.
pub fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Escapes a string for the hand-rolled JSON the harness emits.
pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// RFC 3339 UTC, derived from the Unix clock without a date crate.
pub fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's `civil_from_days`, for `utc_now_rfc3339`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

// ---------------------------------------------------------------------------
// Run configuration
// ---------------------------------------------------------------------------

/// Everything one group's run is parameterised by.
///
/// The runner (`tools/r16/run.ps1`) sets all of it; the defaults are the coder's
/// 30-second smoke, so running a bare `cargo test --test r16_fuzz` cannot
/// accidentally claim a formal run.
#[derive(Debug, Clone)]
pub struct R16Env {
    /// Group id (`G1`..`G5`).
    pub group: String,
    /// Seed; cases are reconstructible from `(group, seed, case_index)`.
    pub seed: u64,
    /// Wall budget in seconds.
    pub seconds: u64,
    /// Optional case cap (`0` = only the wall budget stops the run).
    pub max_cases: u64,
    /// Largest input the harness will construct for this group.
    pub max_input: usize,
    /// Where the capped corpus sample and its manifest are written.
    pub corpus_dir: PathBuf,
    /// Where red / monitored-kill preimages are written.
    pub fail_dir: PathBuf,
    /// Where per-group text logs are written.
    pub logs_dir: PathBuf,
    /// One persisted corpus sample every `stride` cases.
    pub persist_stride: u64,
    /// Corpus persistence cap in bytes.
    pub corpus_cap: u64,
    /// Per-case watchdog timeout.
    pub case_timeout: Duration,
    /// `R16_REPRO=<group>:<seed>:<caseIndex>`: regenerate one case and stop.
    pub repro: Option<u64>,
    /// Suppress per-case chatter (the summary line is always printed).
    pub quiet: bool,
}

fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            let parsed = if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                trimmed.parse::<u64>()
            };
            parsed.unwrap_or(default)
        }
        Err(_) => default,
    }
}

fn env_path(name: &str, default: PathBuf) -> PathBuf {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
        _ => default,
    }
}

/// The repository root, from the test target's own manifest directory.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

/// The default seed for one group: derived from the group name, so the same
/// group always starts from the same corpus unless the runner overrides it.
pub fn default_seed(group: &str) -> u64 {
    let digest = sha256_hex(group.as_bytes());
    u64::from_str_radix(&digest[..16], 16).unwrap_or(0)
}

/// Parses an `R16_REPRO` request `<group>:<seed>:<caseIndex>`.
pub fn parse_repro(group: &str) -> Option<(u64, u64)> {
    let raw = std::env::var("R16_REPRO").unwrap_or_default();
    if raw.trim().is_empty() {
        return None;
    }
    let parts: Vec<&str> = raw.trim().split(':').collect();
    match parts.as_slice() {
        [repro_group, repro_seed, repro_index] if *repro_group == group => {
            let seed_text = repro_seed.trim();
            let seed = if let Some(hex) = seed_text
                .strip_prefix("0x")
                .or_else(|| seed_text.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                seed_text.parse::<u64>()
            }
            .unwrap_or_else(|_| default_seed(group));
            let index = repro_index.trim().parse::<u64>().unwrap_or(0);
            Some((seed, index))
        }
        _ => None,
    }
}

/// Reads the harness configuration for one group.
pub fn env_for(group: &str, default_max_input: usize) -> R16Env {
    let root = repo_root();
    let targeted = format!("{group}-targeted");
    let repro = parse_repro(group);
    let seed = match repro {
        Some((repro_seed, _)) => repro_seed,
        None => env_u64("R16_SEED", default_seed(group)),
    };
    R16Env {
        group: group.to_string(),
        seed,
        seconds: env_u64("R16_SECONDS", 30),
        max_cases: env_u64("R16_CASES", 0),
        max_input: env_u64("R16_MAX_INPUT", default_max_input as u64) as usize,
        corpus_dir: env_path(
            "R16_CORPUS_DIR",
            root.join("target/r16-corpus").join(&targeted),
        ),
        fail_dir: env_path("R16_FAIL_DIR", root.join("target/r16-fail")),
        logs_dir: env_path("R16_LOGS_DIR", root.join("target/r16-logs")),
        persist_stride: env_u64("R16_PERSIST_STRIDE", 1_000).max(1),
        corpus_cap: env_u64("R16_CORPUS_CAP", R16_CORPUS_CAP_BYTES),
        case_timeout: Duration::from_secs(env_u64("R16_CASE_TIMEOUT_SECS", 10).max(1)),
        repro: repro.map(|(_, index)| index),
        quiet: std::env::var("R16_QUIET").map(|value| value == "1").unwrap_or(false),
    }
}

// ---------------------------------------------------------------------------
// Case classification
// ---------------------------------------------------------------------------

/// How one case's outcome is classified. There is deliberately no "pass/fail"
/// boolean: a red is a violated predicate, a panic is its own category, and a
/// monitored kill is neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The decoder accepted the input.
    Accepted,
    /// The decoder refused it with a typed error (the expected shape for T20).
    TypedError(String),
    /// A predicate the contract states was violated: this is a red.
    Red(String),
    /// The case panicked.
    Panic(String),
}

/// Counters for one entry function inside one group.
#[derive(Debug, Default, Clone)]
pub struct EntryCounters {
    /// Cases run against this entry.
    pub cases: u64,
    /// Inputs the entry accepted.
    pub accepted: u64,
    /// Inputs the entry refused with a typed error.
    pub typed_errors: u64,
    /// Violated predicates.
    pub reds: u64,
    /// Panics.
    pub panics: u64,
}

/// One group's end-of-run record, printed as `R16_SUMMARY {...}`.
#[derive(Debug, Clone)]
pub struct Summary {
    /// Group id.
    pub group: String,
    /// Seed used.
    pub seed: u64,
    /// Wall budget the runner granted, in seconds.
    pub seconds_budget: u64,
    /// Wall time actually spent, in seconds.
    pub wall_seconds: f64,
    /// Total cases run.
    pub cases: u64,
    /// Predicate evaluations performed (more than one per case is normal).
    pub predicate_checks: u64,
    /// Inputs accepted by the production decoder.
    pub accepted: u64,
    /// Inputs refused with a typed error.
    pub typed_errors: u64,
    /// Violated predicates.
    pub reds: u64,
    /// Panics observed.
    pub panics: u64,
    /// Cases whose input was persisted into the corpus sample.
    pub corpus_persisted_cases: u64,
    /// Bytes persisted into the corpus sample.
    pub corpus_persisted_bytes: u64,
    /// Corpus persistence cap in bytes (64 MiB for every group).
    pub corpus_cap_bytes: u64,
    /// Whether persistence stopped early on the byte cap.
    pub corpus_capped: bool,
    /// Largest input constructed.
    pub max_input_bytes: u64,
    /// Per-entry counters.
    pub entries: BTreeMap<String, EntryCounters>,
    /// Free-form notes the group wants in the record.
    pub notes: Vec<String>,
}

impl Summary {
    /// A zeroed summary for one group.
    pub fn new(group: &str, seed: u64, seconds_budget: u64, corpus_cap: u64) -> Self {
        Summary {
            group: group.to_string(),
            seed,
            seconds_budget,
            wall_seconds: 0.0,
            cases: 0,
            predicate_checks: 0,
            accepted: 0,
            typed_errors: 0,
            reds: 0,
            panics: 0,
            corpus_persisted_cases: 0,
            corpus_persisted_bytes: 0,
            corpus_cap_bytes: corpus_cap,
            corpus_capped: false,
            max_input_bytes: 0,
            entries: BTreeMap::new(),
            notes: Vec::new(),
        }
    }

    /// The per-entry counter set, created on first use.
    pub fn entry(&mut self, name: &str) -> &mut EntryCounters {
        self.entries.entry(name.to_string()).or_default()
    }

    /// Records one outcome against one entry.
    pub fn record(&mut self, entry: &str, outcome: &Outcome) {
        self.cases += 1;
        let counters = self.entries.entry(entry.to_string()).or_default();
        counters.cases += 1;
        match outcome {
            Outcome::Accepted => {
                self.accepted += 1;
                counters.accepted += 1;
            }
            Outcome::TypedError(_) => {
                self.typed_errors += 1;
                counters.typed_errors += 1;
            }
            Outcome::Red(_) => {
                self.reds += 1;
                counters.reds += 1;
            }
            Outcome::Panic(_) => {
                self.panics += 1;
                counters.panics += 1;
            }
        }
    }

    /// One `R16_SUMMARY {...}` line, flushed immediately.
    pub fn print(&self) {
        let mut entries = String::from("{");
        for (index, (name, counters)) in self.entries.iter().enumerate() {
            if index > 0 {
                entries.push(',');
            }
            let _ = write!(
                entries,
                "\"{}\":{{\"cases\":{},\"accepted\":{},\"typed_errors\":{},\"reds\":{},\"panics\":{}}}",
                json_escape(name),
                counters.cases,
                counters.accepted,
                counters.typed_errors,
                counters.reds,
                counters.panics
            );
        }
        entries.push('}');

        let mut notes = String::from("[");
        for (index, note) in self.notes.iter().enumerate() {
            if index > 0 {
                notes.push(',');
            }
            let _ = write!(notes, "\"{}\"", json_escape(note));
        }
        notes.push(']');

        let line = format!(
            "{R16_SUMMARY_PREFIX}{{\"group\":\"{}\",\"seed\":{},\"seconds_budget\":{},\"wall_seconds\":{:.3},\
             \"cases\":{},\"predicate_checks\":{},\"accepted\":{},\"typed_errors\":{},\"reds\":{},\"panics\":{},\
             \"corpus_persisted_cases\":{},\"corpus_persisted_bytes\":{},\"corpus_cap_bytes\":{},\"corpus_capped\":{},\
             \"max_input_bytes\":{},\"entries\":{},\"notes\":{}}}",
            json_escape(&self.group),
            self.seed,
            self.seconds_budget,
            self.wall_seconds,
            self.cases,
            self.predicate_checks,
            self.accepted,
            self.typed_errors,
            self.reds,
            self.panics,
            self.corpus_persisted_cases,
            self.corpus_persisted_bytes,
            self.corpus_cap_bytes,
            self.corpus_capped,
            self.max_input_bytes,
            entries,
            notes
        );
        println!("{line}");
        let _ = std::io::stdout().flush();
    }
}

// ---------------------------------------------------------------------------
// Corpus sample + failure preimages
// ---------------------------------------------------------------------------

/// Why an artifact was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    /// A red sample: the raw bytes are written before any minimisation.
    Red,
    /// A hung case, recorded by the watchdog.
    MonitoredKill,
    /// A persisted corpus sample.
    CorpusSample,
}

impl ArtifactKind {
    fn as_str(self) -> &'static str {
        match self {
            ArtifactKind::Red => "red",
            ArtifactKind::MonitoredKill => "monitored_kill",
            ArtifactKind::CorpusSample => "corpus_sample",
        }
    }
}

/// One artifact's metadata plus the exact input bytes.
#[derive(Debug, Clone)]
pub struct Artifact {
    /// Why it was written.
    pub kind: ArtifactKind,
    /// Group id.
    pub group: String,
    /// Entry function that produced the outcome.
    pub entry: String,
    /// Seed.
    pub seed: u64,
    /// Case index.
    pub case_index: u64,
    /// Case parameters (mutation strategy, target field, ...).
    pub params: String,
    /// The predicate the case was meant to satisfy.
    pub expected: String,
    /// What was observed.
    pub observed: String,
    /// The exact input bytes.
    pub input: Vec<u8>,
    /// Mutation layer (`pre_mac_envelope` vs `resealed_plaintext` vs `carrier_body`).
    pub layer: String,
}

/// Writes `<stem>.raw`, `<stem>.hex` and `<stem>.json`, returning the JSON path.
///
/// The raw bytes are written first and are never overwritten: unique reds are
/// kept as they were, and minimisation writes a *separate* `-minimized` stem.
pub fn write_artifact(dir: &Path, stem: &str, artifact: &Artifact) -> PathBuf {
    if let Err(error) = std::fs::create_dir_all(dir) {
        eprintln!("[r16] cannot create {}: {error}", dir.display());
    }
    let raw_path = dir.join(format!("{stem}.raw"));
    let hex_path = dir.join(format!("{stem}.hex"));
    let json_path = dir.join(format!("{stem}.json"));
    let digest = sha256_hex(&artifact.input);
    if let Err(error) = std::fs::write(&raw_path, &artifact.input) {
        eprintln!("[r16] cannot write {}: {error}", raw_path.display());
    }
    if let Err(error) = std::fs::write(&hex_path, hex(&artifact.input)) {
        eprintln!("[r16] cannot write {}: {error}", hex_path.display());
    }
    let record = format!(
        "{{\"kind\":\"{}\",\"group\":\"{}\",\"entry\":\"{}\",\"seed\":{},\"case_index\":{},\
         \"params\":\"{}\",\"expected\":\"{}\",\"observed\":\"{}\",\"layer\":\"{}\",\
         \"bytes\":{},\"sha256\":\"{}\",\"raw\":\"{}\",\"captured_utc\":\"{}\"}}\n",
        artifact.kind.as_str(),
        json_escape(&artifact.group),
        json_escape(&artifact.entry),
        artifact.seed,
        artifact.case_index,
        json_escape(&artifact.params),
        json_escape(&artifact.expected),
        json_escape(&artifact.observed),
        json_escape(&artifact.layer),
        artifact.input.len(),
        digest,
        json_escape(&raw_path.to_string_lossy()),
        utc_now_rfc3339()
    );
    if let Err(error) = std::fs::write(&json_path, record) {
        eprintln!("[r16] cannot write {}: {error}", json_path.display());
    }
    eprintln!(
        "[r16] artifact {} bytes={} sha256={} raw={}",
        json_path.display(),
        artifact.input.len(),
        digest,
        raw_path.display()
    );
    json_path
}

/// A capped, append-only corpus sample for one group.
///
/// Persisting every generated case is impossible (a 20-minute run at decode
/// speed would produce millions), so the harness records a *sample* plus the
/// manifest that makes every other case reconstructible from its index.
#[derive(Debug)]
pub struct CorpusWriter {
    dir: PathBuf,
    cap: u64,
    stride: u64,
    bytes: u64,
    cases: u64,
    capped: bool,
    manifest: Option<std::fs::File>,
}

impl CorpusWriter {
    /// Opens (or creates) one group's corpus sample directory.
    pub fn new(dir: &Path, cap: u64, stride: u64) -> Self {
        if let Err(error) = std::fs::create_dir_all(dir) {
            eprintln!("[r16] cannot create {}: {error}", dir.display());
        }
        let manifest_path = dir.join("manifest.jsonl");
        let manifest = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&manifest_path)
            .map_err(|error| {
                eprintln!("[r16] cannot open {}: {error}", manifest_path.display());
                error
            })
            .ok();
        CorpusWriter {
            dir: dir.to_path_buf(),
            cap,
            stride,
            bytes: 0,
            cases: 0,
            capped: false,
            manifest,
        }
    }

    /// Whether this case index should be persisted.
    pub fn wanted(&self, case_index: u64) -> bool {
        !self.capped && (case_index < 64 || case_index.is_multiple_of(self.stride))
    }

    /// Persists one case if it is inside the sample and under the cap.
    pub fn maybe_persist(
        &mut self,
        case_index: u64,
        seed: u64,
        entry: &str,
        params: &str,
        input: &[u8],
    ) {
        if !self.wanted(case_index) {
            return;
        }
        if self.bytes + input.len() as u64 > self.cap {
            self.capped = true;
            eprintln!(
                "[r16] corpus cap {} bytes reached at case {case_index}; stopping persistence",
                self.cap
            );
            return;
        }
        let stem = format!("{seed}-{case_index}");
        let path = self.dir.join(format!("{stem}.raw"));
        if let Err(error) = std::fs::write(&path, input) {
            eprintln!("[r16] cannot write {}: {error}", path.display());
            return;
        }
        self.bytes += input.len() as u64;
        self.cases += 1;
        if let Some(file) = self.manifest.as_mut() {
            let line = format!(
                "{{\"case_index\":{case_index},\"seed\":{seed},\"entry\":\"{}\",\"params\":\"{}\",\
                 \"bytes\":{},\"sha256\":\"{}\",\"path\":\"{}\"}}\n",
                json_escape(entry),
                json_escape(params),
                input.len(),
                sha256_hex(input),
                json_escape(&path.to_string_lossy())
            );
            let _ = file.write_all(line.as_bytes());
        }
    }

    /// Persisted case count.
    pub fn cases(&self) -> u64 {
        self.cases
    }

    /// Persisted byte count.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Whether the cap stopped persistence.
    pub fn capped(&self) -> bool {
        self.capped
    }
}

// ---------------------------------------------------------------------------
// Per-case watchdog
// ---------------------------------------------------------------------------

/// The case currently executing, kept where the watchdog can reach it.
#[derive(Debug, Clone)]
pub struct ActiveCase {
    /// Group id.
    pub group: String,
    /// Entry function.
    pub entry: String,
    /// Seed.
    pub seed: u64,
    /// Case index.
    pub case_index: u64,
    /// Case parameters.
    pub params: String,
    /// Expected predicate.
    pub expected: String,
    /// Mutation layer.
    pub layer: String,
    /// Exact input bytes.
    pub input: Vec<u8>,
}

struct WatchdogState {
    active: Mutex<Option<ActiveCase>>,
    started: Mutex<Instant>,
}

/// Enforces the per-case wall bound without pretending a hang is a crash.
///
/// A hang is recorded as `monitored_kill` (the input preimage is written first)
/// and the process exits with [`R16_MONITORED_KILL_EXIT`]; the runner then
/// classifies that separately from a natural test failure and from a pass.
pub struct Watchdog {
    state: Arc<WatchdogState>,
    timeout: Duration,
    fail_dir: PathBuf,
    kills: Arc<AtomicU64>,
}

impl Watchdog {
    /// Starts the watchdog thread.
    pub fn new(fail_dir: &Path, timeout: Duration) -> Self {
        if let Err(error) = std::fs::create_dir_all(fail_dir) {
            eprintln!("[r16] cannot create {}: {error}", fail_dir.display());
        }
        let state = Arc::new(WatchdogState {
            active: Mutex::new(None),
            started: Mutex::new(Instant::now()),
        });
        let kills = Arc::new(AtomicU64::new(0));
        let thread_state = Arc::clone(&state);
        let thread_dir = fail_dir.to_path_buf();
        let thread_kills = Arc::clone(&kills);
        std::thread::Builder::new()
            .name("r16-case-watchdog".to_string())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(200));
                let elapsed = {
                    let started = match thread_state.started.lock() {
                        Ok(guard) => *guard,
                        Err(_) => continue,
                    };
                    started.elapsed()
                };
                if elapsed <= timeout {
                    continue;
                }
                let active = match thread_state.active.lock() {
                    Ok(guard) => guard.clone(),
                    Err(_) => None,
                };
                let Some(active) = active else {
                    continue;
                };
                thread_kills.fetch_add(1, Ordering::SeqCst);
                let stem = format!(
                    "monitored-kill-{}-{}-{}",
                    active.group, active.seed, active.case_index
                );
                write_artifact(
                    &thread_dir,
                    &stem,
                    &Artifact {
                        kind: ArtifactKind::MonitoredKill,
                        group: active.group.clone(),
                        entry: active.entry.clone(),
                        seed: active.seed,
                        case_index: active.case_index,
                        params: active.params.clone(),
                        expected: active.expected.clone(),
                        observed: format!(
                            "case exceeded the {}s per-case guard",
                            timeout.as_secs()
                        ),
                        input: active.input.clone(),
                        layer: active.layer.clone(),
                    },
                );
                eprintln!(
                    "[r16] R16_MONITORED_KILL group={} case={} entry={} seed={} elapsed_ms={}",
                    active.group,
                    active.case_index,
                    active.entry,
                    active.seed,
                    elapsed.as_millis()
                );
                let _ = std::io::stderr().flush();
                std::process::exit(R16_MONITORED_KILL_EXIT);
            })
            .map_err(|error| eprintln!("[r16] cannot start the case watchdog: {error}"))
            .ok();
        Watchdog {
            state,
            timeout,
            fail_dir: fail_dir.to_path_buf(),
            kills,
        }
    }

    /// Declares the case that is now running.
    pub fn arm(&self, active: ActiveCase) {
        if let Ok(mut started) = self.state.started.lock() {
            *started = Instant::now();
        }
        if let Ok(mut slot) = self.state.active.lock() {
            *slot = Some(active);
        }
    }

    /// Clears the current case.
    pub fn disarm(&self) {
        if let Ok(mut slot) = self.state.active.lock() {
            *slot = None;
        }
    }

    /// How many kills this watchdog has recorded (always 0 while the process lives).
    pub fn kills(&self) -> u64 {
        self.kills.load(Ordering::SeqCst)
    }

    /// The configured per-case bound.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Where preimages go.
    pub fn fail_dir(&self) -> &Path {
        &self.fail_dir
    }
}

// ---------------------------------------------------------------------------
// Bounded delta minimisation
// ---------------------------------------------------------------------------

/// Result of a time-bounded minimisation attempt.
#[derive(Debug, Clone)]
pub struct Minimized {
    /// The smallest input found.
    pub input: Vec<u8>,
    /// Whether the last shrink attempt was still accepted (proof it is minimal-
    /// ish, not proof of minimality).
    pub stable: bool,
    /// Whether the time budget ran out before the search converged.
    pub ran_out_of_time: bool,
    /// Attempts made.
    pub attempts: u64,
}

/// Shrinks `input` while `still_fails` keeps holding, inside `budget`.
///
/// Two standard moves, both bounded: delete a suffix/segment, then replace byte
/// ranges with a constant. It never *widens* the input, so a red found by a
/// larger case keeps a smaller witness.
pub fn minimize<F>(input: &[u8], budget: Duration, mut still_fails: F) -> Minimized
where
    F: FnMut(&[u8]) -> bool,
{
    let started = Instant::now();
    let mut current = input.to_vec();
    let mut attempts = 0u64;
    let mut ran_out_of_time = false;

    let mut improved = true;
    while improved && !ran_out_of_time {
        improved = false;
        // 1. Delete chunks, largest first.
        let mut chunk = (current.len() / 2).max(1);
        while chunk >= 1 {
            if started.elapsed() > budget {
                ran_out_of_time = true;
                break;
            }
            let mut index = 0usize;
            while index + chunk <= current.len() {
                let mut candidate = current.clone();
                candidate.drain(index..index + chunk);
                attempts += 1;
                if still_fails(&candidate) {
                    current = candidate;
                    improved = true;
                } else {
                    index += chunk;
                }
                if started.elapsed() > budget {
                    ran_out_of_time = true;
                    break;
                }
            }
            if chunk == 1 {
                break;
            }
            chunk /= 2;
        }
        if ran_out_of_time {
            break;
        }
        // 2. Force bytes to a constant, which often turns a random blob into a
        //    minimal length field or kind byte.
        for value in [0u8, b'{', 0xFF] {
            let mut index = 0usize;
            while index < current.len() {
                if started.elapsed() > budget {
                    ran_out_of_time = true;
                    break;
                }
                let mut candidate = current.clone();
                candidate[index] = value;
                attempts += 1;
                if candidate != current && still_fails(&candidate) {
                    current = candidate;
                    improved = true;
                } else {
                    index += 1;
                }
            }
            if ran_out_of_time {
                break;
            }
        }
    }

    Minimized {
        input: current,
        stable: !ran_out_of_time,
        ran_out_of_time,
        attempts,
    }
}

/// A tiny case runner: generates the input, runs it under `catch_unwind`, and
/// classifies the outcome without ever letting a predicate panic masquerade as a
/// parser panic (predicates return `Result`, they do not assert).
pub fn run_case<G, C>(generate: G, check: C) -> (Vec<u8>, Outcome)
where
    G: FnOnce() -> Vec<u8>,
    C: FnOnce(&[u8]) -> Outcome,
{
    let input = generate();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&input)))
        .unwrap_or_else(|payload| {
            let text = payload
                .downcast_ref::<&str>()
                .map(|value| (*value).to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "<non-string panic payload>".to_string());
            Outcome::Panic(text)
        });
    (input, outcome)
}

/// Upgrades a summary's red/panic counts into a process exit code.
///
/// The harness returns this from the test so the *test* fails naturally (exit
/// code 101) when a real red was found, instead of pretending success.
pub fn verdict(summary: &Summary) -> Result<(), String> {
    if summary.reds == 0 && summary.panics == 0 {
        return Ok(());
    }
    Err(format!(
        "R16 {} found {} red(s) and {} panic(s); see target/r16-fail",
        summary.group, summary.reds, summary.panics
    ))
}

/// A monotonic deadline helper.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    started: Instant,
    budget: Duration,
}

impl Deadline {
    /// A deadline `seconds` from now.
    pub fn new(seconds: u64) -> Self {
        Deadline {
            started: Instant::now(),
            budget: Duration::from_secs(seconds),
        }
    }

    /// Whether the budget is spent.
    pub fn expired(&self) -> bool {
        self.started.elapsed() >= self.budget
    }

    /// Seconds elapsed so far.
    pub fn elapsed_seconds(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }
}
