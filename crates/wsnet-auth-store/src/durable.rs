//! Durable authentication-nonce registration (DESIGN.md §5.1).
//!
//! §5.1 asks for "本地事务型持久登记" with three consequences that this module
//! implements literally:
//!
//! | §5.1 requirement | implementation |
//! | --- | --- |
//! | 登记成功并达到所需持久性后才返回成功 | [`DurableNonceStore::register`] appends **and `fsync`s** before the in-memory set learns about the nonce |
//! | 重启先加载未过期记录 | [`DurableNonceStore::open`] replays the log through [`NonceStore::restore`] |
//! | 存储丢失/损坏时…停止新认证至少 `2W + 安全裕量` | a damaged log keeps the records it could read, then calls [`NonceStore::mark_storage_lost`] |
//!
//! # On-disk format
//!
//! A one-line header followed by one line per registration:
//!
//! ```text
//! # wsnet-auth-nonce v1
//! 1120\t<nonce hex>\t<hub hex>\t<key hex>\t<node hex>\t<crc32 hex>
//! ```
//!
//! The first field is the last wall-clock second at which the timestamp is still
//! acceptable — wall time, not the monotonic deadline, because the monotonic
//! clock does not survive a restart. The remaining identifiers are hex-encoded so
//! that no operator-chosen identity can collide with the field separator.
//!
//! A record is only trusted when its CRC32 matches, so a torn append (a crash or
//! a short write in the middle of a line) is detected rather than replayed as
//! garbage. A torn *final* line is discarded; a damaged line anywhere else is
//! treated as storage loss.
//!
//! # Why an append-only log rather than SQLite
//!
//! §5.1 offers "可选 SQLite/WAL" as one option and §14 leaves the choice open.
//! The requirement is a local transactional registration that survives a
//! restart, and one `write` + `fsync` per authentication on a file whose
//! records are individually checksummed gives exactly that without adding a C
//! dependency to an otherwise pure-Rust build. The cost is one `fsync` per
//! authentication, serialised behind the caller's lock, and a periodic
//! compaction rewrite: both are documented in `docs/USAGE.md`.
//!
//! # What is *not* claimed
//!
//! A lost log file is not detected as a loss: a deleted file looks exactly like
//! a first run. The design accepts this by bounding the exposure — after
//! `2W + margin` every timestamp the file could have held is outside the
//! acceptance window — but an operator who deletes the file mid-window is
//! silently reopening that window. `docs/USAGE.md` states this plainly.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use wsnet_limits::AUTH_NONCE_LEN;

use crate::lock::StoreLock;
use crate::nonce::{AuthStoreError, NonceKey, NonceStore, NonceStoreConfig, Now};

/// The first line of a well-formed log.
pub const LOG_HEADER: &str = "# wsnet-auth-nonce v1";

/// The longest single log line, including its newline.
///
/// Four hexadecimal identifiers and a timestamp: generous for an identity that
/// the protocol itself bounds, and small enough that a corrupt file cannot make
/// the loader allocate without limit.
const MAX_RECORD_BYTES: usize = 4 * 1024;

/// The longest identifier the log will accept, in decoded bytes.
///
/// The canonical records carry identifiers behind a one-byte length prefix, so
/// nothing longer than this can have produced a log line in the first place.
const MAX_ID_BYTES: usize = 255;

/// Extra on-disk records tolerated before a compaction rewrite.
const COMPACT_SLACK_RECORDS: usize = 256;

/// The suffix appended to a damaged log that is moved aside.
const DAMAGED_SUFFIX: &str = ".corrupt";

/// CRC32 (IEEE 802.3), bitwise so the crate stays dependency-free.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            // Branch-free: `mask` is all ones when the low bit is set.
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Renders one registration as a log line.
fn encode_record(key: &NonceKey, last_acceptable_wall: i64) -> String {
    let body = format!(
        "{last_acceptable_wall}\t{}\t{}\t{}\t{}",
        hex::encode(key.nonce),
        hex::encode(key.hub_id.as_bytes()),
        hex::encode(key.key_id.as_bytes()),
        hex::encode(key.node_id.as_bytes()),
    );
    format!("{body}\t{:08x}\n", crc32(body.as_bytes()))
}

/// Decodes one log line, rejecting anything the writer could not have produced.
///
/// The returned `String` is a diagnosis, not an error type: every caller turns a
/// failure into the same storage-loss handling.
fn decode_record(line: &[u8]) -> Result<(NonceKey, i64), String> {
    let text = core::str::from_utf8(line).map_err(|_| "line is not UTF-8".to_string())?;
    let (body, checksum) = text
        .rsplit_once('\t')
        .ok_or_else(|| "line has no checksum field".to_string())?;
    let expected = u32::from_str_radix(checksum, 16)
        .map_err(|_| "checksum field is not hexadecimal".to_string())?;
    if expected != crc32(body.as_bytes()) {
        return Err("checksum mismatch".to_string());
    }

    let mut fields = body.split('\t');
    let mut next = |what: &str| -> Result<&str, String> {
        fields
            .next()
            .ok_or_else(|| format!("line has no {what} field"))
    };

    let last_acceptable_wall: i64 = next("timestamp")?
        .parse()
        .map_err(|_| "timestamp field is not an integer".to_string())?;
    let nonce_text = next("nonce")?;
    let hub_text = next("hub")?;
    let key_text = next("key")?;
    let node_text = next("node")?;
    if fields.next().is_some() {
        return Err("line has trailing fields".to_string());
    }

    let mut nonce = [0u8; AUTH_NONCE_LEN];
    let decoded = hex::decode(nonce_text).map_err(|_| "nonce field is not hexadecimal".to_string())?;
    if decoded.len() != AUTH_NONCE_LEN {
        return Err(format!("nonce field is {} bytes", decoded.len()));
    }
    nonce.copy_from_slice(&decoded);

    let identity = |what: &str, text: &str| -> Result<String, String> {
        let bytes = hex::decode(text).map_err(|_| format!("{what} field is not hexadecimal"))?;
        if bytes.is_empty() || bytes.len() > MAX_ID_BYTES {
            return Err(format!("{what} field is {} bytes", bytes.len()));
        }
        String::from_utf8(bytes).map_err(|_| format!("{what} field is not UTF-8"))
    };
    let hub_id = identity("hub", hub_text)?;
    let key_id = identity("key", key_text)?;
    let node_id = identity("node", node_text)?;

    Ok((
        NonceKey::new(hub_id, key_id, node_id, nonce),
        last_acceptable_wall,
    ))
}

/// What the end of the log looked like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tail {
    /// The log ended on a record boundary.
    Clean,
    /// The final line was a complete, checksum-valid record whose terminating
    /// newline was lost. The record was written and acknowledged, so it is kept
    /// and the newline is restored.
    MissingNewline,
    /// The final line did not decode.
    ///
    /// That is either an unacknowledged torn write or a damaged acknowledged
    /// record, and the two cannot be told apart from the bytes alone. §5.1 says
    /// a store whose contents cannot be trusted must not go on claiming
    /// anti-replay, so this is treated as damage rather than assumed to be the
    /// harmless case.
    Unprovable,
}

/// The result of replaying a log.
struct Replay {
    /// Records recovered from the log.
    records: Vec<(NonceKey, i64)>,
    /// The length the file should be truncated to when the tail is unprovable:
    /// everything after this was not a complete line.
    valid_bytes: u64,
    /// What the end of the log looked like.
    tail: Tail,
}

/// Replays a log, distinguishing its three possible endings.
///
/// Returns `Err(diagnosis)` when a *complete* line fails to decode, which is
/// damage rather than an artefact of where the file happens to end.
fn replay(path: &Path, max_records: usize) -> Result<Replay, String> {
    let file = File::open(path).map_err(|error| format!("cannot open: {error}"))?;
    let mut reader = BufReader::new(file);

    let mut line = Vec::new();
    let mut consumed = 0u64;
    let mut replay = Replay {
        records: Vec::new(),
        valid_bytes: 0,
        tail: Tail::Clean,
    };
    let mut header_seen = false;

    loop {
        line.clear();
        let read = match read_line_bounded(&mut reader, &mut line) {
            Ok(0) => break,
            Ok(read) => read,
            Err(LineError::TooLong) => {
                return Err(format!("line longer than {MAX_RECORD_BYTES} bytes"))
            }
            Err(LineError::Io(error)) => return Err(format!("cannot read: {error}")),
        };
        consumed += read as u64;

        if !line.ends_with(b"\n") {
            // The file ends mid-line. A checksum-valid record here is one that
            // was written and `fsync`ed, so losing only its newline must not
            // resurrect it as a replayable nonce: keep the record and restore
            // the terminator. Anything that does not decode cannot be proven
            // either way, and is handled as damage.
            replay.tail = match decode_record(&line) {
                Ok(record) => {
                    replay.records.push(record);
                    Tail::MissingNewline
                }
                Err(_) => Tail::Unprovable,
            };
            break;
        }
        let text = &line[..line.len() - 1];

        if !header_seen {
            if text != LOG_HEADER.as_bytes() {
                return Err("missing or unrecognised header".to_string());
            }
            header_seen = true;
            replay.valid_bytes = consumed;
            continue;
        }
        if text.is_empty() {
            replay.valid_bytes = consumed;
            continue;
        }
        let record = decode_record(text)?;
        replay.records.push(record);
        replay.valid_bytes = consumed;

        if replay.records.len() > max_records {
            return Err(format!("more than {max_records} records"));
        }
    }

    if !header_seen {
        return Err("missing or unrecognised header".to_string());
    }
    Ok(replay)
}

/// Why [`read_line_bounded`] could not produce a line.
enum LineError {
    /// The line exceeded the record bound.
    TooLong,
    /// The underlying read failed.
    Io(io::Error),
}

impl From<io::Error> for LineError {
    fn from(error: io::Error) -> Self {
        LineError::Io(error)
    }
}

/// Reads one newline-terminated line, refusing to buffer more than a record.
///
/// `BufRead::read_until` has no bound, and a corrupt file must not be allowed to
/// size an allocation.
fn read_line_bounded<R: BufRead>(reader: &mut R, out: &mut Vec<u8>) -> Result<usize, LineError> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let (take, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => (index + 1, true),
            None => (available.len(), false),
        };
        if out.len() + take > MAX_RECORD_BYTES {
            return Err(LineError::TooLong);
        }
        out.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if done {
            return Ok(total);
        }
    }
}

/// Flushes a directory entry so a rename or a creation is durable.
///
/// Only meaningful where a directory can be opened as a file; Windows has no
/// equivalent and flushes the metadata with the rename itself.
#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// An authentication-nonce set backed by a durable log.
///
/// With no path this is a thin wrapper over [`NonceStore`]; the Hub uses it in
/// both shapes so the calling code does not branch.
#[derive(Debug)]
pub struct DurableNonceStore {
    path: Option<PathBuf>,
    /// Section 5.1's one-replica claim on the log, present only with a path.
    ///
    /// Held for the store's lifetime, so the claim lasts exactly as long as this
    /// process could write to the log; the field exists to be dropped, which is what
    /// releases it.
    #[allow(dead_code)]
    lock: Option<StoreLock>,
    store: NonceStore,
    /// The append handle, absent in memory-only mode.
    log: Option<File>,
    /// Records currently present in the log, used to decide when to compact.
    records_on_disk: usize,
    /// Why the anti-replay claim is currently suspended, if it is.
    loss_reason: Option<String>,
    /// Set when an append failed after possibly writing a partial line.
    log_damaged: bool,
}

impl DurableNonceStore {
    /// Creates a store that keeps nothing across a restart.
    pub fn in_memory(config: NonceStoreConfig) -> Result<Self, AuthStoreError> {
        Ok(DurableNonceStore {
            path: None,
            // Memory-only mode has no log for a second replica to share.
            lock: None,
            store: NonceStore::new(config)?,
            log: None,
            records_on_disk: 0,
            loss_reason: None,
            log_damaged: false,
        })
    }

    /// Opens (or creates) a durable log, replaying the records it holds.
    ///
    /// A damaged log does **not** fail the call: the Hub keeps serving its site
    /// while authentication stays closed for `2W + margin` (§5.1). A log that
    /// cannot be *created or written* is an error, because then no
    /// authentication could ever be durable.
    pub fn open(
        path: impl Into<PathBuf>,
        config: NonceStoreConfig,
        now: Now,
    ) -> Result<Self, AuthStoreError> {
        let path = path.into();
        // Section 5.1's v1 rule: one replica per `hub_id`. This is taken *before*
        // the log is read, because reading a log another process is appending to
        // would register a set that is already stale, and appending to it would
        // interleave two writers' records.
        let lock = StoreLock::take(&path)?;
        let mut store = DurableNonceStore {
            path: Some(path.clone()),
            lock: Some(lock),
            store: NonceStore::new(config.clone())?,
            log: None,
            records_on_disk: 0,
            loss_reason: None,
            log_damaged: false,
        };

        let max_records = config
            .global_max
            .saturating_add(config.global_max / 4)
            .saturating_add(COMPACT_SLACK_RECORDS)
            .saturating_add(8);

        if path.exists() {
            match replay(&path, max_records) {
                Ok(replayed) => {
                    let tail = replayed.tail;
                    store.store =
                        NonceStore::restore(config, replayed.records, now).map_err(|error| {
                            AuthStoreError::Storage {
                                path: path.display().to_string(),
                                message: error.to_string(),
                            }
                        })?;
                    store.records_on_disk = store.store.len();
                    match tail {
                        Tail::Clean => {}
                        Tail::MissingNewline => {
                            // The record is already in the restored set; putting
                            // the terminator back is what keeps the next append
                            // from being concatenated onto it.
                            restore_newline(&path)?;
                        }
                        Tail::Unprovable => {
                            // Drop the unreadable tail so the next append starts a
                            // clean line, and stop claiming anti-replay until the
                            // hold expires: the bytes cannot prove they were never
                            // acknowledged.
                            truncate_to(&path, replayed.valid_bytes)?;
                            store.suspend_keeping_records(
                                now,
                                "the nonce log ended with an undecodable record".to_string(),
                            );
                        }
                    }
                }
                Err(diagnosis) => {
                    let reason = store.abandon_damaged_log(&path, &diagnosis)?;
                    store.suspend(now, reason);
                }
            }
        }

        if store.log.is_none() {
            store.open_log_for_append(&path)?;
        }

        Ok(store)
    }

    /// Moves a damaged log aside and starts a fresh one, returning the reason.
    fn abandon_damaged_log(
        &mut self,
        path: &Path,
        diagnosis: &str,
    ) -> Result<String, AuthStoreError> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        let mut moved = path.as_os_str().to_owned();
        moved.push(format!("{DAMAGED_SUFFIX}.{stamp}"));
        let moved = PathBuf::from(moved);
        let detail = match fs::rename(path, &moved) {
            Ok(()) => format!("moved to {}", moved.display()),
            Err(error) => {
                // Keeping the evidence aside is best-effort; a fresh log is not.
                match OpenOptions::new().write(true).truncate(true).open(path) {
                    Ok(_) => format!("truncated in place ({error})"),
                    Err(truncate) => {
                        return Err(storage_error(
                            path,
                            "damaged and cannot be replaced",
                            truncate,
                        ))
                    }
                }
            }
        };
        Ok(format!("{diagnosis}; {detail}"))
    }

    /// Opens an existing log for appending, initialising an empty one.
    fn open_log_for_append(&mut self, path: &Path) -> Result<(), AuthStoreError> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| storage_error(path, "cannot create", error))?;
        let empty = file
            .metadata()
            .map_err(|error| storage_error(path, "cannot stat", error))?
            .len()
            == 0;
        if empty {
            file.write_all(LOG_HEADER.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_all())
                .map_err(|error| storage_error(path, "cannot initialise", error))?;
            sync_dir(path).map_err(|error| storage_error(path, "cannot flush directory", error))?;
        }
        self.log = Some(file);
        // A freshly replayed file holds exactly the live set; an empty one holds
        // nothing. Either way the count is now known.
        self.records_on_disk = self.store.len();
        Ok(())
    }

    /// Appends one record and makes it durable.
    fn append(&mut self, key: &NonceKey, last_acceptable_wall: i64) -> io::Result<()> {
        let path = self
            .path
            .clone()
            .expect("append is only reachable with a path");
        let line = encode_record(key, last_acceptable_wall);
        let file = self.log.as_mut().expect("an append handle exists");
        let before = file.metadata()?.len();
        if let Err(error) = file.write_all(line.as_bytes()).and_then(|()| file.sync_data()) {
            // A short write may have left a partial line: undo it so the log
            // stays parseable, and remember that it happened.
            let _ = file.set_len(before);
            let _ = file.sync_data();
            self.log_damaged = true;
            return Err(io::Error::new(
                error.kind(),
                format!("{}: {error}", path.display()),
            ));
        }
        self.records_on_disk += 1;
        Ok(())
    }

    /// Rewrites the log with only the live records, atomically.
    fn compact(&mut self) -> Result<(), AuthStoreError> {
        let path = self
            .path
            .clone()
            .expect("compaction is only reachable with a path");
        let mut temp = path.as_os_str().to_owned();
        temp.push(".compact");
        let temp = PathBuf::from(temp);

        let records = self.store.snapshot();
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&temp)
                .map_err(|error| storage_error(&temp, "cannot create", error))?;
            let mut body = String::with_capacity(LOG_HEADER.len() + 1 + 64 * records.len());
            body.push_str(LOG_HEADER);
            body.push('\n');
            for (key, last_acceptable_wall) in &records {
                body.push_str(&encode_record(key, *last_acceptable_wall));
            }
            file.write_all(body.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| storage_error(&temp, "cannot write", error))?;
        }
        fs::rename(&temp, &path).map_err(|error| storage_error(&path, "cannot replace", error))?;
        sync_dir(&path).map_err(|error| storage_error(&path, "cannot flush directory", error))?;

        let file = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| storage_error(&path, "cannot reopen", error))?;
        self.log = Some(file);
        self.records_on_disk = records.len();
        self.log_damaged = false;
        Ok(())
    }

    /// Rewrites the log when it has grown past what the live set justifies.
    fn maybe_compact(&mut self) -> Result<(), AuthStoreError> {
        if self.path.is_none() {
            return Ok(());
        }
        if self.log_damaged {
            return self.compact();
        }
        let live = self.store.len();
        let budget = live
            .saturating_add(live / 4)
            .saturating_add(COMPACT_SLACK_RECORDS);
        if self.records_on_disk > budget {
            return self.compact();
        }
        Ok(())
    }

    /// Marks the anti-replay claim suspended for `2W + margin`.
    fn suspend(&mut self, now: Now, reason: String) {
        self.store.mark_storage_lost(now);
        self.loss_reason = Some(reason);
    }

    /// Suspends the claim without discarding the records that verified.
    fn suspend_keeping_records(&mut self, now: Now, reason: String) {
        self.store.pause_authentication(now);
        self.loss_reason = Some(reason);
    }

    /// Checks and durably registers one authentication nonce.
    ///
    /// Returns `Ok` only once the record is on stable storage, which is what
    /// §5.1 requires before an authentication may be answered.
    pub fn register(
        &mut self,
        key: NonceKey,
        ts: i64,
        now: Now,
    ) -> Result<(), AuthStoreError> {
        self.store.admit(&key, ts, now)?;

        if self.path.is_some() {
            self.maybe_compact()?;
            let deadline = self.store.retention_deadline_wall(ts);
            if let Err(error) = self.append(&key, deadline) {
                let path = self.path.clone().unwrap_or_default();
                let message = error.to_string();
                self.suspend(now, format!("append failed: {message}"));
                return Err(AuthStoreError::Storage {
                    path: path.display().to_string(),
                    message,
                });
            }
        }

        self.store.commit(key, ts, now);
        Ok(())
    }

    /// Drops records whose acceptable interval has passed, compacting the log.
    pub fn purge_expired(&mut self, now: Now) -> usize {
        let removed = self.store.purge_expired(now);
        if removed > 0 {
            // A failed rewrite is not a durability failure: the extra records
            // are expired ones that a replay could no longer use anyway.
            let _ = self.maybe_compact();
        }
        removed
    }

    /// Why the anti-replay claim is suspended, if it is.
    ///
    /// Set when the log was damaged at startup or an append failed. The store
    /// resumes by itself once `2W + margin` has passed on the monotonic clock;
    /// this stays as the operator's explanation of what happened.
    pub fn loss_reason(&self) -> Option<&str> {
        self.loss_reason.as_deref()
    }

    /// The configured log path, if the store is durable.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Records currently in the log, including expired ones not yet compacted.
    pub fn records_on_disk(&self) -> usize {
        self.records_on_disk
    }

    /// The in-memory set, for inspection.
    pub fn store(&self) -> &NonceStore {
        &self.store
    }

    /// The active configuration.
    pub fn config(&self) -> &NonceStoreConfig {
        self.store.config()
    }

    /// Number of retained records.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// Whether no records are retained.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// Records retained for one node.
    pub fn node_len(&self, hub_id: &str, node_id: &str) -> usize {
        self.store.node_len(hub_id, node_id)
    }

    /// Whether this exact key is retained.
    pub fn contains(&self, key: &NonceKey) -> bool {
        self.store.contains(key)
    }

    /// Whether the timestamp is inside the acceptance window.
    pub fn timestamp_acceptable(&self, ts: i64, now_wall_secs: i64) -> bool {
        self.store.timestamp_acceptable(ts, now_wall_secs)
    }
}

/// Builds the error a failed file operation reports.
fn storage_error(
    path: &Path,
    action: &str,
    error: io::Error,
) -> AuthStoreError {
    AuthStoreError::Storage {
        path: path.display().to_string(),
        message: format!("{action}: {error}"),
    }
}

/// Puts back the terminator of a final record that lost it.
fn restore_newline(path: &Path) -> Result<(), AuthStoreError> {
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|error| storage_error(path, "cannot reopen", error))?;
    file.write_all(b"\n")
        .and_then(|()| file.sync_data())
        .map_err(|error| storage_error(path, "cannot restore the final newline", error))
}

/// Truncates the log to the last complete line.
fn truncate_to(path: &Path, bytes: u64) -> Result<(), AuthStoreError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| storage_error(path, "cannot reopen", error))?;
    file.set_len(bytes)
        .map_err(|error| storage_error(path, "cannot truncate", error))?;
    file.sync_all()
        .map_err(|error| storage_error(path, "cannot flush", error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_limits::AUTH_NONCE_LEN;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A scratch directory that no other test shares.
    struct Scratch {
        dir: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "wsnet-durable-{}-{unique}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("scratch directory");
            Scratch { dir }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("auth-nonces.log")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn key(byte: u8) -> NonceKey {
        NonceKey::new("hub-a", "a-1", "client-a", [byte; AUTH_NONCE_LEN])
    }

    fn at(secs: i64) -> Now {
        Now::new(secs, (secs as u64) * 1_000)
    }

    fn config() -> NonceStoreConfig {
        NonceStoreConfig::default()
    }

    #[test]
    fn crc32_matches_the_published_vectors() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"), 0x414F_A339);
    }

    #[test]
    fn a_record_survives_a_restart_and_is_still_a_replay() {
        let scratch = Scratch::new();
        let path = scratch.path();

        let mut first = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        first.register(key(1), 1_000, at(1_000)).unwrap();
        assert_eq!(first.len(), 1);
        drop(first);

        // A restart 100s later: still inside the window, so the replay loses.
        let mut second = DurableNonceStore::open(&path, config(), at(1_100)).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(
            second.register(key(1), 1_000, at(1_100)).unwrap_err(),
            AuthStoreError::Duplicate
        );
        // A nonce that was never registered still works.
        assert!(second.register(key(2), 1_100, at(1_100)).is_ok());
    }

    /// §5.1: a restart must not resurrect a nonce whose window has passed, and
    /// must not carry it forever either.
    #[test]
    fn restart_after_the_window_drops_the_record() {
        let scratch = Scratch::new();
        let path = scratch.path();

        let mut first = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        first.register(key(1), 1_000, at(1_000)).unwrap();
        drop(first);

        let second = DurableNonceStore::open(&path, config(), at(1_000 + 121)).unwrap();
        assert!(second.is_empty(), "an expired record must not be reloaded");
    }

    /// A crash between `write` and `fsync` leaves a partial line. It was never
    /// acknowledged, so it is dropped without discarding the valid prefix — but
    /// the bytes cannot prove that, so §5.1's fail-closed hold applies.
    #[test]
    fn an_unprovable_tail_drops_the_partial_line_and_holds_authentication() {
        let scratch = Scratch::new();
        let path = scratch.path();

        let mut store = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        store.register(key(1), 1_000, at(1_000)).unwrap();
        store.register(key(2), 1_000, at(1_000)).unwrap();
        drop(store);

        // Simulate the crash: cut the file in the middle of a third line.
        let full = fs::read(&path).unwrap();
        let partial = encode_record(&key(3), 1_120);
        let mut damaged = full.clone();
        damaged.extend_from_slice(&partial.as_bytes()[..partial.len() / 2]);
        fs::write(&path, &damaged).unwrap();

        let mut reopened = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        assert!(
            reopened.loss_reason().is_some(),
            "an undecodable tail cannot be proven unacknowledged, so the claim is suspended"
        );
        assert_eq!(
            reopened.register(key(9), 1_000, at(1_000)).unwrap_err(),
            AuthStoreError::StorageUnavailable {
                resume_at_ms: 1_000_000 + (2 * 120 + 10) * 1_000
            }
        );
        // The valid prefix is kept, so the records before the tear still reject.
        assert_eq!(reopened.len(), 2);
        assert!(reopened.contains(&key(1)));
        assert!(reopened.contains(&key(2)));
        // The verified prefix is still in the set, so it keeps rejecting even
        // while the hold is in force.
        assert!(reopened.contains(&key(1)));
        assert!(reopened.contains(&key(2)));
        // Once the hold expires, authentication resumes for a fresh nonce, and
        // the old timestamp is refused — by then it is outside the window on its
        // own, which is what makes the hold a sufficient answer.
        let after = Now::new(1_000 + 2 * 120 + 10, 1_000_000 + (2 * 120 + 10) * 1_000);
        assert!(reopened.register(key(9), 1_000 + 250, after).is_ok());
        assert!(reopened.register(key(1), 1_000, after).is_err());
    }

    /// §5.1: a record that was written and `fsync`ed must stay a replay even if
    /// the log later loses only its terminating newline.
    ///
    /// The old reader treated every unterminated final line as an unacknowledged
    /// torn write and dropped it, which turned one damaged byte into a replay
    /// window for a nonce the Hub had already accepted.
    #[test]
    fn a_checksum_valid_tail_without_a_newline_is_recovered() {
        let scratch = Scratch::new();
        let path = scratch.path();

        let mut store = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        store.register(key(1), 1_000, at(1_000)).unwrap();
        drop(store);

        // Lose exactly the final newline; every other byte is intact.
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'), "the writer ends a record with \\n");
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();

        let mut reopened = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        assert_eq!(
            reopened.register(key(1), 1_000, at(1_000)).unwrap_err(),
            AuthStoreError::Duplicate,
            "a written and fsynced record must not become replayable again"
        );
        // The terminator is restored, so the next append is a new line rather
        // than a concatenation onto this one.
        assert!(reopened.register(key(2), 1_000, at(1_000)).is_ok());
        drop(reopened);

        let reopened = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        assert_eq!(reopened.loss_reason(), None);
        assert_eq!(reopened.len(), 2);
        assert!(reopened.contains(&key(1)));
        assert!(reopened.contains(&key(2)));
    }

    /// §5.1: a damaged log suspends the anti-replay claim for `2W + margin`.
    #[test]
    fn a_damaged_record_suspends_authentication_and_starts_a_fresh_log() {
        let scratch = Scratch::new();
        let path = scratch.path();

        let mut store = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        store.register(key(1), 1_000, at(1_000)).unwrap();
        store.register(key(2), 1_000, at(1_000)).unwrap();
        drop(store);

        // Flip one byte inside the first record's body.
        let mut damaged = fs::read(&path).unwrap();
        let header = LOG_HEADER.len() + 1;
        damaged[header + 2] ^= 0x01;
        fs::write(&path, &damaged).unwrap();

        let mut reopened = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        assert!(
            reopened.loss_reason().is_some(),
            "damage must be reported to the operator"
        );
        assert_eq!(
            reopened.register(key(9), 1_000, at(1_000)).unwrap_err(),
            AuthStoreError::StorageUnavailable {
                resume_at_ms: 1_000_000 + (2 * 120 + 10) * 1_000
            }
        );

        // The damaged file is kept for inspection under a new name.
        let kept: Vec<_> = fs::read_dir(&scratch.dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(DAMAGED_SUFFIX))
            .collect();
        assert_eq!(kept.len(), 1, "the damaged log must be preserved");
        assert!(reopened.log.is_some(), "a fresh log must be usable");
    }

    #[test]
    fn a_missing_header_is_treated_as_damage() {
        let scratch = Scratch::new();
        let path = scratch.path();
        fs::write(&path, b"not a log\n").unwrap();

        let store = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        assert!(store.loss_reason().is_some());
        assert!(store.is_empty());
    }

    /// Once `2W + margin` has passed, a damaged store reopens by itself: every
    /// timestamp it could have held is outside the window by then.
    #[test]
    fn a_suspended_store_resumes_after_two_windows() {
        let scratch = Scratch::new();
        let path = scratch.path();
        fs::write(&path, b"not a log\n").unwrap();

        let mut store = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        let resume_wall = 1_000 + 2 * 120 + 10;
        let now = Now::new(resume_wall, 1_000_000 + (2 * 120 + 10) * 1_000);
        assert!(store.register(key(1), resume_wall, now).is_ok());
        assert_eq!(store.len(), 1);
    }

    /// The log must not grow without bound while records expire.
    #[test]
    fn compaction_keeps_the_log_close_to_the_live_set() {
        let scratch = Scratch::new();
        let path = scratch.path();
        let config = NonceStoreConfig {
            per_node_max: 100_000,
            global_max: 100_000,
            ..NonceStoreConfig::default()
        };

        let mut store = DurableNonceStore::open(&path, config.clone(), at(1_000)).unwrap();
        for second in 0..2_000i64 {
            let wall = 1_000 + second;
            let now = Now::new(wall, (wall as u64) * 1_000);
            store.purge_expired(now);
            store.register(key((second % 250) as u8), wall, now).unwrap();
        }
        assert!(
            store.records_on_disk() <= store.len() + store.len() / 4 + COMPACT_SLACK_RECORDS + 1,
            "on disk {} vs live {}",
            store.records_on_disk(),
            store.len()
        );
        drop(store);

        // And the compacted file still reloads to the same live set.
        let reloaded = DurableNonceStore::open(
            &path,
            config,
            Now::new(3_000, 3_000_000),
        )
        .unwrap();
        assert_eq!(reloaded.loss_reason(), None);
        assert!(!reloaded.is_empty());
    }

    /// Every record that is acknowledged must already be on disk: a crash
    /// immediately after `register` returns may not forget it.
    #[test]
    fn an_acknowledged_record_is_on_disk_before_register_returns() {
        let scratch = Scratch::new();
        let path = scratch.path();
        let mut store = DurableNonceStore::open(&path, config(), at(1_000)).unwrap();
        store.register(key(1), 1_000, at(1_000)).unwrap();

        // Read the bytes back without going through the store at all.
        let body = String::from_utf8(fs::read(&path).unwrap()).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[0], LOG_HEADER);
        assert_eq!(lines.len(), 2, "the record must be in the file: {body:?}");
        let (decoded, deadline) = decode_record(lines[1].as_bytes()).unwrap();
        assert_eq!(decoded, key(1));
        assert_eq!(deadline, 1_120);
    }

    /// A store with no path behaves exactly like the in-memory set.
    #[test]
    fn an_in_memory_store_has_no_log() {
        let mut store = DurableNonceStore::in_memory(config()).unwrap();
        store.register(key(1), 1_000, at(1_000)).unwrap();
        assert_eq!(
            store.register(key(1), 1_000, at(1_000)).unwrap_err(),
            AuthStoreError::Duplicate
        );
        assert!(store.path().is_none());
        assert_eq!(store.records_on_disk(), 0);
        assert!(store.loss_reason().is_none());
    }

    /// A log that cannot be created is a startup error, not a silent fallback
    /// to memory: an operator who asked for durability must get it.
    #[test]
    fn an_unusable_path_is_a_startup_error() {
        let scratch = Scratch::new();
        let missing = scratch.dir.join("no-such-directory").join("auth.log");
        let error = DurableNonceStore::open(&missing, config(), at(1_000)).unwrap_err();
        assert!(
            matches!(error, AuthStoreError::Storage { .. }),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn a_record_that_cannot_be_decoded_is_damage() {
        assert!(decode_record(b"1\t2\t3\t4\t5\t00000000").is_err());
        assert!(decode_record(b"no tabs at all").is_err());
        assert!(decode_record(b"1\tzz\tzz\tzz\tzz\t00000000").is_err());
        // Correct checksum, but the nonce is the wrong length.
        let body = "1000\t00\t6161\t6231\t6331";
        let line = format!("{body}\t{:08x}", crc32(body.as_bytes()));
        assert!(decode_record(line.as_bytes()).is_err());
    }

    #[test]
    fn an_oversized_line_is_refused_rather_than_buffered() {
        let mut reader = BufReader::new(std::io::Cursor::new(vec![b'x'; MAX_RECORD_BYTES * 4]));
        let mut line = Vec::new();
        assert!(matches!(
            read_line_bounded(&mut reader, &mut line),
            Err(LineError::TooLong)
        ));
    }
}
