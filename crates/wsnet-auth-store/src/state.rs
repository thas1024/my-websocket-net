//! What a durable nonce store remembers about itself between runs (DESIGN.md §5.1).
//!
//! Two facts have to outlive the process, and neither of them belongs in the
//! nonce log itself:
//!
//! * **the store has been used.** A missing log is otherwise indistinguishable
//!   from a first install, so deleting it silently reopens the replay window the
//!   log existed to close. Recording the first creation gives the next start a
//!   way to say "this was in use and its records are gone", which §5.1 requires
//!   to be treated as storage loss rather than as a fresh start.
//! * **the anti-replay claim is on hold.** §5.1 closes authentication for
//!   `2W + margin` after storage is lost or damaged. That hold used to live only
//!   in memory while the log repair was durable, so a second restart inside the
//!   hold read the repaired log, saw nothing wrong, and resumed — which is
//!   exactly the window the hold was supposed to cover.
//!
//! # On-disk format
//!
//! One header line and one checksummed record line, written atomically:
//!
//! ```text
//! # wsnet-auth-nonce-state v1
//! <initialized_wall>\t<quarantined_wall|->\t<reason hex>\t<crc32 hex>
//! ```
//!
//! The checksum is the same CRC32 the log uses, so a torn write is detected
//! rather than believed. Wall time is used because the monotonic clock does not
//! survive a restart; the caller converts the remaining wall seconds into a
//! monotonic deadline for the run that is reading it.
//!
//! # What this cannot see
//!
//! Deleting *every* file the store owns is still indistinguishable from a first
//! install, because the evidence is gone with the state. The hold therefore
//! covers the cases where any part of the store survives — a damaged log, a
//! truncated log, a moved-aside log — which is what the code itself does when it
//! repairs damage. `docs/USAGE.md` states the remaining limit plainly.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

use crate::durable::{crc32, sync_dir};
use crate::nonce::AuthStoreError;

/// The first line of a well-formed state file.
pub const STATE_HEADER: &str = "# wsnet-auth-nonce-state v1";

/// The suffix that names the state file belonging to one log.
const STATE_SUFFIX: &str = ".state";

/// The longest reason the state file will carry, in bytes.
///
/// A diagnosis is for an operator to read, not an unbounded string that a
/// corrupt file could use to make the loader allocate.
const MAX_REASON_BYTES: usize = 512;

/// What a durable store remembers between runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreState {
    /// The wall second at which the log was created.
    ///
    /// Non-zero for any store that has been opened for writing, which is what
    /// makes "the log is gone" a loss rather than a first run.
    pub initialized_at: i64,
    /// The wall second at which the anti-replay claim was put on hold.
    pub quarantined_at: Option<i64>,
    /// Why the hold was taken, for the operator.
    pub reason: Option<String>,
}

impl StoreState {
    /// The state of a store being created for the first time.
    pub fn fresh(now_wall_secs: i64) -> Self {
        StoreState {
            initialized_at: now_wall_secs,
            quarantined_at: None,
            reason: None,
        }
    }

    /// The state file belonging to `log_path`.
    ///
    /// A sibling of the log, never the log itself, so the log format stays a pure
    /// record of nonces and a reader can never mistake state for a registration.
    pub fn path(log_path: &Path) -> PathBuf {
        let mut name = log_path.as_os_str().to_os_string();
        name.push(STATE_SUFFIX);
        PathBuf::from(name)
    }

    /// How many seconds of the hold remain as of `now_wall_secs`.
    ///
    /// `None` means the store is not on hold. The duration comes from the caller's
    /// configuration rather than from this file, so a deployment that changes `W`
    /// does not inherit a policy frozen into a previous run's bytes.
    ///
    /// A wall clock that has moved back before the hold started reports the full
    /// duration: nothing in the store can show that any time passed, and §5.1 makes
    /// an abnormal clock a reason to keep authentication closed.
    pub fn remaining_hold_secs(&self, now_wall_secs: i64, hold_secs: u64) -> Option<u64> {
        let started_at = self.quarantined_at?;
        if now_wall_secs < started_at {
            return Some(hold_secs);
        }
        let elapsed = (now_wall_secs - started_at) as u64;
        if elapsed >= hold_secs {
            None
        } else {
            Some(hold_secs - elapsed)
        }
    }

    /// Whether this store is currently on hold, as of `now_wall_secs`.
    pub fn is_held(&self, now_wall_secs: i64, hold_secs: u64) -> bool {
        self.remaining_hold_secs(now_wall_secs, hold_secs).is_some()
    }

    /// Puts the store on hold from `now_wall_secs`, keeping the earlier hold if
    /// there is one.
    ///
    /// The hold is recorded as a *start* time; the caller adds the configured
    /// duration when it reads the state. That keeps the duration in one place
    /// (the configuration) instead of baking a policy into a file that a
    /// deployment might later change.
    pub fn quarantine(&mut self, now_wall_secs: i64, reason: String) {
        // Keeping the earliest start is what stops a restart loop from extending
        // the hold forever: each restart re-reads the same start and computes a
        // smaller remainder, rather than pushing the end further out.
        if self.quarantined_at.is_none() {
            self.quarantined_at = Some(now_wall_secs);
        }
        self.reason = Some(truncate_reason(reason));
    }

    /// Clears the hold, which only the caller that proved it elapsed may do.
    pub fn clear_quarantine(&mut self) {
        self.quarantined_at = None;
        self.reason = None;
    }

    /// Reads the state file, or reports why it could not be read.
    ///
    /// `Ok(None)` means the file does not exist, which is the only answer that is
    /// about absence rather than about damage. A file that exists but cannot be
    /// decoded is an error so the caller can fail closed instead of assuming the
    /// store was never used.
    pub fn load(log_path: &Path) -> Result<Option<StoreState>, String> {
        let path = Self::path(log_path);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
        };

        let mut lines = text.lines();
        match lines.next() {
            Some(header) if header == STATE_HEADER => {}
            Some(_) => return Err("missing or unrecognised header".to_string()),
            None => return Err("file is empty".to_string()),
        }
        let record = lines
            .find(|line| !line.is_empty())
            .ok_or_else(|| "file has no record".to_string())?;

        let (body, checksum) = record
            .rsplit_once('\t')
            .ok_or_else(|| "record has no checksum field".to_string())?;
        let expected = u32::from_str_radix(checksum, 16)
            .map_err(|_| "checksum field is not hexadecimal".to_string())?;
        if expected != crc32(body.as_bytes()) {
            return Err("checksum mismatch".to_string());
        }

        let mut fields = body.split('\t');
        let mut next = |what: &str| -> Result<&str, String> {
            fields
                .next()
                .ok_or_else(|| format!("record has no {what} field"))
        };
        let initialized_at: i64 = next("initialized_at")?
            .parse()
            .map_err(|_| "initialized_at field is not an integer".to_string())?;
        let quarantined = next("quarantined_at")?;
        let reason_text = next("reason")?;
        if fields.next().is_some() {
            return Err("record has trailing fields".to_string());
        }

        let quarantined_at = if quarantined == "-" {
            None
        } else {
            Some(
                quarantined
                    .parse()
                    .map_err(|_| "quarantined_at field is not an integer".to_string())?,
            )
        };
        let reason = if reason_text.is_empty() {
            None
        } else {
            let bytes = hex::decode(reason_text)
                .map_err(|_| "reason field is not hexadecimal".to_string())?;
            if bytes.len() > MAX_REASON_BYTES {
                return Err(format!("reason field is {} bytes", bytes.len()));
            }
            Some(String::from_utf8(bytes).map_err(|_| "reason field is not UTF-8".to_string())?)
        };

        Ok(Some(StoreState {
            initialized_at,
            quarantined_at,
            reason,
        }))
    }

    /// Writes the state durably, replacing any previous file atomically.
    ///
    /// A temporary file plus a rename plus a directory flush, for the same reason
    /// the log is `fsync`ed: a state file that a crash left half-written would be
    /// indistinguishable from a corrupt one, and a corrupt state file costs a
    /// spurious hold at best.
    pub fn save(&self, log_path: &Path) -> Result<(), AuthStoreError> {
        let path = Self::path(log_path);
        let mut temp = path.as_os_str().to_os_string();
        let unique = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        temp.push(format!(".tmp-{}-{unique}", std::process::id()));
        let temp = PathBuf::from(temp);

        let reason = self
            .reason
            .as_deref()
            .map(|text| hex::encode(truncate_reason(text.to_string()).as_bytes()))
            .unwrap_or_default();
        let quarantined = self
            .quarantined_at
            .map(|at| at.to_string())
            .unwrap_or_else(|| "-".to_string());
        let body = format!("{}\t{quarantined}\t{reason}", self.initialized_at);
        let line = format!("{body}\t{:08x}", crc32(body.as_bytes()));
        let text = format!("{STATE_HEADER}\n{line}\n");

        let write = || -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&temp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &path)?;
            sync_dir(&path)
        };
        write().map_err(|error| AuthStoreError::Storage {
            path: path.display().to_string(),
            message: format!("cannot record the store state: {error}"),
        })
    }
}

/// Caps a reason at a character boundary.
fn truncate_reason(mut reason: String) -> String {
    if reason.len() <= MAX_REASON_BYTES {
        return reason;
    }
    let mut end = MAX_REASON_BYTES;
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.truncate(end);
    reason
}

/// Removes the state file, for a caller that is discarding the store entirely.
///
/// Best effort by design: the caller is already reporting that the store cannot
/// be trusted, and failing to delete a file must not become a new failure mode.
pub fn forget(log_path: &Path) {
    let _ = File::open(log_path);
    let _ = fs::remove_file(StoreState::path(log_path));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "wsnet-state-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|error| {
            panic!(
                "cannot create the scratch directory {}: {error}",
                dir.display()
            )
        });
        dir
    }

    #[test]
    fn a_missing_state_file_is_absence_rather_than_damage() {
        let dir = scratch("missing");
        let log = dir.join("nonces.log");
        assert_eq!(
            StoreState::load(&log).expect("absence is not an error"),
            None
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_file_round_trips_including_a_hold() {
        let dir = scratch("roundtrip");
        let log = dir.join("nonces.log");

        let mut state = StoreState::fresh(1_700_000_000);
        state.save(&log).expect("the state must be written");
        let read = StoreState::load(&log)
            .expect("the state must be readable")
            .expect("the state exists");
        assert_eq!(read, state);
        assert_eq!(read.remaining_hold_secs(1_700_000_000, 300), None);

        state.quarantine(1_700_000_100, "the log ended mid-record".to_string());
        state.save(&log).expect("the hold must be written");
        let read = StoreState::load(&log)
            .expect("the state must be readable")
            .expect("the state exists");
        assert_eq!(read.quarantined_at, Some(1_700_000_100));
        assert_eq!(
            read.remaining_hold_secs(1_700_000_100, 300),
            Some(300),
            "the hold starts at the recorded second"
        );
        assert_eq!(read.remaining_hold_secs(1_700_000_200, 300), Some(200));
        assert_eq!(
            read.remaining_hold_secs(1_700_000_400, 300),
            None,
            "the hold is over once the duration elapsed"
        );
        assert!(
            read.is_held(1_700_000_200, 300),
            "a store inside its hold is held"
        );
        assert!(
            !read.is_held(1_700_000_400, 300),
            "an elapsed hold is not a hold"
        );

        // A clock that moved back before the hold cannot show that time passed, so
        // the full duration is reported again rather than letting the store open.
        assert_eq!(
            read.remaining_hold_secs(1_699_000_000, 300),
            Some(300),
            "a backwards clock reports the whole hold"
        );

        state.clear_quarantine();
        state.save(&log).expect("clearing must be written");
        let read = StoreState::load(&log)
            .expect("the state must be readable")
            .expect("the state exists");
        assert_eq!(read.quarantined_at, None);
        assert_eq!(read.initialized_at, 1_700_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A later hold must not push the end further out, or a restart loop would
    /// never let the store recover.
    #[test]
    fn a_second_hold_keeps_the_earlier_start() {
        let mut state = StoreState::fresh(1_000);
        state.quarantine(2_000, "first".to_string());
        state.quarantine(3_000, "second".to_string());
        assert_eq!(state.quarantined_at, Some(2_000));
        assert_eq!(state.reason.as_deref(), Some("second"));
    }

    #[test]
    fn a_damaged_state_file_is_reported_rather_than_believed() {
        let dir = scratch("damaged");
        let log = dir.join("nonces.log");
        let path = StoreState::path(&log);

        fs::write(&path, b"not a state file\n").expect("write");
        assert!(
            StoreState::load(&log).is_err(),
            "a bad header must be refused"
        );

        // A well-formed header with a corrupted record is refused too.
        fs::write(
            &path,
            format!("{STATE_HEADER}\n1000\t-\t\tdeadbeef\n").as_bytes(),
        )
        .expect("write");
        assert!(
            StoreState::load(&log).is_err(),
            "a bad checksum must be refused"
        );

        // And a torn write, which is the shape a crash leaves.
        fs::write(&path, format!("{STATE_HEADER}\n1000\t-").as_bytes()).expect("write");
        assert!(
            StoreState::load(&log).is_err(),
            "a torn record must be refused"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reason_is_capped_at_a_character_boundary() {
        let reason = "原".repeat(MAX_REASON_BYTES);
        let capped = truncate_reason(reason);
        assert!(capped.len() <= MAX_REASON_BYTES);
        assert!(capped.is_char_boundary(capped.len()));
    }
}
