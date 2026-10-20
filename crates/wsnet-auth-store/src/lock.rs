//! One replica per durable nonce log (DESIGN.md section 5.1).
//!
//! Section 5.1 ends with the v1 rule: *"multi-instance deployments sharing one
//! `hub_id` must share a strongly consistent, atomic registration store that
//! satisfies the retention period; an LRU per process is not enough. When that
//! shared store is unavailable, fail closed. v1 recommends a single instance per
//! `hub_id`."*
//!
//! This module implements the recommendation rather than the general case. Two Hub
//! processes pointing at one nonce log would each hold its own in-memory set and
//! append to the file without seeing the other's registration, so the same
//! `(hub_id, key_id, node_id, nonce)` could be accepted by both 鈥?the atomic
//! check-and-register the section requires cannot be provided by two processes that
//! never talk. Rather than let that happen quietly, the second process is refused
//! at startup with an error an operator can act on.
//!
//! The lock is a real operating-system lock on a sidecar file, not a sentinel that
//! has to be cleaned up: the kernel releases it when the process exits, so a crash
//! leaves nothing to remove by hand. On Unix that is `flock(2)`; on Windows it is
//! `LockFileEx`. Neither is taken with a wait 鈥?a second replica must be *told*,
//! not made to hang.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use crate::nonce::AuthStoreError;

/// The suffix appended to a nonce-log path to name its lock file.
const LOCK_SUFFIX: &str = ".lock";

/// The suffix appended to a nonce-log path to name the holder's own note.
///
/// Separate from the lock file because on Windows the claim is an exclusive open:
/// nobody else — not even this process — can read the lock file while it is held,
/// so a note inside it could never be read by the process that needs it most.
const HOLDER_SUFFIX: &str = ".holder";

/// An exclusive hold on one nonce log, released when this value is dropped.
///
/// Holding the value is what keeps the claim: the operating system releases the
/// underlying lock on process exit, so a `StoreLock` that goes out of scope at
/// shutdown and one that is destroyed by a crash have the same effect.
#[derive(Debug)]
pub struct StoreLock {
    path: PathBuf,
    /// Where the holder's note lives: readable by a process that cannot open the
    /// lock file at all, which is exactly the process that needs it.
    #[allow(dead_code)]
    holder: PathBuf,
    /// Kept open for the lifetime of the claim: on Windows the exclusive sharing
    /// mode *is* the claim, and on Unix the `flock` belongs to this open file
    /// description, so dropping the handle is what releases it.
    #[allow(dead_code)]
    file: File,
}

impl StoreLock {
    /// Takes the claim on `log_path`, or reports who holds it.
    ///
    /// The lock file sits next to the log rather than inside it, so the log's own
    /// format stays a pure record of nonces and a reader can never mistake lock
    /// state for a record.
    pub fn take(log_path: &Path) -> Result<StoreLock, AuthStoreError> {
        let path = lock_path(log_path);
        let holder = holder_path(log_path);
        // Opening *is* the claim on Windows, where the file is opened with no
        // sharing; elsewhere the claim is the lock taken on the open handle. Both
        // are released by closing the handle, so a crash leaves nothing to clean up.
        let file = open_claimed(&path).map_err(|error| {
            if is_already_claimed(&error) {
                AuthStoreError::StoreLocked {
                    path: log_path.display().to_string(),
                    holder: read_holder(&holder)
                        .unwrap_or_else(|| "an unidentified process".to_string()),
                }
            } else {
                AuthStoreError::Storage {
                    path: path.display().to_string(),
                    message: format!("cannot open the lock file: {error}"),
                }
            }
        })?;

        if let Err(error) = claim(&file) {
            // The holder's own note is what makes the refusal actionable: without
            // it the operator knows only that *something* holds the file.
            return Err(AuthStoreError::StoreLocked {
                path: log_path.display().to_string(),
                holder: read_holder(&holder).unwrap_or_else(|| {
                    if error.kind() == std::io::ErrorKind::WouldBlock {
                        "an unidentified process".to_string()
                    } else {
                        format!("the lock could not be taken: {error}")
                    }
                }),
            });
        }

        // Record who holds it, so the next process to try gets a name rather than a
        // puzzle. Best effort: failing to write the note must not fail startup,
        // because the lock itself is the guarantee and the note is only help.
        let lock = StoreLock {
            path: path.clone(),
            holder,
            file,
        };
        // Best effort: the lock itself is the guarantee and the note is only help,
        // so a filesystem that refuses the note must not refuse startup.
        let _ = lock.write_holder();
        Ok(lock)
    }

    /// The lock file this claim is held on.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes the holder's identity where the next process can read it.
    ///
    /// Not into the lock file: on Windows that file cannot be read by anyone while
    /// this claim lives, so the note would be unreachable exactly when it is needed.
    #[allow(dead_code)]
    fn write_holder(&self) -> std::io::Result<()> {
        let note = format!("pid {}\n", std::process::id());
        let mut file = File::create(&self.holder)?;
        file.write_all(note.as_bytes())?;
        file.flush()
    }
}

/// The lock-file path for one nonce log.
pub fn lock_path(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(LOCK_SUFFIX);
    PathBuf::from(name)
}

/// The holder-note path for one nonce log.
fn holder_path(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(HOLDER_SUFFIX);
    PathBuf::from(name)
}

/// Reads what the holding process wrote about itself, if anything.
fn read_holder(path: &Path) -> Option<String> {
    let mut text = String::new();
    File::open(path).ok()?.read_to_string(&mut text).ok()?;
    let note = text.trim();
    if note.is_empty() {
        None
    } else {
        Some(note.to_string())
    }
}

/// Whether a failed open means somebody else holds the claim.
///
/// On Windows the claim is the strict sharing mode, so a second attempt cannot even
/// open the file and arrives as a raw OS error rather than as `WouldBlock`. Naming
/// it here is what keeps "another replica is running" distinguishable from "the
/// disk is broken", which are very different things for an operator to act on.
fn is_already_claimed(error: &std::io::Error) -> bool {
    /// `ERROR_SHARING_VIOLATION`: the file is open with no sharing permitted.
    const ERROR_SHARING_VIOLATION: i32 = 32;
    /// `ERROR_LOCK_VIOLATION`: the byte range is locked by another handle.
    const ERROR_LOCK_VIOLATION: i32 = 33;
    error.kind() == std::io::ErrorKind::WouldBlock
        || matches!(
            error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

/// Opens the lock file with the sharing the claim needs.
///
/// On Windows this *is* the claim: a file opened with `share_mode(0)` refuses
/// every other open for as long as the handle lives, whether the other opener is in
/// this process or another. That is a strictly stronger claim than a byte-range
/// lock and it needs no `unsafe`, so the platform's own safest primitive is the one
/// used.
#[cfg(windows)]
fn open_claimed(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
}

/// Opens the lock file the claim will be taken on.
///
/// On Unix the open itself claims nothing — permissions decide who may open — so
/// the claim is the `flock` in [`claim`].
#[cfg(not(windows))]
fn open_claimed(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// Takes the exclusive claim on an open lock file, without waiting.
///
/// The `allow` is why this crate says `deny(unsafe_code)` rather than `forbid`:
/// `flock` has no safe spelling in the standard library on the toolchain this
/// workspace targets (`File::try_lock` arrived much later than `rust-version =
/// "1.75"`). Every argument is a constant, an owned descriptor and an integer
/// result, so the unsafe surface is the call itself and nothing around it.
#[cfg(unix)]
#[allow(unsafe_code)]
fn claim(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd as _;
    // `flock` rather than `fcntl`: the claim has to belong to the open file
    // description, so closing an unrelated descriptor in this process cannot drop
    // it, and the kernel releases it when the process dies.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    // `EWOULDBLOCK` is the documented "already held" answer; reporting it as
    // `WouldBlock` is what lets the caller tell "held" from "broken".
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, error));
    }
    Err(error)
}

/// The claim was already taken by [`open_claimed`] on Windows.
#[cfg(windows)]
fn claim(_file: &File) -> std::io::Result<()> {
    Ok(())
}

/// Platforms with neither primitive keep no claim.
///
/// A silent `Ok` here would be a lie about a claim that does not exist, so it is
/// an error rather than a no-op. The two platforms above are the only ones this
/// workspace ships for.
#[cfg(not(any(unix, windows)))]
fn claim(_file: &File) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "this platform has no exclusive file claim",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("wsnet-lock-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
            panic!(
                "cannot create the scratch directory {}: {error}",
                dir.display()
            )
        });
        dir
    }

    /// A second claim on the same log is refused, which is the whole point: two
    /// Hubs on one log could each accept the same nonce.
    #[test]
    fn a_second_claim_on_one_log_is_refused() {
        let dir = scratch("second");
        let log = dir.join("nonces.log");
        let first = StoreLock::take(&log).expect("the first claim must succeed");
        assert_eq!(first.path(), lock_path(&log));

        let second = StoreLock::take(&log);
        match second {
            Err(AuthStoreError::StoreLocked { path, holder }) => {
                assert_eq!(path, log.display().to_string());
                // The refusal names the holder, so an operator can find it.
                assert!(
                    holder.contains(&std::process::id().to_string()),
                    "the refusal must name the holding process, got {holder:?}"
                );
            }
            other => panic!("a held lock must be refused, got {other:?}"),
        }

        // Releasing is what lets the next process in, which is how a restart works.
        drop(first);
        StoreLock::take(&log).expect("the claim must be available again after release");

        let _ = std::fs::remove_file(lock_path(&log));
        let _ = std::fs::remove_dir(&dir);
    }

    /// The lock file is a sibling of the log, never the log itself.
    #[test]
    fn the_lock_does_not_reuse_the_log_path() {
        let log = PathBuf::from("/var/lib/wsnet/nonces.log");
        assert_eq!(
            lock_path(&log),
            PathBuf::from("/var/lib/wsnet/nonces.log.lock")
        );
        assert_ne!(lock_path(&log), log);
    }
}
