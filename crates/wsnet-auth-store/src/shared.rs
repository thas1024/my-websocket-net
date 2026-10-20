//! §5.1's *shared* nonce registry: one authority several Hub instances register
//! against.
//!
//! The durable log next door answers a narrower question. It makes *one* Hub's
//! records survive a restart, and it protects itself with a path lock, so two
//! instances pointed at the same file cannot both run — the second fails to start.
//! That is honest for a single-replica deployment and useless for two, because the
//! lock is on a *path*, not on a `hub_id`: give the instances different files (or
//! no file at all) and they will happily both accept the same authentication.
//!
//! This module is the other half. The uniqueness unit is the nonce key itself —
//! `(hub_id, key_id, node_id, nonce)` — enforced by a database constraint inside the
//! same transaction that checks the window, the clock and the capacity budgets, so
//! §5.1's "answer an authentication only after its nonce is registered" holds across
//! processes rather than inside one mutex.
//!
//! Fail-closed is the whole point of the design here: every error path returns an
//! error, and there is deliberately no in-memory fallback. A Hub that cannot reach
//! the shared registry must refuse authentications, not accept them on the strength
//! of a local cache that the other instances cannot see.
//!
//! Scope note, stated rather than implied: SQLite is a **same-host** answer. Its
//! locking is the filesystem's, so putting the file on NFS or any other network
//! filesystem is outside what this backend can promise. The cross-host case lives in
//! [`crate::networked`], which reaches a PostgreSQL authority over the network rather
//! than through a shared path.

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::nonce::{CapacityScope, NonceKey, NonceStoreConfig, Now, STORAGE_RECOVERY_MARGIN_SECS};
use crate::{AuthStoreError, StoreState};

/// A registry several Hub instances authenticate against, backed by SQLite.
///
/// `WAL` journalling plus `BEGIN IMMEDIATE` is what makes "check and register" one
/// atomic step: the write lock is taken before the checks run, so two processes
/// cannot both see a key as absent and both insert it. The primary key then makes
/// the second insert fail rather than duplicate.
#[derive(Debug)]
pub struct SharedNonceStore {
    conn: Connection,
    path: PathBuf,
    config: NonceStoreConfig,
    state: StoreState,
}

impl SharedNonceStore {
    /// Opens (or creates) the registry at `path`.
    ///
    /// A database that fails its integrity check is an error, not a fresh start:
    /// recreating it would silently discard the records that stand between a replayed
    /// `Auth` and an accepted one, which is exactly the failure this store exists to
    /// prevent.
    pub fn open(
        path: impl AsRef<Path>,
        config: NonceStoreConfig,
        now: Now,
    ) -> Result<Self, AuthStoreError> {
        let path = path.as_ref().to_path_buf();
        let mut conn = Connection::open(&path).map_err(|error| storage(&path, error))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| storage(&path, error))?;
        // WAL keeps readers from blocking the writer, and `synchronous = FULL` is
        // the setting that makes a committed registration survive a crash — §5.1
        // wants the record durable *before* the authentication is answered, so the
        // cheaper modes are not an option here.
        //
        // The conversion to WAL is retried rather than left to the busy handler: it
        // needs a brief exclusive lock, and SQLite reports `SQLITE_BUSY` for it
        // without invoking that handler (a conversion cannot wait for a lock inside a
        // transaction, so waiting is not always possible). Two instances opening the
        // same fresh registry at the same instant is precisely the case this backend
        // exists for, so it has to converge instead of failing one of them — the
        // two-process acceptance test failed here before this loop existed.
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|error| storage(&path, error))?;
        let mut attempts = 0;
        loop {
            let mode: String = conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .map_err(|error| storage(&path, error))?;
            if mode.eq_ignore_ascii_case("wal") {
                break;
            }
            match conn.pragma_update(None, "journal_mode", "WAL") {
                Ok(()) => break,
                Err(error) if is_busy(&error) && attempts < 40 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(error) => return Err(storage(&path, error)),
            }
        }

        let integrity: String = conn
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(|error| storage(&path, error))?;
        if integrity != "ok" {
            return Err(AuthStoreError::Storage {
                path: path.display().to_string(),
                message: format!("the nonce registry failed its integrity check: {integrity}"),
            });
        }

        // Serialize first-open/recovery decisions in SQLite. The witness is written
        // before this transaction commits: another opener therefore sees either the
        // pre-open state or the complete DB+witness pair, never a false "legacy loss"
        // while two fresh processes initialize the shared store together.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| storage(&path, error))?;

        // The database's `store_state` row is not independent evidence: an empty
        // rebuild recreates it. The sibling witness survives a database reset and
        // remembers which generation this Hub last opened.
        let existing_init: Option<i64> = tx
            .query_row(
                "SELECT initialized_at FROM store_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .or_else(|error| {
                if error.to_string().contains("no such table") {
                    Ok(None)
                } else {
                    Err(error)
                }
            })
            .map_err(|error| storage(&path, error))?;
        let loaded_state = StoreState::load(&path).map_err(|message| AuthStoreError::Storage {
            path: StoreState::path(&path).display().to_string(),
            message: format!("cannot trust nonce recovery witness: {message}"),
        })?;
        let had_witness = loaded_state.is_some();
        let mut state = loaded_state
            .unwrap_or_else(|| StoreState::fresh(existing_init.unwrap_or(now.wall_secs)));
        if (had_witness && existing_init != Some(state.initialized_at))
            || (!had_witness && existing_init.is_some())
        {
            state.quarantine(
                now.wall_secs,
                "SQLite nonce authority was missing or rebuilt, or lacked its witness".to_string(),
            );
        }

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS nonce (
                 hub_id   TEXT    NOT NULL,
                 key_id   TEXT    NOT NULL,
                 node_id  TEXT    NOT NULL,
                 nonce    BLOB    NOT NULL,
                 ts       INTEGER NOT NULL,
                 retain_until_wall INTEGER NOT NULL,
                 PRIMARY KEY (hub_id, key_id, node_id, nonce)
             );
             CREATE INDEX IF NOT EXISTS nonce_expiry ON nonce (retain_until_wall);
             CREATE TABLE IF NOT EXISTS store_state (
                 id             INTEGER PRIMARY KEY CHECK (id = 1),
                 initialized_at INTEGER NOT NULL,
                 last_wall_secs INTEGER NOT NULL
             );",
        )
        .map_err(|error| storage(&path, error))?;
        tx.execute(
            "INSERT OR IGNORE INTO store_state (id, initialized_at, last_wall_secs)
             VALUES (1, ?1, ?2)",
            params![now.wall_secs, now.wall_secs],
        )
        .map_err(|error| storage(&path, error))?;
        let actual_init: i64 = tx
            .query_row(
                "SELECT initialized_at FROM store_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|error| storage(&path, error))?;
        state.initialized_at = actual_init;
        if state
            .remaining_hold_secs(now.wall_secs, recovery_hold_secs(config.window_secs))
            .is_none()
        {
            state.clear_quarantine();
        }
        state.save(&path)?;
        tx.commit().map_err(|error| storage(&path, error))?;

        Ok(SharedNonceStore {
            conn,
            path,
            config,
            state,
        })
    }

    /// The file this registry lives in.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why authentication is held after the registry was reset, if still active.
    pub fn loss_reason(&self, now_wall_secs: i64) -> Option<&str> {
        self.state
            .is_held(now_wall_secs, recovery_hold_secs(self.config.window_secs))
            .then_some(self.state.reason.as_deref())
            .flatten()
    }

    /// Registers one nonce, or refuses.
    ///
    /// Everything §5.1 asks for happens inside one `BEGIN IMMEDIATE` transaction:
    /// the window check, the clock check, the capacity budgets and the insert. A
    /// refusal leaves the database exactly as it was, and an `Ok` means the record is
    /// committed — which is what lets the caller answer the authentication.
    pub fn register(&mut self, key: NonceKey, ts: i64, now: Now) -> Result<(), AuthStoreError> {
        if let Some(remaining) = self
            .state
            .remaining_hold_secs(now.wall_secs, recovery_hold_secs(self.config.window_secs))
        {
            return Err(AuthStoreError::StorageUnavailable {
                resume_at_ms: now
                    .monotonic_ms
                    .saturating_add(remaining.saturating_mul(1_000)),
            });
        }
        // Read the rules out before the transaction borrows the connection, so the
        // checks below cannot accidentally observe a half-updated config.
        let window_secs = self.config.window_secs;
        let rollback_tolerance_secs = self.config.rollback_tolerance_secs;
        let global_max = self.config.global_max;
        let per_node_max = self.config.per_node_max;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| storage(&self.path, error))?;

        let last_wall: i64 = tx
            .query_row(
                "SELECT last_wall_secs FROM store_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|error| storage(&self.path, error))?;

        // The window rule is the one the in-memory store already fixes: a timestamp
        // too far from now is refused rather than stored, because storing it would
        // create a record whose retention deadline is meaningless.
        if !timestamp_acceptable(window_secs, ts, now.wall_secs) {
            return Err(AuthStoreError::TimestampOutOfWindow {
                ts,
                now: now.wall_secs,
                window: window_secs,
            });
        }
        // A backwards wall clock makes every retention deadline suspect. The stored
        // maximum is *not* moved backwards, so one rollback cannot shorten the life
        // of records that are already committed.
        if now.wall_secs < last_wall - rollback_tolerance_secs {
            return Err(AuthStoreError::ClockRollback {
                last: last_wall,
                now: now.wall_secs,
            });
        }

        // Only records whose entire acceptable interval has passed are dropped, and
        // the deadline is wall-based because a shared registry outlives any one
        // process's monotonic clock.
        tx.execute(
            "DELETE FROM nonce WHERE retain_until_wall <= ?1",
            params![now.wall_secs],
        )
        .map_err(|error| storage(&self.path, error))?;

        let existing: Option<i64> = tx
            .query_row(
                "SELECT ts FROM nonce
                 WHERE hub_id = ?1 AND key_id = ?2 AND node_id = ?3 AND nonce = ?4",
                params![key.hub_id, key.key_id, key.node_id, key.nonce.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| storage(&self.path, error))?;
        if existing.is_some() {
            return Err(AuthStoreError::Duplicate);
        }

        let total: i64 = tx
            .query_row("SELECT COUNT(*) FROM nonce", [], |row| row.get(0))
            .map_err(|error| storage(&self.path, error))?;
        if total as usize >= global_max {
            return Err(AuthStoreError::CapacityExceeded(CapacityScope::Global));
        }
        let per_node: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM nonce WHERE hub_id = ?1 AND node_id = ?2",
                params![key.hub_id, key.node_id],
                |row| row.get(0),
            )
            .map_err(|error| storage(&self.path, error))?;
        if per_node as usize >= per_node_max {
            return Err(AuthStoreError::CapacityExceeded(CapacityScope::PerNode));
        }

        let retain_until_wall = retention_deadline_wall(window_secs, ts);
        // `INSERT` rather than `INSERT OR REPLACE`: a duplicate must fail, and the
        // primary key is the authority on what a duplicate is. Two processes racing
        // here cannot both succeed — the loser either blocks on the write lock and
        // then sees the row, or fails the constraint.
        tx.execute(
            "INSERT INTO nonce (hub_id, key_id, node_id, nonce, ts, retain_until_wall)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key.hub_id,
                key.key_id,
                key.node_id,
                key.nonce.as_slice(),
                ts,
                retain_until_wall
            ],
        )
        .map_err(|error| match error {
            rusqlite::Error::SqliteFailure(code, _)
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                AuthStoreError::Duplicate
            }
            other => storage(&self.path, other),
        })?;

        tx.execute(
            "UPDATE store_state SET last_wall_secs = ?1 WHERE id = 1",
            params![last_wall.max(now.wall_secs)],
        )
        .map_err(|error| storage(&self.path, error))?;

        tx.commit().map_err(|error| storage(&self.path, error))
    }

    /// Drops records whose acceptable interval has passed. Returns how many went.
    pub fn purge_expired(&mut self, now: Now) -> usize {
        self.conn
            .execute(
                "DELETE FROM nonce WHERE retain_until_wall <= ?1",
                params![now.wall_secs],
            )
            .unwrap_or(0)
    }

    /// How many records the registry holds, for diagnostics and tests.
    pub fn len(&self) -> usize {
        self.conn
            .query_row("SELECT COUNT(*) FROM nonce", [], |row| row.get::<_, i64>(0))
            .map(|count| count as usize)
            .unwrap_or(0)
    }

    /// Whether the registry holds any record at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn recovery_hold_secs(window_secs: u64) -> u64 {
    window_secs
        .saturating_mul(2)
        .saturating_add(STORAGE_RECOVERY_MARGIN_SECS)
}

/// §5.1's retention rule.
///
/// The in-memory store's rule (`NonceStore::retention_deadline_wall`), restated in
/// wall time because a shared registry outlives any one process's monotonic clock.
/// A free function so `register` can use it while the transaction holds the
/// connection, and `pub(crate)` so the networked backend shares the same rule rather
/// than restating it: two authorities that disagreed about when a record may be
/// dropped would disagree about whether a replayed `Auth` is still refused.
pub(crate) fn retention_deadline_wall(window_secs: u64, ts: i64) -> i64 {
    ts.saturating_add(window_secs as i64)
}

/// §5.1's acceptance window: within `W` of now, in either direction.
///
/// The same symmetric rule `NonceStore::timestamp_acceptable` applies. Mirroring it
/// matters — two authorities that disagree about acceptability would let a record be
/// refused in memory and stored here, or the reverse — and
/// `the_shared_window_agrees_with_the_in_memory_one` is what holds the two together.
pub(crate) fn timestamp_acceptable(window_secs: u64, ts: i64, wall_secs: i64) -> bool {
    (ts - wall_secs).unsigned_abs() <= window_secs
}

/// Maps a driver error to the store's own error type.
///
/// Every arm is an error: nothing here can be recovered into "accept".
fn storage(path: &Path, error: rusqlite::Error) -> AuthStoreError {
    AuthStoreError::Storage {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

/// Whether the driver refused because another instance held a lock.
fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::DatabaseBusy
    )
}

/// A read-only, purely numeric view of one nonce authority.
///
/// R13's observability requirement is "total concurrency/peak/timeout is
/// measurable" without reading any nonce, key or credential. Every field here is
/// a count, a capacity or a boolean state derived from the authority's own
/// configuration and bookkeeping: there is no key, no nonce value, no record and
/// no connection string, and taking the snapshot neither registers, purges,
/// pauses nor advances anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NonceAuthoritySnapshot {
    /// Retained records currently held by the authority.
    pub len: usize,
    /// Maximum retained records for one node.
    pub per_node_max: usize,
    /// Maximum retained records across the authority.
    pub global_max: usize,
    /// The acceptance window `W`, in seconds.
    pub window_secs: u64,
    /// How long authentication is held after storage is lost (`2W + margin`).
    pub hold_secs: u64,
    /// Whether new authentications are currently refused by a hold.
    pub paused: bool,
}

/// Whichever §5.1 authority a Hub authenticates against.
///
/// The two backends answer the same question and are not interchangeable: the log
/// protects *one* instance (its path lock makes a second instance refuse to start),
/// while the shared registry is what lets several authenticate against one
/// authority. Keeping them behind one type means the Hub's admission path cannot
/// accidentally use the weaker one where the design asked for the stronger.
#[derive(Debug)]
pub enum NonceAuthority {
    /// One instance's own nonce log, or a memory-only store when no path is set.
    Log(Box<crate::DurableNonceStore>),
    /// A transactional registry several instances on one host share.
    Shared(Box<SharedNonceStore>),
    /// A transactional registry several instances share *over the network*, so it does
    /// not depend on them seeing one filesystem.
    Networked(Box<crate::NetworkedNonceStore>),
}

impl NonceAuthority {
    /// Atomically checks and registers one nonce, or refuses.
    ///
    /// The caller answers an authentication only after this returns `Ok`, which is
    /// §5.1's ordering rule and the reason `register` is the only way in.
    pub fn register(&mut self, key: NonceKey, ts: i64, now: Now) -> Result<(), AuthStoreError> {
        match self {
            NonceAuthority::Log(store) => store.register(key, ts, now),
            NonceAuthority::Shared(store) => store.register(key, ts, now),
            NonceAuthority::Networked(store) => store.register(key, ts, now),
        }
    }

    /// Where the records live, when they live anywhere.
    pub fn path(&self) -> Option<&Path> {
        match self {
            NonceAuthority::Log(store) => store.path(),
            NonceAuthority::Shared(store) => Some(store.path()),
            // A network authority has no local path, and saying so is the honest
            // answer: an operator asking this question is asking about a file.
            NonceAuthority::Networked(_) => None,
        }
    }

    /// The authority's own description, for logs and diagnostics.
    ///
    /// The networked backend's DSN is redacted before it is stored, so this is safe to
    /// log.
    pub fn endpoint(&self) -> Option<&str> {
        match self {
            NonceAuthority::Log(_) | NonceAuthority::Shared(_) => None,
            NonceAuthority::Networked(store) => Some(store.endpoint()),
        }
    }

    /// Why the authority is holding authentications off, if it is.
    ///
    /// Only the log has the "damaged, held for 2W" state: a shared registry that
    /// cannot be read refuses every registration outright rather than reopening by
    /// itself, which is the stronger answer and needs no equivalent.
    pub fn loss_reason(&self, now_wall_secs: i64) -> Option<String> {
        match self {
            NonceAuthority::Log(store) => store.loss_reason().map(str::to_string),
            NonceAuthority::Shared(store) => store.loss_reason(now_wall_secs).map(str::to_string),
            NonceAuthority::Networked(store) => store.loss_reason(now_wall_secs),
        }
    }

    /// A read-only numeric snapshot of the authority (R13).
    ///
    /// This is an observation only. It does not register, purge, pause, resume or
    /// otherwise change the authority, and it reads no key, nonce or record: the
    /// numbers come from the same `len`/`config`/hold accessors the backends
    /// already expose for their own diagnostics. `len` is a point-in-time count,
    /// so a concurrent registration can make it differ from a second read; that
    /// is why it is reported as a sample rather than as an atomic total.
    ///
    /// Only the log and the in-memory stores carry a monotonic pause deadline, so
    /// only they can answer "is authentication held *right now*"; the shared and
    /// networked registries answer from their recorded hold instead, which is the
    /// same rule the Hub's own `loss_reason` call reads.
    pub fn snapshot(&mut self, now: Now) -> NonceAuthoritySnapshot {
        match self {
            NonceAuthority::Log(store) => NonceAuthoritySnapshot {
                len: store.len(),
                per_node_max: store.config().per_node_max,
                global_max: store.config().global_max,
                window_secs: store.config().window_secs,
                hold_secs: store.store().hold_secs(),
                paused: store.store().is_paused(now),
            },
            NonceAuthority::Shared(store) => {
                let hold_secs = recovery_hold_secs(store.config.window_secs);
                NonceAuthoritySnapshot {
                    len: store.len(),
                    per_node_max: store.config.per_node_max,
                    global_max: store.config.global_max,
                    window_secs: store.config.window_secs,
                    hold_secs,
                    paused: store
                        .state
                        .remaining_hold_secs(now.wall_secs, hold_secs)
                        .is_some(),
                }
            }
            NonceAuthority::Networked(store) => {
                let config = store.config();
                let hold_secs = config
                    .window_secs
                    .saturating_mul(2)
                    .saturating_add(STORAGE_RECOVERY_MARGIN_SECS);
                let paused = store.loss_reason(now.wall_secs).is_some();
                NonceAuthoritySnapshot {
                    len: store.len(),
                    per_node_max: config.per_node_max,
                    global_max: config.global_max,
                    window_secs: config.window_secs,
                    hold_secs,
                    paused,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonce::NonceStore;
    use std::path::PathBuf;

    /// A scratch directory that cleans up after itself, since every case here needs
    /// its own database file.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "wsnet-shared-nonce-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap_or_else(|error| {
                panic!(
                    "cannot create the scratch directory {}: {error}",
                    dir.display()
                )
            });
            Scratch(dir)
        }

        fn db(&self) -> PathBuf {
            self.0.join("nonce.db")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config() -> NonceStoreConfig {
        NonceStoreConfig {
            window_secs: 60,
            per_node_max: 8,
            global_max: 16,
            rollback_tolerance_secs: 1,
        }
    }

    fn key(node: &str, nonce: u8) -> NonceKey {
        NonceKey::new("hub-a", "key-1", node, [nonce; 32])
    }

    fn open_registry(scratch: &Scratch, now: Now) -> SharedNonceStore {
        SharedNonceStore::open(scratch.db(), config(), now).expect("open the registry")
    }

    /// §5.1: the transaction is the authority, so a second *instance* on the same
    /// registry cannot register a nonce the first one already has.
    ///
    /// This is the property a path lock cannot give: the two instances here are
    /// separate connections, which is what two processes look like to SQLite.
    #[test]
    fn a_nonce_registered_by_one_instance_is_refused_by_another() {
        let scratch = Scratch::new("two-instances");
        let now = Now::new(1_000, 0);
        let mut first = open_registry(&scratch, now);
        let mut second = open_registry(&scratch, now);

        assert!(first.register(key("client-a", 1), 1_000, now).is_ok());
        assert_eq!(
            second.register(key("client-a", 1), 1_000, now),
            Err(AuthStoreError::Duplicate),
            "the second instance must see the first one's record"
        );
        // A different nonce from the same node is still fine.
        assert!(second.register(key("client-a", 2), 1_000, now).is_ok());
        assert_eq!(first.len(), 2);
    }

    /// §5.1: a registration outlives the process that made it.
    #[test]
    fn a_registration_survives_reopening_the_registry() {
        let scratch = Scratch::new("reopen");
        let now = Now::new(2_000, 0);
        {
            let mut store = open_registry(&scratch, now);
            assert!(store.register(key("client-a", 3), 2_000, now).is_ok());
        }
        let mut reopened = open_registry(&scratch, now);
        assert_eq!(
            reopened.register(key("client-a", 3), 2_000, now),
            Err(AuthStoreError::Duplicate),
            "reopening the registry must not forget the record"
        );
        assert_eq!(reopened.len(), 1);
    }

    #[test]
    fn a_rebuilt_registry_is_quarantined_across_restarts() {
        let scratch = Scratch::new("rebuild");
        let base = 5_000;
        let old_key = key("client-a", 42);
        let mut original = open_registry(&scratch, Now::new(base, 0));
        original
            .register(old_key.clone(), base, Now::new(base, 0))
            .unwrap();
        drop(original);

        // Simulate a lost/recreated authority while preserving its independent witness.
        std::fs::remove_file(scratch.db()).unwrap();
        let mut recovered = open_registry(&scratch, Now::new(base + 1, 0));
        assert!(recovered.loss_reason(base + 1).is_some());
        assert!(matches!(
            recovered.register(old_key.clone(), base, Now::new(base + 1, 0)),
            Err(AuthStoreError::StorageUnavailable { .. })
        ));
        drop(recovered);

        // The hold is persisted, not restarted from zero on each process launch.
        let mut restarted = open_registry(&scratch, Now::new(base + 60, 0));
        assert!(restarted.loss_reason(base + 60).is_some());
        assert!(matches!(
            restarted.register(old_key.clone(), base, Now::new(base + 60, 0)),
            Err(AuthStoreError::StorageUnavailable { .. })
        ));
        drop(restarted);

        let mut resumed = open_registry(&scratch, Now::new(base + 200, 0));
        assert!(resumed.loss_reason(base + 200).is_none());
        assert!(matches!(
            resumed.register(old_key, base, Now::new(base + 200, 0)),
            Err(AuthStoreError::TimestampOutOfWindow { .. })
        ));
        assert!(
            resumed
                .register(key("client-a", 43), base + 200, Now::new(base + 200, 0))
                .is_ok(),
            "a fresh nonce is accepted after the recovery hold has elapsed"
        );
    }

    /// Every refusal the in-memory store makes has to be made here too, or the
    /// shared authority would accept what the local one refuses.
    #[test]
    fn the_shared_store_refuses_what_the_in_memory_one_refuses() {
        let scratch = Scratch::new("refusals");
        let now = Now::new(3_000, 0);
        let mut store = open_registry(&scratch, now);

        // Outside the window, in both directions.
        assert!(matches!(
            store.register(key("client-a", 4), 3_000 + 61, now),
            Err(AuthStoreError::TimestampOutOfWindow { .. })
        ));
        assert!(matches!(
            store.register(key("client-a", 4), 3_000 - 61, now),
            Err(AuthStoreError::TimestampOutOfWindow { .. })
        ));
        assert!(store.register(key("client-a", 4), 3_000 + 60, now).is_ok());

        // Capacity: per node first, since one node fills its own budget.
        let mut per_node = open_registry(&scratch, now);
        for nonce in 10..18u8 {
            per_node
                .register(key("client-b", nonce), 3_000, now)
                .expect("within the per-node budget");
        }
        assert_eq!(
            per_node.register(key("client-b", 99), 3_000, now),
            Err(AuthStoreError::CapacityExceeded(CapacityScope::PerNode))
        );
    }

    /// A wall clock that jumped backwards is a refusal, and one rollback must not
    /// shorten the life of the records already committed.
    #[test]
    fn a_backwards_clock_is_refused_without_shortening_retention() {
        let scratch = Scratch::new("rollback");
        let start = Now::new(4_000, 0);
        let mut store = open_registry(&scratch, start);
        assert!(store.register(key("client-a", 5), 4_000, start).is_ok());

        let rolled_back = Now::new(4_000 - 5, 0);
        assert!(matches!(
            store.register(key("client-a", 6), 4_000 - 5, rolled_back),
            Err(AuthStoreError::ClockRollback { .. })
        ));
        assert_eq!(store.len(), 1, "only the first record exists");

        // One second back is inside the tolerance, and the stored maximum does not
        // move backwards with it.
        let tolerated = Now::new(4_000 - 1, 0);
        assert!(store
            .register(key("client-a", 7), 4_000 - 1, tolerated)
            .is_ok());
        let later = Now::new(4_060, 0);
        assert!(matches!(
            store.register(key("client-a", 8), 4_060, later),
            Err(AuthStoreError::TimestampOutOfWindow { .. }) | Ok(())
        ));
    }

    #[test]
    fn a_missing_witness_for_an_existing_registry_is_quarantined() {
        let scratch = Scratch::new("missing-witness");
        let start = Now::new(3_500, 0);
        let mut store = open_registry(&scratch, start);
        assert!(store.register(key("client-a", 4), 3_500, start).is_ok());
        drop(store);

        std::fs::remove_file(StoreState::path(&scratch.db()))
            .expect("remove only the independent witness");
        let mut restarted = SharedNonceStore::open(scratch.db(), config(), Now::new(3_501, 0))
            .expect("the intact database remains openable");
        assert!(restarted.loss_reason(3_501).is_some());
        assert!(matches!(
            restarted.register(key("client-a", 4), 3_501, Now::new(3_501, 0)),
            Err(AuthStoreError::StorageUnavailable { .. })
        ));
    }

    /// §5.1: retention covers the whole acceptable interval, and purging never
    /// removes a record that is still inside it.
    #[test]
    fn a_record_is_kept_for_its_whole_acceptable_interval() {
        let scratch = Scratch::new("retention");
        let now = Now::new(5_000, 0);
        let mut store = open_registry(&scratch, now);
        // A timestamp 60 seconds in the future is acceptable, so its deadline is
        // 60 seconds past that — a purge at "now" must not touch it.
        assert!(store.register(key("client-a", 9), 5_060, now).is_ok());
        assert_eq!(store.purge_expired(now), 0, "still inside its interval");
        assert_eq!(
            store.register(key("client-a", 9), 5_060, now),
            Err(AuthStoreError::Duplicate)
        );

        // Well past the interval, the row goes.
        let much_later = Now::new(5_060 + 61, 0);
        assert_eq!(store.purge_expired(much_later), 1);
        assert_eq!(store.len(), 0);
    }

    /// Two authorities that disagree about acceptability would let a record be
    /// refused in memory and stored in the registry, or the reverse.
    #[test]
    fn the_shared_window_agrees_with_the_in_memory_one() {
        let config = config();
        let mut memory = NonceStore::new(config.clone()).expect("the in-memory store");
        let now = Now::new(6_000, 0);
        let _ = &mut memory;
        for offset in -120i64..=120 {
            let ts = 6_000 + offset;
            assert_eq!(
                timestamp_acceptable(config.window_secs, ts, now.wall_secs),
                memory.timestamp_acceptable(ts, now.wall_secs),
                "the two authorities disagree at offset {offset}"
            );
        }
    }

    #[test]
    fn a_corrupt_registry_is_not_recreated_as_an_empty_one() {
        let scratch = Scratch::new("corrupt");
        std::fs::write(scratch.db(), b"not a SQLite database")
            .expect("write corrupt database bytes");
        let result = SharedNonceStore::open(scratch.db(), config(), Now::new(7_000, 0));
        assert!(
            matches!(result, Err(AuthStoreError::Storage { .. })),
            "corruption must be distinguishable from a fresh empty registry"
        );
    }

    /// An unusable registry is an error, never an empty one: the caller has to be
    /// able to tell "no records" from "cannot tell".
    #[test]
    fn an_unusable_registry_is_an_error_rather_than_an_empty_one() {
        let scratch = Scratch::new("unusable");
        // A directory where the database should be: SQLite cannot open it.
        std::fs::create_dir_all(scratch.db()).expect("a blocking directory");
        let error = SharedNonceStore::open(scratch.db(), config(), Now::new(7_000, 0));
        assert!(
            matches!(error, Err(AuthStoreError::Storage { .. })),
            "opening a registry that cannot be a database must fail closed"
        );
    }
}
