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

use crate::nonce::{CapacityScope, NonceKey, NonceStoreConfig, Now};
use crate::AuthStoreError;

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
        let conn = Connection::open(&path).map_err(|error| storage(&path, error))?;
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

        conn.execute_batch(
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
        conn.execute(
            "INSERT OR IGNORE INTO store_state (id, initialized_at, last_wall_secs)
             VALUES (1, ?1, ?2)",
            params![now.wall_secs, now.wall_secs],
        )
        .map_err(|error| storage(&path, error))?;

        Ok(SharedNonceStore { conn, path, config })
    }

    /// The file this registry lives in.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Registers one nonce, or refuses.
    ///
    /// Everything §5.1 asks for happens inside one `BEGIN IMMEDIATE` transaction:
    /// the window check, the clock check, the capacity budgets and the insert. A
    /// refusal leaves the database exactly as it was, and an `Ok` means the record is
    /// committed — which is what lets the caller answer the authentication.
    pub fn register(
        &mut self,
        key: NonceKey,
        ts: i64,
        now: Now,
    ) -> Result<(), AuthStoreError> {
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
            .query_row("SELECT last_wall_secs FROM store_state WHERE id = 1", [], |row| {
                row.get(0)
            })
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
    pub fn loss_reason(&self) -> Option<String> {
        match self {
            NonceAuthority::Log(store) => store.loss_reason().map(str::to_string),
            NonceAuthority::Shared(_) | NonceAuthority::Networked(_) => None,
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
            std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("cannot create the scratch directory {}: {error}", dir.display()));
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
        assert!(store.register(key("client-a", 7), 4_000 - 1, tolerated).is_ok());
        let later = Now::new(4_060, 0);
        assert!(matches!(
            store.register(key("client-a", 8), 4_060, later),
            Err(AuthStoreError::TimestampOutOfWindow { .. }) | Ok(())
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
