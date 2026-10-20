//! §5.1's *cross-host* shared nonce registry: one authority several Hub instances
//! register against over the network.
//!
//! The SQLite registry next door is a same-host answer, and it says so: its locking is
//! the filesystem's, so two instances that cannot see the same file — two machines, or
//! two containers with their own volumes — will each accept the same authentication.
//! That is the gap this module closes. The authority is a PostgreSQL database reached
//! over the network, and the uniqueness unit is still the nonce key itself, enforced by
//! the same kind of database constraint inside the same kind of transaction.
//!
//! Fail-closed is again the whole design. Every error path returns an error and there is
//! no in-memory fallback, because a local cache is exactly what the other instances
//! cannot see. Three decisions deserve naming because each one is easy to get wrong:
//!
//! * **A commit whose outcome is unknown is a refusal.** If the connection dies while
//!   `COMMIT` is in flight, this returns an error and the Hub refuses the
//!   authentication. Treating that as success would answer an authentication whose nonce
//!   may or may not be registered; treating it as "not registered" would let the same
//!   `Auth` be replayed. Refusing costs an honest client one retry, which §5.2's query
//!   flow already handles.
//! * **The connection lives on a thread of its own.** The synchronous `postgres` client
//!   creates a Tokio runtime internally and calls `block_on` for every statement, and
//!   `Runtime::block_on` **panics** when it is called from inside another runtime. A Hub
//!   is an async program, so connecting from `Hub::new` or registering from a request
//!   handler would panic on the first authentication: the backend would be unusable in
//!   exactly the deployment it exists for. Every statement therefore runs on a
//!   dedicated OS thread that owns the connection, and callers talk to it over a
//!   channel. (This was found by the Linux acceptance run, not by reasoning: the
//!   Windows suite skipped these cases because no server was configured.)
//! * **Schema creation is serialised with an advisory lock.** Two instances starting at
//!   the same instant both run `CREATE TABLE IF NOT EXISTS`, and PostgreSQL is not
//!   required to make that atomic: one of them can fail with a duplicate-key error on a
//!   system catalogue, which for these two instances means one Hub refuses to start.
//!   `pg_advisory_xact_lock` on a fixed key makes the second wait for the first. This
//!   was also found by the acceptance run — a child process exited 101 while its
//!   sibling succeeded.
//!
//! Blocking is deliberate and stated: the caller's *thread* blocks while the worker
//! answers, exactly as it does for the SQLite backend's `fsync`. The difference is that
//! no runtime is created on the caller's thread, so an async caller is only slowed, not
//! broken. An operator that needs the admission path to yield should size the runtime
//! for it, or terminate the authority closer to the Hub.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread::JoinHandle;
use std::time::Duration;

use postgres::{Client, NoTls};

use crate::nonce::{CapacityScope, NonceKey, NonceStoreConfig, Now, STORAGE_RECOVERY_MARGIN_SECS};
use crate::shared::{retention_deadline_wall, timestamp_acceptable};
use crate::state::StoreState;
use crate::AuthStoreError;

/// How long to wait for a TCP connection to the authority before refusing.
///
/// A Hub that cannot reach its registry must fail closed *quickly*: the alternative is
/// a blocked admission path and a listener that looks alive while answering nothing.
pub const CONNECT_TIMEOUT_SECS: u64 = 5;

/// How long a single registration transaction may take before it is abandoned.
///
/// The registration is a handful of indexed statements, so this is a liveness bound
/// rather than a throughput one, and exceeding it is a refusal.
pub const STATEMENT_TIMEOUT_MS: u64 = 5_000;

/// How long `connect` waits for the worker thread to report back.
///
/// The worker's own connect timeout is shorter, so this is the backstop for a worker
/// that died before it could answer rather than the real deadline.
const STARTUP_DEADLINE_SECS: u64 = CONNECT_TIMEOUT_SECS + 5;

/// The advisory lock key that serialises schema creation.
///
/// `"wsnetnon"` as ASCII. Advisory locks are scoped to one database, so two authorities
/// on one server do not contend, and the value is a constant rather than a hash of the
/// DSN because every instance of one deployment must agree on it.
const SCHEMA_LOCK_KEY: i64 = 0x7773_6e65_746e_6f6e;

/// One request to the thread that owns the connection.
enum Command {
    Register {
        key: NonceKey,
        ts: i64,
        now: Now,
        reply: SyncSender<Result<(), AuthStoreError>>,
    },
    Purge {
        now: Now,
        reply: SyncSender<usize>,
    },
    Len {
        reply: SyncSender<usize>,
    },
    Reachable {
        reply: SyncSender<bool>,
    },
    /// The server-side backend this connection is using, for diagnostics.
    BackendPid {
        reply: SyncSender<Option<i32>>,
    },
}

/// A registry several Hub instances authenticate against, backed by PostgreSQL.
///
/// The connection is owned by a thread this struct starts, not by the caller: see the
/// module docs for why. `FOR UPDATE` on the single `store_state` row is what makes
/// "check and register" one atomic step across *hosts* — every registration takes that
/// row's lock first, so the capacity counts and the duplicate check cannot interleave,
/// and the primary key is the second line of defence rather than the only one.
pub struct NetworkedNonceStore {
    /// The worker's mailbox. Dropping this is how the worker is told to stop.
    commands: Sender<Command>,
    /// The worker thread, joined on drop so no statement outlives the store.
    worker: Option<JoinHandle<()>>,
    /// Where the authority is, for error messages. The DSN can contain a password, so
    /// only the host and database are kept — see [`redact_dsn`].
    endpoint: String,
    config: NonceStoreConfig,
    witness: Option<PathBuf>,
}

/// The hand-written `Debug` that keeps the connection string out of logs.
///
/// The connection is on another thread and has no `Debug` at all, and the derived impl
/// would print the DSN's password if it did. This prints the redacted endpoint and the
/// rules instead, which is what a diagnostic actually needs.
impl std::fmt::Debug for NetworkedNonceStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkedNonceStore")
            .field("endpoint", &self.endpoint)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl NetworkedNonceStore {
    /// Connects to the authority and makes sure the schema exists.
    ///
    /// The schema is created if absent and never recreated: `CREATE TABLE IF NOT EXISTS`
    /// leaves an existing registry exactly as it is, which matters because recreating it
    /// would silently discard the records standing between a replayed `Auth` and an
    /// accepted one. An unreachable or unauthorised authority is an error, never a
    /// fallback.
    ///
    /// The connection is opened on a dedicated thread, so this is safe to call from
    /// inside a Tokio runtime — which is where a Hub calls it. See the module docs.
    pub fn connect(dsn: &str, config: NonceStoreConfig, now: Now) -> Result<Self, AuthStoreError> {
        Self::connect_inner(dsn, config, now, None)
    }

    /// Connects with a durable local recovery witness at `witness_base_path` (the
    /// state file is stored at the existing `.state` sidecar suffix).
    pub fn connect_with_witness(
        dsn: &str,
        config: NonceStoreConfig,
        now: Now,
        witness_base_path: impl AsRef<Path>,
    ) -> Result<Self, AuthStoreError> {
        Self::connect_inner(
            dsn,
            config,
            now,
            Some(witness_base_path.as_ref().to_path_buf()),
        )
    }

    fn connect_inner(
        dsn: &str,
        config: NonceStoreConfig,
        now: Now,
        witness: Option<PathBuf>,
    ) -> Result<Self, AuthStoreError> {
        let endpoint = redact_dsn(dsn);
        let (commands, mailbox) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread_dsn = dsn.to_string();
        let thread_endpoint = endpoint.clone();
        // The worker owns its own copy of the rules: it applies them on its own thread,
        // and this struct keeps one for diagnostics.
        let thread_config = config.clone();
        let thread_witness = witness.clone();
        let worker = std::thread::Builder::new()
            .name("wsnet-nonce-pg".to_string())
            .spawn(move || {
                worker_main(
                    &thread_dsn,
                    thread_config,
                    now,
                    thread_endpoint,
                    thread_witness,
                    &ready_tx,
                    &mailbox,
                )
            })
            .map_err(|error| storage(&endpoint, &error))?;

        // The worker reports whether the authority was reachable *before* this returns,
        // because a Hub that cannot reach its registry must refuse to start rather than
        // come up and then fail every authentication.
        match ready_rx.recv_timeout(Duration::from_secs(STARTUP_DEADLINE_SECS)) {
            Ok(Ok(())) => Ok(NetworkedNonceStore {
                commands,
                worker: Some(worker),
                endpoint,
                config,
                witness,
            }),
            Ok(Err(error)) => {
                let _ = worker.join();
                Err(error)
            }
            Err(_) => {
                let _ = worker.join();
                Err(AuthStoreError::Storage {
                    path: endpoint,
                    message: format!(
                        "the nonce authority did not answer within {STARTUP_DEADLINE_SECS} s"
                    ),
                })
            }
        }
    }

    /// Where the authority is, with any credentials removed.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The rules this registry enforces, for diagnostics.
    pub fn config(&self) -> NonceStoreConfig {
        self.config.clone()
    }

    /// Why new authentications are held, if the local witness records a loss.
    pub fn loss_reason(&self, now_wall_secs: i64) -> Option<String> {
        let path = self.witness.as_deref()?;
        let state = StoreState::load(path).ok().flatten()?;
        state
            .is_held(
                now_wall_secs,
                self.config
                    .window_secs
                    .saturating_mul(2)
                    .saturating_add(STORAGE_RECOVERY_MARGIN_SECS),
            )
            .then(|| state.reason.clone())
            .flatten()
    }

    /// Sends one command and waits for its answer.
    ///
    /// A dead worker is an error, never a default: "the connection thread went away" must
    /// not read as "the nonce is free".
    fn ask<T>(&self, build: impl FnOnce(SyncSender<T>) -> Command) -> Result<T, AuthStoreError> {
        let (reply, answer) = mpsc::sync_channel(1);
        self.commands
            .send(build(reply))
            .map_err(|_| self.worker_gone())?;
        answer.recv().map_err(|_| self.worker_gone())
    }

    /// The error for a worker that is no longer there.
    fn worker_gone(&self) -> AuthStoreError {
        AuthStoreError::Storage {
            path: self.endpoint.clone(),
            message: "the nonce authority's connection thread is gone".to_string(),
        }
    }

    /// Registers one nonce, or refuses.
    ///
    /// Everything §5.1 asks for happens inside one transaction on the authority: the
    /// window check, the clock check, the capacity budgets, the expiry sweep and the
    /// insert. A refusal leaves the database exactly as it was, and `Ok` means the
    /// transaction **committed** — which is what lets the caller answer the
    /// authentication.
    pub fn register(&mut self, key: NonceKey, ts: i64, now: Now) -> Result<(), AuthStoreError> {
        self.ask(|reply| Command::Register {
            key,
            ts,
            now,
            reply,
        })?
    }

    /// Drops records whose acceptable interval has passed. Returns how many went.
    pub fn purge_expired(&mut self, now: Now) -> usize {
        self.ask(|reply| Command::Purge { now, reply }).unwrap_or(0)
    }

    /// How many records the registry holds, for diagnostics and tests.
    pub fn len(&mut self) -> usize {
        self.ask(|reply| Command::Len { reply }).unwrap_or(0)
    }

    /// Whether the registry holds any record at all.
    pub fn is_empty(&mut self) -> bool {
        self.len() == 0
    }

    /// Whether the authority is still reachable, for diagnostics.
    ///
    /// A false answer does not change any decision — every path already fails closed —
    /// it only lets an operator tell "the registry is refusing this nonce" from "the
    /// registry is gone".
    pub fn is_reachable(&mut self) -> bool {
        self.ask(|reply| Command::Reachable { reply })
            .unwrap_or(false)
    }

    /// The PostgreSQL backend pid this Hub is authenticated as, when reachable.
    ///
    /// Diagnostics only, and deliberately narrow: it is what lets an operator (or this
    /// crate's own acceptance) look *this* connection up in `pg_stat_activity` and, if
    /// they mean to, terminate exactly it — without touching the other instances' sockets
    /// by name or by guessing. It answers `None` when the authority cannot be reached.
    pub fn backend_pid(&mut self) -> Option<i32> {
        self.ask(|reply| Command::BackendPid { reply })
            .ok()
            .flatten()
    }
}

impl Drop for NetworkedNonceStore {
    /// Stops the worker and waits for it.
    ///
    /// Dropping the mailbox is the signal; the join is what guarantees a statement
    /// cannot still be committing after the store is gone. The worker answers nothing
    /// once its caller is gone, so this cannot wait on a reply.
    fn drop(&mut self) {
        let (dead, _) = mpsc::channel();
        // Replace the real mailbox with one that is dropped immediately, which
        // disconnects the worker's `recv`.
        let commands = std::mem::replace(&mut self.commands, dead);
        drop(commands);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn reconcile_witness(
    client: &mut Client,
    endpoint: &str,
    path: Option<&Path>,
    window_secs: u64,
    now: Now,
) -> Result<(), AuthStoreError> {
    let Some(path) = path else { return Ok(()) };
    let actual: i64 = client
        .query_one("SELECT initialized_at FROM store_state WHERE id = 1", &[])
        .map_err(|error| storage(endpoint, &error))?
        .get(0);
    let loaded = StoreState::load(path).map_err(|message| AuthStoreError::Storage {
        path: StoreState::path(path).display().to_string(),
        message: format!("cannot trust nonce recovery witness: {message}"),
    })?;
    let had_witness = loaded.is_some();
    let mut state = loaded.unwrap_or_else(|| StoreState::fresh(actual));
    if !had_witness || state.initialized_at != actual {
        let reason = "PostgreSQL nonce authority was missing or rebuilt";
        state.quarantine(now.wall_secs, reason.to_string());
        state.initialized_at = actual;
        tracing::warn!(
            endpoint,
            reason,
            "PostgreSQL nonce authority is quarantined; refusing new authentications"
        );
    }
    if state
        .remaining_hold_secs(
            now.wall_secs,
            window_secs
                .saturating_mul(2)
                .saturating_add(STORAGE_RECOVERY_MARGIN_SECS),
        )
        .is_none()
    {
        state.clear_quarantine();
    }
    state.save(path)
}

fn witness_hold(
    path: Option<&Path>,
    window_secs: u64,
    now: Now,
) -> Result<Option<u64>, AuthStoreError> {
    let Some(path) = path else { return Ok(None) };
    let state = StoreState::load(path).map_err(|message| AuthStoreError::Storage {
        path: StoreState::path(path).display().to_string(),
        message: format!("cannot trust nonce recovery witness: {message}"),
    })?;
    Ok(state.and_then(|state| {
        state.remaining_hold_secs(
            now.wall_secs,
            window_secs
                .saturating_mul(2)
                .saturating_add(STORAGE_RECOVERY_MARGIN_SECS),
        )
    }))
}

/// The thread that owns the connection and answers commands until the mailbox closes.
///
/// The connection is **re-established on demand**, never held as a precondition. A
/// `postgres::Client` does not reconnect by itself, so an authority that restarts — or a
/// network blip, or an idle-session timeout — used to leave the Hub refusing every
/// authentication for the rest of its life while the database was perfectly healthy
/// again. Nothing in the design wants that: the store's promise is fail-**closed**, not
/// fail-**forever**. So a failed statement drops the connection, and the next command
/// tries to open a new one; if that fails too, the command is still answered with a
/// refusal.
///
/// Note what is *not* here: no retry of the *command* that failed. A registration whose
/// connection died mid-transaction has an unknown outcome, and re-running it could turn a
/// committed record into an `Ok` — the same rule the transaction itself follows.
fn worker_main(
    dsn: &str,
    config: NonceStoreConfig,
    now: Now,
    endpoint: String,
    witness: Option<PathBuf>,
    ready: &Sender<Result<(), AuthStoreError>>,
    mailbox: &Receiver<Command>,
) {
    let mut client =
        match open_authority(dsn, &endpoint, now, witness.as_deref(), config.window_secs) {
            Ok(client) => client,
            Err(error) => {
                let _ = ready.send(Err(error));
                return;
            }
        };
    if ready.send(Ok(())).is_err() {
        return;
    }

    while let Ok(command) = mailbox.recv() {
        match command {
            Command::Register {
                key,
                ts,
                now,
                reply,
            } => {
                let outcome = match connected(
                    &mut client,
                    dsn,
                    &endpoint,
                    now,
                    witness.as_deref(),
                    config.window_secs,
                ) {
                    Ok(client) => match reconcile_witness(
                        client,
                        &endpoint,
                        witness.as_deref(),
                        config.window_secs,
                        now,
                    ) {
                        Err(error) => Err(error),
                        Ok(()) => match witness_hold(witness.as_deref(), config.window_secs, now) {
                            Ok(Some(remaining)) => Err(AuthStoreError::StorageUnavailable {
                                resume_at_ms: now
                                    .monotonic_ms
                                    .saturating_add(remaining.saturating_mul(1_000)),
                            }),
                            Err(error) => Err(error),
                            Ok(None) => register_once(client, &config, &endpoint, key, ts, now),
                        },
                    },
                    Err(error) => Err(error),
                };
                if reply.send(outcome).is_err() {
                    return;
                }
            }
            Command::Purge { now, reply } => {
                let removed = match connected(
                    &mut client,
                    dsn,
                    &endpoint,
                    now,
                    witness.as_deref(),
                    config.window_secs,
                ) {
                    Ok(client) => client
                        .execute(
                            "DELETE FROM nonce WHERE retain_until_wall <= $1",
                            &[&now.wall_secs],
                        )
                        .map_or(0, |removed| removed as usize),
                    Err(_) => 0,
                };
                if reply.send(removed).is_err() {
                    return;
                }
            }
            Command::Len { reply } => {
                let len = match connected(
                    &mut client,
                    dsn,
                    &endpoint,
                    now,
                    witness.as_deref(),
                    config.window_secs,
                ) {
                    Ok(client) => client
                        .query_one("SELECT COUNT(*) FROM nonce", &[])
                        .map(|row| row.get::<_, i64>(0) as usize)
                        .unwrap_or(0),
                    Err(_) => 0,
                };
                if reply.send(len).is_err() {
                    return;
                }
            }
            Command::Reachable { reply } => {
                // This is where an operator's "is the authority back?" question is
                // answered, so it is exactly where a reconnect must be attempted.
                let reachable = match connected(
                    &mut client,
                    dsn,
                    &endpoint,
                    now,
                    witness.as_deref(),
                    config.window_secs,
                ) {
                    Ok(client) => client.simple_query("SELECT 1").is_ok(),
                    Err(_) => false,
                };
                if reply.send(reachable).is_err() {
                    return;
                }
            }
            Command::BackendPid { reply } => {
                let pid = match connected(
                    &mut client,
                    dsn,
                    &endpoint,
                    now,
                    witness.as_deref(),
                    config.window_secs,
                ) {
                    Ok(client) => client
                        .query_one("SELECT pg_backend_pid()", &[])
                        .ok()
                        .map(|row| row.get::<_, i32>(0)),
                    Err(_) => None,
                };
                if reply.send(pid).is_err() {
                    return;
                }
            }
        }
    }
}

/// Returns a live connection, opening a new one if the old one is gone or closed.
///
/// A caller that sees `Err` must refuse. A caller that sees `Ok` may still see the
/// statement fail, in which case the connection is dropped so the *next* command
/// reconnects instead of inheriting a half-open socket.
fn connected<'a>(
    slot: &'a mut Client,
    dsn: &str,
    endpoint: &str,
    now: Now,
    witness: Option<&Path>,
    window_secs: u64,
) -> Result<&'a mut Client, AuthStoreError> {
    if !slot.is_closed() {
        return Ok(slot);
    }
    let replacement = open_authority(dsn, endpoint, now, witness, window_secs)?;
    *slot = replacement;
    Ok(slot)
}

/// Opens the connection and makes sure the schema exists.
fn open_authority(
    dsn: &str,
    endpoint: &str,
    now: Now,
    witness: Option<&Path>,
    window_secs: u64,
) -> Result<Client, AuthStoreError> {
    let witness_state = match witness {
        Some(path) => Some(
            StoreState::load(path).map_err(|message| AuthStoreError::Storage {
                path: StoreState::path(path).display().to_string(),
                message: format!("cannot trust nonce recovery witness: {message}"),
            })?,
        ),
        None => None,
    };
    let prior_witness = witness_state.clone().flatten();
    let pg_config = dsn
        .parse::<postgres::Config>()
        .map_err(|error| storage(endpoint, &error))?;
    let mut pg_config = pg_config;
    pg_config.connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS));
    // Keep operator-supplied startup options (for example a scoped search_path) while
    // enforcing the driver's own timeouts. Replacing options here silently discarded
    // DSN-level isolation settings and could make tests or deployments hit public tables.
    let options = format!(
        "{} -c statement_timeout={STATEMENT_TIMEOUT_MS} -c lock_timeout={STATEMENT_TIMEOUT_MS}",
        pg_config.get_options().unwrap_or_default()
    );
    pg_config.options(&options);
    let mut client = pg_config
        .connect(NoTls)
        .map_err(|error| storage(endpoint, &error))?;

    // Two instances starting at the same instant would otherwise both run the DDL below,
    // and `CREATE TABLE IF NOT EXISTS` is not atomic against itself: PostgreSQL can
    // report a duplicate key on a system catalogue for the loser, which makes one Hub
    // refuse to start. The advisory lock is transaction-scoped, so it is released by the
    // commit rather than by anything this code has to remember to do.
    let mut tx = client
        .transaction()
        .map_err(|error| storage(endpoint, &error))?;
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&SCHEMA_LOCK_KEY])
        .map_err(|error| storage(endpoint, &error))?;
    tx.batch_execute(
        "CREATE TABLE IF NOT EXISTS nonce (
             hub_id   TEXT    NOT NULL,
             key_id   TEXT    NOT NULL,
             node_id  TEXT    NOT NULL,
             nonce    BYTEA   NOT NULL,
             ts       BIGINT  NOT NULL,
             retain_until_wall BIGINT NOT NULL,
             PRIMARY KEY (hub_id, key_id, node_id, nonce)
         );
         CREATE INDEX IF NOT EXISTS nonce_expiry ON nonce (retain_until_wall);
         CREATE INDEX IF NOT EXISTS nonce_node ON nonce (hub_id, node_id);
         CREATE TABLE IF NOT EXISTS store_state (
             id             INTEGER PRIMARY KEY CHECK (id = 1),
             initialized_at BIGINT NOT NULL,
             last_wall_secs BIGINT NOT NULL
         );",
    )
    .map_err(|error| storage(endpoint, &error))?;
    tx.commit().map_err(|error| storage(endpoint, &error))?;

    let before_init: Option<i64> = client
        .query_opt("SELECT initialized_at FROM store_state WHERE id = 1", &[])
        .map_err(|error| storage(endpoint, &error))?
        .map(|row| row.get(0));
    client
        .execute(
            "INSERT INTO store_state (id, initialized_at, last_wall_secs)
             VALUES (1, $1, $2)
             ON CONFLICT (id) DO NOTHING",
            &[&now.wall_secs, &now.wall_secs],
        )
        .map_err(|error| storage(endpoint, &error))?;

    if let Some(path) = witness {
        let actual: i64 = client
            .query_one("SELECT initialized_at FROM store_state WHERE id = 1", &[])
            .map_err(|error| storage(endpoint, &error))?
            .get(0);
        let had_witness = prior_witness.is_some();
        let mut state = prior_witness.unwrap_or_else(|| StoreState::fresh(actual));
        if (had_witness && (before_init != Some(actual) || state.initialized_at != actual))
            || (!had_witness && before_init.is_some())
        {
            let reason = "PostgreSQL nonce authority was missing or rebuilt, or lacked its witness";
            state.quarantine(now.wall_secs, reason.to_string());
            tracing::warn!(
                endpoint,
                reason,
                "PostgreSQL nonce authority is quarantined; refusing new authentications"
            );
        }
        state.initialized_at = actual;
        if state
            .remaining_hold_secs(
                now.wall_secs,
                window_secs
                    .saturating_mul(2)
                    .saturating_add(STORAGE_RECOVERY_MARGIN_SECS),
            )
            .is_none()
        {
            state.clear_quarantine();
        }
        state.save(path)?;
    }
    Ok(client)
}

/// One registration transaction, on the worker's thread.
fn register_once(
    client: &mut Client,
    config: &NonceStoreConfig,
    endpoint: &str,
    key: NonceKey,
    ts: i64,
    now: Now,
) -> Result<(), AuthStoreError> {
    let window_secs = config.window_secs;
    let rollback_tolerance_secs = config.rollback_tolerance_secs;
    let global_max = config.global_max;
    let per_node_max = config.per_node_max;

    let mut tx = client
        .transaction()
        .map_err(|error| storage(endpoint, &error))?;

    // The serialisation point. Every registration locks this one row for the whole
    // transaction, so two instances on two hosts cannot both count the table, both find
    // room, and both insert; the loser waits here and then sees the winner's row.
    // `READ COMMITTED` (the default) re-reads this row after the wait, which is what
    // makes the lock useful rather than decorative.
    let last_wall: i64 = tx
        .query_one(
            "SELECT last_wall_secs FROM store_state WHERE id = 1 FOR UPDATE",
            &[],
        )
        .map_err(|error| storage(endpoint, &error))?
        .get(0);

    // The window rule is the in-memory store's, shared rather than restated: a timestamp
    // too far from now is refused instead of stored, because storing it would create a
    // record whose retention deadline is meaningless.
    if !timestamp_acceptable(window_secs, ts, now.wall_secs) {
        return Err(AuthStoreError::TimestampOutOfWindow {
            ts,
            now: now.wall_secs,
            window: window_secs,
        });
    }
    // A backwards wall clock makes every retention deadline suspect. The stored maximum
    // is *not* moved backwards, so one rollback cannot shorten the life of records that
    // are already committed.
    if now.wall_secs < last_wall - rollback_tolerance_secs {
        return Err(AuthStoreError::ClockRollback {
            last: last_wall,
            now: now.wall_secs,
        });
    }

    // Only records whose entire acceptable interval has passed are dropped, and the
    // deadline is wall-based because the registry outlives any one process's monotonic
    // clock.
    tx.execute(
        "DELETE FROM nonce WHERE retain_until_wall <= $1",
        &[&now.wall_secs],
    )
    .map_err(|error| storage(endpoint, &error))?;

    let existing: Option<i64> = tx
        .query_opt(
            "SELECT ts FROM nonce
             WHERE hub_id = $1 AND key_id = $2 AND node_id = $3 AND nonce = $4",
            &[
                &key.hub_id,
                &key.key_id,
                &key.node_id,
                &key.nonce.as_slice(),
            ],
        )
        .map_err(|error| storage(endpoint, &error))?
        .map(|row| row.get(0));
    if existing.is_some() {
        return Err(AuthStoreError::Duplicate);
    }

    let total: i64 = tx
        .query_one("SELECT COUNT(*) FROM nonce", &[])
        .map_err(|error| storage(endpoint, &error))?
        .get(0);
    if total as usize >= global_max {
        return Err(AuthStoreError::CapacityExceeded(CapacityScope::Global));
    }
    let per_node: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM nonce WHERE hub_id = $1 AND node_id = $2",
            &[&key.hub_id, &key.node_id],
        )
        .map_err(|error| storage(endpoint, &error))?
        .get(0);
    if per_node as usize >= per_node_max {
        return Err(AuthStoreError::CapacityExceeded(CapacityScope::PerNode));
    }

    let retain_until_wall = retention_deadline_wall(window_secs, ts);
    // `INSERT` rather than an upsert: a duplicate must fail, and the primary key is the
    // authority on what a duplicate is. Two hosts racing here cannot both succeed — the
    // loser either blocks on the state row above, or fails this constraint, and either
    // way one of them is told `Duplicate`.
    tx.execute(
        "INSERT INTO nonce (hub_id, key_id, node_id, nonce, ts, retain_until_wall)
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &key.hub_id,
            &key.key_id,
            &key.node_id,
            &key.nonce.as_slice(),
            &ts,
            &retain_until_wall,
        ],
    )
    .map_err(|error| {
        if unique_violation(&error) {
            AuthStoreError::Duplicate
        } else {
            storage(endpoint, &error)
        }
    })?;

    tx.execute(
        "UPDATE store_state SET last_wall_secs = $1 WHERE id = 1",
        &[&last_wall.max(now.wall_secs)],
    )
    .map_err(|error| storage(endpoint, &error))?;

    // The commit is the answer. An error here — including a connection lost with the
    // outcome unknown — is a refusal, never a success: see the module docs.
    tx.commit().map_err(|error| storage(endpoint, &error))
}

/// Whether the server refused the insert because the row already exists.
fn unique_violation(error: &postgres::Error) -> bool {
    error.code().is_some_and(|code| code.code() == "23505")
}

/// Maps a driver error to the store's own error type.
///
/// Every arm is an error: nothing here can be recovered into "accept". The bound is
/// `Display` alone rather than `Display + Debug`: `postgres::Error` is both, but a
/// `dyn Display + Debug` trait object is not a thing, and `Display` is what the message
/// needs.
fn storage(endpoint: &str, error: &dyn std::fmt::Display) -> AuthStoreError {
    AuthStoreError::Storage {
        path: endpoint.to_string(),
        message: error.to_string(),
    }
}

/// A DSN with any password removed, for logs and error messages.
///
/// An operator's connection string routinely carries a password, and the store's error
/// type is displayed on the refusal path — which means it ends up in logs. Only the
/// host, port and database survive; everything else becomes `…`.
pub fn redact_dsn(dsn: &str) -> String {
    // A DSN is either a URI (`postgresql://user:pw@host:port/db?opts`) or a keyword
    // string (`host=… user=… password=…`). Both are handled by name rather than by
    // position, because a regex over the whole string is how a password ends up in a
    // log next to the word it was hiding behind.
    if let Some(rest) = dsn
        .strip_prefix("postgresql://")
        .or_else(|| dsn.strip_prefix("postgres://"))
    {
        let (credentials, tail) = match rest.split_once('@') {
            Some((credentials, tail)) => (Some(credentials), tail),
            None => (None, rest),
        };
        let user = credentials
            .and_then(|credentials| credentials.split(':').next())
            .unwrap_or("");
        let (host, rest) = tail.split_once('/').unwrap_or((tail, ""));
        let database = rest.split(['?', '#']).next().unwrap_or("");
        return format!("postgresql://{user}@{host}/{database}");
    }
    dsn.split_whitespace()
        .filter_map(|pair| {
            let (name, _) = pair.split_once('=')?;
            match name.to_ascii_lowercase().as_str() {
                "host" | "hostaddr" | "port" | "dbname" | "user" => Some(pair.to_string()),
                // Named and dropped rather than printed: this is the whole point of the
                // function. `sslpassword` is the same idea under a different key.
                "password" | "sslpassword" => Some(format!("{name}=…")),
                _ => None,
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether a DSN names a host that is *not* this machine, so a Hub can warn that its
/// registry traffic is unencrypted on the wire.
///
/// The backend speaks `NoTls`: PostgreSQL's own TLS support is not wired up here, so a
/// DSN that crosses a network carries credentials and nonces in the clear. Saying so at
/// startup is the honest half of shipping it; the alternative — refusing every remote DSN
/// — would make the cross-host authority unusable for the deployment it exists for.
pub fn is_remote_dsn(dsn: &str) -> bool {
    let host = if let Some(rest) = dsn
        .strip_prefix("postgresql://")
        .or_else(|| dsn.strip_prefix("postgres://"))
    {
        let tail = rest.split_once('@').map_or(rest, |(_, tail)| tail);
        tail.split(['/', '?', '#']).next().unwrap_or("")
    } else {
        dsn.split_whitespace()
            .find_map(|pair| {
                let (name, value) = pair.split_once('=')?;
                matches!(name.to_ascii_lowercase().as_str(), "host" | "hostaddr").then_some(value)
            })
            .unwrap_or("")
    };
    let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
    if host.is_empty() {
        // No host named means a Unix socket, which is local by construction.
        return false;
    }
    if host.starts_with('/') {
        // A path is a Unix socket too, which is how a local PostgreSQL is usually
        // reached: `host=/var/run/postgresql`.
        return false;
    }
    let host = host.trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    // Anything that is not an address is a name, and a name could resolve anywhere, so
    // it is treated as remote: the warning is the conservative direction.
    match host.parse::<std::net::IpAddr>() {
        Ok(address) => !address.is_loopback(),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DSN is redacted by name, in both spellings, before it can reach a log.
    #[test]
    fn a_dsn_loses_its_password_before_it_is_reported() {
        let uri =
            redact_dsn("postgresql://wsnet:sup3rsecret@db.internal:5432/nonces?sslmode=require");
        assert!(
            !uri.contains("sup3rsecret"),
            "the password must not survive redaction: {uri}"
        );
        assert!(
            uri.contains("db.internal:5432"),
            "the endpoint is still useful: {uri}"
        );
        assert!(uri.contains("nonces"), "the database is still named: {uri}");

        let keywords =
            redact_dsn("host=10.0.0.5 port=5432 dbname=nonces user=wsnet password=sup3rsecret");
        assert!(
            !keywords.contains("sup3rsecret"),
            "a keyword DSN must be redacted too: {keywords}"
        );
        assert!(keywords.contains("host=10.0.0.5"));
        assert!(keywords.contains("port=5432"));

        // A DSN with no password is passed through usefully rather than emptied.
        assert_eq!(redact_dsn("host=localhost"), "host=localhost");
        assert_eq!(
            redact_dsn("postgresql://localhost/nonces"),
            "postgresql://@localhost/nonces"
        );
    }

    /// The local/remote distinction is what the startup warning hangs on, so each of the
    /// shapes an operator might write is pinned — including the ones that only *look*
    /// local: a Unix socket has no host, and a name could resolve anywhere.
    #[test]
    fn the_remote_warning_only_fires_for_a_remote_host() {
        assert!(!is_remote_dsn("postgresql://localhost/nonces"));
        assert!(!is_remote_dsn("postgresql://user@127.0.0.1:5432/nonces"));
        assert!(!is_remote_dsn("postgresql://user@[::1]:5432/nonces"));
        assert!(!is_remote_dsn("host=/var/run/postgresql dbname=nonces"));
        assert!(!is_remote_dsn("host=localhost"));

        assert!(is_remote_dsn(
            "postgresql://user:pw@db.internal:5432/nonces"
        ));
        assert!(is_remote_dsn("postgresql://user@10.0.0.5/nonces"));
        assert!(is_remote_dsn("host=10.0.0.5 port=5432"));
    }
}
