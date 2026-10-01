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
//! cannot see. Two answers deserve naming because they are the ones that are easy to get
//! wrong:
//!
//! * **A commit whose outcome is unknown is a refusal.** If the connection dies while
//!   `COMMIT` is in flight, this returns an error and the Hub refuses the
//!   authentication. Treating that as success would answer an authentication whose
//!   nonce may or may not be registered; treating it as "not registered" would let the
//!   same `Auth` be replayed. Refusing costs an honest client one retry, which §5.2's
//!   query flow already handles.
//! * **A full registry refuses rather than evicts.** §5.1 wants a bounded set, and
//!   evicting a live record to make room is the same as forgetting a replay.
//!
//! Blocking is deliberate and stated: the driver is the synchronous `postgres` client,
//! matching the SQLite backend and the Hub's existing admission path. A caller inside an
//! async runtime must therefore budget for the connect and statement timeouts configured
//! here rather than assuming the call is instant — [`NetworkedNonceStore::connect`]'s
//! timeouts exist so a dead authority fails fast instead of hanging a Hub.

use std::time::Duration;

use postgres::{Client, NoTls};

use crate::nonce::{CapacityScope, NonceKey, NonceStoreConfig, Now};
use crate::shared::{retention_deadline_wall, timestamp_acceptable};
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

/// A registry several Hub instances authenticate against, backed by PostgreSQL.
///
/// `FOR UPDATE` on the single `store_state` row is what makes "check and register" one
/// atomic step across *hosts*: every registration takes that row's lock first, so the
/// capacity counts and the duplicate check cannot interleave, and the primary key is the
/// second line of defence rather than the only one.
pub struct NetworkedNonceStore {
    client: Client,
    /// Where the authority is, for error messages. The DSN can contain a password, so
    /// only the host and database are kept — see [`redact_dsn`].
    endpoint: String,
    config: NonceStoreConfig,
}

/// The hand-written `Debug` that keeps the connection string out of logs.
///
/// `Client` has no `Debug`, and the derived impl would print the DSN's password if it
/// did. This prints the redacted endpoint and the rules instead, which is what a
/// diagnostic actually needs.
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
    pub fn connect(
        dsn: &str,
        config: NonceStoreConfig,
        now: Now,
    ) -> Result<Self, AuthStoreError> {
        let endpoint = redact_dsn(dsn);
        let pg_config = dsn.parse::<postgres::Config>().map_err(|error| storage(&endpoint, &error))?;
        let mut pg_config = pg_config;
        pg_config.connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS));
        // A dead authority must fail fast: a blocked admission path looks like a live
        // listener that answers nothing, which is worse than a refusal.
        let options = format!(
            "-c statement_timeout={STATEMENT_TIMEOUT_MS} -c lock_timeout={STATEMENT_TIMEOUT_MS}"
        );
        pg_config.options(&options);
        let mut client = pg_config
            .connect(NoTls)
            .map_err(|error| storage(&endpoint, &error))?;

        client
            .batch_execute(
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
            .map_err(|error| storage(&endpoint, &error))?;
        client
            .execute(
                "INSERT INTO store_state (id, initialized_at, last_wall_secs)
                 VALUES (1, $1, $2)
                 ON CONFLICT (id) DO NOTHING",
                &[&now.wall_secs, &now.wall_secs],
            )
            .map_err(|error| storage(&endpoint, &error))?;

        Ok(NetworkedNonceStore {
            client,
            endpoint,
            config,
        })
    }

    /// Where the authority is, with any credentials removed.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Registers one nonce, or refuses.
    ///
    /// Everything §5.1 asks for happens inside one transaction: the window check, the
    /// clock check, the capacity budgets, the expiry sweep and the insert. A refusal
    /// leaves the database exactly as it was, and `Ok` means the transaction
    /// **committed** — which is what lets the caller answer the authentication.
    pub fn register(
        &mut self,
        key: NonceKey,
        ts: i64,
        now: Now,
    ) -> Result<(), AuthStoreError> {
        let window_secs = self.config.window_secs;
        let rollback_tolerance_secs = self.config.rollback_tolerance_secs;
        let global_max = self.config.global_max;
        let per_node_max = self.config.per_node_max;
        let endpoint = self.endpoint.clone();

        let mut tx = self
            .client
            .transaction()
            .map_err(|error| storage(&endpoint, &error))?;

        // The serialisation point. Every registration locks this one row for the whole
        // transaction, so two instances on two hosts cannot both count the table, both
        // find room, and both insert; the loser waits here and then sees the winner's
        // row. `READ COMMITTED` (the default) re-reads this row after the wait, which is
        // what makes the lock useful rather than decorative.
        let last_wall: i64 = tx
            .query_one(
                "SELECT last_wall_secs FROM store_state WHERE id = 1 FOR UPDATE",
                &[],
            )
            .map_err(|error| storage(&endpoint, &error))?
            .get(0);

        // The window rule is the in-memory store's, shared rather than restated: a
        // timestamp too far from now is refused instead of stored, because storing it
        // would create a record whose retention deadline is meaningless.
        if !timestamp_acceptable(window_secs, ts, now.wall_secs) {
            return Err(AuthStoreError::TimestampOutOfWindow {
                ts,
                now: now.wall_secs,
                window: window_secs,
            });
        }
        // A backwards wall clock makes every retention deadline suspect. The stored
        // maximum is *not* moved backwards, so one rollback cannot shorten the life of
        // records that are already committed.
        if now.wall_secs < last_wall - rollback_tolerance_secs {
            return Err(AuthStoreError::ClockRollback {
                last: last_wall,
                now: now.wall_secs,
            });
        }

        // Only records whose entire acceptable interval has passed are dropped, and the
        // deadline is wall-based because the registry outlives any one process's
        // monotonic clock.
        tx.execute(
            "DELETE FROM nonce WHERE retain_until_wall <= $1",
            &[&now.wall_secs],
        )
        .map_err(|error| storage(&endpoint, &error))?;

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
            .map_err(|error| storage(&endpoint, &error))?
            .map(|row| row.get(0));
        if existing.is_some() {
            return Err(AuthStoreError::Duplicate);
        }

        let total: i64 = tx
            .query_one("SELECT COUNT(*) FROM nonce", &[])
            .map_err(|error| storage(&endpoint, &error))?
            .get(0);
        if total as usize >= global_max {
            return Err(AuthStoreError::CapacityExceeded(CapacityScope::Global));
        }
        let per_node: i64 = tx
            .query_one(
                "SELECT COUNT(*) FROM nonce WHERE hub_id = $1 AND node_id = $2",
                &[&key.hub_id, &key.node_id],
            )
            .map_err(|error| storage(&endpoint, &error))?
            .get(0);
        if per_node as usize >= per_node_max {
            return Err(AuthStoreError::CapacityExceeded(CapacityScope::PerNode));
        }

        let retain_until_wall = retention_deadline_wall(window_secs, ts);
        // `INSERT` rather than an upsert: a duplicate must fail, and the primary key is
        // the authority on what a duplicate is. Two hosts racing here cannot both
        // succeed — the loser either blocks on the state row above, or fails this
        // constraint, and either way one of them is told `Duplicate`.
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
        .map_err(|error| unique_violation(&error).map_or_else(
            || storage(&endpoint, &error),
            |_| AuthStoreError::Duplicate,
        ))?;

        tx.execute(
            "UPDATE store_state SET last_wall_secs = $1 WHERE id = 1",
            &[&last_wall.max(now.wall_secs)],
        )
        .map_err(|error| storage(&endpoint, &error))?;

        // The commit is the answer. An error here — including a connection lost with the
        // outcome unknown — is a refusal, never a success: see the module docs.
        tx.commit().map_err(|error| storage(&endpoint, &error))
    }

    /// Drops records whose acceptable interval has passed. Returns how many went.
    pub fn purge_expired(&mut self, now: Now) -> usize {
        self.client
            .execute(
                "DELETE FROM nonce WHERE retain_until_wall <= $1",
                &[&now.wall_secs],
            )
            .map_or(0, |removed| removed as usize)
    }

    /// How many records the registry holds, for diagnostics and tests.
    pub fn len(&mut self) -> usize {
        self.client
            .query_one("SELECT COUNT(*) FROM nonce", &[])
            .map(|row| row.get::<_, i64>(0) as usize)
            .unwrap_or(0)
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
        self.client.simple_query("SELECT 1").is_ok()
    }
}

/// Whether the server refused the insert because the row already exists.
fn unique_violation(error: &postgres::Error) -> Option<()> {
    error
        .code()
        .filter(|code| code.code() == "23505")
        .map(|_| ())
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
                "host" | "hostaddr" | "port" | "dbname" | "user" => {
                    Some(pair.to_string())
                }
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
        let uri = redact_dsn("postgresql://wsnet:sup3rsecret@db.internal:5432/nonces?sslmode=require");
        assert!(
            !uri.contains("sup3rsecret"),
            "the password must not survive redaction: {uri}"
        );
        assert!(uri.contains("db.internal:5432"), "the endpoint is still useful: {uri}");
        assert!(uri.contains("nonces"), "the database is still named: {uri}");

        let keywords = redact_dsn("host=10.0.0.5 port=5432 dbname=nonces user=wsnet password=sup3rsecret");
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

        assert!(is_remote_dsn("postgresql://user:pw@db.internal:5432/nonces"));
        assert!(is_remote_dsn("postgresql://user@10.0.0.5/nonces"));
        assert!(is_remote_dsn("host=10.0.0.5 port=5432"));
    }
}
