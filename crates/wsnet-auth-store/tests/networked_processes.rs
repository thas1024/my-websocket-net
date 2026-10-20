//! §5.1's *networked* shared registry across processes and across hosts.
//!
//! This is the acceptance for the third authority. The SQLite cases next door prove
//! cross-process visibility when both instances see one file; they cannot prove
//! anything about two machines, because what they share *is* the file. Here the
//! authority is a PostgreSQL server reached over TCP, so the two children below could
//! be on two different hosts — and on the deployment that matters, they are.
//!
//! **These cases need a server, so they are gated rather than faked.** Set
//! `WSNET_TEST_PG_DSN` to an isolated test database and `WSNET_TEST_PG_WITNESS` to one
//! durable local witness path shared by all test binaries and reruns. Set
//! `WSNET_REQUIRE_PG=1` to make either missing setting a failure instead of a skip —
//! which is what the cross-host regression does, so a configuration mistake cannot turn
//! "never ran" into "passed".
//! That distinction exists because this project has already been bitten twice by a test
//! that reported success without doing anything; a silent skip is the same failure in a
//! nicer costume.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use wsnet_auth_store::networked::NetworkedNonceStore;
use wsnet_auth_store::{AuthStoreError, NonceKey, NonceStoreConfig, Now};

/// Set in a child process to make it attempt one registration and report by exit code.
/// The value is `<dsn>\n<hub id>\n<nonce byte>\n<wall secs>\n<start at millis>`.
const CHILD_ENV: &str = "WSNET_NETWORKED_NONCE_CHILD";

/// The test a child process is asked to run.
///
/// A constant because a wrong name is invisible: libtest runs zero tests, exits 0, and
/// that reads exactly like "the registration succeeded". The SQLite sibling file was
/// first written with a wrong name and reported `[0, 0]` for two processes that both
/// registered the same nonce.
const CHILD_TEST: &str = "two_processes_on_a_networked_registry_race_for_one_nonce";

/// The connection string to test against, when there is one.
fn dsn() -> Option<String> {
    std::env::var("WSNET_TEST_PG_DSN")
        .ok()
        .filter(|dsn| !dsn.is_empty())
}

/// Fails when the environment lacks the server or its persistent local witness.
///
/// Returns the DSN when both are present. A test that cannot run either fails (required)
/// or reports its skip on stderr (optional) — never passes quietly.
fn authority(test: &str) -> Option<String> {
    if dsn().is_some()
        && std::env::var_os("WSNET_TEST_PG_WITNESS").map_or(true, |path| path.is_empty())
    {
        let required = std::env::var("WSNET_REQUIRE_PG").is_ok_and(|value| value == "1");
        assert!(
            !required,
            "{test}: WSNET_REQUIRE_PG=1 but WSNET_TEST_PG_WITNESS is unset, so the \\
             networked registry acceptance cannot run"
        );
        eprintln!(
            "{test}: SKIPPED — WSNET_TEST_PG_WITNESS is unset, so nothing about the \\
             networked authority was verified by this run"
        );
        return None;
    }
    match dsn() {
        Some(dsn) => Some(dsn),
        None => {
            let required = std::env::var("WSNET_REQUIRE_PG").is_ok_and(|value| value == "1");
            assert!(
                !required,
                "{test}: WSNET_REQUIRE_PG=1 but WSNET_TEST_PG_DSN is unset, so the \
                 networked registry acceptance cannot run"
            );
            eprintln!(
                "{test}: SKIPPED — no WSNET_TEST_PG_DSN, so nothing about the networked \
                 authority was verified by this run"
            );
            None
        }
    }
}

fn config() -> NonceStoreConfig {
    NonceStoreConfig {
        window_secs: 60,
        per_node_max: 8,
        global_max: 4096,
        rollback_tolerance_secs: 1,
    }
}

fn now() -> Now {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs() as i64;
    Now::new(wall, 0)
}

/// Milliseconds since the Unix epoch, for the child barrier.
fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_millis()
}

/// A `hub_id` unique to this test process and instant.
///
/// Every case needs its own authority identity so one test's registration is not another
/// test's replay.
fn unique_hub(name: &str) -> String {
    format!("hub-{name}-{}-{}", std::process::id(), now_millis())
}

fn key(hub: &str, nonce: u8) -> NonceKey {
    NonceKey::new(hub, "key-1", "client-a", [nonce; 32])
}

/// All acceptance cases against one PostgreSQL test database model one local Hub host,
/// so they must share that host's durable witness. The deliberate witness-loss case uses
/// a separate path to model the missing local state explicitly.
fn suite_witness() -> &'static Path {
    static WITNESS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    WITNESS
        .get_or_init(|| {
            std::env::var_os("WSNET_TEST_PG_WITNESS")
                .map(PathBuf::from)
                .expect("authority() checked WSNET_TEST_PG_WITNESS")
        })
        .as_path()
}

/// Adds an isolated PostgreSQL schema to a URI DSN without changing the shared suite
/// schema. The rebuild acceptance drops its own objects, never the other PG tests'.
fn schema_dsn(dsn: &str, schema: &str) -> String {
    assert!(
        dsn.starts_with("postgres://") || dsn.starts_with("postgresql://"),
        "the isolated rebuild acceptance requires a PostgreSQL URI DSN"
    );
    let separator = if dsn.contains('?') { '&' } else { '?' };
    let query = dsn.split_once('?').map_or("", |(_, query)| query);
    assert!(
        !query
            .split('&')
            .any(|parameter| parameter.starts_with("options=")),
        "the isolated rebuild acceptance needs a DSN without an existing options parameter"
    );
    format!("{dsn}{separator}options=-c%20search_path%3D{schema}")
}

/// Runs the child half when the marker is set, otherwise does nothing.
fn child_main() {
    let Some(spec) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let spec = spec.to_string_lossy().to_string();
    let mut parts = spec.split('\n');
    let dsn = parts.next().expect("the connection string");
    let hub = parts.next().expect("the hub id");
    let nonce: u8 = parts
        .next()
        .expect("the nonce byte")
        .parse()
        .expect("a nonce byte");
    let wall: i64 = parts
        .next()
        .expect("the wall second")
        .parse()
        .expect("a wall second");
    let start_at: u128 = parts
        .next()
        .expect("the start instant")
        .parse()
        .expect("a start instant");
    let witness = parts.next().expect("the local witness path");
    while now_millis() < start_at {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut store =
        NetworkedNonceStore::connect_with_witness(dsn, config(), Now::new(wall, 0), witness)
            .expect("the child connects to the authority with its local witness");
    let outcome = store.register(key(hub, nonce), wall, Now::new(wall, 0));
    let code = match outcome {
        Ok(()) => 0,
        Err(AuthStoreError::Duplicate) => 3,
        Err(other) => {
            eprintln!("child: unexpected error: {other}");
            4
        }
    };
    std::process::exit(code);
}

/// Spawns one child process that tries to register `nonce` at `start_at`.
fn spawn_child(
    dsn: &str,
    hub: &str,
    nonce: u8,
    wall: i64,
    start_at: u128,
    witness: &Path,
) -> std::process::Child {
    let exe = std::env::current_exe().expect("the test binary path");
    Command::new(exe)
        .arg("--exact")
        .arg(CHILD_TEST)
        .arg("--nocapture")
        .env(
            CHILD_ENV,
            format!(
                "{dsn}\n{hub}\n{nonce}\n{wall}\n{start_at}\n{}",
                witness.display()
            ),
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the child")
}

fn wait(child: &mut std::process::Child) -> (i32, String) {
    use std::io::Read;
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let status = child.wait().expect("the child finishes");
    (status.code().unwrap_or(-1), stderr)
}

#[test]
fn two_processes_on_a_networked_registry_race_for_one_nonce() {
    child_main();
    let Some(dsn) = authority("two_processes_on_a_networked_registry_race_for_one_nonce") else {
        return;
    };
    let hub = unique_hub("race");
    let wall = now().wall_secs;
    let start_at = now_millis() + 700;
    let witness = suite_witness();
    let mut first = spawn_child(&dsn, &hub, 1, wall, start_at, witness);
    let mut second = spawn_child(&dsn, &hub, 1, wall, start_at, witness);
    let (a, err_a) = wait(&mut first);
    let (b, err_b) = wait(&mut second);
    let mut codes = [a, b];
    codes.sort_unstable();
    assert_eq!(
        codes,
        [0, 3],
        "exactly one process must register the nonce and the other must see a duplicate; \
         first: {err_a}\nsecond: {err_b}"
    );

    let mut store = NetworkedNonceStore::connect_with_witness(&dsn, config(), now(), witness)
        .expect("the parent connects to the authority with the host witness");
    assert!(store.register(key(&hub, 2), wall, now()).is_ok());
}

/// §5.1's acceptance: the registration outlives the process, and the connection, that made it.
#[test]
fn a_networked_registration_survives_its_process() {
    child_main();
    let Some(dsn) = authority("a_networked_registration_survives_its_process") else {
        return;
    };
    let hub = unique_hub("durable");
    let wall = now().wall_secs;
    let witness = suite_witness();

    let mut first = spawn_child(&dsn, &hub, 5, wall, 0, witness);
    let (code, stderr) = wait(&mut first);
    assert_eq!(code, 0, "the first child registers; it said: {stderr}");

    let mut second = spawn_child(&dsn, &hub, 5, wall, 0, witness);
    let (code, stderr) = wait(&mut second);
    assert_eq!(
        code, 3,
        "the nonce registered by the first process must still be a duplicate; it said: {stderr}"
    );
}

/// The authority is genuinely shared between *connections*, not merely within one.
///
/// Two `NetworkedNonceStore`s are two sessions on the server, which is the shape two Hub
/// instances have. Recording the same nonce through both is the property a per-process
/// cache cannot provide, and the one §5.1's "answer only after it is registered" rests on.
#[test]
fn two_connections_to_the_authority_share_one_registry() {
    child_main();
    let Some(dsn) = authority("two_connections_to_the_authority_share_one_registry") else {
        return;
    };
    let hub = unique_hub("shared");
    let wall = now().wall_secs;
    let witness = suite_witness();

    let mut first = NetworkedNonceStore::connect_with_witness(&dsn, config(), now(), witness)
        .expect("the first instance connects");
    let mut second = NetworkedNonceStore::connect_with_witness(&dsn, config(), now(), witness)
        .expect("the second instance connects");

    assert!(
        first
            .register(key(&hub, 7), wall, Now::new(wall, 0))
            .is_ok(),
        "the first instance registers"
    );
    assert_eq!(
        second.register(key(&hub, 7), wall, Now::new(wall, 0)),
        Err(AuthStoreError::Duplicate),
        "the second instance must see the first one's record"
    );
    assert!(
        second
            .register(key(&hub, 8), wall, Now::new(wall, 0))
            .is_ok(),
        "a different nonce from the same node is still fine"
    );
}

/// A missing local witness for an already initialized authority must quarantine it, and
/// that quarantine must survive reconnecting the Hub process.
#[test]
fn a_missing_local_witness_is_quarantined_across_restarts() {
    child_main();
    let Some(dsn) = authority("a_missing_local_witness_is_quarantined_across_restarts") else {
        return;
    };
    let hub = unique_hub("witness-loss");
    let wall = now().wall_secs;
    let base = std::env::temp_dir().join(format!(
        "wsnet-pg-witness-{}-{}",
        std::process::id(),
        now_millis()
    ));
    let mut state_path = base.as_os_str().to_os_string();
    state_path.push(".state");
    let state_path = std::path::PathBuf::from(state_path);
    let _ = std::fs::remove_file(&state_path);

    // Seed the PostgreSQL authority so its state row predates this host-local witness.
    let mut seed = NetworkedNonceStore::connect(&dsn, config(), now())
        .expect("the isolated test authority connects");
    seed.register(key(&hub, 31), wall, Now::new(wall, 0))
        .expect("the authority is initialized");
    drop(seed);

    let mut first = NetworkedNonceStore::connect_with_witness(&dsn, config(), now(), &base)
        .expect("the initialized authority reconnects with a new witness");
    assert!(
        matches!(
            first.register(key(&hub, 32), wall, Now::new(wall, 0)),
            Err(AuthStoreError::StorageUnavailable { .. })
        ),
        "missing witness is storage loss and must fail closed"
    );
    assert!(
        first.loss_reason(wall).is_some(),
        "the hold is durable state"
    );
    drop(first);

    let mut restarted =
        NetworkedNonceStore::connect_with_witness(&dsn, config(), Now::new(wall + 1, 0), &base)
            .expect("a restart reopens the authority");
    assert!(restarted.loss_reason(wall + 1).is_some());
    assert!(matches!(
        restarted.register(key(&hub, 33), wall + 1, Now::new(wall + 1, 0)),
        Err(AuthStoreError::StorageUnavailable { .. })
    ));
    drop(restarted);
    let _ = std::fs::remove_file(state_path);
}

/// Rebuilding an empty PostgreSQL authority quarantines old Auth until its replay window
/// is certainly over, and that hold survives a Hub restart.
///
/// This deliberately drops tables, so it is opt-in and isolated in its own schema. Run
/// with `WSNET_TEST_PG_REBUILD=1` only against the confirmed test database. The default
/// PostgreSQL suite does not destroy even its shared test schema.
#[test]
fn a_rebuilt_postgres_authority_quarantines_old_auth_across_restarts() {
    child_main();
    let Some(dsn) = authority("a_rebuilt_postgres_authority_quarantines_old_auth_across_restarts")
    else {
        return;
    };
    if std::env::var("WSNET_TEST_PG_REBUILD").as_deref() != Ok("1") {
        eprintln!(
            "a_rebuilt_postgres_authority_quarantines_old_auth_across_restarts: SKIPPED — \
             destructive isolated-schema acceptance requires WSNET_TEST_PG_REBUILD=1"
        );
        return;
    }

    let schema = format!("wsnet_r01_rebuild_{}_{}", std::process::id(), now_millis());
    let isolated_dsn = schema_dsn(&dsn, &schema);
    let mut admin = postgres::Client::connect(&dsn, postgres::NoTls)
        .expect("the isolated test database accepts schema setup");
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .expect("create an isolated schema for the destructive acceptance");
    drop(admin);

    let mut scoped =
        postgres::Client::connect(&isolated_dsn, postgres::NoTls).expect("the scoped DSN connects");
    let selected_schema: String = scoped
        .query_one("SELECT current_schema()", &[])
        .expect("the scoped DSN reports its current schema")
        .get(0);
    let search_path: String = scoped
        .query_one("SHOW search_path", &[])
        .expect("the scoped DSN reports its complete search path")
        .get(0);
    drop(scoped);
    if selected_schema != schema || search_path.split(',').any(|entry| entry.trim() == "public") {
        let mut admin = postgres::Client::connect(&dsn, postgres::NoTls)
            .expect("reconnect to clean up a failed schema selection");
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .expect("clean up the unisolated schema");
        panic!("isolated DSN selected schema={selected_schema}, search_path={search_path}");
    }

    let witness = std::env::temp_dir().join(format!(
        "wsnet-pg-rebuild-witness-{}-{}",
        std::process::id(),
        now_millis()
    ));
    let mut state_path = witness.as_os_str().to_os_string();
    state_path.push(".state");
    let state_path = PathBuf::from(state_path);
    let _ = std::fs::remove_file(&state_path);

    let hub = unique_hub("authority-rebuild");
    let first_wall = now().wall_secs;
    let old_auth = key(&hub, 33);
    let mut first = NetworkedNonceStore::connect_with_witness(
        &isolated_dsn,
        config(),
        Now::new(first_wall, 0),
        &witness,
    )
    .expect("the empty isolated authority starts normally");
    first
        .register(old_auth.clone(), first_wall, Now::new(first_wall, 0))
        .expect("the old authentication was once durably registered");
    drop(first);

    let mut admin = postgres::Client::connect(&isolated_dsn, postgres::NoTls)
        .expect("reconnect to the isolated authority");
    admin
        .batch_execute("DROP TABLE nonce, store_state")
        .expect("simulate loss and empty-schema rebuild of the PostgreSQL authority");
    drop(admin);

    let rebuilt_wall = first_wall + 1;
    let mut held = NetworkedNonceStore::connect_with_witness(
        &isolated_dsn,
        config(),
        Now::new(rebuilt_wall, 0),
        &witness,
    )
    .expect("the rebuilt authority is reachable but quarantined");
    assert!(held.loss_reason(rebuilt_wall).is_some());
    assert!(matches!(
        held.register(old_auth.clone(), first_wall, Now::new(rebuilt_wall, 0)),
        Err(AuthStoreError::StorageUnavailable { .. })
    ));
    drop(held);

    let restart_wall = rebuilt_wall + 30;
    let mut restarted = NetworkedNonceStore::connect_with_witness(
        &isolated_dsn,
        config(),
        Now::new(restart_wall, 0),
        &witness,
    )
    .expect("the Hub can restart while the authority remains quarantined");
    assert!(restarted.loss_reason(restart_wall).is_some());
    assert!(matches!(
        restarted.register(key(&hub, 34), restart_wall, Now::new(restart_wall, 0)),
        Err(AuthStoreError::StorageUnavailable { .. })
    ));
    drop(restarted);

    let window_secs = config().window_secs;
    let recovered_wall = rebuilt_wall + (window_secs.saturating_mul(2) + 600) as i64;
    let mut recovered = NetworkedNonceStore::connect_with_witness(
        &isolated_dsn,
        config(),
        Now::new(recovered_wall, 0),
        &witness,
    )
    .expect("the authority recovers after the full hold");
    assert!(recovered.loss_reason(recovered_wall).is_none());
    assert!(matches!(
        recovered.register(old_auth, first_wall, Now::new(recovered_wall, 0)),
        Err(AuthStoreError::TimestampOutOfWindow { .. })
    ));
    recovered
        .register(key(&hub, 34), recovered_wall, Now::new(recovered_wall, 0))
        .expect("fresh authentication succeeds after the hold and old Auth is stale");
    drop(recovered);

    let mut admin = postgres::Client::connect(&dsn, postgres::NoTls)
        .expect("reconnect for isolated schema cleanup");
    admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .expect("remove only the isolated acceptance schema");
    let _ = std::fs::remove_file(state_path);
}

/// An authority that cannot be reached refuses rather than accepting.
///
/// This is the fail-closed half of §5.1, and it is the failure mode a networked
/// authority introduces: unlike a file, a server can simply be gone. `NetworkedNonceStore`
/// deliberately has no in-memory fallback, because a local view is exactly what the other
/// instances cannot see — so an unreachable authority must be an error.
#[test]
fn an_unreachable_authority_refuses_rather_than_accepting() {
    child_main();
    // A DSN to a port nothing listens on. Loopback and a closed port, so the failure is
    // "cannot connect" rather than "cannot resolve" or a long network timeout.
    let dead = "postgresql://wsnet:secret@127.0.0.1:1/nonces";
    let error = NetworkedNonceStore::connect(dead, config(), now());
    assert!(
        matches!(error, Err(AuthStoreError::Storage { .. })),
        "an unreachable authority must be a storage error, never a working store"
    );

    // And the error is redacted, because it is displayed on the refusal path.
    if let Err(AuthStoreError::Storage { path, .. }) = error {
        assert!(
            !path.contains("secret"),
            "the connection string's password must not reach an error message: {path}"
        );
    }
}

/// §5.1 and T04: an authority that drops the connection refuses, then recovers — without
/// restarting the Hub.
///
/// The failure this covers is the one a networked authority introduces and a file-backed
/// one does not: the connection is a *resource* that can go away while both ends are
/// perfectly healthy. A synchronous `postgres::Client` does not reconnect by itself, so a
/// Hub whose registry restarted, or whose connection was reaped by an idle timeout, used
/// to refuse every authentication for the rest of its life even though the database was
/// back. Fail-*closed* is the promise; fail-*forever* is a bug that looks like a
/// security feature.
///
/// Three steps, and the middle one is what makes it a fail-closed test rather than a
/// reconnect test:
///
/// 1. the authority drops this Hub's backend — located by its own pid, so the sibling
///    tests' connections are untouched — and the test *waits until the server really has
///    no such backend*, so the next step cannot be a race;
/// 2. a registration is therefore **refused**, because a registration whose connection
///    died has an unknown outcome and must never be reported as recorded;
/// 3. the next registration succeeds on a **new** connection, and a freshly connected
///    store sees it — so the recovery is the authority's, not a local cache's.
#[test]
fn a_dropped_connection_refuses_and_is_then_re_established() {
    child_main();
    let Some(dsn) = authority("a_dropped_connection_refuses_and_is_then_re_established") else {
        return;
    };
    let hub = unique_hub("failover");
    let wall = now().wall_secs;
    let witness = suite_witness();

    let mut store = NetworkedNonceStore::connect_with_witness(&dsn, config(), now(), witness)
        .expect("the store connects to the authority with its host witness");
    assert!(
        store
            .register(key(&hub, 21), wall, Now::new(wall, 0))
            .is_ok(),
        "the first registration must work, or the test is not about a working store"
    );

    let pid = store
        .backend_pid()
        .expect("a reachable authority has a backend pid");
    let mut admin = dsn
        .parse::<postgres::Config>()
        .expect("the test dsn parses")
        .connect(postgres::NoTls)
        .expect("an independent connection to the authority");

    // Kill exactly this store's backend. `pg_terminate_backend` returns true when the
    // signal was delivered, and the awaited `SELECT` proves the server processed it, so
    // the connection is gone by the time the loop below returns.
    let killed: bool = admin
        .query_one("SELECT pg_terminate_backend($1)", &[&pid])
        .expect("the termination must be accepted")
        .get(0);
    assert!(
        killed,
        "the authority must confirm it terminated backend {pid}"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let remaining: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM pg_stat_activity WHERE pid = $1",
                &[&pid],
            )
            .expect("the accounting query must run")
            .get(0);
        if remaining == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "backend {pid} was still alive after 10 s, so the refusal below would be a race"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    // (2) Fail closed: the outcome of this registration is unknown, so it is refused.
    let refused = store.register(key(&hub, 22), wall, Now::new(wall, 0));
    assert!(
        matches!(refused, Err(AuthStoreError::Storage { .. })),
        "a registration on the dropped backend must be refused: {refused:?}"
    );

    // (3) Recover with no restart and no new store: poll until the driver reopens a
    // fresh backend, then prove the registration is visible through another connection.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if store.is_reachable() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the store never re-established its connection to the authority"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        store
            .register(key(&hub, 23), wall, Now::new(wall, 0))
            .is_ok(),
        "after the reconnect the authority must accept registrations again"
    );
    let mut fresh = NetworkedNonceStore::connect_with_witness(&dsn, config(), now(), witness)
        .expect("a second instance connects to the authority with the same host witness");
    assert_eq!(
        fresh.register(key(&hub, 23), wall, Now::new(wall, 0)),
        Err(AuthStoreError::Duplicate),
        "the reconnected store's record must be visible to another connection"
    );
    assert_eq!(
        fresh.register(key(&hub, 21), wall, Now::new(wall, 0)),
        Err(AuthStoreError::Duplicate),
        "the record made before the connection was dropped must still be on the authority"
    );
    assert!(
        fresh
            .register(key(&hub, 22), wall, Now::new(wall, 0))
            .is_ok(),
        "a refused registration must not have left a record behind"
    );
}
