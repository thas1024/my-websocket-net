//! §5.1's *networked* shared registry across processes and across hosts.
//!
//! This is the acceptance for the third authority. The SQLite cases next door prove
//! cross-process visibility when both instances see one file; they cannot prove
//! anything about two machines, because what they share *is* the file. Here the
//! authority is a PostgreSQL server reached over TCP, so the two children below could
//! be on two different hosts — and on the deployment that matters, they are.
//!
//! **These cases need a server, so they are gated rather than faked.** Set
//! `WSNET_TEST_PG_DSN` to a connection string to run them, and set `WSNET_REQUIRE_PG=1`
//! to make a missing DSN a failure instead of a skip — which is what the cross-host
//! regression does, so a configuration mistake cannot turn "never ran" into "passed".
//! That distinction exists because this project has already been bitten twice by a test
//! that reported success without doing anything; a silent skip is the same failure in a
//! nicer costume.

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
    std::env::var("WSNET_TEST_PG_DSN").ok().filter(|dsn| !dsn.is_empty())
}

/// Fails when the environment was supposed to provide a server and did not.
///
/// Returns the DSN when there is one. A test that cannot run either fails (required) or
/// reports its skip on stderr (optional) — never passes quietly.
fn authority(test: &str) -> Option<String> {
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
/// Every case needs its own authority namespace: the registry is shared and long-lived,
/// so reusing `hub-a` would make one case's records visible to another's capacity
/// counts and turn a pass into a coincidence.
fn unique_hub(name: &str) -> String {
    format!("hub-{name}-{}-{}", std::process::id(), now_millis())
}

fn key(hub: &str, nonce: u8) -> NonceKey {
    NonceKey::new(hub, "key-1", "client-a", [nonce; 32])
}

/// Runs the child half when the marker is set, otherwise does nothing.
///
/// Called at the top of every test so a re-executed binary performs exactly one
/// registration and exits: 0 for "registered", 3 for "refused as a duplicate", and
/// anything else for an unexpected error.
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
    let wall: i64 = parts.next().expect("the wall second").parse().expect("a wall second");
    let start_at: u128 = parts
        .next()
        .expect("the start instant")
        .parse()
        .expect("a start instant");
    // The barrier: both children wait for the same instant before registering, so the
    // two registrations overlap. Without it the processes run one after the other and
    // the test cannot tell a real transaction from a lucky ordering.
    while now_millis() < start_at {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut store = NetworkedNonceStore::connect(dsn, config(), Now::new(wall, 0))
        .expect("the child connects to the authority");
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
fn spawn_child(dsn: &str, hub: &str, nonce: u8, wall: i64, start_at: u128) -> std::process::Child {
    let exe = std::env::current_exe().expect("the test binary path");
    Command::new(exe)
        .arg("--exact")
        .arg(CHILD_TEST)
        .arg("--nocapture")
        .env(CHILD_ENV, format!("{dsn}\n{hub}\n{nonce}\n{wall}\n{start_at}"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the child")
}

/// Waits for a child and returns its exit code and whatever it wrote to stderr.
fn wait(child: &mut std::process::Child) -> (i32, String) {
    use std::io::Read;
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let status = child.wait().expect("the child finishes");
    (status.code().unwrap_or(-1), stderr)
}

/// §5.1's acceptance for the cross-host authority: two independent processes racing for
/// one nonce, exactly one wins.
///
/// "Independent processes" is the point: the uniqueness has to come from the authority's
/// transaction, not from a mutex, a local cache or a path lock that the two hosts would
/// each have their own copy of.
#[test]
fn two_processes_on_a_networked_registry_race_for_one_nonce() {
    child_main();
    let Some(dsn) = authority(CHILD_TEST) else {
        return;
    };
    let hub = unique_hub("race");
    let wall = now().wall_secs;

    let start_at = now_millis() + 700;
    let mut first = spawn_child(&dsn, &hub, 1, wall, start_at);
    let mut second = spawn_child(&dsn, &hub, 1, wall, start_at);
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

    // The authority itself agrees: the record is there, once.
    let mut store = NetworkedNonceStore::connect(&dsn, config(), now())
        .expect("the parent connects to the authority");
    assert!(store.register(key(&hub, 2), wall, now()).is_ok());
}

/// §5.1's acceptance: the registration outlives the process, and the connection, that
/// made it.
///
/// The second child opens its own connection, so this is not "the same client sees its
/// own write" — it is what a second Hub instance on a second host would see.
#[test]
fn a_networked_registration_survives_its_process() {
    child_main();
    let Some(dsn) = authority("a_networked_registration_survives_its_process") else {
        return;
    };
    let hub = unique_hub("durable");
    let wall = now().wall_secs;

    let mut first = spawn_child(&dsn, &hub, 5, wall, 0);
    let (code, stderr) = wait(&mut first);
    assert_eq!(
        code, 0,
        "the first child registers; it said: {stderr}"
    );

    let mut second = spawn_child(&dsn, &hub, 5, wall, 0);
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

    let mut first = NetworkedNonceStore::connect(&dsn, config(), now())
        .expect("the first instance connects");
    let mut second = NetworkedNonceStore::connect(&dsn, config(), now())
        .expect("the second instance connects");

    assert!(
        first.register(key(&hub, 7), wall, Now::new(wall, 0)).is_ok(),
        "the first instance registers"
    );
    assert_eq!(
        second.register(key(&hub, 7), wall, Now::new(wall, 0)),
        Err(AuthStoreError::Duplicate),
        "the second instance must see the first one's record"
    );
    assert!(
        second.register(key(&hub, 8), wall, Now::new(wall, 0)).is_ok(),
        "a different nonce from the same node is still fine"
    );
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

    let mut store = NetworkedNonceStore::connect(&dsn, config(), now())
        .expect("the store connects to the authority");
    assert!(
        store.register(key(&hub, 21), wall, Now::new(wall, 0)).is_ok(),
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
    assert!(killed, "the authority must confirm it terminated backend {pid}");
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
        refused.is_err(),
        "a registration on a dead connection must be refused, never reported as recorded"
    );

    // (3) Recover, with no restart and no new store: a later command opens a new
    // connection. Polling is what makes this independent of how quickly the driver
    // notices, and `is_reachable` is the command that attempts the reconnect.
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
        store.register(key(&hub, 23), wall, Now::new(wall, 0)).is_ok(),
        "after the reconnect the authority must accept registrations again"
    );

    // The recovery is the authority's, not a local cache's: a store that connected *after*
    // the reconnect — a second Hub instance, in production — sees the record and refuses
    // the replay. Without this, a store that quietly kept a local set would pass step 3.
    let mut fresh = NetworkedNonceStore::connect(&dsn, config(), now())
        .expect("a second instance connects to the authority");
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
    // And the refusal in step 2 really was a refusal: nonce 22 must never have been
    // recorded, so it is still available.
    assert!(
        fresh.register(key(&hub, 22), wall, Now::new(wall, 0)).is_ok(),
        "a refused registration must not have left a record behind"
    );
}
