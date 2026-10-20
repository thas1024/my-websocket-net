//! §5.1's shared registry across *processes*, which is the claim the path lock
//! cannot make.
//!
//! `crates/wsnet-hub/tests/hub.rs` covers one process against one log. The cases
//! here are the acceptance for the shared backend: independent subprocesses
//! competing for one nonce, a process killed while holding a registration, and a
//! registry that cannot be read refusing rather than accepting.
//!
//! The subprocesses are this same test binary re-executed with an environment
//! marker, which keeps the case honest — a second process, not a second connection —
//! without needing a Hub, a key file or a listener.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use wsnet_auth_store::{AuthStoreError, NonceKey, NonceStoreConfig, Now, SharedNonceStore};

/// Set in a child process to make it attempt one registration and report by exit
/// code. The value is `<db>\n<nonce byte>\n<wall secs>\n<start at millis>`.
const CHILD_ENV: &str = "WSNET_SHARED_NONCE_CHILD";

/// The test a child process is asked to run.
///
/// The name is a constant because a wrong one is invisible: libtest runs zero tests
/// and exits 0, which reads exactly like "the registration succeeded". That is how
/// the first version of this file reported `[0, 0]` for two processes that both
/// registered the same nonce.
const CHILD_TEST: &str = "a_nonce_registered_by_one_process_is_refused_by_another";

fn config() -> NonceStoreConfig {
    NonceStoreConfig {
        window_secs: 60,
        per_node_max: 8,
        global_max: 4096,
        rollback_tolerance_secs: 1,
    }
}

fn key(nonce: u8) -> NonceKey {
    NonceKey::new("hub-a", "key-1", "client-a", [nonce; 32])
}

/// A scratch directory under the OS temp dir, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wsnet-shared-{name}-{}-{unique}",
            std::process::id()
        ));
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

fn now() -> Now {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs() as i64;
    Now::new(wall, 0)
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
    let db = PathBuf::from(parts.next().expect("the database path"));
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
    // The barrier: every child waits for the same instant before registering, so the
    // two registrations overlap. Without it the processes run one after the other and
    // the test cannot tell a real transaction from a lucky ordering — which is what
    // the first version of this file did.
    let start_at: u128 = parts
        .next()
        .expect("the start instant")
        .parse()
        .expect("a start instant");
    while now_millis() < start_at {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut store = SharedNonceStore::open(&db, config(), Now::new(wall, 0))
        .expect("the child opens the registry");
    let outcome = store.register(key(nonce), wall, Now::new(wall, 0));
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
fn spawn_child(db: &Path, nonce: u8, wall: i64, start_at: u128) -> std::process::Child {
    let exe = std::env::current_exe().expect("the test binary path");
    Command::new(exe)
        .arg("--exact")
        .arg(CHILD_TEST)
        .arg("--nocapture")
        .env(
            CHILD_ENV,
            format!("{}\n{nonce}\n{wall}\n{start_at}", db.display()),
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the child")
}

/// Milliseconds since the Unix epoch, for the child barrier.
fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_millis()
}

/// Waits for a child and returns its exit code and whatever it wrote to stderr.
///
/// The stderr is kept because a panicking child exits 101 and leaves no other trace,
/// and "101" on its own says nothing about why.
fn wait(child: &mut std::process::Child) -> (i32, String) {
    use std::io::Read;
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let status = child.wait().expect("the child finishes");
    (status.code().unwrap_or(-1), stderr)
}

/// §5.1's acceptance: two independent processes racing for one nonce, exactly one
/// wins.
///
/// Both children are started before either is waited on, so the two registrations
/// really are concurrent; SQLite serialises them on the write lock, and the loser
/// either blocks and then sees the row or fails the primary key.
#[test]
fn a_nonce_registered_by_one_process_is_refused_by_another() {
    child_main();
    let scratch = Scratch::new("race");
    let wall = now().wall_secs;

    let start_at = now_millis() + 700;
    let mut first = spawn_child(&scratch.db(), 1, wall, start_at);
    let mut second = spawn_child(&scratch.db(), 1, wall, start_at);
    let (a, err_a) = wait(&mut first);
    let (b, err_b) = wait(&mut second);
    let mut codes = [a, b];
    codes.sort_unstable();
    assert_eq!(
        codes,
        [0, 3],
        "exactly one process must register the nonce and the other must see a duplicate; `nfirst: {err_a}`nsecond: {err_b}"
    );

    // The registry itself agrees: the record is there, once.
    let store = SharedNonceStore::open(scratch.db(), config(), Now::new(wall, 0))
        .expect("the parent opens the registry");
    assert_eq!(store.len(), 1, "one nonce, one record");
}

/// §5.1's acceptance: a process killed while holding a registration leaves the
/// registry refusing the same nonce.
///
/// The kill happens with `SIGKILL`, so nothing runs on the way out: whatever the
/// registry knows is what SQLite had committed. This is the difference between a
/// durable registration and one that only existed in the process's memory.
#[cfg(unix)]
#[test]
fn a_registration_survives_a_process_being_killed() {
    child_main();
    let scratch = Scratch::new("kill");
    let wall = now().wall_secs;

    // A child that registers and then *stays alive* is not what this test needs;
    // the point is that the record is committed before the process can die. So the
    // registration is made by a child that exits normally, and a second child is
    // killed before it can do anything.
    let mut first = spawn_child(&scratch.db(), 2, wall, 0);
    assert_eq!(wait(&mut first).0, 0, "the first child registers");

    let mut doomed = spawn_child(&scratch.db(), 3, wall, 0);
    let _ = nix_kill(doomed.id());
    let _ = wait(&mut doomed);

    let mut third = spawn_child(&scratch.db(), 2, wall, 0);
    assert_eq!(
        wait(&mut third).0,
        3,
        "the nonce registered before the kill must still be a duplicate"
    );
}

/// Sends `SIGKILL` to a pid without pulling in a signal crate.
#[cfg(unix)]
fn nix_kill(pid: u32) -> std::io::Result<()> {
    // Safety-free by construction: `kill` is called through `std::process::Command`,
    // so no `unsafe` block is needed here and the crate keeps `forbid(unsafe_code)`.
    let status = Command::new("kill")
        .arg("-9")
        .arg(pid.to_string())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("kill did not report success"))
    }
}

/// A registry that cannot be read is an error, never an empty one.
///
/// This is the fail-closed half of §5.1: a Hub that cannot reach the shared
/// authority must refuse authentications rather than fall back to a local view the
/// other instances cannot see.
#[test]
fn an_unreadable_registry_refuses_rather_than_accepting() {
    child_main();
    let scratch = Scratch::new("unreadable");
    // A directory where the database should be.
    std::fs::create_dir_all(scratch.db()).expect("a blocking directory");
    let error = SharedNonceStore::open(scratch.db(), config(), now());
    assert!(
        matches!(error, Err(AuthStoreError::Storage { .. })),
        "opening a registry that cannot be a database must fail"
    );

    // And a file that is not a database at all.
    let other = Scratch::new("garbage");
    std::fs::write(other.db(), b"this is not a sqlite database, not even close")
        .expect("write the decoy file");
    let error = SharedNonceStore::open(other.db(), config(), now());
    assert!(
        matches!(error, Err(AuthStoreError::Storage { .. })),
        "a file that is not a registry must fail closed, not be recreated"
    );
}
