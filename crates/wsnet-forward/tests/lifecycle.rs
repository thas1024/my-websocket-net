//! Local Forward lifecycle over real loopback sockets.
//!
//! These cover the guarantees USAGE.md section 7 and DESIGN.md section 7.6 make
//! about a listener, which the unit tests alone cannot show because they all
//! involve a real client, a real accept, and real timing:
//!
//! * `listen = "127.0.0.1:0"` yields a usable OS-assigned port (USAGE section 12).
//! * One `Open` per accepted connection, carrying the configured destination.
//! * **Nothing is forwarded before the remote open succeeds** (USAGE section 7
//!   step 1), and a failed open closes the local connection instead of inventing
//!   a response (step 4).
//! * Duplicate name and duplicate resolved listen are rejected atomically.
//! * A non-loopback listener requires an explicit allowlist, and the allowlist is
//!   enforced before the opener is consulted.
//! * `OFFLINE`/`DENIED` fast-fail rather than silently falling back to direct.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use wsnet_forward::{
    BoxDuplex, BoxFuture, ForwardError, ForwardManager, ForwardOpener, ForwardSpec, ForwardState,
};
use wsnet_routing::{Destination, Proto};

/// Deadline for one loopback exchange in these tests.
///
/// These are *hang detectors*, not latency assertions: every behavioural claim is
/// made by the bytes and the dial counts, so a generous deadline only distinguishes
/// "wrong" from "stuck". A short one instead made the suite flaky whenever the
/// machine was loaded, because a loopback `connect` that the kernel completes
/// immediately can still wait behind a starved scheduler.
const CONNECT_DEADLINE_SECS: u64 = 15;

/// How long to let a freshly spawned accept loop reach its first `poll`.
///
/// The listener is already bound when the manager returns (so a client is never
/// refused), but the task that accepts must be scheduled before a connection is
/// observed. Left generous for the same reason as the deadline above.
const SETTLE: Duration = Duration::from_millis(200);

/// How a stub opener should behave.
#[derive(Clone)]
enum Mode {
    /// Hand the caller one end of an in-memory duplex and echo whatever it says.
    Serve,
    /// Wait before serving, so a test can prove nothing is forwarded early.
    ServeAfter(Duration),
    /// Fail the remote open.
    Fail,
}

/// Records every `open` call so a test can assert on dial counts.
struct StubOpener {
    calls: AtomicUsize,
    seen: Mutex<Vec<ForwardSpec>>,
    mode: Mode,
}

impl StubOpener {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(StubOpener {
            calls: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            mode,
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<ForwardSpec> {
        self.seen.lock().expect("seen mutex").clone()
    }
}

impl ForwardOpener for StubOpener {
    fn open(&self, spec: &ForwardSpec) -> BoxFuture<'static, Result<BoxDuplex, ForwardError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().expect("seen mutex").push(spec.clone());
        let mode = self.mode.clone();

        Box::pin(async move {
            match mode {
                Mode::Fail => Err(ForwardError::RemoteOpen {
                    reason: "stub refused".into(),
                }),
                Mode::ServeAfter(delay) => {
                    tokio::time::sleep(delay).await;
                    Ok(echo_peer())
                }
                Mode::Serve => Ok(echo_peer()),
            }
        })
    }
}

/// Returns one end of an in-memory duplex that echoes everything written to it.
///
/// The returned end stands in for the remote target, so a test can prove that
/// bytes actually traverse the forward.
fn echo_peer() -> BoxDuplex {
    let (near, mut far) = tokio::io::duplex(8 * 1024);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        loop {
            match far.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if far.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    Box::new(near)
}

/// Adds a forward and starts accepting on it.
async fn running_manager(
    spec: ForwardSpec,
    opener: Arc<StubOpener>,
) -> (Arc<ForwardManager>, watch::Sender<bool>, SocketAddr) {
    let manager = ForwardManager::new(opener);
    let handle = manager.add(spec).expect("forward should bind");
    let addr = handle.listen_addr();
    let manager = Arc::new(manager);
    let (tx, rx) = watch::channel(false);
    let runner = Arc::clone(&manager);
    tokio::spawn(async move { runner.run(rx).await });
    // Give the accept loop a moment to start before a client connects.
    tokio::time::sleep(SETTLE).await;
    (manager, tx, addr)
}

fn service_spec(name: &str) -> ForwardSpec {
    ForwardSpec::new(
        name,
        "127.0.0.1:0",
        Proto::Tcp,
        Destination::service("client-a", "web"),
    )
}

/// USAGE.md section 5: `wsnet forward add` must work on a *running* node.
///
/// `add` binds the socket, but the accept loop is started by `run`, which used
/// to snapshot the registered forwards once. A forward added afterwards was
/// therefore bound and never accepted on: the port was open and every connection
/// sat unserved, which is exactly what a runtime `forward add` would have hit.
#[tokio::test]
async fn a_forward_added_while_running_is_served() {
    let stub = StubOpener::new(Mode::Serve);
    let opener: Arc<dyn ForwardOpener> = stub.clone();
    let manager = Arc::new(ForwardManager::new(opener));
    let (tx, rx) = watch::channel(false);
    let running = Arc::clone(&manager);
    tokio::spawn(async move { running.run(rx).await });
    tokio::time::sleep(SETTLE).await;

    // Added after `run` is already accepting.
    let handle = manager
        .add(service_spec("late-web"))
        .expect("the forward should bind at runtime");
    let addr = handle.listen_addr();
    tokio::time::sleep(SETTLE).await;

    assert_ne!(addr.port(), 0, "the OS-assigned port must be reported");
    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");

    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read_exact(&mut echoed),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(
        &echoed, b"ping",
        "a forward added at runtime must actually be served"
    );
    assert_eq!(stub.calls(), 1);
    assert_eq!(manager.listen_addr("late-web"), Some(addr));

    // Removing it stops new connections leaving through the old listener, which
    // is the other half of USAGE.md section 7 step 5. The listener is torn down,
    // so the connection is refused; should it still accept for a moment, the
    // connection must close without reaching the opener.
    manager.remove("late-web").expect("the forward exists");
    tokio::time::sleep(SETTLE).await;
    let outcome = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .expect("the removal check timed out");
    if let Ok(mut socket) = outcome {
        let mut scratch = [0u8; 1];
        let _ = socket.read(&mut scratch).await;
    }
    assert_eq!(stub.calls(), 1, "a removed forward must not open anything");
    let _ = tx;
}

/// USAGE.md section 12: `listen = ":0"` reports the real port, and it is usable.
#[tokio::test]
async fn port_zero_reports_a_usable_address() {
    let opener = StubOpener::new(Mode::Serve);
    let (_manager, _tx, addr) = running_manager(service_spec("a-web"), Arc::clone(&opener)).await;

    assert_ne!(addr.port(), 0, "the OS-assigned port must be reported");
    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");

    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read_exact(&mut echoed),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(&echoed, b"ping");
    assert_eq!(
        opener.calls(),
        1,
        "exactly one Open per accepted connection"
    );
}

/// The opener must receive the configured destination and chain, not a guess.
#[tokio::test]
async fn the_opener_receives_the_configured_destination() {
    let opener = StubOpener::new(Mode::Serve);
    let spec = ForwardSpec::new(
        "a-ssh",
        "127.0.0.1:0",
        Proto::Tcp,
        Destination::node_address("client-a", "127.0.0.1", 22),
    )
    .with_hub("hub-a")
    .with_via(vec!["client-b".into()]);

    let (_manager, _tx, addr) = running_manager(spec, Arc::clone(&opener)).await;
    let _client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let seen = opener.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].destination,
        Destination::node_address("client-a", "127.0.0.1", 22)
    );
    assert_eq!(seen[0].proto, Proto::Tcp);
    assert_eq!(seen[0].via, vec!["client-b".to_string()]);
}

/// §8's Hub choice is a property of the forward, and the opener is the only place it
/// can be acted on.
///
/// The stub records the whole spec it was handed, so this pins the interface change
/// that made "two forwards on one destination, different Hubs" possible: the opener
/// receives the forward, not just its destination.
#[tokio::test]
async fn the_opener_receives_the_whole_forward_spec() {
    let opener = StubOpener::new(Mode::Serve);
    let spec = service_spec("a-web").with_hub("hub-b");
    let (_manager, _tx, addr) = running_manager(spec, Arc::clone(&opener)).await;
    let _client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let seen = opener.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].name, "a-web");
    assert_eq!(
        seen[0].hub, "hub-b",
        "the Hub the operator chose must be visible to the opener"
    );
    assert_eq!(seen[0].destination, Destination::service("client-a", "web"));
}

/// USAGE.md section 7 step 1: the local socket is not read, and nothing is
/// forwarded, until the protected `Open` is confirmed.
#[tokio::test]
async fn nothing_is_forwarded_before_the_open_resolves() {
    let opener = StubOpener::new(Mode::ServeAfter(Duration::from_millis(400)));
    let (_manager, _tx, addr) = running_manager(service_spec("slow"), Arc::clone(&opener)).await;

    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    client.write_all(b"early bytes").await.unwrap();

    // The opener has not resolved, so the echo peer cannot have answered.
    let mut buffer = [0u8; 16];
    let early = timeout(Duration::from_millis(120), client.read(&mut buffer)).await;
    assert!(
        early.is_err(),
        "bytes were forwarded before the remote open completed"
    );

    // Once it resolves, the same bytes traverse the forward.
    let n = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read(&mut buffer),
    )
    .await
    .expect("read timed out after the open resolved")
    .expect("read failed");
    assert_eq!(&buffer[..n], b"early bytes");
}

/// USAGE.md section 7 step 4: a failed open closes the local connection and the
/// reason stays local; no HTTP response or other fiction is produced.
#[tokio::test]
async fn a_failed_open_closes_the_local_connection() {
    let opener = StubOpener::new(Mode::Fail);
    let (manager, _tx, addr) = running_manager(service_spec("failing"), Arc::clone(&opener)).await;

    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();

    let mut buffer = [0u8; 16];
    let read = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read(&mut buffer),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(read, 0, "the client must see a clean close, not data");

    let handle = manager.handle("failing").expect("handle");
    assert_eq!(handle.open_attempts(), 1);
    assert!(
        handle.last_failure().is_some(),
        "the failure reason must be recorded locally"
    );
}

/// A duplicate name and a duplicate resolved address are refused, and a refused
/// add leaves the manager untouched.
#[tokio::test]
async fn duplicate_name_and_listen_are_rejected_atomically() {
    let opener = StubOpener::new(Mode::Serve);
    let manager = ForwardManager::new(Arc::clone(&opener) as Arc<dyn ForwardOpener>);

    let first = manager.add(service_spec("a-web")).unwrap();
    let first_addr = first.listen_addr();

    let duplicate_name = manager.add(service_spec("a-web"));
    assert!(matches!(
        duplicate_name,
        Err(ForwardError::DuplicateName { .. })
    ));

    let same_addr = ForwardSpec::new(
        "other",
        first_addr.to_string(),
        Proto::Tcp,
        Destination::service("client-a", "web"),
    );
    assert!(matches!(
        manager.add(same_addr),
        Err(ForwardError::DuplicateListen { .. })
    ));

    assert_eq!(
        manager.list().len(),
        1,
        "a rejected add must change nothing"
    );
}

/// USAGE.md section 12: a non-loopback listener without an allowlist is refused
/// at startup, before any socket is bound.
#[tokio::test]
async fn a_non_loopback_listener_requires_an_allowlist() {
    let opener = StubOpener::new(Mode::Serve);
    let manager = ForwardManager::new(Arc::clone(&opener) as Arc<dyn ForwardOpener>);

    let exposed = ForwardSpec::new(
        "exposed",
        "0.0.0.0:0",
        Proto::Tcp,
        Destination::service("client-a", "web"),
    );
    match manager.add(exposed) {
        Err(ForwardError::AllowListRequired { .. }) => {}
        other => panic!("expected AllowListRequired, got {other:?}"),
    }
    assert!(manager.list().is_empty());

    // With an explicit allowlist the same listener is accepted.
    let allowed = ForwardSpec::new(
        "allowed",
        "0.0.0.0:0",
        Proto::Tcp,
        Destination::service("client-a", "web"),
    )
    .with_allow_from(vec!["127.0.0.1/32".to_string()]);
    assert!(manager.add(allowed).is_ok());
}

/// A peer outside the allowlist is refused without consulting the opener, so a
/// misconfigured exposure cannot reach the target.
#[tokio::test]
async fn a_peer_outside_the_allowlist_never_reaches_the_opener() {
    let opener = StubOpener::new(Mode::Serve);
    let manager = ForwardManager::new(Arc::clone(&opener) as Arc<dyn ForwardOpener>);

    // An allowlist that deliberately excludes the loopback peer used below.
    let spec = ForwardSpec::new(
        "restricted",
        "0.0.0.0:0",
        Proto::Tcp,
        Destination::service("client-a", "web"),
    )
    .with_allow_from(vec!["10.0.0.0/8".to_string()]);
    let handle = manager.add(spec).unwrap();
    let addr = handle.listen_addr();

    let manager = Arc::new(manager);
    let (tx, rx) = watch::channel(false);
    let runner = Arc::clone(&manager);
    tokio::spawn(async move { runner.run(rx).await });
    tokio::time::sleep(SETTLE).await;

    // The listener is bound to 0.0.0.0, so connect through loopback.
    let dial = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(dial),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let mut buffer = [0u8; 4];
    let read = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read(&mut buffer),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(read, 0, "a refused peer must be closed");
    assert_eq!(
        opener.calls(),
        0,
        "the opener must not run for a refused peer"
    );
    let _ = tx;
}

/// `OFFLINE` and `DENIED` must fast-fail. The design is explicit that a denied or
/// offline forward must not silently fall back to a direct connection.
#[tokio::test]
async fn offline_and_denied_fast_fail_without_dialling() {
    for (state, label) in [
        (ForwardState::Offline, "offline"),
        (ForwardState::Denied, "denied"),
    ] {
        let opener = StubOpener::new(Mode::Serve);
        let (manager, _tx, addr) = running_manager(service_spec(label), Arc::clone(&opener)).await;
        manager.set_state(label, state).unwrap();

        let mut client = timeout(
            Duration::from_secs(CONNECT_DEADLINE_SECS),
            TcpStream::connect(addr),
        )
        .await
        .unwrap()
        .unwrap();
        let mut buffer = [0u8; 4];
        let read = timeout(
            Duration::from_secs(CONNECT_DEADLINE_SECS),
            client.read(&mut buffer),
        )
        .await
        .expect("read timed out")
        .expect("read failed");
        assert_eq!(read, 0, "{label} must close the local connection");
        assert_eq!(opener.calls(), 0, "{label} must not dial");
        assert_eq!(manager.state(label), Some(state));
    }
}

/// Recovery is for *new* connections only: while a forward is offline nothing is
/// dialled, and once it is ready again a fresh connection works.
#[tokio::test]
async fn recovery_applies_to_new_connections_only() {
    let opener = StubOpener::new(Mode::Serve);
    let (manager, _tx, addr) = running_manager(service_spec("recover"), Arc::clone(&opener)).await;

    manager.set_state("recover", ForwardState::Offline).unwrap();
    let mut refused = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    let mut buffer = [0u8; 4];
    assert_eq!(refused.read(&mut buffer).await.unwrap(), 0);
    assert_eq!(opener.calls(), 0);

    manager.set_state("recover", ForwardState::Ready).unwrap();
    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    client.write_all(b"hi").await.unwrap();
    let mut echoed = [0u8; 2];
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read_exact(&mut echoed),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(&echoed, b"hi");
    assert_eq!(opener.calls(), 1);
}

/// Removing a forward stops new connections, and the name becomes reusable.
#[tokio::test]
async fn remove_stops_accepting_and_frees_the_name() {
    let opener = StubOpener::new(Mode::Serve);

    // A live manager: removal must stop the listener from dialling.
    let (manager, _tx, addr) = running_manager(service_spec("gone"), Arc::clone(&opener)).await;
    assert!(manager.remove("gone").is_ok());
    assert!(manager.listen_addr("gone").is_none());

    // A connect to the old address is either refused outright or accepted and
    // immediately closed; either way the opener must not run.
    if let Ok(Ok(mut client)) = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    {
        let mut buffer = [0u8; 4];
        let _ = timeout(Duration::from_millis(300), client.read(&mut buffer)).await;
    }
    assert_eq!(opener.calls(), 0, "a removed forward must not dial");

    // Name reuse and the double-remove error are checked on a manager of our own,
    // away from the one the serving loop above already owns.
    let owned = ForwardManager::new(Arc::clone(&opener) as Arc<dyn ForwardOpener>);
    assert!(owned.add(service_spec("gone")).is_ok());
    assert!(owned.remove("gone").is_ok());
    assert!(matches!(
        owned.remove("gone"),
        Err(ForwardError::UnknownForward { .. })
    ));
    // And the name can be taken again after both removals.
    assert!(owned.add(service_spec("gone")).is_ok());
}

/// The live flow count goes up while a flow is carried and back to zero when it ends.
///
/// The count is what an operator reads to answer "is this forward busy, idle, or
/// leaking?", so the property that matters is the *return* to zero rather than the
/// number while it is busy. Two connections are held open at once, so a counter that
/// merely recorded "something happened" would not pass either.
#[tokio::test]
async fn the_live_flow_count_returns_to_zero_when_a_connection_ends() {
    let opener = StubOpener::new(Mode::Serve);
    let (manager, _tx, addr) = running_manager(service_spec("counted"), Arc::clone(&opener)).await;
    assert_eq!(
        manager.active_flows("counted"),
        Some(0),
        "a fresh forward carries nothing"
    );
    assert_eq!(
        manager.active_flows("never-added"),
        None,
        "an unknown name has no count"
    );

    let mut first = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    let mut second = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    // Each connection is accepted and dialled, which is what the count follows; the
    // echo peer answers, so both are genuinely carrying bytes.
    first.write_all(b"one").await.unwrap();
    second.write_all(b"two").await.unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(
        timeout(
            Duration::from_secs(CONNECT_DEADLINE_SECS),
            first.read(&mut buffer)
        )
        .await
        .unwrap()
        .unwrap(),
        3
    );
    assert_eq!(
        timeout(
            Duration::from_secs(CONNECT_DEADLINE_SECS),
            second.read(&mut buffer)
        )
        .await
        .unwrap()
        .unwrap(),
        3
    );
    assert_eq!(
        manager.active_flows("counted"),
        Some(2),
        "both flows must be counted while they are open"
    );

    // Close them abruptly and cleanly: a dropped socket is the reset/error path, a
    // shutdown is the clean one, and both have to give the count back.
    first.shutdown().await.unwrap();
    drop(second);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(CONNECT_DEADLINE_SECS);
    loop {
        if manager.active_flows("counted") == Some(0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the count never returned to zero: {:?}",
            manager.active_flows("counted")
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A failed `Open` never counts as a flow, because no flow exists.
///
/// The tempting implementation is to increment when a connection is accepted and
/// decrement at the end; that leaves the count at one for every refused connection,
/// which is exactly the drift an operator would read as a leak.
#[tokio::test]
async fn a_refused_connection_never_enters_the_flow_count() {
    let opener = StubOpener::new(Mode::Fail);
    let (manager, _tx, addr) = running_manager(service_spec("refused"), Arc::clone(&opener)).await;

    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    let mut buffer = [0u8; 4];
    // The failed open closes the local connection, so this read returns 0 — waiting for
    // it is what makes the assertion below about a *finished* attempt rather than one
    // still in flight.
    let _ = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read(&mut buffer),
    )
    .await;

    assert_eq!(opener.calls(), 1, "the opener really was consulted");
    assert_eq!(
        manager.active_flows("refused"),
        Some(0),
        "a connection that never opened must not be counted"
    );
}

/// A connection that has been accepted but whose `Open` has not resolved is not a flow
/// yet, and must not be counted as one.
///
/// USAGE.md section 7 step 1 is the reason: nothing is forwarded until the remote side
/// has confirmed the open, so a connection sitting in that state is a *pending attempt*,
/// not traffic. Counting it would make "how many flows is this forward carrying?" depend
/// on how quickly the remote side answers, and would tick up for every connection that
/// is about to be refused.
///
/// This is what pins the increment to *after* the open. Moving it to the accept makes
/// the count read 1 while the open is still pending, and this assertion is the one that
/// notices — the "returns to zero afterwards" test cannot, since a guard placed at the
/// accept also cleans up on the way out.
#[tokio::test]
async fn a_pending_open_is_not_counted_as_a_flow() {
    let opener = StubOpener::new(Mode::ServeAfter(Duration::from_millis(500)));
    let (manager, _tx, addr) = running_manager(service_spec("pending"), Arc::clone(&opener)).await;

    let _client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    // Long enough for the accept to have happened and the open to still be in flight.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        opener.calls(),
        1,
        "the accept happened and the open is pending"
    );
    assert_eq!(
        manager.active_flows("pending"),
        Some(0),
        "a connection whose open has not resolved is not carrying a flow"
    );

    // And once it resolves, it is counted.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(CONNECT_DEADLINE_SECS);
    while manager.active_flows("pending") != Some(1) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the resolved open was never counted: {:?}",
            manager.active_flows("pending")
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Removing a forward really closes its listener socket.
///
/// USAGE.md section 7 step 5 says a removal stops new connections; the stronger claim an
/// operator needs is that the *port* is back, so the same address can be bound again by
/// another process or another forward. The weaker "a fresh connect fails or is closed"
/// assertion cannot tell "the listener is gone" from "the listener is still bound and
/// refuses everything", and those differ for every port-conflict question an operator
/// asks.
///
/// This uses a UDP forward because UDP has no `TIME_WAIT`: rebinding the exact address
/// immediately after the removal must work on every platform, where a TCP port with
/// recently accepted connections can legitimately stay reserved for a while. The
/// assertion is the rebind itself, not a timing guess.
#[tokio::test]
async fn removing_a_forward_releases_its_socket() {
    let opener = StubOpener::new(Mode::Serve);
    let mut spec = service_spec("udp-gone");
    spec.proto = Proto::Udp;
    spec.destination = Destination::address("127.0.0.1", 5353);
    let udp_opener: Arc<dyn wsnet_forward::UdpForwardOpener> = Arc::new(RefusingUdpOpener);

    let manager = wsnet_forward::ForwardManager::new(Arc::clone(&opener) as Arc<dyn ForwardOpener>)
        .with_udp_opener(udp_opener);
    let manager = Arc::new(manager);
    let handle = manager.add(spec).expect("the udp forward binds");
    let addr = handle.listen_addr();
    let (tx, rx) = watch::channel(false);
    let runner = Arc::clone(&manager);
    tokio::spawn(async move { runner.run(rx).await });
    tokio::time::sleep(SETTLE).await;

    // Bound while it exists: the address is taken.
    assert!(
        std::net::UdpSocket::bind(addr).is_err(),
        "the listener holds {addr} while it is registered"
    );

    assert!(manager.remove("udp-gone").is_ok());
    // The removal only *signals* the listener task, so the socket is released when that
    // task observes the notification — which is why this polls instead of asserting on
    // the next line.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(CONNECT_DEADLINE_SECS);
    loop {
        match std::net::UdpSocket::bind(addr) {
            Ok(replacement) => {
                drop(replacement);
                break;
            }
            Err(error) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the socket {addr} was never released after removal: {error}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    drop(tx);
}

/// A stub UDP opener that always refuses, so the socket claim above needs no tunnel.
struct RefusingUdpOpener;

impl wsnet_forward::UdpForwardOpener for RefusingUdpOpener {
    fn open_udp(
        &self,
        _spec: &ForwardSpec,
        _source: std::net::SocketAddr,
    ) -> BoxFuture<'static, Result<wsnet_forward::UdpSession, ForwardError>> {
        Box::pin(async {
            Err(ForwardError::RemoteOpen {
                reason: "stub".to_string(),
            })
        })
    }
}

/// A live flow is not disturbed by the forward's lifecycle: not by a removal, and not
/// by an `OFFLINE`/`READY` cycle.
///
/// USAGE.md section 7 step 5 says established connections keep their sockets, and the
/// state machine's "no new streams" rule (step 4, the `allows_open` gate) is about *new*
/// connections. The failure this guards against is the plausible one: making the state
/// check authoritative for a flow that is already running, which would turn a lease
/// renewal or a service re-publication into a dropped download. The count is asserted
/// too, because a flow that is silently torn down would show up as a count that fell.
#[tokio::test]
async fn a_live_flow_survives_a_removal_and_a_state_cycle() {
    let opener = StubOpener::new(Mode::Serve);
    let (manager, _tx, addr) = running_manager(service_spec("stable"), Arc::clone(&opener)).await;

    let mut client = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    let mut buffer = [0u8; 6];
    client.write_all(b"before").await.unwrap();
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read_exact(&mut buffer),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(&buffer, b"before");
    assert_eq!(manager.active_flows("stable"), Some(1));

    // The forward stops taking new connections...
    manager.set_state("stable", ForwardState::Offline).unwrap();
    // ...and the flow that already exists is neither killed nor counted twice.
    //
    // The waiting is not padding. A version of this test that flipped the state and
    // immediately used the flow passed even when the implementation tore live flows down
    // on a state change, because the flow was used *before* any check could run. The
    // offline window has to be at least as long as a plausible check interval for the
    // assertion to mean anything, so this waits while the flow is idle. The state is
    // re-read afterwards to prove the window really was open.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        manager.state("stable"),
        Some(ForwardState::Offline),
        "the offline window must be open for the next assertion to mean anything"
    );
    let mut buffer = [0u8; 6];
    client.write_all(b"during").await.unwrap();
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read_exact(&mut buffer),
    )
    .await
    .expect("read timed out after the state changed")
    .expect("read failed");
    assert_eq!(
        &buffer, b"during",
        "a flow that was already open must survive the forward going offline"
    );
    assert_eq!(manager.active_flows("stable"), Some(1));

    // Recovering does not resurrect anything: the same flow is still the same one, and a
    // new connection is a second flow.
    manager.set_state("stable", ForwardState::Ready).unwrap();
    let mut second = timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        TcpStream::connect(addr),
    )
    .await
    .unwrap()
    .unwrap();
    let mut after = [0u8; 5];
    second.write_all(b"after").await.unwrap();
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        second.read_exact(&mut after),
    )
    .await
    .expect("read timed out")
    .expect("read failed");
    assert_eq!(&after, b"after");
    assert_eq!(manager.active_flows("stable"), Some(2));
    assert_eq!(
        opener.calls(),
        2,
        "the refused window dialled nothing extra"
    );

    // Removing the forward leaves both flows alone: they still carry bytes, and no new
    // connection is dialled.
    assert!(manager.remove("stable").is_ok());
    client.write_all(b"after-remove").await.unwrap();
    let mut longer = [0u8; 12];
    timeout(
        Duration::from_secs(CONNECT_DEADLINE_SECS),
        client.read_exact(&mut longer),
    )
    .await
    .expect("read timed out after removal")
    .expect("read failed");
    assert_eq!(&longer, b"after-remove");
    assert_eq!(opener.calls(), 2, "a removed forward must not dial again");
}
