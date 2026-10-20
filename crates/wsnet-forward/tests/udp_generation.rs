//! UDP Local Forward association generation, queue bounds, and TTL over real
//! loopback sockets (R09 D2/D5).
//!
//! The unit tests in `src/udp.rs` prove the table's arithmetic with an injected
//! clock. What they cannot show is that a *real* listener, driven by a *real*
//! socket, keeps those bounds and that a source tuple whose association finished
//! gets a genuinely new owner rather than the old one moved:
//!
//! * a stale datagram is dropped whole, never delivered late (DESIGN.md §7.4);
//! * a bounded queue drops and counts instead of buffering without limit;
//! * each association of one source tuple carries a strictly later generation, so
//!   "the same tuple" is distinguishable from "the same owner";
//! * stopping the listener returns the live-handle and association counts to zero
//!   through the tasks' own exits.
//!
//! The opener is the transport seam (as the crate's own tests use it); the
//! listener, the socket, the bounded table, and the TTL arithmetic under test are
//! the production code.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use wsnet_forward::{
    BoxFuture, ForwardError, ForwardSpec, UdpForwardListener, UdpForwardOpener, UdpLimits,
    UdpSession,
};
use wsnet_limits::{MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION, MAX_QUEUED_DATAGRAM_BYTES};
use wsnet_routing::{Destination, Proto};

/// A hang detector, not a latency assertion.
const DEADLINE: Duration = Duration::from_secs(10);

fn limits(queue_ttl: Duration) -> UdpLimits {
    UdpLimits {
        queue_ttl,
        association_idle: Duration::from_secs(60),
        ..UdpLimits::default()
    }
}

fn spec() -> ForwardSpec {
    ForwardSpec::new(
        "udp-gen",
        "127.0.0.1:0",
        Proto::Udp,
        Destination::address("127.0.0.1", 9),
    )
}

fn listener(
    opener: Arc<dyn UdpForwardOpener>,
    limits: UdpLimits,
) -> (Arc<UdpForwardListener>, SocketAddr) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a bound listener socket");
    let addr = socket.local_addr().expect("a bound address");
    let listener = UdpForwardListener::new(socket, opener, spec(), limits)
        .expect("a udp forward listener")
        .with_allow(vec!["127.0.0.0/8".parse().expect("a cidr")]);
    (Arc::new(listener), addr)
}

/// Waits until `check` holds, failing with `what` when it never does.
async fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        if check() {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// One opener call's record: every payload its session consumed, in call order.
#[derive(Default)]
struct Recorder {
    /// Per-call payloads, in call order.
    calls: Mutex<Vec<Vec<Vec<u8>>>>,
}

impl Recorder {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn calls(&self) -> Vec<Vec<Vec<u8>>> {
        self.calls.lock().expect("recorder mutex").clone()
    }

    fn track(&self) -> usize {
        self.calls.lock().expect("recorder mutex").len()
    }

    fn record(&self, payload: Vec<u8>, index: usize) {
        let mut calls = self.calls.lock().expect("recorder mutex");
        calls[index].push(payload);
    }
}

/// Opens immediately and gives the caller a session whose remote half the test
/// controls: `from_remote` stays open until the returned sender is dropped.
struct ControlledOpener {
    recorder: Arc<Recorder>,
    /// One sender per call; dropping it ends that association's remote half.
    ends: Mutex<Vec<mpsc::Sender<Vec<u8>>>>,
}

impl ControlledOpener {
    fn new(recorder: Arc<Recorder>) -> Arc<Self> {
        Arc::new(ControlledOpener {
            recorder,
            ends: Mutex::new(Vec::new()),
        })
    }

    fn end_call(&self, index: usize) {
        let mut ends = self.ends.lock().expect("ends mutex");
        if index < ends.len() {
            ends.remove(index);
        }
    }
}

impl UdpForwardOpener for ControlledOpener {
    fn open_udp(
        &self,
        _spec: &ForwardSpec,
        _source: SocketAddr,
    ) -> BoxFuture<'static, Result<UdpSession, ForwardError>> {
        let recorder = Arc::clone(&self.recorder);
        let index = self.recorder.track();
        self.recorder
            .calls
            .lock()
            .expect("recorder mutex")
            .push(Vec::new());
        let (from_tx, from_remote) = mpsc::channel::<Vec<u8>>(1);
        self.ends.lock().expect("ends mutex").push(from_tx);
        Box::pin(async move {
            let (to_remote, mut outgoing) =
                mpsc::channel::<Vec<u8>>(MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION);
            tokio::spawn(async move {
                while let Some(payload) = outgoing.recv().await {
                    recorder.record(payload, index);
                }
            });
            Ok(UdpSession {
                to_remote,
                from_remote,
            })
        })
    }
}

/// Opens after a delay, so a test can prove a datagram that waits out its TTL is
/// dropped whole instead of being delivered late.
struct SlowOpenOpener {
    delay: Duration,
    consumed: Arc<AtomicUsize>,
}

impl UdpForwardOpener for SlowOpenOpener {
    fn open_udp(
        &self,
        _spec: &ForwardSpec,
        _source: SocketAddr,
    ) -> BoxFuture<'static, Result<UdpSession, ForwardError>> {
        let delay = self.delay;
        let consumed = Arc::clone(&self.consumed);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            let (to_remote, mut outgoing) =
                mpsc::channel::<Vec<u8>>(MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION);
            let (from_tx, from_remote) = mpsc::channel::<Vec<u8>>(1);
            tokio::spawn(async move {
                // `from_tx` lives as long as the remote half, so the association
                // does not end before its queue has been observed.
                let _keep_alive = from_tx;
                while outgoing.recv().await.is_some() {
                    consumed.fetch_add(1, Ordering::SeqCst);
                }
            });
            Ok(UdpSession {
                to_remote,
                from_remote,
            })
        })
    }
}

/// Opens immediately and consumes slowly, which is what makes a real listener's
/// bounded queue fill.
struct SlowConsumerOpener {
    per_datagram: Duration,
    consumed: Arc<AtomicUsize>,
}

impl UdpForwardOpener for SlowConsumerOpener {
    fn open_udp(
        &self,
        _spec: &ForwardSpec,
        _source: SocketAddr,
    ) -> BoxFuture<'static, Result<UdpSession, ForwardError>> {
        let per_datagram = self.per_datagram;
        let consumed = Arc::clone(&self.consumed);
        Box::pin(async move {
            let (to_remote, mut outgoing) =
                mpsc::channel::<Vec<u8>>(MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION);
            let (from_tx, from_remote) = mpsc::channel::<Vec<u8>>(1);
            tokio::spawn(async move {
                let _keep_alive = from_tx;
                while outgoing.recv().await.is_some() {
                    tokio::time::sleep(per_datagram).await;
                    consumed.fetch_add(1, Ordering::SeqCst);
                }
            });
            Ok(UdpSession {
                to_remote,
                from_remote,
            })
        })
    }
}

/// R09 D2: a datagram that waits out its queue TTL is dropped whole, and the
/// association that owns it is not handed a stale datagram once the open
/// completes.
#[tokio::test]
async fn a_datagram_that_waits_out_its_ttl_is_dropped_whole_by_a_real_listener() {
    let consumed = Arc::new(AtomicUsize::new(0));
    let opener: Arc<dyn UdpForwardOpener> = Arc::new(SlowOpenOpener {
        delay: Duration::from_millis(400),
        consumed: Arc::clone(&consumed),
    });
    let (running, addr) = listener(opener, limits(Duration::from_millis(100)));
    let (_stop, shutdown) = watch::channel(false);
    let server = {
        let running = Arc::clone(&running);
        tokio::spawn(async move { running.run(shutdown).await })
    };

    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a client socket");
    let source = client.local_addr().expect("a client address");
    for index in 0..3_u8 {
        client
            .send_to(&[index], addr)
            .await
            .expect("the datagram is sent");
    }

    // The open is still in flight here, so the queue is what holds the datagrams.
    wait_for("the association is queued behind its slow open", || {
        running.live_tasks() == 1
    })
    .await;

    // Once the open completes the drain runs: every queued datagram is past its
    // 100 ms TTL, so all three are dropped and none reaches the remote half.
    wait_for("the queued datagrams expire", || {
        running
            .association_stats(source, std::time::Instant::now())
            .is_some_and(|stats| stats.expired >= 3)
    })
    .await;
    let stats = running
        .association_stats(source, std::time::Instant::now())
        .expect("the association exists");
    assert_eq!(stats.queued, 0, "an expired datagram leaves no queue entry");
    assert_eq!(stats.queued_bytes, 0, "expiry releases the queued bytes");
    assert_eq!(
        consumed.load(Ordering::SeqCst),
        0,
        "a datagram past its TTL must never be handed to the remote half"
    );
    server.abort();
}

/// R09 D2/D5: a source tuple reclaimed after its association finished gets a
/// strictly later generation, and the old owner's queue is not replayed to it.
#[tokio::test]
async fn a_finished_association_is_replaced_by_a_strictly_newer_generation() {
    let recorder = Recorder::new();
    let opener = ControlledOpener::new(Arc::clone(&recorder));
    let (running, addr) = listener(opener.clone(), limits(Duration::from_secs(5)));
    let (_stop, shutdown) = watch::channel(false);
    let server = {
        let running = Arc::clone(&running);
        tokio::spawn(async move { running.run(shutdown).await })
    };

    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a client socket");
    let source = client.local_addr().expect("a client address");
    client
        .send_to(b"first", addr)
        .await
        .expect("the first datagram");

    wait_for("the first association is live", || {
        running
            .association_stats(source, std::time::Instant::now())
            .is_some_and(|stats| stats.generation > 0)
    })
    .await;
    wait_for("the first payload reaches the remote half", || {
        recorder
            .calls()
            .first()
            .is_some_and(|calls| calls.len() == 1)
    })
    .await;
    let first_generation = running
        .association_stats(source, std::time::Instant::now())
        .expect("the first association")
        .generation;

    // Ending the remote half is the owner's natural exit: the association task
    // sees the closed channel and releases its handle and table entry.
    opener.end_call(0);
    wait_for("the finished association is released", || {
        running.live_tasks() == 0 && running.associations() == 0
    })
    .await;

    // The same source tuple now arrives again: this is a *new* association and
    // must be a new owner, not the old one resumed.
    client
        .send_to(b"second", addr)
        .await
        .expect("the second datagram");
    wait_for("a fresh association serves the tuple", || {
        running
            .association_stats(source, std::time::Instant::now())
            .is_some_and(|stats| stats.generation > first_generation)
    })
    .await;
    wait_for("the second payload reaches the fresh remote half", || {
        recorder.calls().len() == 2
            && recorder
                .calls()
                .get(1)
                .is_some_and(|calls| calls.len() == 1)
    })
    .await;

    let calls = recorder.calls();
    assert_eq!(calls.len(), 2, "each association was opened exactly once");
    assert_eq!(
        calls[0],
        vec![b"first".to_vec()],
        "the old owner must not receive the datagram that created its successor"
    );
    assert_eq!(
        calls[1],
        vec![b"second".to_vec()],
        "the fresh association receives only its own datagram"
    );

    server.abort();
}

/// R09 D5: a real listener's queue stays inside its configured bounds and counts
/// what it drops, and stopping it returns the counts to zero through the tasks'
/// own exits.
#[tokio::test]
async fn the_listener_queue_stays_bounded_and_stopping_returns_to_baseline() {
    let consumed = Arc::new(AtomicUsize::new(0));
    let opener: Arc<dyn UdpForwardOpener> = Arc::new(SlowConsumerOpener {
        per_datagram: Duration::from_millis(5),
        consumed: Arc::clone(&consumed),
    });
    let configured = limits(Duration::from_secs(5));
    let (running, addr) = listener(opener, configured);
    let (stop, shutdown) = watch::channel(false);
    let server = {
        let running = Arc::clone(&running);
        tokio::spawn(async move { running.run(shutdown).await })
    };

    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a client socket");
    let source = client.local_addr().expect("a client address");
    for _ in 0..(MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION * 2) {
        client
            .send_to(b"x", addr)
            .await
            .expect("a datagram is sent");
    }

    wait_for("the association exists", || {
        running
            .association_stats(source, std::time::Instant::now())
            .is_some()
    })
    .await;

    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let stats = running
            .association_stats(source, std::time::Instant::now())
            .expect("the association exists");
        assert!(
            stats.queued <= configured.max_queued_datagrams,
            "the queued count must respect the configured cap: {stats:?}"
        );
        assert!(
            stats.queued_bytes <= configured.max_queued_bytes,
            "the queued bytes must respect the configured cap: {stats:?}"
        );
        if stats.dropped > 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a saturated listener must count the datagrams it drops"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let snapshot = running.udp_stats();
    assert_eq!(
        snapshot.associations, 1,
        "one source tuple, one association"
    );
    assert_eq!(snapshot.live_tasks, 1, "one live association task");
    assert!(
        snapshot.queued_datagrams <= configured.max_queued_datagrams,
        "the listener-wide queue must respect the same cap: {snapshot:?}"
    );
    assert!(
        snapshot.queued_bytes <= configured.max_queued_bytes,
        "the listener-wide queued bytes must respect the same cap: {snapshot:?}"
    );

    // Stopping the listener ends the association task and releases its handle and
    // table entry; nothing is left holding the source tuple.
    stop.send(true).expect("the shutdown watch is alive");
    wait_for("the association returns to baseline after stop", || {
        running.live_tasks() == 0 && running.associations() == 0
    })
    .await;
    let after = running.udp_stats();
    assert_eq!(after.live_tasks, 0);
    assert_eq!(after.associations, 0);
    assert_eq!(after.queued_datagrams, 0);
    assert_eq!(after.queued_bytes, 0);
    assert!(
        consumed.load(Ordering::SeqCst) > 0,
        "the remote half really consumed part of the burst"
    );
    timeout(DEADLINE, server)
        .await
        .expect("the listener task joins after stop")
        .expect("the listener task does not panic");
}

/// E2 (B2): stopping the listener while an association's `Open` is still
/// unconfirmed must not deliver the datagram that is waiting for that open, and
/// must return the task, association, and queue counts to baseline through the
/// owner's own exit.
///
/// The queue TTL is deliberately far longer than the 400 ms open, so expiry cannot
/// stand in for the shutdown: the waiting datagram is still valid when the stop
/// arrives, which is what makes the observation about post-stop work rather than
/// about the TTL. The opener is the transport seam, as the crate's own tests use
/// it; the listener, the socket, the table, and the owner bookkeeping are the
/// production code.
#[tokio::test]
async fn stopping_while_the_open_is_unconfirmed_does_not_deliver_the_queued_datagram() {
    let consumed = Arc::new(AtomicUsize::new(0));
    let opener: Arc<dyn UdpForwardOpener> = Arc::new(SlowOpenOpener {
        delay: Duration::from_millis(400),
        consumed: Arc::clone(&consumed),
    });
    // Not the 100 ms used for expiry: the TTL must outlive the open so that only
    // the shutdown, and not the TTL, can remove the waiting datagram.
    let configured = limits(Duration::from_secs(30));
    let (running, addr) = listener(opener, configured);
    let (stop, shutdown) = watch::channel(false);
    let server = {
        let running = Arc::clone(&running);
        tokio::spawn(async move { running.run(shutdown).await })
    };

    let client = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a client socket");
    let source = client.local_addr().expect("a client address");
    client
        .send_to(b"pending", addr)
        .await
        .expect("the datagram is sent");

    // The association exists with its open still unconfirmed, so the datagram is
    // held by the association's own bounded queue.
    wait_for("the association waits for its unconfirmed open", || {
        running.live_tasks() == 1
    })
    .await;
    let pending = running.udp_stats();
    assert_eq!(pending.live_tasks, 1);
    assert_eq!(pending.associations, 1);
    assert_eq!(
        pending.queued_datagrams, 1,
        "the still-valid datagram is queued behind the open: {pending:?}"
    );
    assert_eq!(
        consumed.load(Ordering::SeqCst),
        0,
        "the open has not confirmed yet, so nothing may have been delivered"
    );

    // Stop while the open is pending, and measure how long the owner takes to
    // release its handle, its table entry, and its queue.
    let stopped_at = tokio::time::Instant::now();
    stop.send(true).expect("the shutdown watch is alive");
    wait_for("the association returns to baseline after stop", || {
        let stats = running.udp_stats();
        stats.live_tasks == 0
            && stats.associations == 0
            && stats.queued_datagrams == 0
            && stats.queued_bytes == 0
    })
    .await;
    let release_delay = stopped_at.elapsed();

    let after = running.udp_stats();
    assert_eq!(after.live_tasks, 0);
    assert_eq!(after.associations, 0);
    assert_eq!(after.queued_datagrams, 0);
    assert_eq!(after.queued_bytes, 0);
    assert!(
        running
            .association_stats(source, std::time::Instant::now())
            .is_none(),
        "the stopped association's source tuple must be released"
    );
    assert_eq!(
        consumed.load(Ordering::SeqCst),
        0,
        "a datagram waiting for an open the stop cancelled must never be delivered late"
    );
    println!("B2 stop -> baseline latency: {release_delay:?}");
    assert!(
        release_delay < DEADLINE,
        "the release must happen inside the hang detector: {release_delay:?}"
    );

    // No late answer reaches the client either.
    let mut buffer = [0u8; 64];
    assert!(
        timeout(Duration::from_millis(300), client.recv_from(&mut buffer))
            .await
            .is_err(),
        "a stopped association must not answer after the stop"
    );

    timeout(DEADLINE, server)
        .await
        .expect("the listener task joins after stop")
        .expect("the listener task does not panic");
}

/// The queue bounds come from `wsnet-limits`, not from a number chosen here.
#[test]
fn the_default_bounds_are_the_limits_crate_values() {
    let default = UdpLimits::default();
    assert_eq!(
        default.max_queued_datagrams,
        MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION
    );
    assert_eq!(default.max_queued_bytes, MAX_QUEUED_DATAGRAM_BYTES);
}
