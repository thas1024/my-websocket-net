//! The SOCKS5 UDP association, mapped onto tunnel routes (DESIGN.md section 7.4).
//!
//! Section 7.4 splits this in two, and the split is what shapes the code:
//!
//! * the *association* belongs to the SOCKS5 TCP control connection — it is
//!   registered when that connection opens and torn down when it closes;
//! * every distinct target inside one association gets its own **route**, which is
//!   a `Proto::Udp` stream on a hub session, and responses are only forwarded for a
//!   target the association actually mapped.
//!
//! So this module is a small mapping table with one task per route. The mapping
//! lives here rather than in `wsnet-forward`'s association table because the key is
//! different: a Local Forward keys on the local source tuple with a fixed
//! destination, while a SOCKS5 association is one client with up to
//! `MAX_UDP_TARGETS_PER_ASSOCIATION` destinations.
//!
//! Everything the SOCKS5 server can check on its own — source address, port
//! locking, `FRAG != 0`, header shape, payload size, queue TTL — is already checked
//! before a [`UdpDatagram`] arrives here, so this module never re-implements it.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::{debug, trace};

use wsnet_limits::{
    MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION, MAX_UDP_PAYLOAD, MAX_UDP_TARGETS_PER_ASSOCIATION,
};
use wsnet_routing::{FinalRoute, Proto, Router, RouterTable};
use wsnet_session::{DatagramFields, SessionError, SubmissionError};
use wsnet_socks::{
    Counter, SocksRequest, SocksTarget, UdpControl, UdpDatagram, UdpReply, UdpReplySender,
};

use crate::node::FlowOpener;
use crate::select::HubChoice;
use crate::socks::destination_for;
use crate::stream::{DatagramSender, SessionStream};

/// How often idle routes are reaped.
///
/// Section 7.4 allows the mapping to be reclaimed when it goes idle, and the
/// reclamation is what keeps a long-lived association from accumulating sockets it
/// no longer uses. The sweep is coarse because the cost of holding a route for one
/// extra interval is a socket, while a per-datagram timer would be a timer per
/// target.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Additive, read-only counters for the node's SOCKS5 UDP routes (R09 D5).
///
/// The stateful part of R09 — an association pinned to one Hub, a route producer
/// that really exits, a queue that really drains — cannot be judged from "this
/// tuple is on Hub B now". These counters are produced by the association and its
/// route tasks themselves, so a case can show the actual placement, the actual
/// queue depth, and the actual task exits. They are plain numbers: no queue, no
/// permit, no callback, and no inner value is exposed or awaits behind a lock.
#[derive(Debug, Default)]
pub struct UdpRouteStats {
    associations_started: AtomicU64,
    hub_pinned: AtomicU64,
    hub_selection_failed: AtomicU64,
    routes_opened: AtomicU64,
    routes_exited: AtomicU64,
    routes_failed: AtomicU64,
    live_routes: AtomicI64,
    targets: AtomicI64,
    queued: AtomicI64,
    peak_queued: AtomicU64,
    queue_overflow_dropped: AtomicU64,
    ttl_expired: AtomicU64,
    route_closed_dropped: AtomicU64,
}

impl UdpRouteStats {
    /// An all-zero counter set.
    pub fn new() -> Self {
        Self::default()
    }

    /// A point-in-time copy of every counter.
    pub fn snapshot(&self) -> UdpRouteStatsSnapshot {
        UdpRouteStatsSnapshot {
            associations_started: self.associations_started.load(Ordering::Relaxed),
            hub_pinned: self.hub_pinned.load(Ordering::Relaxed),
            hub_selection_failed: self.hub_selection_failed.load(Ordering::Relaxed),
            routes_opened: self.routes_opened.load(Ordering::Relaxed),
            routes_exited: self.routes_exited.load(Ordering::Relaxed),
            routes_failed: self.routes_failed.load(Ordering::Relaxed),
            live_routes: self.live_routes.load(Ordering::Relaxed),
            targets: self.targets.load(Ordering::Relaxed),
            queued: self.queued.load(Ordering::Relaxed),
            peak_queued: self.peak_queued.load(Ordering::Relaxed),
            queue_overflow_dropped: self.queue_overflow_dropped.load(Ordering::Relaxed),
            ttl_expired: self.ttl_expired.load(Ordering::Relaxed),
            route_closed_dropped: self.route_closed_dropped.load(Ordering::Relaxed),
        }
    }

    fn association_started(&self) {
        self.associations_started.fetch_add(1, Ordering::Relaxed);
    }

    fn pinned(&self) {
        self.hub_pinned.fetch_add(1, Ordering::Relaxed);
    }

    fn selection_failed(&self) {
        self.hub_selection_failed.fetch_add(1, Ordering::Relaxed);
    }

    fn route_opened(&self) {
        self.routes_opened.fetch_add(1, Ordering::Relaxed);
    }

    fn route_failed(&self) {
        self.routes_failed.fetch_add(1, Ordering::Relaxed);
    }

    fn route_exited(&self) {
        self.routes_exited.fetch_add(1, Ordering::Relaxed);
        self.live_routes.fetch_sub(1, Ordering::Relaxed);
    }

    fn target_added(&self) {
        self.targets.fetch_add(1, Ordering::Relaxed);
    }

    fn targets_removed(&self, count: usize) {
        if count > 0 {
            self.targets.fetch_sub(count as i64, Ordering::Relaxed);
        }
    }

    fn enqueued(&self) {
        let depth = self.queued.fetch_add(1, Ordering::Relaxed) + 1;
        if depth > 0 {
            let peak = depth as u64;
            self.peak_queued.fetch_max(peak, Ordering::Relaxed);
        }
    }

    fn dequeued(&self) {
        self.queued.fetch_sub(1, Ordering::Relaxed);
    }

    fn queue_overflow(&self) {
        self.queue_overflow_dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn expired(&self) {
        self.ttl_expired.fetch_add(1, Ordering::Relaxed);
    }

    fn route_closed(&self) {
        self.route_closed_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// One read-only copy of [`UdpRouteStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpRouteStatsSnapshot {
    /// Associations created so far.
    pub associations_started: u64,
    /// Associations that pinned a Hub on their first legal datagram.
    pub hub_pinned: u64,
    /// Associations whose first legal datagram could not select a Hub.
    pub hub_selection_failed: u64,
    /// Route producer tasks started.
    pub routes_opened: u64,
    /// Route producer tasks that have ended, for any reason.
    pub routes_exited: u64,
    /// Route producer tasks that ended before serving, because the open failed.
    pub routes_failed: u64,
    /// Route producer tasks running right now.
    pub live_routes: i64,
    /// Targets currently mapped by an association.
    pub targets: i64,
    /// Datagrams sitting in route queues right now.
    pub queued: i64,
    /// Highest `queued` value seen.
    pub peak_queued: u64,
    /// Datagrams dropped because a route's bounded queue was full.
    pub queue_overflow_dropped: u64,
    /// Datagrams dropped because their queue TTL had passed.
    pub ttl_expired: u64,
    /// Datagrams dropped because the route's producer had already ended.
    pub route_closed_dropped: u64,
}

/// Releases one route's live-task accounting when its producer ends.
///
/// A drop guard rather than a `fetch_add`/`fetch_sub` pair at the exit sites: a
/// route task ends by a clean close, a cancellation, an open failure, or its task
/// being dropped, and a hand-maintained counter would leak on whichever path was
/// forgotten. `routes_exited` returning to `routes_opened` is what makes "the
/// task really exited" observable instead of asserted.
struct RouteLifetime {
    stats: Arc<UdpRouteStats>,
}

impl RouteLifetime {
    /// Counts one live route task.
    ///
    /// The guard is built *outside* the spawned future and moved into it, so it
    /// is dropped — and the count released — even if the task is never polled.
    fn new(stats: Arc<UdpRouteStats>) -> Self {
        stats.live_routes.fetch_add(1, Ordering::Relaxed);
        RouteLifetime { stats }
    }
}

impl Drop for RouteLifetime {
    fn drop(&mut self) {
        self.stats.route_exited();
    }
}

/// One route's datagrams, with the queue-depth gauge tied to the channel itself.
///
/// The gauge must follow the datagrams wherever they end — served, dropped as
/// expired, dropped with a cancelled route, or never polled at all — so the
/// receiver owns it and releases whatever is left when it is dropped. Counting
/// only the paths the code happens to walk would leave `queued` above zero after a
/// cancellation, which is exactly the number a lifecycle case has to trust.
struct DatagramQueue {
    datagrams: mpsc::Receiver<UdpDatagram>,
    stats: Arc<UdpRouteStats>,
}

impl DatagramQueue {
    fn new(datagrams: mpsc::Receiver<UdpDatagram>, stats: Arc<UdpRouteStats>) -> Self {
        DatagramQueue { datagrams, stats }
    }

    async fn recv(&mut self) -> Option<UdpDatagram> {
        let datagram = self.datagrams.recv().await?;
        self.stats.dequeued();
        Some(datagram)
    }
}

impl Drop for DatagramQueue {
    fn drop(&mut self) {
        while self.datagrams.try_recv().is_ok() {
            self.stats.dequeued();
        }
    }
}

/// One association's mapping from a client target to the route that serves it.
pub struct UdpAssociation {
    association_id: u64,
    opener: Arc<dyn FlowOpener>,
    replies: UdpReplySender,
    /// How long a route may go unused before it is reclaimed (section 7.4).
    idle_timeout: Duration,
    /// Section 9.3's rules. The default has no rules and `final = "server"`.
    router: Arc<RouterTable>,
    routes: BTreeMap<(String, u16), Route>,
    /// The Hub this association is pinned to (R09 D1).
    ///
    /// `None` until the association's first legal datagram has run the real
    /// section 5.5 selection. After that it is the concrete Hub, and every later
    /// target — including targets added long after — uses it. Section 5.5's
    /// "existing associations do not migrate" then holds per UDP association, not
    /// merely per route: the primary Hub going away is a controlled failure of
    /// this scope, never a silent re-selection of a backup inside it.
    hub: Option<HubChoice>,
    /// Whether the first legal datagram already tried — and failed — to select a
    /// Hub.
    ///
    /// A failed selection is not "no selection yet": re-running `Auto` for a later
    /// datagram would let the same scope end up on a backup Hub purely because the
    /// primary was briefly unavailable during the first attempt, which is the
    /// migration the contract forbids.
    hub_selection_failed: bool,
    /// Additive read-only counters for this node's UDP routes (R09 D5).
    stats: Arc<UdpRouteStats>,
    /// Fires when the association ends, so a route task can stop *now*.
    ///
    /// Dropping the channel senders is not enough on its own: a route task parked
    /// in a name lookup, a socket write, or a reply hand-off would not notice until
    /// that call returned, and `docs/DESIGN.md` section 7.4 makes closing the
    /// control connection reclaim the mapping and the target socket immediately.
    cancel: tokio::sync::watch::Sender<bool>,
}

/// One route: the channel its datagrams travel on, and when it was last used.
struct Route {
    /// Bounded, so a route that cannot keep up drops datagrams rather than
    /// accumulating them (§7.4's queue bound, applied to the node's own hand-off).
    datagrams: mpsc::Sender<UdpDatagram>,
    last_used: Instant,
    /// The counter set the mapped-target gauge lives in.
    stats: Arc<UdpRouteStats>,
}

impl Drop for Route {
    /// Releases this route's mapped-target count wherever the route ends: an
    /// idle reap, a closed producer, a failed open, or the whole mapping being
    /// dropped when the association ends.
    fn drop(&mut self) {
        self.stats.targets_removed(1);
    }
}

impl UdpAssociation {
    /// Builds the mapping for one association.
    pub fn new(
        control: &UdpControl,
        opener: Arc<dyn FlowOpener>,
        idle_timeout: Duration,
        stats: Arc<UdpRouteStats>,
    ) -> Self {
        let (cancel, _) = tokio::sync::watch::channel(false);
        stats.association_started();
        UdpAssociation {
            association_id: control.association_id(),
            opener,
            replies: control.reply_sender(),
            idle_timeout,
            router: Arc::new(
                RouterTable::new(&Router::default())
                    .expect("the default router has no patterns to reject"),
            ),
            routes: BTreeMap::new(),
            hub: None,
            hub_selection_failed: false,
            stats,
            cancel,
        }
    }

    /// Applies the configured router to every route this association opens.
    pub fn with_router(mut self, router: Arc<RouterTable>) -> Self {
        self.router = router;
        self
    }

    /// Number of live routes, for tests and diagnostics.
    pub fn routes(&self) -> usize {
        self.routes.len()
    }

    /// The Hub this association is pinned to, once one was selected (R09 D1).
    ///
    /// `None` means no legal datagram has yet run section 5.5's selection, which
    /// is the one state in which the association is still allowed to be lazy.
    pub fn pinned_hub(&self) -> Option<&HubChoice> {
        self.hub.as_ref()
    }

    /// A read-only snapshot of this path's counters (R09 D5).
    pub fn stats(&self) -> UdpRouteStatsSnapshot {
        self.stats.snapshot()
    }

    /// Serves the association until its control connection ends.
    ///
    /// `recv` reports the end of the association by returning `None` (the server
    /// closes the datagram channel at the same moment it signals `closed`), so the
    /// loop needs no second borrow of the control to observe it.
    pub async fn run(mut self, mut control: UdpControl) {
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        loop {
            tokio::select! {
                datagram = control.recv() => match datagram {
                    Some(datagram) => self.dispatch(datagram),
                    None => break,
                },
                _ = sweep.tick() => self.reap(),
            }
        }
        // Tell every route task to stop before the mapping is dropped. Dropping the
        // senders alone would only end a task that happens to be waiting on its
        // channel; this is what releases one parked in a lookup or a socket call, and
        // section 7.4 makes closing the control connection reclaim both the mapping
        // and the target socket.
        self.cancel.send_replace(true);
        debug!(
            association = self.association_id,
            "socks5: udp association ended"
        );
    }

    /// Hands one client datagram to its target's route, opening it on first use.
    fn dispatch(&mut self, datagram: UdpDatagram) {
        let key = route_key(&datagram.target, datagram.port);
        if !self.routes.contains_key(&key) {
            // Section 7.4 caps the targets one association may track; the cap is a
            // refusal to grow, never a silent eviction of a live mapping.
            if self.routes.len() >= MAX_UDP_TARGETS_PER_ASSOCIATION {
                self.replies.count(Counter::UdpTargetLimitDropped);
                debug!(
                    association = self.association_id,
                    limit = MAX_UDP_TARGETS_PER_ASSOCIATION,
                    "socks5: udp association is at its target limit"
                );
                return;
            }
            match self.open_route(&datagram) {
                Some(route) => {
                    // The matching release is the route's own `Drop`, so every exit
                    // path (reap, closed producer, association end) is covered once.
                    self.stats.target_added();
                    self.routes.insert(key.clone(), route);
                }
                None => return,
            }
        }
        if let Some(route) = self.routes.get_mut(&key) {
            route.last_used = Instant::now();
            match route.datagrams.try_send(datagram) {
                Ok(()) => self.stats.enqueued(),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // The route task ended, which only happens when its tunnel stream
                    // did; dropping the mapping lets the next datagram open a new one
                    // rather than blackholing this target. The datagram that was
                    // refused is dropped whole here and counted, because a silent drop
                    // would make "delivered plus accounted" unprovable.
                    self.stats.route_closed();
                    self.routes.remove(&key);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Section 7.4 bounds a target's queue, and a datagram that cannot
                    // be queued is dropped and counted rather than buffered until the
                    // process runs out of memory. The client's own queue TTL is the
                    // reason this is acceptable: a datagram that waits here would be
                    // dropped as expired anyway.
                    self.replies.count(Counter::UdpQueueOverflowDropped);
                    self.stats.queue_overflow();
                    debug!(
                        association = self.association_id,
                        host = %key.0,
                        port = key.1,
                        "socks5: a udp route's queue is full"
                    );
                }
            }
        }
    }

    /// Starts the task that serves one target, or reports why it could not.
    ///
    /// The route's `Open` happens *inside* the task, so a hub round trip never
    /// stalls the association loop: datagrams for this target simply queue until
    /// the route is ready, and section 7.4's queue budgets are what bound that wait.
    /// A target that cannot be opened costs only its own datagrams.
    ///
    /// The association's Hub is selected here — synchronously, before the first
    /// `Open` attempt and before the task exists — and then pinned for the whole
    /// association (R09 D1). Selection is a pure snapshot decision, so it needs no
    /// I/O and cannot reorder against the association loop.
    fn open_route(&mut self, datagram: &UdpDatagram) -> Option<Route> {
        // Bounded: §7.4 gives a target a queue, not an unbounded buffer, and the
        // node hands off to the route on the datagram path rather than blocking it.
        let (tx, rx) = mpsc::channel(MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION);
        let opener = Arc::clone(&self.opener);
        let replies = self.replies.clone();
        let association_id = self.association_id;
        let target = datagram.target.clone();
        let port = datagram.port;
        let cancel = self.cancel.subscribe();
        // The destination union is built the same way a CONNECT builds it, so a
        // domain stays a domain and the exit resolves it (section 7.1).
        let destination = destination_for(&SocksRequest {
            target: target.clone(),
            port,
        });
        // Section 9.3 applies to datagrams as well, and `via` is honoured here.
        let decision = self.router.decide(&destination);
        if decision.exit == FinalRoute::Direct {
            // A `direct` decision is the operator's, so the traffic must not be
            // tunnelled instead: section 9.3's whole point is that the rule is
            // obeyed. The local dial therefore happens in the route task, exactly
            // as the tunnel `Open` does, so a name lookup never stalls the
            // association loop.
            self.replies.count(Counter::UdpRelayed);
            self.stats.route_opened();
            let lifetime = RouteLifetime::new(Arc::clone(&self.stats));
            let queue = DatagramQueue::new(rx, Arc::clone(&self.stats));
            tokio::spawn(async move {
                let mut datagrams = queue;
                serve_direct_route(
                    &mut datagrams,
                    replies,
                    target,
                    port,
                    association_id,
                    cancel,
                    &lifetime.stats,
                )
                .await;
            });
            return Some(Route {
                datagrams: tx,
                last_used: Instant::now(),
                stats: Arc::clone(&self.stats),
            });
        }
        let via = decision.via;

        // R09 D1: the association's Hub is decided on its first legal datagram,
        // before the first `Open` is attempted. A later target of the same
        // association — a genuinely new route — reuses that Hub instead of asking
        // `Auto` again, so a primary Hub that has gone away fails this scope
        // rather than silently migrating it to a backup.
        let choice = match self.hub.clone() {
            Some(choice) => choice,
            None if self.hub_selection_failed => {
                self.stats.selection_failed();
                debug!(
                    association = self.association_id,
                    "socks5: the association's hub selection already failed; not re-selecting"
                );
                return None;
            }
            None => {
                // Marked before the call so a failed selection is not retried as if
                // no selection had been attempted.
                self.hub_selection_failed = true;
                match self.opener.resolve_hub(&destination, HubChoice::Auto) {
                    Ok(choice) => {
                        self.hub_selection_failed = false;
                        self.hub = Some(choice.clone());
                        self.stats.pinned();
                        debug!(
                            association = self.association_id,
                            choice = ?choice,
                            "socks5: pinned the association to its selected hub"
                        );
                        choice
                    }
                    Err(error) => {
                        self.stats.selection_failed();
                        debug!(%error, "socks5: cannot select a hub for this udp association");
                        return None;
                    }
                }
            }
        };

        self.stats.route_opened();
        let lifetime = RouteLifetime::new(Arc::clone(&self.stats));
        // The queue's accounting is owned here, before the task exists, for the same
        // reason `RouteLifetime` is: `dispatch` has already counted this datagram as
        // queued, and the task can end through a cancelled open, a failed open, or by
        // never being polled at all. `DatagramQueue::drop` releases whatever is left,
        // so the depth a lifecycle case reads is the real one on every one of those
        // exits instead of leaking on the paths that only happen to be forgotten.
        let mut datagrams = DatagramQueue::new(rx, Arc::clone(&self.stats));
        tokio::spawn(async move {
            // The tunnel open is cancellable too: a Hub that never answers must not
            // keep the route alive past the association that owns it.
            let opened = tokio::select! {
                biased;
                () = cancelled(cancel.clone()) => {
                    return;
                }
                opened = opener.open_flow(destination, Proto::Udp, via, choice) => opened,
            };
            let mut stream = match opened {
                Ok(stream) => stream,
                Err(error) => {
                    lifetime.stats.route_failed();
                    debug!(%error, "socks5: cannot open a udp route");
                    return;
                }
            };
            let context = RouteContext {
                replies: &replies,
                association_id,
                target,
                port,
                cancel,
                stats: &lifetime.stats,
            };
            serve_route(&mut stream, &mut datagrams, &context).await;
        });

        Some(Route {
            datagrams: tx,
            last_used: Instant::now(),
            stats: Arc::clone(&self.stats),
        })
    }

    /// Drops routes that have gone unused for longer than the idle timeout.
    ///
    /// The mapped-target gauge is released by each dropped [`Route`], so the reap
    /// does not have to know it happened.
    fn reap(&mut self) {
        let idle = self.idle_timeout;
        self.routes
            .retain(|_, route| route.last_used.elapsed() < idle);
    }
}

/// The address of one client target, as the client wrote it.
///
/// A domain and the address it resolves to are deliberately *different* keys: the
/// client asked for a name, the exit resolved it, and collapsing the two here would
/// let one mapping serve a destination the client never named.
fn host_of(target: &SocksTarget) -> String {
    match target {
        SocksTarget::Domain(name) => name.clone(),
        SocksTarget::Ip(ip) => ip.to_string(),
    }
}

/// The mapping key for one client target.
fn route_key(target: &SocksTarget, port: u16) -> (String, u16) {
    (host_of(target), port)
}

/// Resolves once the association that owns a route has ended.
///
/// A route task parks in a name lookup, a socket write, or a reply hand-off, none of
/// which notice a dropped channel. Selecting on this is what makes §7.4's "closing
/// the control connection reclaims the mapping and the target socket" true rather
/// than eventual. It also returns when the sender is dropped, so a missing signal
/// cannot strand a task.
async fn cancelled(mut cancel: tokio::sync::watch::Receiver<bool>) {
    loop {
        if *cancel.borrow_and_update() {
            return;
        }
        if cancel.changed().await.is_err() {
            // The association dropped the sender without setting it, which can only
            // happen on a path that is tearing the mapping down anyway.
            return;
        }
    }
}

/// What one route task needs to know besides its two halves.
///
/// Grouped rather than passed as six parameters: the identity of the route, the
/// association it belongs to, the way it ends, and the counters it feeds all
/// travel together, and a single value keeps the call sites and the signature
/// readable.
struct RouteContext<'a> {
    replies: &'a UdpReplySender,
    association_id: u64,
    target: SocksTarget,
    port: u16,
    cancel: tokio::sync::watch::Receiver<bool>,
    stats: &'a UdpRouteStats,
}

/// Moves one route's datagrams in both directions until either half ends.
///
/// The two halves are the channel the association feeds and the tunnel stream, so
/// this is where section 7.4's answers are matched: a datagram whose response
/// carries another association is dropped rather than delivered to this client.
async fn serve_route(
    stream: &mut SessionStream,
    datagrams: &mut DatagramQueue,
    context: &RouteContext<'_>,
) {
    let RouteContext {
        replies,
        association_id,
        target,
        port,
        cancel,
        stats,
    } = context;
    let association_id = *association_id;
    let (target, port) = (target.clone(), *port);
    let stream_id = stream.stream_id();
    let sender = stream.datagram_sender();
    let mut next_id: u64 = 0;

    loop {
        tokio::select! {
            biased;
            () = cancelled(cancel.clone()) => {
                debug!(stream_id, "socks5: the association ended; releasing the route");
                return;
            }
            datagram = datagrams.recv() => {
                let Some(datagram) = datagram else {
                    // The association dropped this route.
                    return;
                };
                let now = Instant::now();
                if datagram.is_expired(now) {
                    // Section 7.4: a datagram that spent its whole queue budget is
                    // dropped, never sent late.
                    replies.count(Counter::UdpTtlExpiredDropped);
                    stats.expired();
                    continue;
                }
                let Some(datagram_id) = next_id.checked_add(1) else {
                    // Section 4.1 forbids reusing a datagram id, so the route ends
                    // instead of wrapping.
                    debug!(stream_id, "socks5: a udp route exhausted its datagram ids");
                    return;
                };
                next_id = datagram_id;
                let fields = DatagramFields {
                    stream_id,
                    association_id,
                    datagram_id,
                    host: host_of(&datagram.target),
                    port: datagram.port,
                    remaining_ttl_ms: datagram
                        .remaining_ttl(now)
                        .as_millis()
                        .min(u128::from(u64::MAX)) as u64,
                };
                match forward_datagram(&sender, fields, &datagram.payload, stats) {
                    DatagramForward::Forwarded => {}
                    DatagramForward::StagingRefused => {
                        // R17 F2: the session's bounded staging cache is momentarily
                        // full, which is a transient refusal rather than the end of
                        // this route. The datagram is dropped whole and counted in the
                        // existing overflow bucket, and the loop keeps serving; a
                        // datagram has no delivery promise, so a counted drop is the
                        // section 7.4 answer.
                        replies.count(Counter::UdpQueueOverflowDropped);
                        continue;
                    }
                    DatagramForward::Fatal => return,
                }
            }
            incoming = stream.recv_datagram() => match incoming {
                Some((fields, payload)) => {
                    // Section 7.4: only this association's responses may be
                    // delivered, and a response that cannot name its source address
                    // cannot be rewritten into a SOCKS5 UDP header at all.
                    if fields.association_id != association_id {
                        replies.count(Counter::UdpUnmappedReplyDropped);
                        continue;
                    }
                    let Ok(ip) = fields.host.parse::<IpAddr>() else {
                        replies.count(Counter::UdpUnexpectedSourceDropped);
                        trace!(stream_id, host = %fields.host, "socks5: dropping a reply with a non-address source");
                        continue;
                    };
                    let source = SocketAddr::new(ip, fields.port);
                    let reply = UdpReply::new(target.clone(), port, source, payload);
                    if replies.send(reply).await.is_err() {
                        return;
                    }
                }
                None => return,
            },
        }
    }
}

/// What one datagram hand-off to a route's tunnel stream settled on (R17 F2).
enum DatagramForward {
    /// The record is queued for the carrier; the route carries on.
    Forwarded,
    /// The session's bounded business staging cache is full: a transient refusal.
    /// The datagram is dropped whole and counted in the existing overflow bucket,
    /// and the route stays alive (section 7.4).
    StagingRefused,
    /// The tunnel stream really ended: the route ends.
    Fatal,
}

/// Hands one datagram to the route's tunnel stream and classifies the outcome
/// (R17 F2).
///
/// `SubmissionError::StagingFull` means the session's bounded set of unstarted
/// business records is exhausted because the carrier has not rotated its queue
/// out yet. That is the same transient saturation that makes the TCP producer
/// backpressure (R17 F1), not a protocol error and not this route's end: §7.4
/// gives a datagram no delivery promise, so the right answer is one whole drop
/// counted in the existing overflow bucket while the route keeps serving. Every
/// other refusal keeps the pre-R17 behaviour — the stream is really gone and the
/// route ends.
fn forward_datagram(
    sender: &DatagramSender,
    fields: DatagramFields,
    payload: &[u8],
    stats: &UdpRouteStats,
) -> DatagramForward {
    let stream_id = fields.stream_id;
    match sender.send(fields, payload) {
        Ok(()) => DatagramForward::Forwarded,
        Err(SessionError::Submission(SubmissionError::StagingFull)) => {
            stats.queue_overflow();
            debug!(
                stream_id,
                "socks5: the tunnel's staging cache is full; dropped one datagram"
            );
            DatagramForward::StagingRefused
        }
        Err(error) => {
            debug!(stream_id, %error, "socks5: cannot send a datagram into the tunnel");
            DatagramForward::Fatal
        }
    }
}

/// Serves one `direct` route: a local UDP socket towards the target, with no
/// tunnel involved.
///
/// Section 9.3's `final = "direct"` means exactly this — the datagrams leave from
/// this host, so the name is resolved here and there is no Hub, no ACL and no exit
/// policy in the path. That is why the rule has to be explicit and per-destination:
/// it is a bypass by construction, never a fallback for a refused tunnel.
///
/// The socket is `connect`ed rather than used unconnected, which is what makes
/// `send`/`recv` enough and keeps unrelated senders from injecting replies.
async fn serve_direct_route(
    datagrams: &mut DatagramQueue,
    replies: UdpReplySender,
    target: SocksTarget,
    port: u16,
    association_id: u64,
    cancel: tokio::sync::watch::Receiver<bool>,
    stats: &UdpRouteStats,
) {
    // Section 7.1 resolves once: a name that answers with several addresses uses
    // the first, and every later datagram on this route goes to the same peer.
    let host = host_of(&target);
    // The lookup is raced against the association ending: a resolver that never
    // answers must not keep this route alive after the client that asked is gone.
    let resolved = tokio::select! {
        biased;
        () = cancelled(cancel.clone()) => return,
        resolved = tokio::net::lookup_host((host.as_str(), port)) => resolved,
    };
    let Ok(mut resolved) = resolved else {
        replies.count(Counter::UdpDirectFailed);
        debug!(%target, port, "socks5: a direct udp route could not resolve its target");
        return;
    };
    let Some(peer) = resolved.next() else {
        replies.count(Counter::UdpDirectFailed);
        debug!(%target, port, "socks5: a direct udp route resolved to no address");
        return;
    };

    // The family comes from the resolved address, so an IPv6 target gets an IPv6
    // socket rather than a failed connect on a v4 one.
    let bind = if peer.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = match tokio::net::UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(error) => {
            replies.count(Counter::UdpDirectFailed);
            debug!(%error, "socks5: cannot bind a direct udp socket");
            return;
        }
    };
    if let Err(error) = socket.connect(peer).await {
        replies.count(Counter::UdpDirectFailed);
        debug!(%peer, %error, "socks5: cannot connect a direct udp socket");
        return;
    }

    let mut buffer = vec![0u8; MAX_UDP_PAYLOAD];
    loop {
        tokio::select! {
            biased;
            () = cancelled(cancel.clone()) => {
                debug!(association = association_id, %target, port, "socks5: the association ended; releasing the direct route");
                return;
            }
            datagram = datagrams.recv() => {
                let Some(datagram) = datagram else {
                    // The association dropped this route.
                    return;
                };
                let now = Instant::now();
                if datagram.is_expired(now) {
                    // Section 7.4's queue budget applies to a direct route too: a
                    // datagram that waited out its TTL is dropped, never sent late.
                    replies.count(Counter::UdpTtlExpiredDropped);
                    stats.expired();
                    continue;
                }
                // The write is raced against the association ending as well: a socket
                // that never drains must not outlive the client that owns it.
                tokio::select! {
                    biased;
                    () = cancelled(cancel.clone()) => return,
                    sent = socket.send(&datagram.payload) => {
                        if let Err(error) = sent {
                            replies.count(Counter::UdpDirectSendFailed);
                            debug!(%error, "socks5: cannot send on a direct udp route");
                            return;
                        }
                    }
                }
                debug!(association = association_id, %target, port, "socks5: udp datagram sent directly");
            }
            incoming = socket.recv(&mut buffer) => match incoming {
                Ok(len) => {
                    // The reply's source is the peer this route dialled, which is
                    // what a SOCKS5 UDP header has to name.
                    let reply = UdpReply::new(
                        target.clone(),
                        port,
                        peer,
                        buffer[..len].to_vec(),
                    );
                    tokio::select! {
                        biased;
                        () = cancelled(cancel.clone()) => return,
                        sent = replies.send(reply) => {
                            if sent.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(error) => {
                    replies.count(Counter::UdpDirectSendFailed);
                    debug!(%error, "socks5: a direct udp socket failed while reading");
                    return;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A domain and the address it resolves to must not share a route: the client
    /// asked for a name, and collapsing the two would let one mapping serve a
    /// destination the client never named (section 7.4's per-target mapping).
    #[test]
    fn a_domain_and_an_address_are_different_routes() {
        let domain = SocksTarget::Domain("example.com".to_string());
        let address = SocksTarget::Ip("192.0.2.7".parse().expect("an ip literal"));
        assert_eq!(route_key(&domain, 53), ("example.com".to_string(), 53));
        assert_eq!(route_key(&address, 53), ("192.0.2.7".to_string(), 53));
        assert_ne!(route_key(&domain, 53), route_key(&address, 53));
        // The port is part of the key, so one host on two ports is two routes.
        assert_ne!(route_key(&address, 53), route_key(&address, 5353));
    }

    /// R17 F2: a staging refusal drops exactly one datagram into the existing
    /// overflow bucket, and the route stays alive for the next datagram.
    ///
    /// The route loop no longer ends on `SubmissionError::StagingFull`: it is the
    /// same transient saturation that makes the TCP producer backpressure (R17
    /// F1), so the datagram is dropped whole and counted, and the `continue` keeps
    /// serving the target. A carrier hand-off frees a staged identity, which is
    /// what lets the next datagram through.
    #[tokio::test]
    async fn a_staging_refusal_drops_one_datagram_counted_and_keeps_the_route() {
        let keys = wsnet_crypto::SessionKeys::derive(
            &wsnet_crypto::Psk::from_bytes([0x5a; 32]),
            br#"{"a":1}"#,
            br#"{"b":2}"#,
        );
        let session: wsnet_session::Session = wsnet_session::Session::new(
            wsnet_session::SessionConfig::new(
                "hub-a",
                "client-a",
                [1u8; 16],
                [2u8; 16],
                wsnet_session::Side::Node,
            ),
            keys,
        );
        let handle = session.handle.clone();
        handle.set_state(wsnet_session::SessionState::Ready);
        let (stream_id, _) = handle
            .open(
                wsnet_routing::Destination::address("192.0.2.7", 53),
                Vec::new(),
                wsnet_routing::Proto::Udp,
                [7u8; 16],
            )
            .expect("a udp route stream");
        // No pump: the stalled carrier is the point, exactly as on the TCP side.
        let (driver, rx) = mpsc::unbounded_channel();
        let mut owner = session;
        let stream = SessionStream::new(handle.clone(), stream_id, rx);
        let sender = stream.datagram_sender();
        let _driver = driver;
        let stats = Arc::new(UdpRouteStats::new());
        let payload = vec![0x33u8; 1024];
        let fields = |id: u64| DatagramFields {
            stream_id,
            association_id: 9,
            datagram_id: id,
            host: "192.0.2.7".to_string(),
            port: 53,
            remaining_ttl_ms: 5_000,
        };

        let staged = handle.submission().staged_business_capacity();
        for id in 1..=staged as u64 {
            assert!(
                matches!(
                    forward_datagram(&sender, fields(id), &payload, &stats),
                    DatagramForward::Forwarded
                ),
                "datagram {id} must fit the staging cache"
            );
        }
        assert_eq!(
            handle.submission().live_business_instances(),
            staged,
            "the case must bind the staging cache, not another budget"
        );

        let dropped_before = stats.snapshot().queue_overflow_dropped;
        assert!(
            matches!(
                forward_datagram(&sender, fields(0), &payload, &stats),
                DatagramForward::StagingRefused
            ),
            "a full staging cache must be a counted refusal, not the end of the route"
        );
        assert_eq!(
            stats.snapshot().queue_overflow_dropped,
            dropped_before + 1,
            "exactly one datagram must be counted, in the existing overflow bucket"
        );
        assert_eq!(
            handle.submission().live_business_instances(),
            staged,
            "the refusal must not consume or reset a staged identity"
        );

        // The carrier takes queued records until one *business* one is dropped, so
        // the next datagram fits: the same route loop continues instead of ending
        // the route. The route's own `Open` is a control record and releases no
        // business staging slot, so it is skipped rather than mistaken for the one
        // that frees capacity.
        let before_take = handle.submission().live_business_instances();
        let mut freed = false;
        for _ in 0..(before_take + 8) {
            let envelope = match owner.outbound.recv().await {
                Some(envelope) => envelope,
                None => break,
            };
            drop(envelope);
            if handle.submission().live_business_instances() < before_take {
                freed = true;
                break;
            }
        }
        assert!(
            freed,
            "a business record must be queued to free a staging slot"
        );
        assert!(
            matches!(
                forward_datagram(&sender, fields(101), &payload, &stats),
                DatagramForward::Forwarded
            ),
            "the route must continue after a counted staging refusal"
        );
        assert_eq!(
            stats.snapshot().queue_overflow_dropped,
            dropped_before + 1,
            "a served datagram must not add to the overflow counter"
        );
    }
}
