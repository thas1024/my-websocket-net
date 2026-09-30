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
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::{debug, trace};

use wsnet_limits::{
    MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION, MAX_UDP_PAYLOAD, MAX_UDP_TARGETS_PER_ASSOCIATION,
};
use wsnet_routing::{FinalRoute, Proto, Router, RouterTable};
use wsnet_session::DatagramFields;
use wsnet_socks::{
    Counter, SocksRequest, SocksTarget, UdpControl, UdpDatagram, UdpReply, UdpReplySender,
};

use crate::node::FlowOpener;
use crate::select::HubChoice;
use crate::socks::destination_for;
use crate::stream::SessionStream;

/// How often idle routes are reaped.
///
/// Section 7.4 allows the mapping to be reclaimed when it goes idle, and the
/// reclamation is what keeps a long-lived association from accumulating sockets it
/// no longer uses. The sweep is coarse because the cost of holding a route for one
/// extra interval is a socket, while a per-datagram timer would be a timer per
/// target.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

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
}

impl UdpAssociation {
    /// Builds the mapping for one association.
    pub fn new(
        control: &UdpControl,
        opener: Arc<dyn FlowOpener>,
        idle_timeout: Duration,
    ) -> Self {
        let (cancel, _) = tokio::sync::watch::channel(false);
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
        debug!(association = self.association_id, "socks5: udp association ended");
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
                    self.routes.insert(key.clone(), route);
                }
                None => return,
            }
        }
        if let Some(route) = self.routes.get_mut(&key) {
            route.last_used = Instant::now();
            match route.datagrams.try_send(datagram) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // The route task ended, which only happens when its tunnel stream
                    // did; dropping the mapping lets the next datagram open a new one
                    // rather than blackholing this target.
                    self.routes.remove(&key);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Section 7.4 bounds a target's queue, and a datagram that cannot
                    // be queued is dropped and counted rather than buffered until the
                    // process runs out of memory. The client's own queue TTL is the
                    // reason this is acceptable: a datagram that waits here would be
                    // dropped as expired anyway.
                    self.replies.count(Counter::UdpQueueOverflowDropped);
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
    fn open_route(&self, datagram: &UdpDatagram) -> Option<Route> {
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
            tokio::spawn(serve_direct_route(
                rx,
                replies,
                target,
                port,
                association_id,
                cancel,
            ));
            return Some(Route {
                datagrams: tx,
                last_used: Instant::now(),
            });
        }
        let via = decision.via;

        tokio::spawn(async move {
            // The tunnel open is cancellable too: a Hub that never answers must not
            // keep the route alive past the association that owns it.
            let opened = tokio::select! {
                biased;
                () = cancelled(cancel.clone()) => return,
                opened = opener.open_flow(destination, Proto::Udp, via, HubChoice::Auto) => opened,
            };
            let mut stream = match opened {
                Ok(stream) => stream,
                Err(error) => {
                    debug!(%error, "socks5: cannot open a udp route");
                    return;
                }
            };
            serve_route(&mut stream, rx, &replies, association_id, target, port, cancel).await;
        });

        Some(Route {
            datagrams: tx,
            last_used: Instant::now(),
        })
    }

    /// Drops routes that have gone unused for longer than the idle timeout.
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

/// Moves one route's datagrams in both directions until either half ends.
///
/// The two halves are the channel the association feeds and the tunnel stream, so
/// this is where section 7.4's answers are matched: a datagram whose response
/// carries another association is dropped rather than delivered to this client.
async fn serve_route(
    stream: &mut SessionStream,
    mut datagrams: mpsc::Receiver<UdpDatagram>,
    replies: &UdpReplySender,
    association_id: u64,
    target: SocksTarget,
    port: u16,
    cancel: tokio::sync::watch::Receiver<bool>,
) {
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
                if let Err(error) = sender.send(fields, &datagram.payload) {
                    debug!(stream_id, %error, "socks5: cannot send a datagram into the tunnel");
                    return;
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
    mut datagrams: mpsc::Receiver<UdpDatagram>,
    replies: UdpReplySender,
    target: SocksTarget,
    port: u16,
    association_id: u64,
    cancel: tokio::sync::watch::Receiver<bool>,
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
    let bind = if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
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
}
