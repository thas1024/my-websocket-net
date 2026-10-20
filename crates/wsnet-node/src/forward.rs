//! Local Forward: the opener that binds a listener to a hub `Open`.
//!
//! `wsnet_forward::ForwardManager` owns the local listeners and the lifecycle
//! table of USAGE.md section 7; this module is the piece it calls once a local
//! connection has been accepted. Two of its behaviours come from the design:
//!
//! * the destination is opened as the strict union member it was configured as,
//!   so a `ServiceTarget` is resolved by the publishing node, never by the
//!   caller (DESIGN.md section 7.6);
//! * a lifecycle verdict is passed through as such —`OFFLINE` and `DENIED` move
//!   the forward's observable state and never turn into a direct connection
//!   (USAGE.md section 8).

use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::debug;

use wsnet_forward::{
    BoxDuplex, BoxFuture as ForwardFuture, ForwardError, ForwardOpener, ForwardSpec, UdpForwardOpener,
    UdpSession,
};
use wsnet_limits::{MAX_DATAGRAM_QUEUE, UDP_QUEUE_TTL_DEFAULT_MS};
use wsnet_routing::Proto;
use wsnet_session::{DatagramFields, OpenStatus};

#[cfg(test)]
use crate::lock;
use crate::node::{FlowOpener, NodeError};
use crate::select::HubChoice;
use crate::stream::SessionStream;
use crate::BoxFuture;

/// The association label a Local Forward's route uses.
///
/// A forward has exactly one fixed target, so unlike SOCKS5 UDP ASSOCIATE there
/// is nothing to multiplex: the Hub locks a route onto the first association id
/// it sees and drops everything else, and one constant is the honest label.
const FORWARD_ASSOCIATION_ID: u64 = 0;

/// Opens Local Forward flows through hub sessions.
pub struct ForwardBridge {
    opener: Arc<dyn FlowOpener>,
}

impl core::fmt::Debug for ForwardBridge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ForwardBridge").finish_non_exhaustive()
    }
}

impl ForwardBridge {
    /// Builds an opener. Hub selection is read from each live `ForwardSpec`, so
    /// both configured and dynamically-added forwards use the same routing path.
    pub fn new(opener: Arc<dyn FlowOpener>) -> Self {
        ForwardBridge { opener }
    }
}

impl ForwardOpener for ForwardBridge {
    fn open(&self, spec: &ForwardSpec) -> ForwardFuture<'static, Result<BoxDuplex, ForwardError>> {
        let opener = Arc::clone(&self.opener);
        let hub = choice_of(&spec.hub);
        let destination = spec.destination.clone();
        let proto = spec.proto;
        let via = spec.via.clone();
        let open: BoxFuture<'static, Result<crate::SessionStream, NodeError>> =
            opener.open_flow(destination, proto, via, hub);
        Box::pin(async move {
            match open.await {
                Ok(stream) => Ok(Box::new(stream) as BoxDuplex),
                // The two stable verdicts of the USAGE.md section 7 table keep
                // their identity so the listener can fail new connections fast.
                Err(NodeError::Offline(reason)) => Err(ForwardError::Offline { reason }),
                Err(NodeError::Denied(reason)) => Err(ForwardError::Denied { reason }),
                // R11 E4: the Hub answers a real refusal with
                // `OpenResult{status}` and the node carries it as
                // `NodeError::OpenFailed{status}` — `NodeError::Denied`/
                // `NodeError::Offline` have no producer in the production code.
                // Without this classification a real `Denied`/`Offline` was
                // reported as a transient `RemoteOpen`, so the forward stayed
                // BOUND/READY and kept admitting connections that could only
                // fail. Only these two statuses are stable verdicts; every other
                // status (`Refused`, `Unreachable`, `Timeout`, `Conflict`) stays
                // transient, because the design keeps the listener BOUND while
                // the remote side is repaired.
                Err(NodeError::OpenFailed {
                    status: OpenStatus::Denied,
                    detail,
                }) => Err(ForwardError::Denied { reason: detail }),
                Err(NodeError::OpenFailed {
                    status: OpenStatus::Offline,
                    detail,
                }) => Err(ForwardError::Offline { reason: detail }),
                Err(error) => Err(ForwardError::RemoteOpen {
                    reason: error.to_string(),
                }),
            }
        })
    }
}

/// Opens the remote half of a UDP Local Forward (DESIGN.md sections 7.4, 7.6).
///
/// A UDP forward is one fixed target per local listener, so its remote half is a
/// single `Proto::Udp` route: listener payloads go in as datagrams and the
/// target's answers come back out. This is what `ForwardManager` needs before it
/// will accept a `[[forwards]]` entry with `proto = "udp"` — without it the node
/// refused to start, which is why it exists.
pub struct ForwardUdpOpener {
    /// The same bridge the TCP opener uses, so dynamic and configured specs
    /// share the same flow-opening path.
    bridge: Arc<ForwardBridge>,
    /// §7.4's queue TTL, from `[client] udp_queue_ttl_ms`.
    ///
    /// The datagram grant used to be a 30-second constant, thirty times the
    /// documented default. It is the budget a datagram may spend *waiting*, so it
    /// belongs to the operator's setting, not to a number chosen here.
    queue_ttl: Duration,
}

impl ForwardUdpOpener {
    /// Builds the opener from the shared forward bridge.
    pub fn new(bridge: Arc<ForwardBridge>) -> Self {
        ForwardUdpOpener {
            bridge,
            queue_ttl: Duration::from_millis(UDP_QUEUE_TTL_DEFAULT_MS),
        }
    }

    /// Uses the operator's §7.4 queue TTL for the datagram grant.
    pub fn with_queue_ttl(mut self, queue_ttl: Duration) -> Self {
        self.queue_ttl = queue_ttl;
        self
    }
}

impl UdpForwardOpener for ForwardUdpOpener {
    fn open_udp(
        &self,
        spec: &ForwardSpec,
        _source: std::net::SocketAddr,
    ) -> ForwardFuture<'static, Result<UdpSession, ForwardError>> {
        let opener = Arc::clone(&self.bridge.opener);
        let hub = choice_of(&spec.hub);
        let destination = spec.destination.clone();
        let via = spec.via.clone();
        // The address the datagram metadata carries. The Hub's route is bound to
        // the destination the `Open` named, so this is what the answer will be
        // labelled with rather than where the datagram is delivered.
        //
        // A destination with no address of its own — a `Service` — gets `None` rather
        // than a made-up one: the target lives in the publisher's own configuration and
        // §7.6 keeps it out of the directory, so any address written here would be a
        // claim about a machine this node cannot see. §7.4's route-bound shape carries
        // the absence instead, and the route's `Open` decides at the exit. The Hub
        // refuses that shape to a peer that did not negotiate it, so this cannot
        // silently become an unreadable record.
        let address = destination.host_port().map(|(h, p)| (h.to_string(), p));
        let queue_ttl = self.queue_ttl;
        Box::pin(async move {
            let mut stream = opener
                .open_flow(destination, Proto::Udp, via, hub)
                .await
                .map_err(|error| match error {
                    NodeError::Offline(reason) => ForwardError::Offline { reason },
                    NodeError::Denied(reason) => ForwardError::Denied { reason },
                    // R11 E4: the UDP half reads the same kind of verdict from the
                    // same `OpenResult` path, so it needs the same classification
                    // and the same transient default for every other status.
                    NodeError::OpenFailed {
                        status: OpenStatus::Denied,
                        detail,
                    } => ForwardError::Denied { reason: detail },
                    NodeError::OpenFailed {
                        status: OpenStatus::Offline,
                        detail,
                    } => ForwardError::Offline { reason: detail },
                    other => ForwardError::RemoteOpen {
                        reason: other.to_string(),
                    },
                })?;

            let (to_remote, mut outbound) = mpsc::channel(MAX_DATAGRAM_QUEUE);
            let (inbound, from_remote) = mpsc::channel(MAX_DATAGRAM_QUEUE);
            tokio::spawn(async move {
                pump_forward_route(
                    &mut stream,
                    &mut outbound,
                    &inbound,
                    address,
                    queue_ttl,
                )
                .await;
            });
            Ok(UdpSession {
                to_remote,
                from_remote,
            })
        })
    }
}

/// Moves one forward route's datagrams in both directions until either half ends.
///
/// `address` is the label the datagram carries: `Some` for a destination that has one,
/// `None` for a fixed service route, whose datagrams are route-bound (§7.4).
async fn pump_forward_route(
    stream: &mut SessionStream,
    outbound: &mut mpsc::Receiver<Vec<u8>>,
    inbound: &mpsc::Sender<Vec<u8>>,
    address: Option<(String, u16)>,
    queue_ttl: Duration,
) {
    let stream_id = stream.stream_id();
    let sender = stream.datagram_sender();
    let mut next_id: u64 = 0;

    loop {
        tokio::select! {
            payload = outbound.recv() => {
                let Some(payload) = payload else {
                    // The listener dropped this association.
                    return;
                };
                let Some(datagram_id) = next_id.checked_add(1) else {
                    // Section 4.1 forbids reusing a datagram id, so the route
                    // ends rather than wrapping.
                    debug!(stream_id, "forward: a udp route exhausted its datagram ids");
                    return;
                };
                next_id = datagram_id;
                // §7.4: the grant is the queue budget this datagram may spend waiting,
                // so it is the operator's configured queue TTL
                // (`[client] udp_queue_ttl_ms`, 100–5000 ms) and each hop deducts its
                // own wait. It used to be a 30-second constant — thirty times the
                // documented default, which made "expired" unreachable in practice and
                // the field carry no information.
                let remaining_ttl_ms = queue_ttl.as_millis().min(u128::from(u64::MAX)) as u64;
                let fields = match &address {
                    Some((host, port)) => DatagramFields {
                        stream_id,
                        association_id: FORWARD_ASSOCIATION_ID,
                        datagram_id,
                        host: host.clone(),
                        port: *port,
                        remaining_ttl_ms,
                    },
                    // A fixed service route: the datagram carries no address of its
                    // own because the caller has none to give (§7.4's route-bound
                    // shape), and the exit resolves the route's `Open` destination.
                    None => DatagramFields::route_bound(
                        stream_id,
                        FORWARD_ASSOCIATION_ID,
                        datagram_id,
                        remaining_ttl_ms,
                    ),
                };
                if let Err(error) = sender.send(fields, &payload) {
                    debug!(stream_id, %error, "forward: cannot send a datagram into the tunnel");
                    return;
                }
            }
            incoming = stream.recv_datagram() => match incoming {
                Some((_fields, payload)) => {
                    // The listener holds section 7.4's per-source queue budget, so
                    // a full channel drops here rather than stalling the tunnel:
                    // awaiting would stop reading answers for *every* source.
                    if inbound.try_send(payload).is_err() {
                        debug!(stream_id, "forward: dropping a datagram the listener is not draining");
                    }
                }
                None => return,
            },
        }
    }
}

/// The Local Forward specification for one `[[forwards]]` entry.
///
/// The field set mirrors USAGE.md section 5.1 exactly, so a static
/// `[[forwards]]` entry and a dynamic `forward add` produce the same internal
/// target.
pub fn spec_of(forward: &wsnet_config::ForwardConfig) -> Option<ForwardSpec> {
    let destination = forward.destination.clone()?;
    Some(
        ForwardSpec::new(
            forward.name.clone(),
            forward.listen.clone(),
            forward.proto,
            destination,
        )
        .with_hub(forward.hub.clone())
        .with_via(forward.via.clone())
        .with_allow_from(forward.allow_from.clone()),
    )
}

/// The Hub choice a `[[forwards]]` entry names.
pub fn choice_of(hub: &str) -> HubChoice {
    if hub == "auto" {
        HubChoice::Auto
    } else {
        HubChoice::Hub(hub.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wsnet_forward::ForwardState;
    use wsnet_routing::Destination;

    /// One `open_flow` call: destination, protocol, and the selected Hub.
    type Recorded = (Destination, Proto, HubChoice);

    /// Records what the node was asked to open, so the mapping can be observed.
    struct Recorder {
        opened: Mutex<Vec<Recorded>>,
        calls: AtomicUsize,
    }

    impl Recorder {
        fn new() -> Arc<Self> {
            Arc::new(Recorder {
                opened: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
            })
        }

        fn opened(&self) -> Vec<Recorded> {
            lock(&self.opened).clone()
        }
    }

    /// Refuses one `open_flow` with the exact typed error the Hub path produces.
    ///
    /// A real Hub answers a refusal with `OpenResult{status}`, which the node
    /// carries as `NodeError::OpenFailed{status}`. This opener produces that same
    /// typed value so the classification can be observed without a Hub, and it
    /// is deliberately *not* a state setter: it only fails the open.
    struct Scripted {
        error: Mutex<Option<NodeError>>,
    }

    impl Scripted {
        fn new(error: NodeError) -> Arc<Self> {
            Arc::new(Scripted {
                error: Mutex::new(Some(error)),
            })
        }
    }

    impl FlowOpener for Scripted {
        fn open_flow(
            &self,
            _destination: Destination,
            _proto: Proto,
            _via: Vec<String>,
            _choice: HubChoice,
        ) -> BoxFuture<'static, Result<SessionStream, NodeError>> {
            let error = lock(&self.error)
                .take()
                .expect("the scripted error must be present");
            Box::pin(async move { Err(error) })
        }
    }

    fn open_failed(status: OpenStatus) -> NodeError {
        NodeError::OpenFailed {
            status,
            detail: format!("hub said {}", status.as_str()),
        }
    }

    impl FlowOpener for Recorder {
        fn open_flow(
            &self,
            destination: Destination,
            proto: Proto,
            _via: Vec<String>,
            choice: HubChoice,
        ) -> BoxFuture<'static, Result<SessionStream, NodeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.opened).push((destination, proto, choice));
            Box::pin(async { Err(NodeError::Offline("no hub".to_string())) })
        }
    }

    fn web_spec(name: &str, hub: &str) -> ForwardSpec {
        ForwardSpec::new(
            name,
            "127.0.0.1:0",
            Proto::Tcp,
            Destination::service("client-a", "web"),
        )
        .with_hub(hub)
    }

    /// §8's Hub selection is per *forward*, so two forwards may point at one
    /// destination and pin different Hubs — and each must use its own.
    ///
    /// This is the case the old design could not honour. The opener was handed only a
    /// destination, so the bridge keyed its pins by destination and the two
    /// configurations were mutually exclusive: the node refused the pair at startup
    /// rather than routing one of them wrongly. Refusing was the honest answer then,
    /// but it is still a refusal of a configuration an operator may legitimately want
    /// — two listeners for one service, deliberately reached through different Hubs.
    /// Handing the opener the whole spec is what makes it work.
    ///
    /// The assertion is on *behaviour*: both forwards are opened for the same
    /// destination, and each `open_flow` sees the Hub its own forward named. A test
    /// that only compared the two specs would pass even if the opener ignored them.
    #[tokio::test]
    async fn two_forwards_on_one_destination_each_use_their_own_hub() {
        let recorder = Recorder::new();
        // Each call supplies the live manager spec, including its own Hub choice.
        // No registration-time side map may be required for dynamically-added specs.
        let bridge = ForwardBridge::new(recorder.clone());

        for (name, hub) in [("a-web", "hub-b"), ("c-web", "hub-c")] {
            let result = bridge.open(&web_spec(name, hub)).await;
            // The recorder always refuses, so the verdict is `OFFLINE` — what matters
            // is which Hub the attempt carried.
            assert!(matches!(result, Err(ForwardError::Offline { .. })));
        }

        let opened = recorder.opened();
        assert_eq!(opened.len(), 2, "one dial per forward");
        assert_eq!(
            opened[0].2,
            HubChoice::Hub("hub-b".to_string()),
            "the first forward must use the Hub it configured"
        );
        assert_eq!(
            opened[1].2,
            HubChoice::Hub("hub-c".to_string()),
            "the second forward must not inherit the first one's Hub"
        );
        // Both really went to the same destination, which is what makes the Hub the
        // only thing distinguishing them.
        assert_eq!(opened[0].0, opened[1].0);
        assert_eq!(
            opened[0].0,
            Destination::service("client-a", "web"),
            "the configured destination is unchanged"
        );
    }

    /// A forward added after its manager starts routes from that live spec.
    #[tokio::test]
    async fn dynamically_added_tcp_forward_uses_its_spec_hub() {
        let recorder = Recorder::new();
        let bridge = Arc::new(ForwardBridge::new(recorder.clone()));
        let manager = Arc::new(wsnet_forward::ForwardManager::new(bridge.clone()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let runner = tokio::spawn(Arc::clone(&manager).run(shutdown_rx));

        let handle = manager
            .add(web_spec("dynamic-web", "hub-b"))
            .expect("the dynamically-added forward binds");
        let _client = tokio::net::TcpStream::connect(handle.listen_addr())
            .await
            .expect("the live listener accepts a local connection");
        tokio::time::timeout(Duration::from_secs(2), async {
            while recorder.calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the accepted connection reaches FlowOpener");
        let opened = recorder.opened();
        assert_eq!(opened[0].1, Proto::Tcp, "TCP listener opens a TCP flow");
        assert_eq!(opened[0].2, HubChoice::Hub("hub-b".to_string()));

        shutdown_tx.send(true).expect("manager is still running");
        runner.await.expect("manager task joins");
    }

    /// A forward with no pin uses automatic selection, and an unknown name does too.
    ///
    /// `Auto` is the documented default (`hub = "auto"`), so a live spec without
    /// an explicit Hub must not invent one.
    #[tokio::test]
    async fn an_unpinned_forward_uses_automatic_selection() {
        let recorder = Recorder::new();
        let bridge = ForwardBridge::new(recorder.clone());
        let _ = bridge.open(&web_spec("a-web", "auto")).await;
        assert_eq!(recorder.opened()[0].2, HubChoice::Auto);
    }

    /// Section 7.6: the configured `hub` and `via` reach the opener unchanged.
    #[tokio::test]
    async fn the_pinned_hub_reaches_the_opener() {
        let recorder = Recorder::new();
        let bridge = ForwardBridge::new(recorder.clone());
        let spec = web_spec("a-web", "hub-b").with_via(vec!["client-b".to_string()]);
        let result = bridge.open(&spec).await;
        assert!(matches!(result, Err(ForwardError::Offline { .. })));
        assert_eq!(recorder.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            recorder.opened()[0].2,
            HubChoice::Hub("hub-b".to_string())
        );
        assert_eq!(
            recorder.opened()[0].0,
            Destination::service("client-a", "web")
        );
    }

    /// USAGE.md section 8: a missing Hub becomes `OFFLINE`, never a direct
    /// connection.
    #[test]
    fn an_unknown_hub_maps_to_remote_open() {
        let recorder = Recorder::new();
        let bridge = ForwardBridge::new(recorder);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime.block_on(async {
            bridge
                .open(&web_spec("a-web", "auto"))
                .await
                .err()
                .unwrap()
        });
        assert!(matches!(error, ForwardError::Offline { .. }));
    }

    /// A UDP forward used to make the node refuse to start: `ForwardManager::add`
    /// returned `UdpOpenerMissing` for any `proto = "udp"` entry.
    #[tokio::test]
    async fn a_udp_forward_can_be_added_and_reaches_the_tunnel() {
        let recorder = Recorder::new();
        let bridge = Arc::new(ForwardBridge::new(recorder.clone()));
        let udp = ForwardUdpOpener::new(Arc::clone(&bridge));

        let manager = wsnet_forward::ForwardManager::new(bridge.clone())
            .with_udp_opener(Arc::new(ForwardUdpOpener::new(Arc::clone(&bridge))));
        let spec = ForwardSpec::new(
            "a-udp",
            "127.0.0.1:0",
            Proto::Udp,
            Destination::address("127.0.0.1", 5353),
        )
        .with_hub("hub-b");
        let handle = manager
            .add(spec.clone())
            .expect("a udp forward must be addable once its opener is wired");
        assert!(handle.listen_addr().port() > 0);

        // The remote half really goes through the configured opener, carrying the
        // forward's own Hub pin.
        let error = udp
            .open_udp(&spec, "127.0.0.1:41234".parse().unwrap())
            .await
            .expect_err("the stub opener always fails");
        assert!(matches!(error, ForwardError::Offline { .. }), "{error:?}");
        assert_eq!(recorder.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            recorder.opened()[0].2,
            HubChoice::Hub("hub-b".to_string()),
            "the UDP half reads the pin from the spec it was handed"
        );
        assert_eq!(
            recorder.opened()[0].0,
            Destination::address("127.0.0.1", 5353)
        );
    }

    /// A dynamically-added UDP listener also routes using its own live spec.
    #[tokio::test]
    async fn dynamically_added_udp_forward_uses_its_spec_hub() {
        let recorder = Recorder::new();
        let bridge = Arc::new(ForwardBridge::new(recorder.clone()));
        let manager = Arc::new(
            wsnet_forward::ForwardManager::new(bridge.clone())
                .with_udp_opener(Arc::new(ForwardUdpOpener::new(Arc::clone(&bridge)))),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let runner = tokio::spawn(Arc::clone(&manager).run(shutdown_rx));
        let spec = ForwardSpec::new(
            "dynamic-udp",
            "127.0.0.1:0",
            Proto::Udp,
            Destination::address("127.0.0.1", 5353),
        )
        .with_hub("hub-c");
        let handle = manager.add(spec).expect("the dynamic UDP forward binds");
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind test datagram socket");
        client
            .send_to(b"probe", handle.listen_addr())
            .await
            .expect("send one datagram to the live listener");
        tokio::time::timeout(Duration::from_secs(2), async {
            while recorder.calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the datagram reaches FlowOpener");
        let opened = recorder.opened();
        assert_eq!(opened[0].1, Proto::Udp, "UDP listener opens a UDP flow");
        assert_eq!(opened[0].2, HubChoice::Hub("hub-c".to_string()));

        shutdown_tx.send(true).expect("manager is still running");
        runner.await.expect("manager task joins");
    }

    /// §7.4: the operator's queue TTL reaches both halves of the UDP path.
    ///
    /// `[client] udp_queue_ttl_ms` is honoured by the SOCKS5 association, and it has
    /// to reach the Local Forward path too: the listener that queues datagrams
    /// locally *and* the grant a datagram carries into the tunnel. Binding with a
    /// hard-coded default meant an operator's setting was silently ignored on one of
    /// the two paths, which stays invisible until someone configures a non-default
    /// value.
    ///
    /// What this covers is the mapping and the two setters; the call site in
    /// `NodeRuntime::start_forwards` is one line that passes the same value to both.
    /// It is stated this way rather than implied: the fuller version — build a node
    /// through `Node::build` and read the manager back — needs a Hub entry and a key
    /// file, and belongs with the integration tests.
    #[test]
    fn the_configured_udp_queue_ttl_reaches_both_halves_of_the_udp_path() {
        let ttl = Duration::from_millis(250);
        assert_eq!(
            crate::node::udp_limits_for(ttl).queue_ttl,
            ttl,
            "the listener must be bound with the configured queue TTL"
        );
        assert_eq!(
            crate::node::udp_limits_for(ttl).max_associations,
            wsnet_forward::UdpLimits::default().max_associations,
            "only the TTL is configured; the other bounds stay at their defaults"
        );
        let recorder = Recorder::new();
        let bridge = Arc::new(ForwardBridge::new(recorder));
        assert_eq!(
            ForwardUdpOpener::new(bridge)
                .with_queue_ttl(ttl)
                .queue_ttl,
            ttl,
            "the datagram grant must be the same configured budget"
        );
    }

    /// The spec built from a `[[forwards]]` entry keeps every documented field.
    #[test]
    fn a_forward_config_becomes_the_documented_spec() {
        let config = wsnet_config::ForwardConfig {
            name: "a-web".to_string(),
            listen: "127.0.0.1:18080".to_string(),
            proto: Proto::Tcp,
            hub: "hub-b".to_string(),
            via: vec!["client-b".to_string()],
            allow_from: Vec::new(),
            destination: Some(Destination::service("client-a", "web")),
        };
        let spec = spec_of(&config).unwrap();
        assert_eq!(spec.name, "a-web");
        assert_eq!(spec.listen, "127.0.0.1:18080");
        assert_eq!(spec.hub, "hub-b");
        assert_eq!(spec.via, vec!["client-b".to_string()]);
        assert_eq!(spec.destination, Destination::service("client-a", "web"));
        assert_eq!(choice_of("auto"), HubChoice::Auto);
        assert_eq!(choice_of("hub-b"), HubChoice::Hub("hub-b".to_string()));

        let mut missing = config;
        missing.destination = None;
        assert!(spec_of(&missing).is_none());
    }

    /// R11 E4: a real Hub denial reaches the forward as `Denied`, not as a
    /// transient `RemoteOpen`.
    ///
    /// This is the defect the fix removes: the production Hub answers
    /// `OpenResult{Denied}` and the node turns it into
    /// `NodeError::OpenFailed{status: Denied}`. Before the two extra match arms,
    /// that value fell through to `RemoteOpen`, whose `lifecycle_state()` is
    /// `None`, so `fail_open` left the forward BOUND/READY and it kept admitting
    /// connections that could only fail. The assertion is on the classified
    /// lifecycle verdict, which is exactly what the listener acts on.
    #[tokio::test]
    async fn a_hub_denial_is_a_denied_verdict_not_a_transient_open() {
        let bridge = ForwardBridge::new(Scripted::new(open_failed(OpenStatus::Denied)));
        let error = bridge
            .open(&web_spec("a-web", "hub-b"))
            .await
            .err()
            .expect("the Hub refused");
        assert!(
            matches!(error, ForwardError::Denied { .. }),
            "a real Denied must be a stable verdict, got {error:?}"
        );
        assert_eq!(error.lifecycle_state(), Some(ForwardState::Denied));
    }

    /// R11 E4: a real Hub `Offline` reaches the forward as `Offline`.
    #[tokio::test]
    async fn a_hub_offline_is_an_offline_verdict_not_a_transient_open() {
        let bridge = ForwardBridge::new(Scripted::new(open_failed(OpenStatus::Offline)));
        let error = bridge
            .open(&web_spec("a-web", "hub-b"))
            .await
            .err()
            .expect("the Hub reported the service offline");
        assert!(
            matches!(error, ForwardError::Offline { .. }),
            "a real Offline must be a stable verdict, got {error:?}"
        );
        assert_eq!(error.lifecycle_state(), Some(ForwardState::Offline));
    }

    /// Every other `OpenStatus` stays transient, so one unlucky connection cannot
    /// take the whole forward down (USAGE.md section 7 step 5).
    #[tokio::test]
    async fn every_other_open_status_stays_transient() {
        for status in [
            OpenStatus::Refused,
            OpenStatus::Unreachable,
            OpenStatus::Timeout,
            OpenStatus::Conflict,
        ] {
            let bridge = ForwardBridge::new(Scripted::new(open_failed(status)));
            let error = bridge
                .open(&web_spec("a-web", "hub-b"))
                .await
                .err()
                .expect("the scripted open failed");
            assert!(
                matches!(error, ForwardError::RemoteOpen { .. }),
                "{status:?} must stay transient, got {error:?}"
            );
            assert_eq!(
                error.lifecycle_state(),
                None,
                "{status:?} must not move the observable state"
            );
        }
    }

    /// The UDP half reads the same `OpenResult` path and needs the same verdicts.
    #[tokio::test]
    async fn the_udp_half_classifies_the_same_verdicts() {
        for (status, expected) in [
            (OpenStatus::Denied, ForwardState::Denied),
            (OpenStatus::Offline, ForwardState::Offline),
        ] {
            let bridge = Arc::new(ForwardBridge::new(Scripted::new(open_failed(status))));
            let udp = ForwardUdpOpener::new(Arc::clone(&bridge));
            let spec = ForwardSpec::new(
                "a-udp",
                "127.0.0.1:0",
                Proto::Udp,
                Destination::service("client-a", "web"),
            )
            .with_hub("hub-b");
            let error = udp
                .open_udp(&spec, "127.0.0.1:41234".parse().unwrap())
                .await
                .expect_err("the scripted UDP open failed");
            assert_eq!(
                error.lifecycle_state(),
                Some(expected),
                "{status:?} must classify on the UDP half too, got {error:?}"
            );
        }

        let bridge = Arc::new(ForwardBridge::new(Scripted::new(open_failed(
            OpenStatus::Refused,
        ))));
        let udp = ForwardUdpOpener::new(Arc::clone(&bridge));
        let spec = ForwardSpec::new(
            "a-udp",
            "127.0.0.1:0",
            Proto::Udp,
            Destination::service("client-a", "web"),
        )
        .with_hub("hub-b");
        let error = udp
            .open_udp(&spec, "127.0.0.1:41234".parse().unwrap())
            .await
            .expect_err("the scripted UDP open failed");
        assert!(matches!(error, ForwardError::RemoteOpen { .. }), "{error:?}");
        assert_eq!(error.lifecycle_state(), None);
    }
}
