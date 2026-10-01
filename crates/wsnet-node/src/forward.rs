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

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::debug;

use wsnet_forward::{
    BoxDuplex, BoxFuture as ForwardFuture, ForwardError, ForwardOpener, ForwardSpec, UdpForwardOpener,
    UdpSession,
};
use wsnet_limits::{MAX_DATAGRAM_QUEUE, UDP_QUEUE_TTL_DEFAULT_MS};
use wsnet_routing::{Destination, Proto};
use wsnet_session::DatagramFields;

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
    /// Per-destination Hub pin, because `ForwardOpener::open` carries no Hub.
    ///
    /// The `hub` field of a `[[forwards]]` entry is validated by the forward
    /// manager but never handed to the opener, so the node records the mapping
    /// when it builds the listeners. That key is the whole reason a second
    /// forward pinning the same destination to a *different* Hub is refused: the
    /// map cannot hold both, and silently keeping one would send the other
    /// forward's traffic to a Hub its operator did not choose.
    hubs: Mutex<HashMap<Vec<u8>, (String, HubChoice)>>,
}

impl core::fmt::Debug for ForwardBridge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ForwardBridge")
            .field("pinned_destinations", &lock(&self.hubs).len())
            .finish()
    }
}

impl ForwardBridge {
    /// Builds an opener that uses automatic Hub selection for everything.
    pub fn new(opener: Arc<dyn FlowOpener>) -> Self {
        ForwardBridge {
            opener,
            hubs: Mutex::new(HashMap::new()),
        }
    }

    /// Pins `destination` to `hub` on behalf of the forward named `name`.
    ///
    /// Refuses a second forward that wants a different Hub for the same
    /// destination, because the opener is given a destination and cannot tell
    /// the two apart (see [`ForwardError::AmbiguousHub`]).
    pub fn with_hub(
        self,
        name: &str,
        destination: &Destination,
        hub: HubChoice,
    ) -> Result<Self, ForwardError> {
        let key = destination.canonical_bytes();
        let mut hubs = lock(&self.hubs);
        match hubs.get(&key) {
            // The same Hub is the same configuration, so the first forward keeps
            // ownership of the pin and the second is a no-op.
            Some((_, existing)) if *existing == hub => {}
            Some((first, _)) => {
                return Err(ForwardError::AmbiguousHub {
                    first: first.clone(),
                    second: name.to_string(),
                })
            }
            None => {
                hubs.insert(key, (name.to_string(), hub));
            }
        }
        drop(hubs);
        Ok(self)
    }

    /// The configured Hub choice for a destination.
    pub fn hub_for(&self, destination: &Destination) -> HubChoice {
        lock(&self.hubs)
            .get(&destination.canonical_bytes())
            .map(|(_, hub)| hub.clone())
            .unwrap_or_default()
    }
}

impl ForwardOpener for ForwardBridge {
    fn open(
        &self,
        destination: Destination,
        proto: Proto,
        via: Vec<String>,
    ) -> ForwardFuture<'static, Result<BoxDuplex, ForwardError>> {
        let opener = Arc::clone(&self.opener);
        let hub = self.hub_for(&destination);
        let open: BoxFuture<'static, Result<crate::SessionStream, NodeError>> =
            opener.open_flow(destination, proto, via, hub);
        Box::pin(async move {
            match open.await {
                Ok(stream) => Ok(Box::new(stream) as BoxDuplex),
                // The two stable verdicts of the USAGE.md section 7 table keep
                // their identity so the listener can fail new connections fast.
                Err(NodeError::Offline(reason)) => Err(ForwardError::Offline { reason }),
                Err(NodeError::Denied(reason)) => Err(ForwardError::Denied { reason }),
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
    /// The same bridge the TCP opener uses, so the per-destination `hub` pin and
    /// the shared `FlowOpener` are not duplicated.
    bridge: Arc<ForwardBridge>,
    /// §7.4's queue TTL, from `[client] udp_queue_ttl_ms`.
    ///
    /// The datagram grant used to be a 30-second constant, thirty times the
    /// documented default. It is the budget a datagram may spend *waiting*, so it
    /// belongs to the operator's setting, not to a number chosen here.
    queue_ttl: Duration,
}

impl ForwardUdpOpener {
    /// Builds the opener from the bridge that already holds the Hub pins.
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
        destination: Destination,
        via: Vec<String>,
        _source: std::net::SocketAddr,
    ) -> ForwardFuture<'static, Result<UdpSession, ForwardError>> {
        let opener = Arc::clone(&self.bridge.opener);
        let hub = self.bridge.hub_for(&destination);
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

    /// Records what the node was asked to open, so the mapping can be observed.
    struct Recorder {
        destination: Mutex<Option<Destination>>,
        choice: Mutex<Option<HubChoice>>,
        calls: AtomicUsize,
    }

    impl Recorder {
        fn new() -> Arc<Self> {
            Arc::new(Recorder {
                destination: Mutex::new(None),
                choice: Mutex::new(None),
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl FlowOpener for Recorder {
        fn open_flow(
            &self,
            destination: Destination,
            _proto: Proto,
            _via: Vec<String>,
            choice: HubChoice,
        ) -> BoxFuture<'static, Result<SessionStream, NodeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *lock(&self.destination) = Some(destination);
            *lock(&self.choice) = Some(choice);
            Box::pin(async { Err(NodeError::Offline("no hub".to_string())) })
        }
    }

    /// Two forwards cannot pin one destination to different Hubs: the opener is
    /// handed a destination, so one of them would silently use the other's Hub.
    #[tokio::test]
    async fn two_forwards_pinning_one_destination_to_different_hubs_are_refused() {
        let recorder = Recorder::new();
        let target = Destination::service("client-a", "web");
        let bridge = ForwardBridge::new(recorder)
            .with_hub("a-web", &target, HubChoice::Hub("hub-b".to_string()))
            .expect("the first pin is fine");
        // The same Hub again is the same configuration, not a conflict.
        let bridge = bridge
            .with_hub("b-web", &target, HubChoice::Hub("hub-b".to_string()))
            .expect("the same hub is not ambiguous");
        assert_eq!(bridge.hub_for(&target), HubChoice::Hub("hub-b".to_string()));

        let error = bridge
            .with_hub("c-web", &target, HubChoice::Hub("hub-c".to_string()))
            .expect_err("a different hub for one destination must be refused");
        assert!(
            matches!(&error, ForwardError::AmbiguousHub { first, second }
                if first == "a-web" && second == "c-web"),
            "{error:?}"
        );
    }

    /// Section 7.6: the configured `hub` and `via` reach the opener unchanged.
    #[tokio::test]
    async fn the_pinned_hub_reaches_the_opener() {
        let recorder = Recorder::new();
        let bridge = ForwardBridge::new(recorder.clone())
            .with_hub(
                "a-web",
                &Destination::service("client-a", "web"),
                HubChoice::Hub("hub-b".to_string()),
            )
            .expect("one forward may pin its own hub");
        let result = bridge
            .open(
                Destination::service("client-a", "web"),
                Proto::Tcp,
                vec!["client-b".to_string()],
            )
            .await;
        assert!(matches!(result, Err(ForwardError::Offline { .. })));
        assert_eq!(recorder.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            lock(&recorder.choice).clone(),
            Some(HubChoice::Hub("hub-b".to_string()))
        );
        assert_eq!(
            lock(&recorder.destination).clone(),
            Some(Destination::service("client-a", "web"))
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
                .open(
                    Destination::service("client-a", "web"),
                    Proto::Tcp,
                    Vec::new(),
                )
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
        let spec = wsnet_forward::ForwardSpec::new(
            "a-udp",
            "127.0.0.1:0",
            Proto::Udp,
            Destination::address("127.0.0.1", 5353),
        );
        let handle = manager
            .add(spec)
            .expect("a udp forward must be addable once its opener is wired");
        assert!(handle.listen_addr().port() > 0);

        // The remote half really goes through the configured opener.
        let error = udp
            .open_udp(
                Destination::address("127.0.0.1", 5353),
                Vec::new(),
                "127.0.0.1:41234".parse().unwrap(),
            )
            .await
            .expect_err("the stub opener always fails");
        assert!(matches!(error, ForwardError::Offline { .. }), "{error:?}");
        assert_eq!(recorder.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            lock(&recorder.destination).clone(),
            Some(Destination::address("127.0.0.1", 5353))
        );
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
}
