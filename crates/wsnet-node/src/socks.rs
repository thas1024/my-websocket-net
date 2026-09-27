//! The SOCKS5 entry point (DESIGN.md sections 7.1 and 9.3).
//!
//! The handler is deliberately thin: it turns a SOCKS request into the strict
//! `Open` destination union and hands it to a [`FlowOpener`]. Two rules are
//! encoded here rather than left to the caller:
//!
//! * a `SocksTarget::Domain` stays a domain (section 7.1: "域名原样交给出口解析，
//!   客户端不为远端代理偷偷本地解析"), so the node never resolves a name it was
//!   asked to proxy;
//! * a failure is mapped onto an RFC 1928 reply code instead of a reason, so the
//!   local policy stays unobservable through the proxy's own error paths
//!   (section 9.1).

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tracing::debug;

use wsnet_routing::{Destination, FinalRoute, Proto, RouterTable};
use wsnet_socks::{
    BoxDuplex, BoxFuture as HandlerFuture, SocksError, SocksHandler, SocksRequest, SocksTarget,
    UdpControl,
};

use crate::node::{FlowOpener, NodeError};
use crate::select::HubChoice;
use crate::udp::UdpAssociation;

/// The `Open` destination a SOCKS5 request asks for.
///
/// A domain target is passed through verbatim: the exit resolves it, and the
/// local node must not, or `curl --socks5-hostname` would leak the application's
/// DNS lookups to the node's own resolver.
pub fn destination_for(request: &SocksRequest) -> Destination {
    let host = match &request.target {
        SocksTarget::Domain(name) => name.clone(),
        SocksTarget::Ip(ip) => ip.to_string(),
    };
    Destination::address(host, request.port)
}

/// What the router says to do with one destination (DESIGN.md section 9.3).
pub(crate) struct Route {
    /// Intermediate nodes; empty means the Hub is the exit.
    pub(crate) via: Vec<String>,
    /// Whether the node dials the target itself instead of tunnelling.
    pub(crate) direct: bool,
}

/// Serves inbound SOCKS5 connections out of hub sessions.
pub struct SocksBridge {
    opener: Arc<dyn FlowOpener>,
    /// Section 9.3's ordered rules plus the `final` fallback. The default router
    /// has no rules and `final = "server"`, which is the behaviour this bridge
    /// had before the router was wired in.
    router: Arc<RouterTable>,
    /// How long one UDP route may go unused before it is reclaimed (section 7.4).
    udp_idle_timeout: Duration,
}

impl SocksBridge {
    /// Builds a handler that opens flows through `opener`.
    pub fn new(opener: Arc<dyn FlowOpener>) -> Self {
        SocksBridge {
            opener,
            router: Arc::new(
                RouterTable::new(&wsnet_routing::Router::default())
                    .expect("the default router has no patterns to reject"),
            ),
            udp_idle_timeout: Duration::from_secs(wsnet_limits::UDP_ASSOCIATION_IDLE_SECS),
        }
    }

    /// Applies the configured router (DESIGN.md section 9.3).
    pub fn with_router(mut self, router: Arc<RouterTable>) -> Self {
        self.router = router;
        self
    }

    /// Overrides the idle timeout applied to one UDP route, for tests.
    pub fn with_udp_idle_timeout(mut self, timeout: Duration) -> Self {
        self.udp_idle_timeout = timeout;
        self
    }

    /// Resolves one destination through section 9.3's rules.
    ///
    /// `direct` is true only when the router's *fallback* says so: a rule that
    /// matched always routes through the Hub, because §9.3 makes `final` the
    /// answer for "未匹配". An ACL denial never reaches here as a fallback —
    /// §9.3 is explicit that a denial is not converted into a bypass.
    pub(crate) fn route_for(&self, destination: &Destination) -> Route {
        let decision = self.router.decide(destination);
        Route {
            via: decision.via,
            direct: decision.exit == FinalRoute::Direct,
        }
    }
}

impl SocksHandler for SocksBridge {
    /// Opens one CONNECT through a hub session, or directly when the router says so.
    ///
    /// The returned stream is only handed back after the remote `OpenResult` and
    /// `Ready` completed, which is what USAGE.md section 7 step 2 requires before
    /// any local byte is forwarded.
    fn connect(
        &self,
        request: SocksRequest,
    ) -> HandlerFuture<'static, Result<BoxDuplex, SocksError>> {
        let opener = Arc::clone(&self.opener);
        let route = self.route_for(&destination_for(&request));
        Box::pin(async move {
            let destination = destination_for(&request);
            if route.direct {
                return dial_direct(&destination).await;
            }
            match opener
                .open_flow(destination, Proto::Tcp, route.via, HubChoice::Auto)
                .await
            {
                Ok(stream) => Ok(Box::new(stream) as BoxDuplex),
                Err(error) => {
                    // The reason stays local (section 9.1); the client only sees
                    // the RFC 1928 code.
                    debug!(error = %error, "socks5 connect failed");
                    Err(reply_for(&error))
                }
            }
        })
    }

    /// Serves one UDP ASSOCIATE by mapping every target onto a tunnel route
    /// (DESIGN.md section 7.4).
    ///
    /// The association lives exactly as long as the TCP control connection that
    /// requested it: the server tears the local mapping down and signals the close,
    /// which ends this future and, with it, every route it opened.
    ///
    /// §9.3's rules apply here too, with one difference the design does not settle
    /// and this implementation states instead of hiding: a `direct` decision has no
    /// implementation for datagrams yet, so a route the router sends direct is
    /// **refused and logged** rather than quietly tunnelled. Silently tunnelling it
    /// would be the one outcome the operator's `final = "direct"` rules out.
    fn udp_associate(
        &self,
        control: UdpControl,
    ) -> HandlerFuture<'static, Result<(), SocksError>> {
        let association = UdpAssociation::new(
            &control,
            Arc::clone(&self.opener),
            self.udp_idle_timeout,
        )
        .with_router(Arc::clone(&self.router));
        Box::pin(async move {
            association.run(control).await;
            Ok(())
        })
    }
}

/// Dials one destination from this node, without the tunnel (§9.3 `direct`).
///
/// The name is resolved by *this* host, which is the whole point of a direct
/// route: the operator asked for the traffic to leave locally rather than be
/// resolved at an exit. That also means a domain target which the SOCKS client
/// wanted resolved remotely is resolved here — which is exactly what the rule
/// asked for, and why `direct` is opt-in per destination rather than a fallback
/// for failures.
async fn dial_direct(destination: &Destination) -> Result<BoxDuplex, SocksError> {
    let (host, port) = destination
        .host_port()
        .ok_or_else(|| SocksError::Handler("the router selected direct for a non-address target".into()))?;
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|error| {
            debug!(%host, port, %error, "direct dial failed");
            match error.kind() {
                std::io::ErrorKind::ConnectionRefused => SocksError::ConnectRefused,
                _ => SocksError::HostUnreachable,
            }
        })?;
    let _ = stream.set_nodelay(true);
    Ok(Box::new(stream) as BoxDuplex)
}

/// The client-facing reply code for a failed flow.
fn reply_for(error: &NodeError) -> SocksError {
    match error {
        NodeError::Offline(_) | NodeError::NoHub | NodeError::UnknownHub { .. } => {
            SocksError::ConnectRefused
        }
        NodeError::Denied(_) => SocksError::ConnectRefused,
        other => SocksError::Handler(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A `FlowOpener` that fails loudly: a test that lets it run is a test that
    /// tunnelled when the router said not to.
    struct NoTunnel;

    impl FlowOpener for NoTunnel {
        fn open_flow(
            &self,
            _destination: Destination,
            _proto: Proto,
            _via: Vec<String>,
            _choice: HubChoice,
        ) -> wsnet_socks::BoxFuture<'static, Result<crate::stream::SessionStream, NodeError>> {
            Box::pin(async { Err(NodeError::NoHub) })
        }
    }

    fn router(final_route: FinalRoute, rules: Vec<wsnet_routing::RouteRule>) -> Arc<RouterTable> {
        Arc::new(
            RouterTable::new(&wsnet_routing::Router {
                final_route,
                rules,
            })
            .unwrap(),
        )
    }

    /// §9.3: a `direct` destination is dialled by the node, with no Hub in the
    /// picture at all.
    #[tokio::test]
    async fn a_direct_final_route_dials_without_the_tunnel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 16];
            let read = socket.read(&mut buffer).await.unwrap();
            socket.write_all(&buffer[..read]).await.unwrap();
        });

        let bridge = SocksBridge::new(Arc::new(NoTunnel))
            .with_router(router(FinalRoute::Direct, Vec::new()));
        let mut stream = bridge
            .connect(SocksRequest {
                target: SocksTarget::Ip(addr.ip()),
                port: addr.port(),
            })
            .await
            .expect("a direct route must not need a hub");
        stream.write_all(b"direct").await.unwrap();
        let mut echoed = [0u8; 6];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"direct");
    }

    /// §9.3: a rule that matched routes through the Hub even when `final` says
    /// direct, so the chain it names is what a caller actually gets.
    #[tokio::test]
    async fn a_matched_rule_tunnels_with_its_chain() {
        let bridge = SocksBridge::new(Arc::new(NoTunnel)).with_router(router(
            FinalRoute::Direct,
            vec![wsnet_routing::RouteRule {
                matchers: vec!["domain:*.internal.example".to_string()],
                via: vec!["client-b".to_string()],
            }],
        ));
        let route = bridge.route_for(&Destination::address("db.internal.example", 5432));
        assert!(!route.direct, "a matched rule must not be overridden by `final`");
        assert_eq!(route.via, vec!["client-b"]);

        // And the fallback still applies to everything the rule did not match.
        let route = bridge.route_for(&Destination::address("example.com", 443));
        assert!(route.direct);
        assert!(route.via.is_empty());
    }

    /// Section 7.1: a domain must reach the exit unresolved.
    #[test]
    fn a_domain_target_stays_a_domain() {
        let request = SocksRequest {
            target: SocksTarget::Domain("example.com".to_string()),
            port: 443,
        };
        assert_eq!(
            destination_for(&request),
            Destination::address("example.com", 443)
        );
    }

    /// An address the application already resolved is forwarded as an IP literal,
    /// because the original name cannot be recovered (USAGE.md section 3.2).
    #[test]
    fn an_ip_target_becomes_an_ip_destination() {
        let request = SocksRequest {
            target: SocksTarget::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            port: 80,
        };
        assert_eq!(
            destination_for(&request),
            Destination::address("192.0.2.7", 80)
        );
    }

    /// Section 9.1: only a bounded, reason-free code reaches the client.
    #[test]
    fn failures_map_onto_reply_codes() {
        assert!(matches!(
            reply_for(&NodeError::Offline("publisher is not ready".into())),
            SocksError::ConnectRefused
        ));
        assert!(matches!(
            reply_for(&NodeError::Denied("acl".into())),
            SocksError::ConnectRefused
        ));
        assert!(matches!(
            reply_for(&NodeError::NotReady),
            SocksError::Handler(_)
        ));
    }
}
