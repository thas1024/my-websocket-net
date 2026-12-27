//! Inbound streams: this node acting as the *publisher* (DESIGN.md section 7.6).
//!
//! Section 7.6 splits reverse access in two: "Hub 解析当前 lease，最终节点按自身
//! 服务表再次解析，不接受调用方覆盖本机地址". The Hub routes by node and service
//! name; this module is the second resolution, and it is the only place that
//! decides which local address a caller can reach.
//!
//! Two properties are deliberately structural rather than conventional:
//!
//! * **The caller can never choose a local address.** A `ServiceTarget` resolves
//!   against this node's own `[[services]]` table, so the host and port come from
//!   local configuration even though the request carried a destination.
//! * **Raw node addresses are default deny** (section 9.3: "出口节点独立校验本地
//!   策略，注册服务不得绕过规则"). A `NodeAddressTarget` needs an explicit entry
//!   in [`InboundPolicy`], and publishing a service never implies access to any
//!   other address on this host.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::task::Poll;
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, trace};

use wsnet_limits::MAX_UDP_PAYLOAD;
use wsnet_routing::Proto;
use wsnet_session::{
    DatagramFields, OpenFields, OpenResultFields, OpenStatus, ResetReason, ServiceRegistration,
    SessionError, SessionHandle, SubmissionError,
};
use wsnet_stream::StreamError;

use crate::carrier::InboundCharge;
use crate::stream::{Delivered, SessionStream, StreamMsg};

/// How much a single read from the local target may carry.
const READ_CHUNK: usize = 16 * 1024;

/// A local address this node is willing to dial for an inbound stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    /// Host exactly as this node's configuration wrote it.
    pub host: String,
    /// Port from this node's configuration.
    pub port: u16,
}

/// Why an inbound `Open` was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundRefusal {
    /// Status reported to the Hub and, through it, to the caller.
    pub status: OpenStatus,
    /// A local-only explanation; it never reaches an application.
    pub detail: String,
}

impl InboundRefusal {
    fn new(status: OpenStatus, detail: impl Into<String>) -> Self {
        InboundRefusal {
            status,
            detail: detail.into(),
        }
    }
}

/// What this node allows an inbound `Open` to reach.
///
/// Default deny throughout: a `ServiceTarget` is resolvable only against the
/// published service table, and a `NodeAddressTarget` only against an explicit
/// allowlist. An empty policy therefore permits nothing but published services.
#[derive(Debug, Clone, Default)]
pub struct InboundPolicy {
    allow_node_address: Vec<IpNet>,
    /// Whether this node will act as an intermediate hop of another caller's
    /// chain (DESIGN.md section 7.1).
    ///
    /// Default deny, and deliberately separate from the Hub's own `relay` ACL:
    /// carrying someone else's traffic makes this node a hop for destinations it
    /// never published, so section 9.3's "出口节点独立校验本地策略" applies to the
    /// node's own consent as well as to the Hub's per-edge permit. A node with
    /// `relay_forward` off refuses every chain leg it did not publish itself.
    relay_forward: bool,
}

impl InboundPolicy {
    /// A policy that permits published services only.
    pub fn deny_all() -> Self {
        InboundPolicy::default()
    }

    /// Permits a raw node address inside `cidr`, which must parse.
    pub fn allow_node_address(mut self, cidr: &str) -> Result<Self, String> {
        let net: IpNet = cidr
            .parse()
            .map_err(|_| format!("`{cidr}` is not a valid CIDR"))?;
        self.allow_node_address.push(net);
        Ok(self)
    }

    /// Records whether this node consents to being an intermediate hop.
    pub fn with_relay_forward(mut self, allowed: bool) -> Self {
        self.relay_forward = allowed;
        self
    }

    /// Whether this node will continue another caller's chain (section 7.1).
    pub fn relays_forward(&self) -> bool {
        self.relay_forward
    }

    /// Whether this node may dial `host` for a `NodeAddressTarget`.
    ///
    /// A hostname is not an address, so it cannot be checked against a CIDR and
    /// is refused: accepting it would let a name resolve anywhere after the
    /// policy had already said yes.
    fn permits_node_address(&self, host: &str) -> bool {
        match host.parse::<IpAddr>() {
            Ok(ip) => self.allow_node_address.iter().any(|net| net.contains(&ip)),
            Err(_) => false,
        }
    }
}

/// What this node should do with an inbound `Open`.
///
/// Section 7.1's chain is a star-shaped return path: `via=[A,B]` means
/// client→H→A→H→B→target, so a node that was handed a leg with hops left is not an
/// exit at all — it must hand the flow *back* to the Hub. That is a different
/// action from dialling, which is why the decision is a type rather than a flag on
/// [`ResolvedTarget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundPlan {
    /// Dial a local target: this node is the chain's exit.
    Dial(ResolvedTarget),
    /// Continue the chain through the Hub, because this node is a hop.
    Forward,
}

/// Decides between exiting and continuing a chain (DESIGN.md sections 7.1, 7.6).
///
/// The rule is a single question: does this leg name *this* node as the end? A leg
/// whose `via` is non-empty has hops left by construction, and a leg whose
/// destination names another node is a service or address that belongs to that
/// node — in both cases this node is a hop, never the exit. Everything else is the
/// existing reverse-access resolution in [`resolve_inbound`], which is where the
/// caller-invisible local policy lives.
pub fn plan_inbound(
    node_id: &str,
    services: &[ServiceRegistration],
    policy: &InboundPolicy,
    fields: &OpenFields,
) -> Result<InboundPlan, InboundRefusal> {
    let continue_chain = |what: &str| {
        if policy.relays_forward() {
            Ok(InboundPlan::Forward)
        } else {
            Err(InboundRefusal::new(
                OpenStatus::Denied,
                format!("{what}, and this node does not relay for other callers"),
            ))
        }
    };

    // The protocol is deliberately *not* read here, and two earlier versions of this
    // function are the reason both halves of that are worth keeping.
    //
    // There used to be a blanket refusal for every datagram leg, because
    // `serve_inbound` called `TcpStream::connect` for whatever it was handed: a UDP
    // route whose exit was a node connected a *TCP* socket to the UDP port and the
    // caller's datagrams vanished with no error anywhere. Then the refusal narrowed to
    // *relaying* one — this node could terminate a UDP route but not pass it on,
    // because a hop moved bytes between two `SessionStream`s and a datagram leg has no
    // byte stream to move.
    //
    // Neither refusal survives, and the second one is the interesting lesson: "a
    // datagram leg has no byte stream" was true of the *pump* that was tried, not of
    // the leg. §7.4's datagrams do flow between two `SessionStream`s — through
    // `recv_datagram`/`send_datagram`, which exist precisely so a route can be pumped
    // without bytes. So the decision here is the same one TCP makes, by the same rules
    // below: this node exits, or it hands the flow back to the Hub. Nothing about
    // `proto` changes which of the two it is.
    //
    // What *did* have to change with the protocol is the pump, and that is selected
    // where the pump lives (`relay_datagram_leg`), not here: keeping the decision free
    // of the protocol is what makes "wrong-transport dial" impossible by construction
    // rather than by a check that could be forgotten.

    // Section 7.1: a hop is told the rest of the chain in the leg's own `via`.
    if !fields.via.is_empty() {
        return continue_chain("the open still has hops to run");
    }

    match &fields.destination {
        // The Hub sends a leg to the node it names as the exit, so any other name
        // is someone else's destination and this node is only a hop.
        wsnet_routing::Destination::Service { node, .. }
        | wsnet_routing::Destination::NodeAddress { node, .. }
            if node != node_id =>
        {
            continue_chain("the destination belongs to another node")
        }
        // A plain address with no hops left is a `via=[A]` chain: the Hub itself
        // dials plain addresses, so it only sends one here to make this node the
        // exit. The exit's own allowlist is the second gate section 9.3 requires,
        // and it is the *same* gate a `NodeAddressTarget` naming this node passes,
        // so being a chain's exit grants nothing a published forward could not
        // already ask for.
        wsnet_routing::Destination::Address { host, port } => {
            if *port == 0 || !policy.permits_node_address(host) {
                return Err(InboundRefusal::new(
                    OpenStatus::Denied,
                    format!("`{host}:{port}` is not in this node's allowlist"),
                ));
            }
            Ok(InboundPlan::Dial(ResolvedTarget {
                host: host.clone(),
                port: *port,
            }))
        }
        _ => resolve_inbound(node_id, services, policy, fields).map(InboundPlan::Dial),
    }
}

/// Resolves an inbound `Open` against this node's own configuration.
///
/// `services` is the same list this node registered in its `Hello`, so what a
/// caller can reach through the Hub and what this node will dial cannot drift
/// apart.
pub fn resolve_inbound(
    node_id: &str,
    services: &[ServiceRegistration],
    policy: &InboundPolicy,
    fields: &OpenFields,
) -> Result<ResolvedTarget, InboundRefusal> {
    match &fields.destination {
        wsnet_routing::Destination::Service {
            node,
            name,
            revision,
        } => {
            // A caller must not be able to make this node serve another node's
            // name, and must not reach a service this node never published.
            if node != node_id {
                return Err(InboundRefusal::new(
                    OpenStatus::Denied,
                    format!("service `{name}` is not published by this node"),
                ));
            }
            let service = services
                .iter()
                .find(|service| &service.name == name)
                .ok_or_else(|| {
                    InboundRefusal::new(
                        OpenStatus::Offline,
                        format!("no service named `{name}` is published here"),
                    )
                })?;
            if let Some(pinned) = revision {
                // A pinned revision this node cannot honour must fail rather
                // than silently resolving to whatever is configured now.
                if *pinned != 1 {
                    return Err(InboundRefusal::new(
                        OpenStatus::Offline,
                        format!("service `{name}` has no revision {pinned}"),
                    ));
                }
            }
            parse_target(&service.target).ok_or_else(|| {
                InboundRefusal::new(
                    OpenStatus::Unreachable,
                    format!("service `{name}` has an unusable local target"),
                )
            })
        }
        wsnet_routing::Destination::NodeAddress { node, host, port } => {
            if node != node_id {
                return Err(InboundRefusal::new(
                    OpenStatus::Denied,
                    "the address belongs to a different node",
                ));
            }
            if *port == 0 {
                return Err(InboundRefusal::new(
                    OpenStatus::Denied,
                    "port 0 is not a dialable address",
                ));
            }
            if !policy.permits_node_address(host) {
                return Err(InboundRefusal::new(
                    OpenStatus::Denied,
                    format!("`{host}:{port}` is not in this node's allowlist"),
                ));
            }
            Ok(ResolvedTarget {
                host: host.clone(),
                port: *port,
            })
        }
        wsnet_routing::Destination::Address { .. } => Err(InboundRefusal::new(
            OpenStatus::Denied,
            "an address target is not a reverse-access destination",
        )),
    }
}

/// Splits a configured `host:port`, accepting a bracketed IPv6 literal.
fn parse_target(target: &str) -> Option<ResolvedTarget> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        (host.to_string(), rest.strip_prefix(':')?)
    } else {
        let (host, port) = target.rsplit_once(':')?;
        (host.to_string(), port)
    };
    if host.is_empty() {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(ResolvedTarget { host, port })
}

/// Result of attempting to publish bytes buffered from the local TCP target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublishPending {
    Drained,
    PeerCapacity,
}

/// The publisher's real pending-data admission path, shared by `serve_inbound`
/// and focused tests. Local refusal installs the carrier-release waker and
/// retries once before parking, closing release-before-registration races.
/// Accepted prefixes are removed synchronously before any later poll/await.
fn poll_publish_pending(
    handle: &SessionHandle,
    stream_id: u64,
    pending: &mut Vec<u8>,
    cx: &mut std::task::Context<'_>,
) -> Poll<Result<PublishPending, SessionError>> {
    let mut registered = false;
    loop {
        if pending.is_empty() {
            return Poll::Ready(Ok(PublishPending::Drained));
        }
        match handle.send_data_business(stream_id, pending) {
            Ok(0) => return Poll::Ready(Ok(PublishPending::Drained)),
            Ok(sent) => {
                pending.drain(..sent);
            }
            Err(SessionError::QueueFull { lane: "data", .. })
            | Err(SessionError::Submission(SubmissionError::StagingFull)) => {
                handle.register_queue_waker(cx);
                if registered {
                    return Poll::Pending;
                }
                registered = true;
            }
            Err(SessionError::Stream(StreamError::CreditExceeded { .. }))
            | Err(SessionError::QueueFull {
                lane: "retransmit", ..
            }) => {
                return Poll::Ready(Ok(PublishPending::PeerCapacity));
            }
            Err(error) => return Poll::Ready(Err(error)),
        }
    }
}

/// Dials one inbound target, answers the Hub, and carries bytes both ways.
///
/// Everything after the `Open` is owned by this task, so one slow target cannot
/// stall the session driver or another stream (section 7.5).
///
/// Crate-internal because it is driven by the session driver and speaks
/// [`StreamMsg`], which is not part of the crate's public surface.
pub(crate) async fn serve_inbound(
    handle: SessionHandle,
    request_id: [u8; 16],
    stream_id: u64,
    proto: Proto,
    target: ResolvedTarget,
    udp_queue_ttl: Duration,
    mut events: mpsc::UnboundedReceiver<Delivered>,
) {
    if proto == Proto::Udp {
        serve_inbound_udp(handle, request_id, stream_id, target, udp_queue_ttl, events).await;
        return;
    }
    // Any other protocol is one this node has no exit for. The caller here is the
    // session driver, so a leg that reached this point would otherwise be dialled
    // over TCP while the peer sends something else — the kind of bug that produces
    // no error at all.
    if proto != Proto::Tcp {
        debug!(%stream_id, ?proto, "refusing an inbound leg this node cannot carry");
        let result = OpenResultFields {
            request_id,
            stream_id,
            status: OpenStatus::Denied,
            detail: "this node has no exit for that protocol".to_string(),
        };
        let _ = handle.send_open_result_business(&result);
        return;
    }

    // The dial happens before the answer, because section 7.1 only allows a
    // success to be reported once the target really exists.
    let socket = match TcpStream::connect((target.host.as_str(), target.port)).await {
        Ok(socket) => socket,
        Err(error) => {
            // The OS message is localized and unstable, so only the kind is
            // reported; the full error stays in the local log.
            debug!(%error, %stream_id, "inbound dial failed");
            let status = match error.kind() {
                std::io::ErrorKind::ConnectionRefused => OpenStatus::Refused,
                _ => OpenStatus::Unreachable,
            };
            let result = OpenResultFields {
                request_id,
                stream_id,
                status,
                detail: "the published target is not reachable".to_string(),
            };
            let _ = handle.send_open_result_business(&result);
            return;
        }
    };

    let result = OpenResultFields {
        request_id,
        stream_id,
        status: OpenStatus::Ok,
        detail: "the published target accepted".to_string(),
    };
    // `send_open_result` sends `Ready` itself on success, which is what section
    // 7.1 requires before either side may forward target-originated bytes.
    if handle.send_open_result_business(&result).is_err() {
        return;
    }
    debug!(%stream_id, host = %target.host, port = target.port, "inbound stream established");

    let (reader, writer) = socket.into_split();
    pump_inbound_tcp(&handle, stream_id, reader, writer, &mut events).await;
}

enum InboundPumpAction {
    Publish(Result<PublishPending, SessionError>),
    Read(io::Result<usize>),
    Write(io::Result<usize>),
    Message(Option<Delivered>),
}

/// The production TCP pump, generic only so the exact pump can be driven by
/// bounded duplex I/O in regression tests. The two socket directions are polled
/// independently; no write future is awaited inside an event branch.
async fn pump_inbound_tcp<R, W>(
    handle: &SessionHandle,
    stream_id: u64,
    mut reader: R,
    mut writer: W,
    events: &mut mpsc::UnboundedReceiver<Delivered>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; READ_CHUNK];
    // Target-originated bytes awaiting peer credit (at most one read chunk).
    let mut pending: Vec<u8> = Vec::new();
    // Incoming messages retain their existing Session ingress charges while
    // queued here. Moving from the existing event receiver does not duplicate
    // payloads or create another unbudgeted channel.
    let mut pending_to_target: VecDeque<(Vec<u8>, usize, Option<InboundCharge>)> = VecDeque::new();
    let mut target_eof = false;
    let mut fin_sent = false;
    let mut final_offset: Option<u64> = None;
    let mut written = 0u64;
    let mut write_shutdown = false;
    let mut peer_capacity_waiting = false;
    let mut retry_at = None;

    loop {
        if target_eof && pending.is_empty() && !fin_sent && retry_at.is_none() {
            match handle.send_fin_business(stream_id) {
                Ok(_) => fin_sent = true,
                Err(error) if error.is_retryable_stream_submission() => {
                    retry_at = Some(tokio::time::Instant::now() + Duration::from_millis(250));
                }
                Err(_) => return,
            }
        }
        if let Some(offset) = final_offset {
            if !write_shutdown && written >= offset {
                let _ = writer.shutdown().await;
                write_shutdown = true;
            }
        }
        if fin_sent && write_shutdown {
            return;
        }

        let action = tokio::select! {
            publish = poll_fn(|cx| poll_publish_pending(handle, stream_id, &mut pending, cx)),
                if !pending.is_empty() && !peer_capacity_waiting && retry_at.is_none() => InboundPumpAction::Publish(publish),
            // Still service writes and control messages while waiting for history.
            _ = async { if let Some(at) = retry_at { tokio::time::sleep_until(at).await; } }, if retry_at.is_some() => {
                retry_at = None;
                continue;
            }
            // Keep reading while the write half is blocked. `poll_write` reports
            // each committed prefix; the offset below survives every select turn.
            result = poll_fn(|cx| {
                let Some((payload, offset, _charge)) = pending_to_target.front() else {
                    return Poll::Pending;
                };
                std::pin::Pin::new(&mut writer).poll_write(cx, &payload[*offset..])
            }), if !pending_to_target.is_empty() => InboundPumpAction::Write(result),
            read = reader.read(&mut buffer), if !target_eof && pending.is_empty() => InboundPumpAction::Read(read),
            message = events.recv() => InboundPumpAction::Message(message),
        };

        match action {
            InboundPumpAction::Publish(Ok(PublishPending::Drained)) => {
                peer_capacity_waiting = false;
            }
            InboundPumpAction::Publish(Ok(PublishPending::PeerCapacity)) => {
                peer_capacity_waiting = true;
            }
            InboundPumpAction::Publish(Err(SessionError::Submission(SubmissionError::Budget(
                wsnet_session::BudgetAdmissionError::HistoryFull {
                    recheck_at: Some(at),
                },
            )))) => {
                retry_at = Some(at.into());
            }
            InboundPumpAction::Publish(Err(error)) => {
                if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                    eprintln!("WSNET_A1_CLOSE_DIAG event=inbound_fatal side=publisher_node callsite=inbound_tcp_pump.publish reason=session_error error={error:?} stream_id={stream_id} pending_bytes={} target_queue_bytes={} written={written} monotonic={:?}", pending.len(), pending_to_target.iter().map(|(payload, offset, _)| payload.len().saturating_sub(*offset)).sum::<usize>(), std::time::Instant::now());
                }
                debug!(%error, %stream_id, "publisher send failed terminally");
                let _ = handle.send_reset(stream_id, ResetReason::Unreachable);
                return;
            }
            InboundPumpAction::Read(Ok(0)) => target_eof = true,
            InboundPumpAction::Read(Ok(n)) => {
                pending.extend_from_slice(&buffer[..n]);
                peer_capacity_waiting = false;
            }
            InboundPumpAction::Read(Err(error)) => {
                if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                    eprintln!("WSNET_A1_CLOSE_DIAG event=target_io_error side=publisher_node callsite=inbound_tcp_pump.target_read reason=io_error error_kind={:?} error={error} stream_id={stream_id} pending_bytes={} written={written} monotonic={:?}", error.kind(), pending.len(), std::time::Instant::now());
                }
                debug!(%error, %stream_id, "the published target failed");
                let _ = handle.send_reset(stream_id, ResetReason::Unreachable);
                return;
            }
            InboundPumpAction::Write(Ok(0)) => {
                if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                    eprintln!("WSNET_A1_CLOSE_DIAG event=target_io_error side=publisher_node callsite=inbound_tcp_pump.target_write reason=write_zero stream_id={stream_id} pending_bytes={} written={written} monotonic={:?}", pending_to_target.iter().map(|(payload, offset, _)| payload.len().saturating_sub(*offset)).sum::<usize>(), std::time::Instant::now());
                }
                let _ = handle.send_reset(stream_id, ResetReason::Unreachable);
                return;
            }
            InboundPumpAction::Write(Ok(n)) => {
                let (payload, offset, _charge) = pending_to_target
                    .front_mut()
                    .expect("write is enabled only with data");
                *offset += n;
                if *offset == payload.len() {
                    let (payload, _, _charge) = pending_to_target
                        .pop_front()
                        .expect("completed data is queued");
                    written += payload.len() as u64;
                    let _ = handle.consume(stream_id, payload.len() as u64);
                }
            }
            InboundPumpAction::Write(Err(error)) => {
                if std::env::var_os("WSNET_A1_CLOSE_DIAG").is_some() {
                    eprintln!("WSNET_A1_CLOSE_DIAG event=target_io_error side=publisher_node callsite=inbound_tcp_pump.target_write reason=io_error error_kind={:?} error={error} stream_id={stream_id} pending_bytes={} written={written} monotonic={:?}", error.kind(), pending_to_target.iter().map(|(payload, offset, _)| payload.len().saturating_sub(*offset)).sum::<usize>(), std::time::Instant::now());
                }
                debug!(%error, %stream_id, "the published target write failed");
                let _ = handle.send_reset(stream_id, ResetReason::Unreachable);
                return;
            }
            InboundPumpAction::Message(Some(message)) => {
                let (message, charge) = message.into_parts();
                match message {
                    StreamMsg::Data(payload) => pending_to_target.push_back((payload, 0, charge)),
                    StreamMsg::Fin(offset) => final_offset = Some(offset),
                    StreamMsg::Reset(_) => {
                        let _ = writer.shutdown().await;
                        return;
                    }
                    StreamMsg::Credit => {
                        peer_capacity_waiting = false;
                        trace!(%stream_id, "credit raised");
                    }
                    StreamMsg::Datagram(_, _, _) => {
                        debug!(%stream_id, "dropping a datagram on a tcp route");
                    }
                }
            }
            InboundPumpAction::Message(None) => return,
        }
    }
}

/// Carries one UDP route between the tunnel and a local target (DESIGN.md §7.4).
///
/// This is the exit §7.4 describes: the caller's datagrams arrive as `Datagram`
/// records on the route's stream, are written to the target socket, and whatever the
/// target answers goes back as a `Datagram` on the same stream. The route is a
/// stream, so the credit, the reorder buffer and the recovery machinery are the ones
/// the TCP path already uses — this function only moves datagrams.
///
/// Three §7.4 rules are load-bearing here:
///
/// * a datagram has **no delivery promise**: a send failure drops that datagram and
///   is counted, rather than tearing the route down. On a connected UDP socket a
///   single ICMP port-unreachable makes one send fail, and ending the route over it
///   would break every later datagram the caller wanted to send.
/// * the reply carries the **actual source** address, which for a connected exit
///   socket is the target the route was opened to.
/// * duplicates were already suppressed and expired datagrams already dropped by
///   [`crate::stream::SessionStream`], which is where the receive-side state lives.
async fn serve_inbound_udp(
    handle: SessionHandle,
    request_id: [u8; 16],
    stream_id: u64,
    target: ResolvedTarget,
    queue_ttl: Duration,
    mut events: mpsc::UnboundedReceiver<Delivered>,
) {
    // The family has to match the target, and a hostname can resolve either way, so
    // the socket is bound after resolution.
    let resolved = match tokio::net::lookup_host((target.host.as_str(), target.port)).await {
        Ok(mut addrs) => match addrs.next() {
            Some(addr) => addr,
            None => {
                refuse_udp(
                    &handle,
                    request_id,
                    stream_id,
                    "the target resolved to no address",
                );
                return;
            }
        },
        Err(error) => {
            debug!(%error, %stream_id, "inbound udp resolution failed");
            refuse_udp(
                &handle,
                request_id,
                stream_id,
                "the published target did not resolve",
            );
            return;
        }
    };
    let bind: std::net::SocketAddr = if resolved.is_ipv6() {
        "[::]:0".parse().expect("a literal address")
    } else {
        "0.0.0.0:0".parse().expect("a literal address")
    };
    let socket = match UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(error) => {
            debug!(%error, %stream_id, "cannot bind the udp exit");
            refuse_udp(
                &handle,
                request_id,
                stream_id,
                "cannot bind a local datagram socket",
            );
            return;
        }
    };
    // Connected on purpose: replies are then only accepted from the target, so this
    // exit cannot be turned into a reflector by anything that can guess the port.
    if let Err(error) = socket.connect(resolved).await {
        debug!(%error, %stream_id, "cannot connect the udp exit");
        refuse_udp(
            &handle,
            request_id,
            stream_id,
            "the published target is not reachable",
        );
        return;
    }

    let result = OpenResultFields {
        request_id,
        stream_id,
        status: OpenStatus::Ok,
        detail: "the published target accepted".to_string(),
    };
    if handle.send_open_result_business(&result).is_err() {
        return;
    }
    debug!(%stream_id, host = %target.host, port = target.port, "inbound datagram route established");

    // The handle is the session's public sender: the driver owns the SessionStream
    // itself, so this task reaches the session the way the TCP half does.
    let sender = handle.clone();
    // §4.1 forbids reusing a datagram id, so this counts upwards for the lifetime of
    // the route and ends it rather than wrapping.
    let mut next_id: u64 = 0;
    // The caller's association label, remembered from the first datagram: §7.4 makes
    // one route one association, and a reply without a label could not be matched to
    // the local socket that asked.
    let mut association_id: Option<u64> = None;
    // Whether the caller's datagrams carry no address, because the route's `Open`
    // destination is the authority (§7.4). Replies mirror the shape: answering an
    // addressed datagram would echo the target this node keeps local — and §7.6 keeps
    // it out of the directory precisely so a caller cannot learn it.
    let mut route_bound = false;
    let mut buffer = vec![0u8; MAX_UDP_PAYLOAD + 1];
    loop {
        tokio::select! {
            incoming = events.recv() => {
                // The charge is held across the send below, so the session's ledger
                // covers the payload until the target socket has taken it.
                let incoming = incoming.map(Delivered::into_parts);
                match incoming {
                    Some((StreamMsg::Datagram(fields, payload, _), _charge)) => {
                        association_id = Some(fields.association_id);
                        route_bound = fields.is_route_bound();
                        if let Err(error) = socket.send(&payload).await {
                            // §7.4: no delivery promise, so this is a dropped
                            // datagram rather than a failed route.
                            debug!(%error, %stream_id, "dropping a datagram the target would not take");
                        }
                    }
                    Some((StreamMsg::Fin(_), _)) | Some((StreamMsg::Reset(_), _)) => {
                        // A datagram route has no half-close to honour: either end
                        // finishing ends the route.
                        return;
                    }
                    Some((StreamMsg::Data(_), _)) | Some((StreamMsg::Credit, _)) => {}
                    None => return,
                }
            }
            read = socket.recv(&mut buffer) => {
                let n = match read {
                    Ok(n) => n,
                    Err(error) => {
                        // Same reasoning as the send path: an ICMP error on a
                        // connected socket is not the route's death.
                        debug!(%error, %stream_id, "the datagram target failed");
                        continue;
                    }
                };
                let Some(label) = association_id else {
                    // Nothing was ever sent, so nothing can legitimately answer.
                    debug!(%stream_id, "ignoring an unsolicited datagram reply");
                    continue;
                };
                let Some(datagram_id) = next_id.checked_add(1) else {
                    debug!(%stream_id, "a udp route exhausted its datagram ids");
                    return;
                };
                next_id = datagram_id;
                let remaining_ttl_ms = queue_ttl.as_millis().min(u128::from(u64::MAX)) as u64;
                // The reply mirrors the request's shape: route-bound in, route-bound
                // out. The address is deliberately not disclosed to a caller that never
                // named one (see the comment on `route_bound`).
                let fields = if route_bound {
                    DatagramFields::route_bound(stream_id, label, datagram_id, remaining_ttl_ms)
                } else {
                    DatagramFields {
                        stream_id,
                        association_id: label,
                        datagram_id,
                        host: target.host.clone(),
                        port: target.port,
                        remaining_ttl_ms,
                    }
                };
                // §7.4's answer is ordered business traffic, so it goes through the
                // typed producer: the engine mints and retains the record's identity
                // and the carrier starts the exact cached envelope. The legacy byte
                // path would put the same bytes on the wire, but unaccounted.
                if let Err(error) =
                    sender.send_datagram_business(fields.to_canonical(), buffer[..n].to_vec())
                {
                    debug!(%stream_id, %error, "cannot send a datagram back into the tunnel");
                    return;
                }
            }
        }
    }
}

/// Answers one datagram leg with a refusal, so the caller learns why.
fn refuse_udp(handle: &SessionHandle, request_id: [u8; 16], stream_id: u64, detail: &str) {
    let result = OpenResultFields {
        request_id,
        stream_id,
        status: OpenStatus::Unreachable,
        detail: detail.to_string(),
    };
    let _ = handle.send_open_result_business(&result);
}

/// The next leg a hop has to open (DESIGN.md section 7.1).
///
/// Kept as a value so the *decision* ([`plan_inbound`]) stays independent of the
/// plumbing that carries it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLeg {
    /// Destination exactly as the Hub wrote it; a hop never rewrites it.
    pub destination: wsnet_routing::Destination,
    /// Hops still to run, in order, which is what the next leg's `Open` carries.
    pub via: Vec<String>,
    /// Protocol the leg carries.
    pub proto: wsnet_routing::Proto,
}

/// Relays one chain leg in both directions (DESIGN.md sections 7.1, 7.2, 7.5).
///
/// A hop is a bridge, not a dialler: the next leg was already opened on the *same*
/// session (section 7.1 makes a chain same-Hub by construction), and this task only
/// moves bytes between the two halves. Both halves are [`SessionStream`]s, so
/// credit, backpressure, and half-close are the code the local entry points already
/// use instead of a second implementation that could silently disagree with it.
///
/// Relays one datagram chain leg in both directions (DESIGN.md §7.1, §7.4).
///
/// This is [`relay_leg`]'s datagram counterpart, and the difference is the whole
/// reason it exists: `copy_bidirectional` moves *bytes*, while §7.4 keeps datagrams
/// out of the byte path on purpose ("不与 TCP offset 混用"). A UDP route's payloads
/// arrive as [`StreamMsg::Datagram`] and are read with `recv_datagram`, so a hop whose
/// two legs are datagram routes has to bridge at that level. Before this, such a leg
/// was refused rather than hung — which was honest, but it meant a UDP chain could not
/// be built at all.
///
/// Three §7.4 rules are carried across:
///
/// * **`stream_id` is rewritten**, because each leg allocated its own id and the two
///   sides address different streams. Everything else in the metadata —
///   `association_id`, `datagram_id`, the address fields, and the payload — is kept:
///   the association is the caller's label for its own socket and the datagram id is
///   the unit of duplicate suppression, so rewriting either would break an end-to-end
///   meaning the hop does not own.
/// * **the hop's own queueing wait is deducted**, and this is where it costs nothing
///   to do: `recv_datagram` is already the one place a datagram genuinely waits on
///   this node, and it already reduces `remaining_ttl_ms` by the measured wait. So a
///   hop cannot accidentally hand the next leg a deadline it has already spent.
/// * **a spent TTL ends nothing special** — a zero-remaining datagram is dropped by
///   the *receiving* queue, which is the rule §7.4 states ("过期丢弃，不迟到送达").
///
/// The answer to the leg's `Open` is produced here, after the next leg exists, for the
/// same reason as the byte-stream version: §7.1 only permits a success once the far
/// end can carry data.
pub(crate) async fn relay_datagram_leg(
    handle: SessionHandle,
    request_id: [u8; 16],
    stream_id: u64,
    mut inbound: SessionStream,
    mut next: SessionStream,
) {
    let result = OpenResultFields {
        request_id,
        stream_id,
        status: OpenStatus::Ok,
        detail: "the chain leg is ready".to_string(),
    };
    // `send_open_result` sends `Ready` itself on success.
    if handle.send_open_result_business(&result).is_err() {
        return;
    }
    debug!(%stream_id, "relaying a datagram chain leg");

    // The sending halves are split out because one `&mut SessionStream` cannot appear
    // in both halves of a `select!`; the same reason `datagram_sender` exists for a
    // route handler.
    let to_inbound = inbound.datagram_sender();
    let to_next = next.datagram_sender();

    // Either direction ending ends the leg: a datagram route has no half-close to
    // honour, which is the rule the UDP exit already follows.
    loop {
        tokio::select! {
            datagram = inbound.recv_datagram() => match datagram {
                Some((mut fields, payload)) => {
                    fields.stream_id = to_next.stream_id();
                    if to_next.send(fields, &payload).is_err() {
                        break;
                    }
                }
                None => break,
            },
            datagram = next.recv_datagram() => match datagram {
                Some((mut fields, payload)) => {
                    fields.stream_id = to_inbound.stream_id();
                    if to_inbound.send(fields, &payload).is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
    // §7.4 gives a datagram route no graceful close, so the caller's leg is ended
    // explicitly rather than left to time out. `Unreachable` is the honest reason:
    // what ended is the far side of the chain, not the caller's own request.
    let _ = handle.send_reset(stream_id, ResetReason::Unreachable);
}

/// The answer to the leg's `Open` is produced here rather than before the bridge
/// exists, because section 7.1 only permits a success once the far end can carry
/// data: the next leg is `Ready` by the time this runs, which is what makes the
/// caller's success mean the whole chain is up.
pub(crate) async fn relay_leg(
    handle: SessionHandle,
    request_id: [u8; 16],
    stream_id: u64,
    mut inbound: SessionStream,
    mut next: SessionStream,
) {
    let result = OpenResultFields {
        request_id,
        stream_id,
        status: OpenStatus::Ok,
        detail: "the chain leg is ready".to_string(),
    };
    // `send_open_result` sends `Ready` itself on success.
    if handle.send_open_result_business(&result).is_err() {
        return;
    }
    debug!(%stream_id, "relaying a chain leg");

    // `copy_bidirectional` propagates end-of-stream as a half-close on the other
    // side, which is section 7.2's rule; a reset on either half surfaces as an
    // error here, and the leg is then reset rather than left half-open.
    if let Err(error) = tokio::io::copy_bidirectional(&mut inbound, &mut next).await {
        debug!(%error, %stream_id, "the chain leg ended with an error");
        // R10 F1/G2: this node's two legs of the chain are released in the strict
        // reverse of the order they were installed. `inbound` is the leg the Hub
        // opened toward this node (installed first, when the `Open` was dispatched);
        // `next` is the leg this node opened toward the Hub for the rest of the
        // chain (installed second, when `relay_chain_leg` ran `begin_open`). So the
        // later-installed `next` is released first, through its own existing local
        // teardown path, and only then is the earlier-installed `inbound` leg reset.
        // Dropping `next` here is the same release its owner already performs when
        // it goes away — the engine's own `close_stream` edge, reached through
        // `SessionStream::drop` — and it fabricates no phase, resets no budget and
        // changes no deadline; the order is the whole change.
        drop(next);
        let _ = handle.send_reset(stream_id, ResetReason::Unreachable);
    } else {
        trace!(%stream_id, "the chain leg ended cleanly");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_routing::{Destination, Proto};
    fn registration(name: &str, target: &str) -> ServiceRegistration {
        ServiceRegistration {
            name: name.to_string(),
            proto: Proto::Tcp,
            target: target.to_string(),
        }
    }

    fn open(destination: Destination) -> OpenFields {
        OpenFields {
            request_id: [1u8; 16],
            stream_id: 1,
            proto: Proto::Tcp,
            destination,
            via: Vec::new(),
        }
    }

    /// A datagram leg must be refused, whatever shape it has.
    ///
    /// Before this check the protocol field was never read here and
    /// §7.4's exit: a datagram leg this node terminates is planned like a TCP one.
    ///
    /// The protocol used to be refused here in every shape, because `serve_inbound`
    /// dialled whatever it was handed over TCP — a UDP route whose exit was a node
    /// connected a *TCP* socket to the UDP port and the caller's datagrams vanished
    /// silently. The exit now exists, so the decision is the same one TCP makes: this
    /// node exits, or it does not.
    #[test]
    fn a_datagram_leg_is_served_when_this_node_is_the_exit() {
        let services = vec![registration("dns", "127.0.0.1:5353")];
        let policy = InboundPolicy::deny_all();
        let datagram = |destination: Destination, via: Vec<String>| OpenFields {
            proto: Proto::Udp,
            via,
            ..open(destination)
        };

        // A service this very node publishes: the caller named the publisher, so
        // this node is the exit and the target comes from local configuration.
        let service = plan_inbound(
            "publisher",
            &services,
            &policy,
            &datagram(Destination::service("publisher", "dns"), Vec::new()),
        );
        match service {
            Ok(InboundPlan::Dial(target)) => {
                assert_eq!(target.host, "127.0.0.1");
                assert_eq!(target.port, 5353);
            }
            other => panic!("a published datagram service must be served here: {other:?}"),
        }

        // An address leg is the same gate a `NodeAddressTarget` passes: the node's
        // own allowlist decides, and a denied address is refused rather than dialled.
        let denied = plan_inbound(
            "hop",
            &services,
            &policy,
            &datagram(Destination::address("127.0.0.1", 5353), Vec::new()),
        );
        assert!(
            matches!(denied, Err(ref refusal) if refusal.status == OpenStatus::Denied),
            "an address outside the allowlist must be refused: {denied:?}"
        );

        let permitted = InboundPolicy::deny_all()
            .allow_node_address("127.0.0.0/8")
            .expect("the allowlist parses");
        let allowed = plan_inbound(
            "hop",
            &services,
            &permitted,
            &datagram(Destination::address("127.0.0.1", 5353), Vec::new()),
        );
        assert!(
            matches!(allowed, Ok(InboundPlan::Dial(_))),
            "an allowlisted address must be served: {allowed:?}"
        );
    }

    /// §7.1's relay, for a datagram leg: a hop hands the flow back to the Hub.
    ///
    /// Two earlier refusals are gone and the test records both. A blanket one refused
    /// every datagram leg because the exit dialled TCP whatever it was handed; a
    /// narrower one refused *relaying* a datagram leg, on the theory that a hop moves
    /// bytes and a datagram leg has none. That theory was about the pump that had been
    /// tried rather than about the leg: §7.4's datagrams flow between two
    /// `SessionStream`s through `recv_datagram`/`send_datagram`. So the plan is now the
    /// one TCP makes, and the protocol is not consulted at all.
    ///
    /// The second half is what keeps the first from being a free pass: a hop with no
    /// relay permission is still refused, and the refusal is the *generic* one, because
    /// "this node does not relay for other callers" is the true reason.
    #[test]
    fn a_datagram_leg_is_handed_back_to_the_hub_when_this_node_is_a_hop() {
        let services = vec![registration("dns", "127.0.0.1:5353")];
        let datagram = |destination: Destination, via: Vec<String>| OpenFields {
            proto: Proto::Udp,
            via,
            ..open(destination)
        };

        // Hops left in the leg: this node is a hop, not the exit.
        let chained = plan_inbound(
            "hop",
            &services,
            &InboundPolicy::deny_all().with_relay_forward(true),
            &datagram(
                Destination::address("127.0.0.1", 5353),
                vec!["other".to_string()],
            ),
        );
        assert!(
            matches!(chained, Ok(InboundPlan::Forward)),
            "a chained datagram leg must be handed back to the Hub: {chained:?}"
        );

        // A destination that belongs to another node is a relay for the same reason,
        // even with no hops left.
        let elsewhere = plan_inbound(
            "hop",
            &services,
            &InboundPolicy::deny_all().with_relay_forward(true),
            &datagram(Destination::service("publisher", "dns"), Vec::new()),
        );
        assert!(
            matches!(elsewhere, Ok(InboundPlan::Forward)),
            "another node's datagram service must be handed back: {elsewhere:?}"
        );

        // Without relay permission the same two legs are refused, and by the generic
        // rule rather than a datagram-specific one.
        for leg in [
            datagram(
                Destination::address("127.0.0.1", 5353),
                vec!["other".to_string()],
            ),
            datagram(Destination::service("publisher", "dns"), Vec::new()),
        ] {
            match plan_inbound("hop", &services, &InboundPolicy::deny_all(), &leg) {
                Err(refusal) => {
                    assert_eq!(refusal.status, OpenStatus::Denied);
                    assert!(
                        refusal.detail.contains("does not relay"),
                        "the refusal must be the relay-policy one: {}",
                        refusal.detail
                    );
                }
                other => panic!("a hop without relay permission must refuse: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn inbound_tcp_pump_reads_reverse_bytes_while_target_write_is_blocked() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncWrite, DuplexStream, WriteHalf};
        use tokio::sync::oneshot;
        use wsnet_crypto::{Psk, SessionKeys};
        use wsnet_routing::Destination;
        use wsnet_session::{Session, SessionConfig, SessionState, Side};

        struct BlockObservedWriter {
            inner: WriteHalf<DuplexStream>,
            blocked: Option<oneshot::Sender<()>>,
        }
        impl AsyncWrite for BlockObservedWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
                if result.is_pending() {
                    if let Some(blocked) = self.blocked.take() {
                        let _ = blocked.send(());
                    }
                }
                result
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let keys = SessionKeys::derive(&Psk::from_bytes([0x5a; 32]), br#"{"a":1}"#, br#"{"b":2}"#);
        let mut node = Session::new(
            SessionConfig::new("hub-a", "publisher", [1; 16], [2; 16], Side::Node),
            keys,
        );
        let handle = node.handle.clone();
        handle.set_state(SessionState::Ready);
        let (stream_id, _) = handle
            .open(
                Destination::address("127.0.0.1", 80),
                Vec::new(),
                Proto::Tcp,
                [9; 16],
            )
            .unwrap();
        let _open = node.outbound.try_recv().expect("drain the open envelope");

        // The tiny duplex capacity makes the publisher's write to the target
        // deterministically Pending. Reverse bytes are already readable meanwhile.
        let (mut target, socket) = tokio::io::duplex(32);
        let returned = b"target-return";
        target
            .write_all(returned)
            .await
            .expect("queue reverse bytes");
        let (read_half, write_half) = tokio::io::split(socket);
        let (blocked_tx, blocked_rx) = oneshot::channel();
        let writer = BlockObservedWriter {
            inner: write_half,
            blocked: Some(blocked_tx),
        };
        let (events_tx, mut events_rx) = mpsc::unbounded_channel();
        events_tx
            .send(Delivered::new(StreamMsg::Data(vec![0x5a; 1024]), None))
            .unwrap();

        let pump_handle = handle.clone();
        let pump = tokio::spawn(async move {
            pump_inbound_tcp(&pump_handle, stream_id, read_half, writer, &mut events_rx).await;
        });
        tokio::time::timeout(Duration::from_secs(2), blocked_rx)
            .await
            .expect("the write must reach controlled backpressure")
            .expect("writer reports its blocked poll");
        let _return_envelope = tokio::time::timeout(Duration::from_secs(2), node.outbound.recv())
            .await
            .expect("reverse target bytes must be published while write is blocked")
            .expect("Session outbound remains open");
        assert_eq!(
            handle.offsets(stream_id).map(|offsets| offsets.0),
            Some(returned.len() as u64),
            "reverse bytes must enter the real Session send path exactly once"
        );
        drop(events_tx);
        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("pump must exit when its event stream closes")
            .expect("pump task must not panic");
    }

    #[tokio::test]
    async fn publisher_pending_waits_for_its_real_carrier_budget_waker() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use std::task::{Context, Wake, Waker};
        use wsnet_crypto::{Psk, SessionKeys};
        use wsnet_routing::Destination;
        use wsnet_session::{Session, SessionConfig, SessionState, Side};

        struct Flag(AtomicBool);
        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let keys =
            || SessionKeys::derive(&Psk::from_bytes([0x5a; 32]), br#"{"a":1}"#, br#"{"b":2}"#);
        let mut config = SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node);
        config.flow_window = 64 * 1024;
        config.queue_window_bytes = Some(21_024);
        config.control_queue_bytes = 1024;
        let node = Session::new(config, keys());
        let handle = node.handle.clone();
        handle.set_state(SessionState::Ready);
        let (blocker, _) = handle
            .open(
                Destination::address("example.com", 80),
                Vec::new(),
                Proto::Tcp,
                [9; 16],
            )
            .unwrap();
        let (publisher_stream, _) = handle
            .open(
                Destination::address("example.com", 80),
                Vec::new(),
                Proto::Tcp,
                [10; 16],
            )
            .unwrap();
        let mut node = node;
        let filler = vec![0x41; 16 * 1024];
        assert_eq!(
            handle.send_data_business(blocker, &filler).unwrap(),
            filler.len()
        );
        let small = vec![0x42; 256];
        loop {
            match handle.send_data_business(blocker, &small) {
                Ok(count) => assert_eq!(count, small.len()),
                Err(SessionError::QueueFull { lane: "data", .. }) => break,
                Err(error) => panic!("unexpected blocker send error: {error:?}"),
            }
        }

        let pending_bytes = vec![0x7b; 1024];
        let mut pending = pending_bytes.clone();
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        let initial = poll_publish_pending(&handle, publisher_stream, &mut pending, &mut cx);
        assert!(
            matches!(initial, Poll::Pending),
            "expected the real local-capacity wait, got {initial:?}"
        );
        assert_eq!(
            pending, pending_bytes,
            "local rejection must preserve every pending byte"
        );
        assert_eq!(
            handle.offsets(publisher_stream).map(|offsets| offsets.0),
            Some(0),
            "refusal must not advance the stream offset"
        );
        assert!(!flag.0.load(Ordering::SeqCst));

        // Release only carrier-owned outbound envelopes: no peer Progress or
        // unrelated SessionEvent is fed to the publisher.
        while let Ok(envelope) = node.outbound.try_recv() {
            drop(envelope);
        }
        assert!(
            flag.0.load(Ordering::SeqCst),
            "releasing the real local permit must wake the publisher poll"
        );
        assert!(matches!(
            poll_publish_pending(&handle, publisher_stream, &mut pending, &mut cx),
            Poll::Ready(Ok(PublishPending::Drained))
        ));
        assert!(pending.is_empty());
        assert_eq!(
            handle.offsets(publisher_stream).map(|offsets| offsets.0),
            Some(pending_bytes.len() as u64),
            "retry commits the exact pending prefix once"
        );
        assert!(matches!(
            poll_publish_pending(&handle, publisher_stream, &mut pending, &mut cx),
            Poll::Ready(Ok(PublishPending::Drained))
        ));
        assert_eq!(
            handle.offsets(publisher_stream).map(|offsets| offsets.0),
            Some(pending_bytes.len() as u64),
            "re-poll cannot duplicate accepted bytes"
        );

        let (peer_limited, _) = handle
            .open(
                Destination::address("example.com", 80),
                Vec::new(),
                Proto::Tcp,
                [11; 16],
            )
            .unwrap();
        let mut over_credit = vec![0x55; 65 * 1024];
        assert!(matches!(
            poll_publish_pending(&handle, peer_limited, &mut over_credit, &mut cx),
            Poll::Ready(Ok(PublishPending::PeerCapacity))
        ));
        assert_eq!(
            over_credit.len(),
            65 * 1024,
            "local permit release cannot bypass peer credit"
        );
        let mut terminal = vec![1];
        assert!(matches!(
            poll_publish_pending(&handle, u64::MAX, &mut terminal, &mut cx),
            Poll::Ready(Err(SessionError::UnknownStream(u64::MAX)))
        ));
    }

    /// §7.4's exit, end to end: a datagram in, the target's answer out.
    ///
    /// The whole path runs here — a real UDP socket, the real session engine on both
    /// sides, and the pump — with a miniature driver doing the one thing the session
    /// driver does in production: turn the engine's `Datagram` events into the
    /// `StreamMsg`s this task consumes. What it proves is the exit's job and nothing
    /// more: the payload reached the target and the answer came back on the same
    /// route, addressed to the association that asked.
    ///
    /// The mini-carrier below also records what the engine minted for each envelope
    /// the exit produced. The answer is produced by [`serve_inbound_udp`] itself, so
    /// that observation is what distinguishes the typed accounted producer from a
    /// regression to the legacy byte path — the bytes on the wire would be identical.
    #[tokio::test]
    async fn a_datagram_route_carries_a_payload_to_its_target_and_back() {
        use wsnet_crypto::{Psk, SessionKeys};
        use wsnet_routing::Destination;
        use wsnet_session::{
            BusinessLane, DatagramFields, Session, SessionConfig, SessionEvent, SessionState, Side,
        };

        // A UDP echo target on loopback.
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("an echo socket");
        let echo_addr = echo.local_addr().expect("the echo address");
        tokio::spawn(async move {
            let mut buffer = [0u8; 1024];
            loop {
                match echo.recv_from(&mut buffer).await {
                    Ok((len, from)) => {
                        let _ = echo.send_to(&buffer[..len], from).await;
                    }
                    Err(_) => return,
                }
            }
        });

        let derive =
            || SessionKeys::derive(&Psk::from_bytes([0x5a; 32]), br#"{"a":1}"#, br#"{"b":2}"#);
        let config =
            |side: Side| SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], side);
        // The caller's side of the route, and the exit under test.
        let mut caller = Session::new(config(Side::Hub), derive());
        let mut exit = Session::new(config(Side::Node), derive());
        let caller_handle = caller.handle.clone();
        let exit_handle = exit.handle.clone();
        caller_handle.set_state(SessionState::Ready);
        exit_handle.set_state(SessionState::Ready);

        // The route exists as a stream; `open` is how a stream is installed, and the
        // exit does not care who asked for it.
        let (stream_id, _) = caller_handle
            .open(
                Destination::address("127.0.0.1", echo_addr.port()),
                Vec::new(),
                Proto::Udp,
                [9u8; 16],
            )
            .expect("the route opens");
        let open = caller.outbound.try_recv().expect("the Open envelope");
        assert!(exit_handle.feed_lossy(open.as_bytes()));

        // The miniature driver: events in, `Delivered` stream messages out.
        let (to_exit, from_driver) = mpsc::unbounded_channel();
        let mut events = std::mem::take(&mut exit.events);
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if let SessionEvent::Datagram { metadata, payload } = event {
                    let Ok(fields) = DatagramFields::from_canonical(&metadata) else {
                        continue;
                    };
                    if to_exit
                        .send(Delivered::new(
                            StreamMsg::Datagram(
                                Box::new(fields),
                                payload,
                                std::time::Instant::now(),
                            ),
                            None,
                        ))
                        .is_err()
                    {
                        return;
                    }
                }
            }
        });

        let pump = tokio::spawn(serve_inbound_udp(
            exit_handle.clone(),
            [0u8; 16],
            stream_id,
            ResolvedTarget {
                host: "127.0.0.1".to_string(),
                port: echo_addr.port(),
            },
            Duration::from_millis(1_000),
            from_driver,
        ));

        // Production has a carrier here: it moves the exit's outbound envelopes to
        // the caller. Without it the answer would sit in `exit.outbound` and this
        // test would be measuring the harness rather than the exit.
        //
        // It also records, per envelope, what the engine minted for it: whether it is
        // the unaccounted legacy byte path, which ordered lane it belongs to, and
        // whether it carries a retained identity. The reply is produced by the exit
        // itself, so this is the observation that fails if that producer regresses.
        let exit_outbound =
            std::mem::replace(&mut exit.outbound, wsnet_session::outbound_lanes().1);
        let to_caller = caller_handle.clone();
        let (minted, mut exit_minted) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut outbound = exit_outbound;
            while let Some(envelope) = outbound.recv().await {
                let legacy = envelope.provenance().is_legacy();
                let lane = envelope.provenance().lane();
                let typed = envelope.record().is_some();
                let _ = minted.send((legacy, lane, typed));
                if !to_caller.feed_lossy(envelope.as_bytes()) {
                    return;
                }
            }
        });

        // The caller sends one datagram; the exit must write it to the target. The
        // probe uses the same typed producer the node's own SOCKS path uses, so this
        // test never injects the legacy unaccounted record it is meant to catch.
        let request = DatagramFields {
            stream_id,
            association_id: 7,
            datagram_id: 1,
            host: "127.0.0.1".to_string(),
            port: echo_addr.port(),
            remaining_ttl_ms: 1_000,
        };
        caller_handle
            .send_datagram_business(request.to_canonical(), b"echo this".to_vec())
            .expect("the caller sends");
        let envelope = caller.outbound.try_recv().expect("the Datagram envelope");
        assert!(exit_handle.feed_lossy(envelope.as_bytes()));
        // The answer comes back as a datagram on the same route, labelled with the
        // association that asked and the address the answer came from.
        // The session also reports state changes on this channel, so the loop waits
        // for the datagram rather than for the first event.
        let reply = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match caller.events.recv().await {
                    Some(event @ SessionEvent::Datagram { .. }) => return event,
                    Some(_) => continue,
                    None => panic!("the event channel closed before the answer"),
                }
            }
        })
        .await
        .expect("the answer arrives inside the deadline");
        match reply {
            SessionEvent::Datagram { metadata, payload } => {
                let fields = DatagramFields::from_canonical(&metadata).expect("canonical metadata");
                assert_eq!(payload, b"echo this");
                assert_eq!(fields.association_id, 7, "the answer names the asker");
                assert_eq!(fields.stream_id, stream_id);
                assert_eq!(fields.host, "127.0.0.1");
                assert_eq!(fields.port, echo_addr.port());
            }
            other => panic!("expected the echoed datagram, got {other:?}"),
        }

        // §7.4's answer is ordered business traffic, so the exit's producer has to
        // have minted and retained an identity for it. A legacy `Datagram` would carry
        // the very same bytes and pass every assertion above, so the engine's
        // provenance is the only place the migration can be told from its regression.
        let mut legacy_business = Vec::new();
        let mut reply_minted = None;
        while let Ok((legacy, lane, typed)) = exit_minted.try_recv() {
            if legacy {
                legacy_business.push(lane);
            }
            if lane == Some(BusinessLane::Datagram) {
                reply_minted = Some((legacy, typed));
            }
        }
        assert!(
            legacy_business.is_empty(),
            "the udp exit must not emit unaccounted legacy business: {legacy_business:?}"
        );
        assert_eq!(
            reply_minted,
            Some((false, true)),
            "the udp reply must be an accounted Datagram with a retained identity"
        );

        pump.abort();
    }

    #[test]
    fn a_published_service_resolves_to_its_local_target() {
        let services = vec![registration("web", "127.0.0.1:8080")];
        let resolved = resolve_inbound(
            "publisher",
            &services,
            &InboundPolicy::deny_all(),
            &open(Destination::service("publisher", "web")),
        )
        .expect("the published service must resolve");
        assert_eq!(resolved.host, "127.0.0.1");
        assert_eq!(resolved.port, 8080);
    }

    /// The caller cannot choose the address: it comes from local configuration.
    #[test]
    fn the_local_target_wins_over_anything_the_caller_sent() {
        let services = vec![registration("web", "127.0.0.1:8080")];
        // The request names only a node and a service; there is no field in
        // which a caller could supply a host or port, which is the point.
        let resolved = resolve_inbound(
            "publisher",
            &services,
            &InboundPolicy::deny_all(),
            &open(Destination::service("publisher", "web")),
        )
        .unwrap();
        assert_eq!(resolved.port, 8080);
    }

    #[test]
    fn an_unknown_service_is_offline() {
        let refusal = resolve_inbound(
            "publisher",
            &[registration("web", "127.0.0.1:8080")],
            &InboundPolicy::deny_all(),
            &open(Destination::service("publisher", "db")),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Offline);
    }

    /// A caller must not be able to make this node serve someone else's name.
    #[test]
    fn a_service_naming_another_node_is_denied() {
        let refusal = resolve_inbound(
            "publisher",
            &[registration("web", "127.0.0.1:8080")],
            &InboundPolicy::deny_all(),
            &open(Destination::service("someone-else", "web")),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
    }

    #[test]
    fn a_pinned_revision_that_does_not_match_is_refused() {
        let destination = match Destination::service("publisher", "web") {
            Destination::Service { node, name, .. } => Destination::Service {
                node,
                name,
                revision: Some(9),
            },
            other => other,
        };
        let refusal = resolve_inbound(
            "publisher",
            &[registration("web", "127.0.0.1:8080")],
            &InboundPolicy::deny_all(),
            &open(destination),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Offline);
    }

    #[test]
    fn a_service_with_an_unusable_target_is_refused() {
        let refusal = resolve_inbound(
            "publisher",
            &[registration("web", "not-a-target")],
            &InboundPolicy::deny_all(),
            &open(Destination::service("publisher", "web")),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Unreachable);
    }

    /// Section 9.3: a raw node address is default deny, and publishing a service
    /// grants nothing laterally.
    #[test]
    fn node_address_is_denied_by_default_and_allowed_only_explicitly() {
        let destination = Destination::node_address("publisher", "127.0.0.1", 22);

        let refusal = resolve_inbound(
            "publisher",
            &[registration("web", "127.0.0.1:8080")],
            &InboundPolicy::deny_all(),
            &open(destination.clone()),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);

        let policy = InboundPolicy::deny_all()
            .allow_node_address("127.0.0.1/32")
            .expect("a valid CIDR");
        let resolved = resolve_inbound(
            "publisher",
            &[registration("web", "127.0.0.1:8080")],
            &policy,
            &open(destination),
        )
        .expect("an explicit allowlist entry must permit it");
        assert_eq!(resolved.port, 22);
    }

    /// A hostname cannot be checked against a CIDR, so it must not bypass the
    /// allowlist by resolving later.
    #[test]
    fn a_hostname_cannot_satisfy_the_node_address_allowlist() {
        let policy = InboundPolicy::deny_all()
            .allow_node_address("127.0.0.1/32")
            .unwrap();
        let refusal = resolve_inbound(
            "publisher",
            &[],
            &policy,
            &open(Destination::node_address("publisher", "localhost", 22)),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
    }

    #[test]
    fn an_address_target_is_not_a_reverse_access_destination() {
        let refusal = resolve_inbound(
            "publisher",
            &[],
            &InboundPolicy::deny_all(),
            &open(Destination::address("example.com", 443)),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
    }

    #[test]
    fn an_invalid_allowlist_entry_is_rejected() {
        assert!(InboundPolicy::deny_all()
            .allow_node_address("not-a-cidr")
            .is_err());
    }

    #[test]
    fn target_parsing_handles_ipv6_and_rejects_junk() {
        assert_eq!(
            parse_target("127.0.0.1:8080"),
            Some(ResolvedTarget {
                host: "127.0.0.1".into(),
                port: 8080
            })
        );
        assert_eq!(
            parse_target("[::1]:80"),
            Some(ResolvedTarget {
                host: "::1".into(),
                port: 80
            })
        );
        assert_eq!(parse_target("no-port"), None);
        assert_eq!(parse_target(":80"), None);
        assert_eq!(parse_target("host:0"), None);
    }

    // ------------------------------------------------------------- section 7.1

    fn open_with_via(destination: Destination, via: &[&str]) -> OpenFields {
        OpenFields {
            via: via.iter().map(|hop| (*hop).to_string()).collect(),
            ..open(destination)
        }
    }

    fn relaying() -> InboundPolicy {
        InboundPolicy::deny_all().with_relay_forward(true)
    }

    /// A leg that still names hops belongs to an intermediate node, whatever the
    /// destination says.
    #[test]
    fn a_leg_with_hops_left_is_forwarded_not_dialled() {
        let plan = plan_inbound(
            "hop1",
            &[],
            &relaying(),
            &open_with_via(Destination::address("127.0.0.1", 80), &["hop2"]),
        )
        .expect("a consented hop must continue the chain");
        assert_eq!(plan, InboundPlan::Forward);

        // Without consent the same leg is refused, which is the local half of the
        // section 9.3 gate for an intermediate node.
        let refusal = plan_inbound(
            "hop1",
            &[],
            &InboundPolicy::deny_all(),
            &open_with_via(Destination::address("127.0.0.1", 80), &["hop2"]),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
        assert!(
            refusal.detail.contains("does not relay"),
            "{}",
            refusal.detail
        );
    }

    /// A destination naming another node is someone else's exit, so this node is a
    /// hop. A destination naming *this* node is not, and must still resolve
    /// locally.
    #[test]
    fn a_destination_naming_another_node_is_forwarded() {
        let plan = plan_inbound(
            "hop1",
            &[],
            &relaying(),
            &open(Destination::service("publisher", "web")),
        )
        .expect("a consented hop must continue the chain");
        assert_eq!(plan, InboundPlan::Forward);

        let refusal = plan_inbound(
            "hop1",
            &[],
            &InboundPolicy::deny_all(),
            &open(Destination::service("publisher", "web")),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);

        // Naming this node is the ordinary reverse-access case and never forwards,
        // even with relaying enabled: a node must not bounce its own traffic.
        let services = vec![registration("web", "127.0.0.1:8080")];
        let plan = plan_inbound(
            "publisher",
            &services,
            &relaying(),
            &open(Destination::service("publisher", "web")),
        )
        .expect("a published service must resolve locally");
        assert_eq!(
            plan,
            InboundPlan::Dial(ResolvedTarget {
                host: "127.0.0.1".into(),
                port: 8080
            })
        );
    }

    /// `via=[A]` sends A a plain address, and A's own allowlist is the gate.
    #[test]
    fn a_plain_address_exit_needs_this_nodes_allowlist() {
        let destination = Destination::address("127.0.0.1", 9000);

        let refusal = plan_inbound(
            "hop",
            &[],
            &InboundPolicy::deny_all(),
            &open(destination.clone()),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);

        let policy = InboundPolicy::deny_all()
            .allow_node_address("127.0.0.1/32")
            .unwrap();
        let plan = plan_inbound("hop", &[], &policy, &open(destination))
            .expect("an allowlisted address must be dialled");
        assert_eq!(
            plan,
            InboundPlan::Dial(ResolvedTarget {
                host: "127.0.0.1".into(),
                port: 9000
            })
        );

        // Port 0 is not a dialable address even inside the allowlist.
        let refusal = plan_inbound(
            "hop",
            &[],
            &policy,
            &open(Destination::address("127.0.0.1", 0)),
        )
        .unwrap_err();
        assert_eq!(refusal.status, OpenStatus::Denied);
    }
}
