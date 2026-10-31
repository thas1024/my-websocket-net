//! The browser exit (E batch, merged into `[router]` by the F batch): carrying
//! HTTP and WebSocket traffic through a portal tab instead of a raw tunnel.
//!
//! A browser exit is a portal page that publishes a service and serves it with
//! CORS-exempt `fetch` calls (see `web/portal/exit-service.js`). It cannot open
//! a TCP socket, so it can only ever answer *one HTTP request* or hold *one
//! WebSocket*. That shape decides everything here:
//!
//! * only traffic that can be re-expressed as an HTTP request is claimed — the
//!   destination must have matched a `[[router.rules]]` rule naming an `exit`,
//!   the port must be listed in `http_ports`, and the bytes must actually parse
//!   as HTTP (or as TLS, which the local CA lets us terminate);
//! * everything else falls back to the ordinary route with the same bytes, so
//!   an unmatched flow behaves exactly as it did before this module existed;
//! * a claimed request is *replayed*, not tunnelled: hop-by-hop headers are
//!   dropped, the body is buffered within `max_body_bytes`, and the answer is
//!   written back as one complete HTTP/1.1 response.
//!
//! The exit itself is chosen by the rule, which is why several exits can serve
//! several domain sets without any configuration beyond the rules that already
//! order the router: first match wins, and the winner names both the ordinary
//! route and the exit its HTTP goes to.
//!
//! The wire protocol, one JSON line then exactly `body_len` raw bytes:
//!
//! ```text
//! -> {"method":"GET","url":"https://example.com/a","headers":{...},"body_len":0}
//! <- {"status":200,"headers":[["content-type","text/html"],...]}\n<raw body>
//! -> {"kind":"ws","url":"wss://example.com/socket"}      bidirectional relay
//! ```
//!
//! Three consequences the caller must live with, and which USAGE.md states
//! instead of hiding: the body is decoded by the browser (so `content-encoding`
//! and `content-length` are dropped and the response is close-delimited), a
//! WebSocket is flattened to a byte stream (message boundaries degrade to write
//! boundaries, text frames arrive as binary), and one connection carries one
//! request.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, Role};
use tokio_tungstenite::WebSocketStream;
use tracing::debug;

use wsnet_config::BrowserExitSection;
use wsnet_routing::{Destination, ExitRef, FinalRoute, Proto, RouterTable};
use wsnet_socks::{BoxDuplex, SocksError};

use crate::http_inbound::Mitm;
use crate::node::{FlowOpener, NodeError};
use crate::select::HubChoice;

/// How long the exit may take to produce its reply head. The request itself is
/// made by a browser tab, so this is generous: it covers a slow page load, not
/// a stalled stream.
const REPLY_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the TLS handshake inside a claimed tunnel may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// The largest exit reply head accepted before giving up.
const MAX_REPLY_HEAD: usize = 64 * 1024;
/// How long a flow that *looks* like HTTP may take to finish its head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest request method worth recognising before giving up on a flow.
const MAX_METHOD_BYTES: usize = 10;
/// The in-memory pipe between the SOCKS relay and the exit adapter.
const DUPLEX_BUDGET: usize = 64 * 1024;
/// The read size used when splicing bytes in either direction.
const IO_CHUNK: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// The exit
// ---------------------------------------------------------------------------

/// What the exit needs from the node: one stream to the exit service.
///
/// This seam exists so the wire protocol can be exercised without a Hub: the
/// node's [`FlowOpener`] is the production dialer, and a test substitutes a
/// duplex wired to a fake exit tab. `FlowOpener` itself cannot be stubbed,
/// because it hands back a concrete `SessionStream`.
pub(crate) trait ExitDialer: Send + Sync + 'static {
    /// Opens one stream to `exit`, through `via` when the rule names a chain.
    fn dial_exit(
        &self,
        exit: &ExitRef,
        via: &[String],
    ) -> crate::BoxFuture<'static, Result<BoxDuplex, NodeError>>;
}

impl ExitDialer for Arc<dyn FlowOpener> {
    fn dial_exit(
        &self,
        exit: &ExitRef,
        via: &[String],
    ) -> crate::BoxFuture<'static, Result<BoxDuplex, NodeError>> {
        let opener = Arc::clone(self);
        let destination = Destination::service(exit.node(), exit.service());
        let via = via.to_vec();
        Box::pin(async move {
            opener
                .open_flow(destination, Proto::Tcp, via, HubChoice::Auto)
                .await
                .map(|stream| Box::new(stream) as BoxDuplex)
        })
    }
}

/// One destination the router has sent to a browser exit.
///
/// Carried through the serving chain so every leg — the URL, the WebSocket
/// handshake, the fallback dial — agrees on the same target and the same exit.
pub(crate) struct ExitRoute {
    /// The destination host, as the client asked for it.
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// The exit service named by the matched rule.
    pub exit: ExitRef,
    /// The rule's chain, which reaches the exit the same way it would reach
    /// the destination itself.
    pub via: Vec<String>,
}

impl ExitRoute {
    /// Rebuilds the address destination, for the fallback dial.
    fn destination(&self) -> Destination {
        Destination::address(&self.host, self.port)
    }
}

/// The browser-exit route for one node.
pub(crate) struct BrowserExit {
    opener: Arc<dyn FlowOpener>,
    /// Where one stream to the exit service comes from.
    dialer: Arc<dyn ExitDialer>,
    /// The same compiled `[router]` the entries use: it decides the fallback
    /// dial *and* which exit a destination belongs to.
    router: Arc<RouterTable>,
    /// Ports that can carry HTTP(S) and are therefore candidates at all.
    http_ports: Vec<u16>,
    /// Largest request body buffered before the exit call.
    max_body_bytes: usize,
    /// Whether WebSocket upgrades are carried through the exit.
    ws: bool,
    /// The TLS anchor used to intercept SOCKS 443 and `CONNECT` tunnels.
    mitm: Option<Arc<Mitm>>,
}

impl BrowserExit {
    /// Builds the exit machinery, or `None` when no rule names an exit.
    pub(crate) fn new(
        section: &BrowserExitSection,
        opener: Arc<dyn FlowOpener>,
        router: Arc<RouterTable>,
        mitm: Option<Arc<Mitm>>,
    ) -> Result<Option<Arc<Self>>, NodeError> {
        if !router.carries_browser_exit() {
            return Ok(None);
        }
        // The dialer is the node's opener in production; the extra `Arc` is
        // what lets a test substitute a duplex wired to a fake exit tab.
        let dialer: Arc<dyn ExitDialer> = Arc::new(Arc::clone(&opener));
        Ok(Some(Arc::new(BrowserExit {
            opener,
            dialer,
            router,
            http_ports: section.http_ports.clone(),
            max_body_bytes: section.max_body_bytes,
            ws: section.ws,
            mitm,
        })))
    }

    /// The exit a destination belongs to, if the router sent it here at all.
    ///
    /// The port gate is what keeps a rule like `match = ["*"]` from claiming a
    /// database on 5432: only ports that plausibly speak HTTP are candidates,
    /// and even then the bytes have to parse before anything is claimed.
    pub(crate) fn claim(&self, destination: &Destination) -> Option<ExitRoute> {
        let (host, port) = destination.host_port()?;
        let (host, port) = (host.to_string(), port);
        if !self.http_ports.contains(&port) {
            return None;
        }
        let decision = self.router.decide(destination);
        // A matched rule always reports `Server`, so this second check only
        // fires for a `final = "direct"` fallback — belt and braces, but the
        // refusal stays explicit: a browser exit is a Hub-side service.
        if decision.exit != FinalRoute::Server {
            return None;
        }
        let exit = decision.browser_exit?;
        Some(ExitRoute {
            host,
            port,
            exit,
            via: decision.via,
        })
    }

    /// The same claim, for callers that only have host and port.
    pub(crate) fn claim_address(&self, host: &str, port: u16) -> Option<ExitRoute> {
        self.claim(&Destination::address(host, port))
    }

    /// Whether TLS inside a claimed tunnel can be terminated.
    pub(crate) fn has_mitm(&self) -> bool {
        self.mitm.is_some()
    }

    /// Opens one stream to the exit service this route names.
    async fn open_exit(&self, route: &ExitRoute) -> Result<BoxDuplex, NodeError> {
        self.dialer.dial_exit(&route.exit, &route.via).await
    }

    // -----------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------

    /// Serves one already-read request head, returning whether it was claimed.
    ///
    /// `false` means the bytes are still the caller's to serve: nothing was
    /// consumed from `client`, so the ordinary tunnel sees exactly what it
    /// would have seen without this module.
    pub(crate) async fn serve_head<S>(
        &self,
        client: &mut S,
        route: &ExitRoute,
        head: &[u8],
        tls_terminated: bool,
    ) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Ok(request) = RequestHead::parse(head) else {
            return false;
        };
        if request.is_ws_upgrade() {
            if !self.ws {
                return false;
            }
            let leftover = &head[request.len..];
            self.serve_ws(client, route, tls_terminated, &request, leftover)
                .await;
            return true;
        }
        // A body that is not length-delimited would have to be de-chunked
        // before it could be sent as one `fetch` body; that is a rewrite this
        // module does not attempt, so the tunnel keeps it.
        let Some(body_len) = request.body_len() else {
            return false;
        };
        if body_len > self.max_body_bytes {
            let _ = write_status(client, 413).await;
            return true;
        }
        // Claimed from here on: everything below may consume client bytes.
        let mut body = head[request.len..].to_vec();
        if body.len() > body_len {
            body.truncate(body_len);
        }
        if body.len() < body_len && read_exact_into(client, &mut body, body_len).await.is_err() {
            let _ = write_status(client, 400).await;
            return true;
        }
        let scheme = if tls_terminated { "https" } else { "http" };
        let url = url_for(scheme, &route.host, route.port, &request.target);
        match self
            .exchange(route, &request.method, &url, &request.headers, &body)
            .await
        {
            Ok(reply) => {
                if write_response(client, reply).await.is_err() {
                    debug!(%url, "browser_exit: the client went away mid-response");
                }
            }
            Err(error) => {
                debug!(%url, %error, "browser_exit: the exit did not answer");
                let _ = write_status(client, 502).await;
            }
        }
        true
    }

    /// Serves a `CONNECT` tunnel that has already been answered with 200.
    ///
    /// The client waits for the established response before it sends anything,
    /// which is why the caller writes that response first and this function
    /// owns the connection afterwards: a tunnel whose bytes turn out not to be
    /// TLS is spliced onto the ordinary route here rather than handed back.
    pub(crate) async fn serve_tunnel<S>(
        &self,
        client: &mut S,
        route: &ExitRoute,
        mut prefix: Vec<u8>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if prefix.is_empty() {
            let mut byte = [0u8; 1];
            match client.read(&mut byte).await {
                Ok(0) | Err(_) => return,
                Ok(_) => prefix.push(byte[0]),
            }
        }
        let anchor = self.mitm.as_ref().filter(|_| prefix[0] == 0x16);
        let Some(mitm) = anchor else {
            // Not a TLS ClientHello: the tunnel was claimed by port alone, so
            // put the bytes back and hand the flow to the route it would have
            // taken anyway.
            self.splice_ordinary(client, prefix, route.destination())
                .await;
            return;
        };
        let seeded = Prefixed::new(prefix, &mut *client);
        match timeout(HANDSHAKE_TIMEOUT, mitm.acceptor().accept(seeded)).await {
            Ok(Ok(mut tls)) => {
                let head = match crate::http_inbound::read_head(&mut tls).await {
                    Ok(head) => head,
                    Err(error) => {
                        debug!(%error, "browser_exit: no request inside the tunnel");
                        return;
                    }
                };
                // TLS inside the tunnel means the target speaks HTTPS.
                if !self.serve_head(&mut tls, route, &head, true).await {
                    // The TLS is already terminated, so there is no tunnel
                    // left to fall back to. Saying so beats closing the socket
                    // on a client that is waiting for a response.
                    let _ = write_status(&mut tls, 502).await;
                }
            }
            Ok(Err(error)) => debug!(%error, "browser_exit: the tunnel handshake failed"),
            Err(_) => debug!("browser_exit: the tunnel handshake timed out"),
        }
    }

    /// The SOCKS5 entry: one duplex the relay talks to, one adapter behind it.
    ///
    /// The relay cannot be told to sniff first — it forwards whatever the
    /// application writes — so the adapter reads the first byte itself and
    /// either serves the flow or opens the ordinary route and splices. The
    /// application sees a socket either way.
    pub(crate) async fn connect(
        self: &Arc<Self>,
        route: ExitRoute,
    ) -> Result<BoxDuplex, SocksError> {
        let (mine, theirs) = tokio::io::duplex(DUPLEX_BUDGET);
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut mine = mine;
            match me.serve_claimed(&mut mine, &route).await {
                Claim::Served => {}
                Claim::NotClaimable(prefix) => {
                    me.splice_ordinary(&mut mine, prefix, route.destination())
                        .await;
                }
            }
        });
        Ok(Box::new(theirs))
    }

    /// Sniffs the first byte of a SOCKS flow and either serves it or hands the
    /// bytes back.
    async fn serve_claimed(
        &self,
        client: &mut tokio::io::DuplexStream,
        route: &ExitRoute,
    ) -> Claim {
        let mut first = [0u8; 1];
        match client.read(&mut first).await {
            Ok(0) | Err(_) => return Claim::Served,
            Ok(_) => {}
        }
        if first[0] != 0x16 {
            let head = match sniff_request_head(client, &first).await {
                Ok(head) => head,
                Err(consumed) => return Claim::NotClaimable(consumed),
            };
            return if self.serve_head(client, route, &head, false).await {
                Claim::Served
            } else {
                Claim::NotClaimable(head)
            };
        }
        let Some(mitm) = self.mitm.as_ref() else {
            return Claim::NotClaimable(first.to_vec());
        };
        let seeded = Prefixed::new(first.to_vec(), &mut *client);
        match timeout(HANDSHAKE_TIMEOUT, mitm.acceptor().accept(seeded)).await {
            Ok(Ok(mut tls)) => {
                let head = match crate::http_inbound::read_head(&mut tls).await {
                    Ok(head) => head,
                    Err(error) => {
                        debug!(%error, "browser_exit: no request inside the SOCKS TLS leg");
                        return Claim::Served;
                    }
                };
                if !self.serve_head(&mut tls, route, &head, true).await {
                    // Same as the CONNECT path: the tunnel's TLS is gone, so
                    // an answer is all that is left to give.
                    let _ = write_status(&mut tls, 502).await;
                }
                Claim::Served
            }
            // The bytes are inside a failed handshake now; there is nothing
            // left to fall back with, so the flow ends here.
            Ok(Err(error)) => {
                debug!(%error, "browser_exit: the SOCKS TLS handshake failed");
                Claim::Served
            }
            Err(_) => {
                debug!("browser_exit: the SOCKS TLS handshake timed out");
                Claim::Served
            }
        }
    }

    /// Dials the route this flow would have taken without the browser exit and
    /// splices the client onto it, replaying `prefix` first.
    async fn splice_ordinary<S>(&self, client: &mut S, prefix: Vec<u8>, destination: Destination)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let decision = self.router.decide(&destination);
        let opened: Result<BoxDuplex, SocksError> = if decision.exit == FinalRoute::Direct {
            crate::socks::dial_direct(&destination).await
        } else {
            self.opener
                .open_flow(destination, Proto::Tcp, decision.via, HubChoice::Auto)
                .await
                .map(|stream| Box::new(stream) as BoxDuplex)
                .map_err(|error| crate::socks::reply_for(&error))
        };
        let Ok(mut upstream) = opened else {
            debug!("browser_exit: the fallback route could not be opened");
            return;
        };
        let mut client = Prefixed::new(prefix, client);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }

    // -----------------------------------------------------------------------
    // The exit call itself
    // -----------------------------------------------------------------------

    /// One request/response exchange with the exit tab.
    async fn exchange(
        &self,
        route: &ExitRoute,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<ExitReply, NodeError> {
        let mut exit = self.open_exit(route).await?;
        let wire = WireRequest {
            method,
            url,
            headers: forwardable(headers),
            body_len: body.len(),
        };
        let mut line = serde_json::to_string(&wire)
            .map_err(|error| NodeError::Transport(format!("the exit request line: {error}")))?;
        line.push('\n');
        exit.write_all(line.as_bytes())
            .await
            .map_err(|error| NodeError::Transport(format!("the exit stream: {error}")))?;
        if !body.is_empty() {
            exit.write_all(body)
                .await
                .map_err(|error| NodeError::Transport(format!("the exit stream: {error}")))?;
        }
        exit.flush()
            .await
            .map_err(|error| NodeError::Transport(format!("the exit stream: {error}")))?;
        let (text, rest) = match timeout(REPLY_TIMEOUT, read_line(&mut exit, MAX_REPLY_HEAD)).await
        {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(NodeError::Transport(
                    "the exit did not answer within the reply timeout".into(),
                ))
            }
        };
        let reply: WireReply = serde_json::from_str(&text).map_err(|error| {
            NodeError::Transport(format!("the exit reply head is not usable: {error}"))
        })?;
        // The arm fetches with `redirect: "manual"`, and the browser answers a
        // 3xx with an *opaque redirect*: status 0, no headers, no body. There
        // is nothing to reconstruct from that, so it becomes a 502 here rather
        // than an unparseable `HTTP/1.1 0` line on the wire.
        if !(100..=599).contains(&reply.status) {
            return Err(NodeError::Transport(format!(
                "the exit reported status {}, which is not an HTTP status \
                 (an opaque redirect cannot be forwarded)",
                reply.status
            )));
        }
        Ok(ExitReply {
            status: reply.status,
            headers: reply
                .headers
                .into_iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), value))
                .collect(),
            body: Box::new(Prefixed::new(rest, exit)),
        })
    }

    /// Opens a WebSocket through the exit and relays it.
    async fn serve_ws<S>(
        &self,
        client: &mut S,
        route: &ExitRoute,
        tls_terminated: bool,
        request: &RequestHead,
        leftover: &[u8],
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Some(key) = request.header("sec-websocket-key") else {
            let _ = write_status(client, 400).await;
            return;
        };
        let scheme = if tls_terminated { "wss" } else { "ws" };
        let url = url_for(scheme, &route.host, route.port, &request.target);
        let mut exit = match self.open_exit(route).await {
            Ok(exit) => exit,
            Err(error) => {
                debug!(%url, %error, "browser_exit: no exit for a WebSocket");
                let _ = write_status(client, 502).await;
                return;
            }
        };
        let mut line = match serde_json::to_string(&WireWs {
            kind: "ws",
            url: &url,
        }) {
            Ok(line) => line,
            Err(_) => {
                let _ = write_status(client, 500).await;
                return;
            }
        };
        line.push('\n');
        if exit.write_all(line.as_bytes()).await.is_err() || exit.flush().await.is_err() {
            let _ = write_status(client, 502).await;
            return;
        }
        // The client's handshake is answered here rather than by tungstenite:
        // the exit has already been told where to dial, so a failure above can
        // still be reported as an HTTP status instead of a broken 101.
        let accept = derive_accept_key(key.as_bytes());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if client.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        let seeded = Prefixed::new(leftover.to_vec(), &mut *client);
        let ws = WebSocketStream::from_raw_socket(seeded, Role::Server, None).await;
        if let Err(error) = relay_ws(ws, exit).await {
            debug!(%url, %error, "browser_exit: the WebSocket relay ended badly");
        }
    }
}

/// What happened to a flow the adapter sniffed.
enum Claim {
    /// The exit answered (or the flow ended); nothing is left to serve.
    Served,
    /// Not claimable. These bytes came from the client and must be replayed.
    NotClaimable(Vec<u8>),
}

/// The answer the exit produced.
struct ExitReply {
    status: u16,
    headers: Vec<(String, String)>,
    /// The body, positioned after the reply head and read until EOF.
    body: Box<dyn AsyncRead + Unpin + Send>,
}

/// A stream that replays a prefix before reading from the stream behind it.
///
/// Every path in this module sniffs a few bytes before it knows what the flow
/// is, and a flow that turns out not to be claimable must still see those bytes.
/// Writes always go straight through: the prefix is only ever input the client
/// already sent, never something it should see again.
struct Prefixed<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Prefixed {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() && buf.remaining() > 0 {
            let rest = &this.prefix[this.offset..];
            let take = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..take]);
            this.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// The wire
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct WireRequest<'a> {
    method: &'a str,
    url: &'a str,
    headers: BTreeMap<String, String>,
    body_len: usize,
}

#[derive(Debug, Serialize)]
struct WireWs<'a> {
    kind: &'a str,
    url: &'a str,
}

#[derive(Debug, Deserialize)]
struct WireReply {
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

/// The request headers that survive the trip into a browser `fetch`.
///
/// Two families are dropped. Hop-by-hop headers (`connection`, `upgrade`,
/// `te`, `trailer`, `transfer-encoding`) describe *this* connection and are
/// meaningless to the far side. Browser-controlled headers (`host`,
/// `content-length`, `accept-encoding`) are set by the fetching agent itself:
/// sending them would either be silently ignored or make the request throw,
/// and `accept-encoding` in particular has to stay the browser's own or the
/// body it hands back would not be the body it decoded.
fn forwardable(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        if is_hop_by_hop(&name)
            || matches!(name.as_str(), "host" | "content-length" | "accept-encoding")
        {
            continue;
        }
        map.insert(name, value.clone());
    }
    map
}

/// Whether a header is meaningful only for one connection (RFC 7230 6.1).
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Response headers the exit cannot honestly forward.
///
/// `content-encoding` and `content-length` describe the bytes the *target*
/// sent; `fetch` has already decoded them, so forwarding either one would
/// describe a body that is not there. The response is close-delimited instead.
fn drop_response_header(name: &str) -> bool {
    is_hop_by_hop(name) || matches!(name, "content-length" | "content-encoding")
}

// ---------------------------------------------------------------------------
// Request and response heads
// ---------------------------------------------------------------------------

/// The parts of one request head the exit needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestHead {
    method: String,
    /// The request target exactly as received (origin-form or absolute-form).
    target: String,
    headers: Vec<(String, String)>,
    /// Length of the head, terminator included.
    len: usize,
}

impl RequestHead {
    /// Parses one complete request head; `Err` means "not ours".
    fn parse(bytes: &[u8]) -> Result<RequestHead, String> {
        let end = head_end(bytes).ok_or("the request head is not complete")?;
        let text = std::str::from_utf8(&bytes[..end]).map_err(|_| "the head is not UTF-8")?;
        let mut lines = text.split("\r\n");
        let request_line = lines.next().ok_or("an empty request")?;
        let mut parts = request_line.split(' ');
        let method = parts
            .next()
            .filter(|method| !method.is_empty())
            .ok_or("a request line with no method")?;
        let target = parts.next().ok_or("a request line with no target")?;
        let version = parts.next().ok_or("a request line with no version")?;
        if !version.starts_with("HTTP/") {
            return Err(format!("not an HTTP request line: {request_line:?}"));
        }
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| format!("a header line with no colon: {line:?}"))?;
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        Ok(RequestHead {
            method: method.to_string(),
            target: target.to_string(),
            headers,
            len: end,
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Whether the request asks to upgrade to a WebSocket.
    fn is_ws_upgrade(&self) -> bool {
        let upgrade = self
            .header("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
        let connection = self.header("connection").is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });
        upgrade && connection
    }

    /// The body length, or `None` when it cannot be known up front.
    ///
    /// A chunked body has no length to send with one `fetch`, and a body this
    /// module cannot delimit is a body it cannot replay.
    fn body_len(&self) -> Option<usize> {
        if let Some(coding) = self.header("transfer-encoding") {
            if !coding.trim().eq_ignore_ascii_case("identity") {
                return None;
            }
        }
        match self.header("content-length") {
            Some(text) => text.trim().parse::<usize>().ok(),
            // No length on a request means no body (RFC 7230 3.3.3).
            None => Some(0),
        }
    }
}

/// The offset just past the blank line that ends a head.
fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

/// Builds the absolute URL the exit should dial.
///
/// An absolute-form target is used verbatim: the client already stated the
/// authority, and re-deriving it from the `Host` header would let the two
/// disagree. An origin-form target takes the scheme from the entry point and
/// the authority from what the entry sniffed.
fn url_for(scheme: &str, host: &str, port: u16, target: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        return target.to_string();
    }
    let path = if target.starts_with('/') { target } else { "/" };
    format!("{scheme}://{}{path}", authority(host, port, scheme))
}

/// `host[:port]`, with the port elided when it is the scheme's default and an
/// IPv6 literal bracketed.
fn authority(host: &str, port: u16, scheme: &str) -> String {
    let bracketed = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_string(),
    };
    let default = match scheme {
        "https" | "wss" => 443,
        _ => 80,
    };
    if port == default {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

/// The status line plus the headers the exit may forward.
fn response_head(status: u16, headers: &[(String, String)]) -> String {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    for (name, value) in headers {
        if drop_response_header(name) {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    // The body is delimited by the close, so keep-alive cannot be offered.
    head.push_str("Connection: close\r\n\r\n");
    head
}

/// Writes one complete response and streams its body to the client.
async fn write_response<S: AsyncWrite + Unpin>(
    client: &mut S,
    reply: ExitReply,
) -> std::io::Result<()> {
    client
        .write_all(response_head(reply.status, &reply.headers).as_bytes())
        .await?;
    let mut body = reply.body;
    tokio::io::copy(&mut body, client).await?;
    client.flush().await
}

/// Writes a bodyless status, for the cases where the exit never ran.
async fn write_status<S: AsyncWrite + Unpin>(client: &mut S, status: u16) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason(status)
    );
    client.write_all(head.as_bytes()).await?;
    client.flush().await
}

/// A reason phrase for the codes this module emits or forwards.
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        101 => "Switching Protocols",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// Reads one `\n`-terminated line, returning it with the bytes that followed.
async fn read_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    limit: usize,
) -> Result<(String, Vec<u8>), NodeError> {
    let mut buffer = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
            let line = String::from_utf8(buffer[..position].to_vec()).map_err(|_| {
                NodeError::Transport("the exit replied with a non-UTF-8 line".into())
            })?;
            let rest = buffer[position + 1..].to_vec();
            return Ok((line.trim_end_matches('\r').to_string(), rest));
        }
        if buffer.len() > limit {
            return Err(NodeError::Transport(
                "the exit reply head exceeds the accepted bound".into(),
            ));
        }
        let read = stream.read(&mut chunk).await.map_err(|error| {
            NodeError::Transport(format!("the exit stream broke before its reply: {error}"))
        })?;
        if read == 0 {
            return Err(NodeError::Transport(
                "the exit closed before sending its reply head".into(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Reads a request head, but only from a flow that can plausibly be one.
///
/// A non-HTTP protocol must not pay a fifteen-second timeout just to be handed
/// back, so the request line is checked token by token before the rest of the
/// head is awaited: the first byte has to start an uppercase method, and the
/// method has to be a short word of letters followed by a space. A binary
/// protocol fails on the first byte and an `SSH-2.0-...` banner fails on the
/// tenth, both without waiting. `Err` carries every byte consumed, which the
/// caller replays into the route the flow would otherwise have taken.
async fn sniff_request_head<S: AsyncRead + Unpin>(
    client: &mut S,
    first: &[u8],
) -> Result<Vec<u8>, Vec<u8>> {
    let mut buffer = first.to_vec();
    if !buffer[0].is_ascii_uppercase() {
        return Err(buffer);
    }
    let mut byte = [0u8; 1];
    while !buffer.contains(&b' ') {
        if buffer.len() > MAX_METHOD_BYTES {
            return Err(buffer);
        }
        match client.read(&mut byte).await {
            Ok(0) | Err(_) => return Err(buffer),
            Ok(_) => buffer.push(byte[0]),
        }
    }
    let method = &buffer[..buffer.len() - 1];
    if method.len() < 3 || !method.iter().all(u8::is_ascii_uppercase) {
        return Err(buffer);
    }
    // The buffer lives here, not inside the future, so a timeout leaves every
    // byte that was read in hand. A head that never completes is not a request
    // after all, and the fallback must replay all of it — not just the method.
    match timeout(HEAD_TIMEOUT, read_head_into(client, &mut buffer)).await {
        Ok(Ok(())) => Ok(buffer),
        Ok(Err(error)) => {
            debug!(%error, "browser_exit: a claimed flow had no request head");
            Err(buffer)
        }
        Err(_) => Err(buffer),
    }
}

/// Reads until `buffer` ends with a complete head, appending to what is there.
///
/// The buffer belongs to the caller: on a timeout or a bound violation the
/// bytes already read must survive, because a flow that turns out not to be
/// HTTP is replayed byte for byte into the route it would otherwise have taken.
async fn read_head_into<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
) -> std::io::Result<()> {
    if head_end(buffer).is_some() {
        return Ok(());
    }
    let mut chunk = [0u8; 2048];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the client closed before finishing the request head",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if head_end(buffer).is_some() {
            return Ok(());
        }
        if buffer.len() > MAX_REPLY_HEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the request head exceeds the bound",
            ));
        }
    }
}

/// Appends bytes until `buffer` holds `target` of them.
async fn read_exact_into<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    target: usize,
) -> std::io::Result<()> {
    let mut chunk = vec![0u8; IO_CHUNK];
    while buffer.len() < target {
        let want = (target - buffer.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..want]).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the client closed in the middle of the request body",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The WebSocket relay
// ---------------------------------------------------------------------------

/// Relays payloads between a client WebSocket and the exit's byte stream.
///
/// The exit side has no frames: the arm writes whatever bytes it receives as
/// one message and hands back each message it gets as a write. So the client's
/// frames are concatenated into the stream, and every chunk from the exit
/// becomes one binary message. Message boundaries therefore do not survive —
/// USAGE.md says so — but the byte stream does, in both directions.
async fn relay_ws<S, E>(ws: WebSocketStream<S>, mut exit: E) -> Result<(), NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    E: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut source) = ws.split();
    let mut buffer = vec![0u8; IO_CHUNK];
    loop {
        tokio::select! {
            incoming = source.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        exit.write_all(text.as_bytes()).await
                            .map_err(|error| NodeError::Transport(format!("the exit stream: {error}")))?;
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        exit.write_all(&bytes).await
                            .map_err(|error| NodeError::Transport(format!("the exit stream: {error}")))?;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        sink.send(Message::Pong(payload)).await
                            .map_err(|error| NodeError::Transport(format!("the client WebSocket: {error}")))?;
                    }
                    // Pongs are answered by tungstenite itself; a raw frame is
                    // an artefact of its own read path.
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(error)) => {
                        debug!(%error, "browser_exit: the client WebSocket broke");
                        break;
                    }
                }
            }
            read = exit.read(&mut buffer) => {
                match read {
                    Ok(0) => break,
                    Ok(read) => {
                        sink.send(Message::Binary(buffer[..read].to_vec())).await
                            .map_err(|error| NodeError::Transport(format!("the client WebSocket: {error}")))?;
                    }
                    Err(error) => {
                        debug!(%error, "browser_exit: the exit stream broke mid-WebSocket");
                        break;
                    }
                }
            }
        }
    }
    let _ = sink.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(text: &str) -> Vec<u8> {
        format!("{text}\r\n\r\n").into_bytes()
    }

    #[test]
    fn parses_an_origin_form_request() {
        let bytes = head(
            "POST /api/v1/items?q=1 HTTP/1.1\r\nHost: example.com\r\n\
             Content-Type: application/json\r\nContent-Length: 7",
        );
        let request = RequestHead::parse(&bytes).expect("a usable head");
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/api/v1/items?q=1");
        assert_eq!(request.body_len(), Some(7));
        assert_eq!(request.header("host"), Some("example.com"));
        // Case-insensitive lookup, because header names are.
        assert_eq!(request.header("CONTENT-type"), Some("application/json"));
        assert_eq!(request.len, bytes.len());
    }

    #[test]
    fn refuses_a_head_that_is_not_http() {
        assert!(RequestHead::parse(b"\x16\x03\x01\x00\x05").is_err());
        assert!(RequestHead::parse(b"GET / HTTP/1.1\r\n").is_err());
        assert!(RequestHead::parse(b"GET /\r\n\r\n").is_err());
        assert!(RequestHead::parse(b"GET / HTTP/1.1\r\nno-colon\r\n\r\n").is_err());
    }

    #[test]
    fn detects_a_websocket_upgrade() {
        let ws = head(
            "GET /socket HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZQ==",
        );
        let request = RequestHead::parse(&ws).expect("a usable head");
        assert!(request.is_ws_upgrade());
        // A plain keep-alive request is not an upgrade.
        let plain = head("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive");
        assert!(!RequestHead::parse(&plain).unwrap().is_ws_upgrade());
    }

    #[test]
    fn a_chunked_body_has_no_replayable_length() {
        let chunked = head("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked");
        assert_eq!(RequestHead::parse(&chunked).unwrap().body_len(), None);
        let absent = head("GET / HTTP/1.1\r\nHost: example.com");
        assert_eq!(RequestHead::parse(&absent).unwrap().body_len(), Some(0));
        let broken = head("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: x");
        assert_eq!(RequestHead::parse(&broken).unwrap().body_len(), None);
    }

    #[test]
    fn builds_urls_without_a_redundant_port() {
        assert_eq!(
            url_for("https", "example.com", 443, "/a?b=1"),
            "https://example.com/a?b=1"
        );
        assert_eq!(
            url_for("http", "example.com", 80, "/"),
            "http://example.com/"
        );
        assert_eq!(
            url_for("http", "example.com", 8080, "/x"),
            "http://example.com:8080/x"
        );
        // An IPv6 literal has to be bracketed, or the URL parses the address
        // as an authority plus a port.
        assert_eq!(
            url_for("http", "2001:db8::1", 80, "/"),
            "http://[2001:db8::1]/"
        );
        // Absolute-form keeps the authority the client stated.
        assert_eq!(
            url_for("http", "ignored.example", 80, "http://other.example/y"),
            "http://other.example/y"
        );
    }

    #[test]
    fn forwards_only_end_to_end_headers() {
        let headers = vec![
            ("Host".to_string(), "example.com".to_string()),
            ("Connection".to_string(), "keep-alive".to_string()),
            ("Upgrade".to_string(), "h2c".to_string()),
            ("Accept-Encoding".to_string(), "br".to_string()),
            ("Content-Length".to_string(), "3".to_string()),
            ("Accept".to_string(), "text/html".to_string()),
        ];
        let forwarded = forwardable(&headers);
        assert_eq!(
            forwarded.get("accept").map(String::as_str),
            Some("text/html")
        );
        assert!(!forwarded.contains_key("host"));
        assert!(!forwarded.contains_key("connection"));
        assert!(!forwarded.contains_key("upgrade"));
        assert!(!forwarded.contains_key("accept-encoding"));
        assert!(!forwarded.contains_key("content-length"));
    }

    #[test]
    fn encodes_the_request_line_exactly() {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_string(), "text/html".to_string());
        let line = serde_json::to_string(&WireRequest {
            method: "GET",
            url: "https://example.com/a",
            headers,
            body_len: 0,
        })
        .expect("a serialisable line");
        assert_eq!(
            line,
            r#"{"method":"GET","url":"https://example.com/a","headers":{"accept":"text/html"},"body_len":0}"#
        );
        let ws = serde_json::to_string(&WireWs {
            kind: "ws",
            url: "wss://example.com/s",
        })
        .expect("a serialisable line");
        assert_eq!(ws, r#"{"kind":"ws","url":"wss://example.com/s"}"#);
    }

    #[test]
    fn decodes_the_reply_head() {
        let reply: WireReply = serde_json::from_str(
            r#"{"status":200,"headers":[["content-type","text/html"],["x-a","1"]]}"#,
        )
        .expect("a usable reply");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.headers.len(), 2);
        // The error shape the portal uses carries no headers.
        let error: WireReply =
            serde_json::from_str(r#"{"status":502,"headers":[]}"#).expect("a usable reply");
        assert_eq!(error.status, 502);
        assert!(error.headers.is_empty());
    }

    #[test]
    fn response_head_drops_what_the_body_no_longer_matches() {
        let headers = vec![
            ("content-type".to_string(), "text/html".to_string()),
            ("content-encoding".to_string(), "gzip".to_string()),
            ("content-length".to_string(), "1234".to_string()),
            ("transfer-encoding".to_string(), "chunked".to_string()),
            ("set-cookie".to_string(), "a=b".to_string()),
        ];
        let head = response_head(200, &headers);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("content-type: text/html\r\n"));
        assert!(head.contains("set-cookie: a=b\r\n"));
        assert!(!head.contains("content-encoding"));
        assert!(!head.contains("content-length"));
        assert!(!head.contains("transfer-encoding"));
        assert!(head.ends_with("Connection: close\r\n\r\n"));
    }

    #[tokio::test]
    async fn reads_a_line_and_keeps_what_followed() {
        let mut stream: &[u8] = b"{\"status\":200}\nbody-bytes";
        let (line, rest) = read_line(&mut stream, MAX_REPLY_HEAD)
            .await
            .expect("a line");
        assert_eq!(line, "{\"status\":200}");
        assert_eq!(rest, b"body-bytes");
    }

    #[tokio::test]
    async fn refuses_an_endless_reply_head() {
        let mut stream: &[u8] = &[b'x'; 4096];
        assert!(read_line(&mut stream, 1024).await.is_err());
    }

    #[tokio::test]
    async fn refuses_a_reply_head_that_never_ends() {
        let mut stream: &[u8] = b"{\"status\":200}";
        assert!(read_line(&mut stream, MAX_REPLY_HEAD).await.is_err());
    }
}

/// Behavioural tests: a fake exit tab on the other side of a pipe.
///
/// The fake speaks the same wire protocol as `web/portal/exit-service.js`, so
/// what these tests hold still is the *contract between the two halves* — the
/// request line, the body framing, the header filtering and the response
/// rewrite — rather than this module's internals.
#[cfg(test)]
mod exit_tests {
    use super::*;
    use std::sync::Mutex;

    /// An opener that never opens: these tests must not reach a Hub.
    struct NoOpen;

    impl FlowOpener for NoOpen {
        fn open_flow(
            &self,
            _destination: Destination,
            _proto: Proto,
            _via: Vec<String>,
            _choice: HubChoice,
        ) -> crate::BoxFuture<'static, Result<crate::SessionStream, NodeError>> {
            Box::pin(async { Err(NodeError::NoHub) })
        }
    }

    /// The fake exit tab: one JSON line in, one JSON line plus a body out.
    struct FakeExit {
        seen: Arc<Mutex<Vec<String>>>,
        /// Which exit each stream was opened to, `"<node/service> via [...]"`.
        exits: Arc<Mutex<Vec<String>>>,
    }

    impl FakeExit {
        fn new() -> Arc<Self> {
            Arc::new(FakeExit {
                seen: Arc::new(Mutex::new(Vec::new())),
                exits: Arc::new(Mutex::new(Vec::new())),
            })
        }

        fn lines(&self) -> Vec<String> {
            self.seen.lock().expect("the seen log").clone()
        }

        fn exits(&self) -> Vec<String> {
            self.exits.lock().expect("the exit log").clone()
        }
    }

    impl ExitDialer for FakeExit {
        fn dial_exit(
            &self,
            exit: &ExitRef,
            via: &[String],
        ) -> crate::BoxFuture<'static, Result<BoxDuplex, NodeError>> {
            let (mine, theirs) = tokio::io::duplex(64 * 1024);
            let seen = Arc::clone(&self.seen);
            self.exits
                .lock()
                .expect("the exit log")
                .push(format!("{exit} via {}", via.join(",")));
            tokio::spawn(serve_one(theirs, seen));
            Box::pin(async move { Ok(Box::new(mine) as BoxDuplex) })
        }
    }

    /// One exit conversation, written the way the portal writes it.
    async fn serve_one(mut stream: tokio::io::DuplexStream, seen: Arc<Mutex<Vec<String>>>) {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let line = loop {
            if let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
                break String::from_utf8(buffer[..position].to_vec()).expect("a UTF-8 line");
            }
            let read = stream.read(&mut chunk).await.expect("the exit reads");
            if read == 0 {
                return;
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let rest = buffer[line.len() + 1..].to_vec();
        seen.lock().expect("the seen log").push(line.clone());
        let value: serde_json::Value = serde_json::from_str(&line).expect("a JSON line");

        // A WebSocket is a byte echo here: the point is that payloads survive
        // the round trip in both directions, not that the far side is clever.
        if value["kind"] == "ws" {
            if !rest.is_empty() {
                let _ = stream.write_all(&rest).await;
            }
            loop {
                let read = match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => read,
                };
                if stream.write_all(&chunk[..read]).await.is_err() {
                    break;
                }
            }
            return;
        }

        let body_len = value["body_len"].as_u64().unwrap_or(0) as usize;
        let mut body = rest;
        while body.len() < body_len {
            let read = stream
                .read(&mut chunk)
                .await
                .expect("the exit reads a body");
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(body_len);
        // The reply carries headers that must *not* reach the client: the
        // browser decoded the body, so its encoding and length are lies.
        let reply = serde_json::json!({
            "status": 200,
            "headers": [
                ["content-type", "text/plain"],
                ["content-encoding", "gzip"],
                ["content-length", "999"],
                ["x-url", value["url"]],
                ["x-method", value["method"]],
                ["x-headers", value["headers"].to_string()],
            ],
        });
        let mut head = serde_json::to_string(&reply).expect("a reply line");
        head.push('\n');
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
    }

    fn section(ports: &[u16]) -> BrowserExitSection {
        BrowserExitSection {
            http_ports: ports.to_vec(),
            max_body_bytes: 1024,
            ws: true,
        }
    }

    /// The default exit name the fakes publish.
    const EXIT: &str = "mac/svc";

    /// A router whose single rule hands everything to `exit`, with a direct
    /// fallback: these tests must never need a Hub.
    fn exit_router(matchers: &[&str], exit: &str) -> Arc<RouterTable> {
        Arc::new(
            RouterTable::new(&wsnet_routing::Router {
                final_route: FinalRoute::Direct,
                rules: vec![wsnet_routing::RouteRule {
                    matchers: matchers.iter().map(|text| text.to_string()).collect(),
                    via: Vec::new(),
                    exit: Some(exit.parse().expect("a valid exit reference")),
                }],
            })
            .expect("the router compiles"),
        )
    }

    fn exit_with(dialer: Arc<dyn ExitDialer>, ports: &[u16]) -> Arc<BrowserExit> {
        exit_full(&section(ports), dialer, None, &exit_router(&["*"], EXIT))
    }

    fn exit_full(
        section: &BrowserExitSection,
        dialer: Arc<dyn ExitDialer>,
        mitm: Option<Arc<Mitm>>,
        router: &Arc<RouterTable>,
    ) -> Arc<BrowserExit> {
        let opener: Arc<dyn FlowOpener> = Arc::new(NoOpen);
        let mut exit = BrowserExit::new(section, opener, Arc::clone(router), mitm)
            .expect("the router is usable")
            .expect("a rule names an exit");
        Arc::get_mut(&mut exit).expect("a unique exit").dialer = dialer;
        exit
    }

    /// The route one of these tests serves: `host:port` through `mac/svc`.
    fn route_to(host: &str, port: u16) -> ExitRoute {
        ExitRoute {
            host: host.to_string(),
            port,
            exit: EXIT.parse().expect("a valid exit reference"),
            via: Vec::new(),
        }
    }

    /// Serves one request through `serve_head` and returns what the client saw.
    async fn serve(
        exit: &Arc<BrowserExit>,
        host: &str,
        port: u16,
        request: &str,
        body: &[u8],
    ) -> (bool, Vec<u8>) {
        let head = format!("{request}\r\n\r\n").into_bytes();
        let route = route_to(host, port);
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let me = Arc::clone(exit);
        let head_for_task = head.clone();
        let task = tokio::spawn(async move {
            me.serve_head(&mut server, &route, &head_for_task, false)
                .await
        });
        if !body.is_empty() {
            client.write_all(body).await.expect("the body is written");
        }
        let mut response = Vec::new();
        timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the response arrives in time")
            .expect("the response is read");
        let claimed = timeout(Duration::from_secs(10), task)
            .await
            .expect("the serving task finishes in time")
            .expect("the serving task finishes");
        (claimed, response)
    }

    #[tokio::test]
    async fn a_plain_request_becomes_one_exit_fetch() {
        let fake = FakeExit::new();
        let exit = exit_with(Arc::clone(&fake) as Arc<dyn ExitDialer>, &[80]);
        let (claimed, response) = serve(
            &exit,
            "example.com",
            80,
            "POST /api?q=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\
             Accept: text/plain\r\nContent-Length: 5",
            b"hello",
        )
        .await;
        assert!(claimed, "an HTTP request on a claimed port must be served");

        let text = String::from_utf8_lossy(&response).to_string();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("content-type: text/plain\r\n"), "{text}");
        // The browser decoded the body, so both of these describe bytes that
        // are not there any more.
        assert!(!text.contains("content-encoding"), "{text}");
        assert!(!text.contains("content-length"), "{text}");
        assert!(
            text.contains("x-url: http://example.com/api?q=1\r\n"),
            "{text}"
        );
        assert!(text.contains("x-method: POST\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\nhello"), "{text}");

        // The request line is the contract with the portal: one JSON object,
        // the body length exact, and only end-to-end headers.
        let lines = fake.lines();
        assert_eq!(lines.len(), 1);
        let sent: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
        assert_eq!(sent["method"], "POST");
        assert_eq!(sent["url"], "http://example.com/api?q=1");
        assert_eq!(sent["body_len"], 5);
        assert_eq!(sent["headers"]["accept"], "text/plain");
        assert!(sent["headers"].get("host").is_none(), "{}", lines[0]);
        assert!(sent["headers"].get("connection").is_none(), "{}", lines[0]);
        assert!(
            sent["headers"].get("content-length").is_none(),
            "{}",
            lines[0]
        );
    }

    #[tokio::test]
    async fn a_chunked_body_is_left_to_the_tunnel() {
        let fake = FakeExit::new();
        let exit = exit_with(Arc::clone(&fake) as Arc<dyn ExitDialer>, &[80]);
        let (claimed, response) = serve(
            &exit,
            "example.com",
            80,
            "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked",
            b"",
        )
        .await;
        assert!(!claimed, "a chunked body cannot be replayed as one fetch");
        assert!(response.is_empty(), "nothing may be written to the client");
        assert!(fake.lines().is_empty(), "the exit must not be called");
    }

    #[tokio::test]
    async fn an_oversized_body_is_refused_before_the_exit_is_called() {
        let fake = FakeExit::new();
        let exit = exit_with(Arc::clone(&fake) as Arc<dyn ExitDialer>, &[80]);
        let (claimed, response) = serve(
            &exit,
            "example.com",
            80,
            "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4096",
            b"",
        )
        .await;
        assert!(claimed);
        let text = String::from_utf8_lossy(&response).to_string();
        assert!(
            text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "{text}"
        );
        assert!(fake.lines().is_empty(), "the exit must not be called");
    }

    #[tokio::test]
    async fn a_websocket_is_relayed_byte_for_byte() {
        let fake = FakeExit::new();
        let exit = exit_with(Arc::clone(&fake) as Arc<dyn ExitDialer>, &[80]);
        let head = b"GET /socket HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     Sec-WebSocket-Version: 13\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let me = Arc::clone(&exit);
        let head_for_task = head.to_vec();
        let task = tokio::spawn(async move {
            me.serve_head(
                &mut server,
                &route_to("example.com", 80),
                &head_for_task,
                false,
            )
            .await
        });
        // Read the handshake answer before switching to frames.
        let mut answer = Vec::new();
        let mut byte = [0u8; 1];
        while !answer.ends_with(b"\r\n\r\n") {
            let read = client.read(&mut byte).await.expect("the 101 arrives");
            assert_ne!(read, 0, "the exit closed instead of answering");
            answer.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&answer).to_string();
        assert!(
            text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{text}"
        );
        // The key above is the RFC 6455 sample, so the accept value is fixed.
        assert!(
            text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
            "{text}"
        );

        let mut ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        ws.send(Message::Binary(b"payload".to_vec()))
            .await
            .expect("the frame is sent");
        let echoed = ws.next().await.expect("a frame").expect("a good frame");
        assert_eq!(echoed, Message::Binary(b"payload".to_vec()));
        // Closing the client is what ends the relay: it breaks on the read
        // side, so the serving task cannot finish while this end is alive.
        drop(ws);
        assert!(timeout(Duration::from_secs(10), task)
            .await
            .expect("the relay ends when the client closes")
            .expect("the serving task finishes"));

        let lines = fake.lines();
        assert_eq!(lines.len(), 1);
        let sent: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
        assert_eq!(sent["kind"], "ws");
        assert_eq!(sent["url"], "ws://example.com/socket");
    }

    /// The port gate is what keeps a catch-all rule from claiming a database,
    /// and the pattern gate is what keeps an unlisted name from being claimed.
    #[test]
    fn only_listed_ports_and_matching_patterns_are_claimed() {
        let fake = FakeExit::new();
        let exit = exit_full(
            &section(&[80, 443]),
            Arc::clone(&fake) as Arc<dyn ExitDialer>,
            None,
            &exit_router(&["domain:*.example.com"], EXIT),
        );
        assert!(exit.claim_address("a.example.com", 80).is_some());
        assert!(exit.claim_address("example.com", 443).is_some());
        // A port that cannot be HTTP is never a candidate.
        assert!(exit.claim_address("a.example.com", 5432).is_none());
        // A name outside the pattern keeps the ordinary route.
        assert!(exit.claim_address("other.test", 80).is_none());
        // The suffix sits on a label boundary.
        assert!(exit.claim_address("notexample.com", 80).is_none());
    }

    /// A destination that is not HTTP at all must never reach the exit: the
    /// flow goes back to the ordinary route, which for a claimed destination is
    /// the matched rule's own route (Hub tunnel, or a direct dial when `final`
    /// says so). The full byte-for-byte round trip is exercised in
    /// `tests/browser_exit.rs` against a real Hub; here the opener is a stub,
    /// so what is asserted is what a unit can see — the exit is never called,
    /// and the flow ends promptly instead of stalling on the head deadline.
    #[tokio::test]
    async fn bytes_that_are_not_http_do_not_reach_the_exit() {
        let fake = FakeExit::new();
        let exit = exit_with(Arc::clone(&fake) as Arc<dyn ExitDialer>, &[8080]);

        // Not an HTTP request line and not a ClientHello: the adapter hands the
        // flow to the ordinary route and never opens the exit.
        let mut client = exit
            .connect(route_to("127.0.0.1", 8080))
            .await
            .expect("the adapter opens");
        let payload = b"\x00\x01\x02not-http";
        client
            .write_all(payload)
            .await
            .expect("the payload is sent");
        let mut ended = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut ended))
            .await
            .expect("the flow ends promptly")
            .expect("the flow ends");
        assert!(fake.lines().is_empty(), "the exit must not be called");
        assert!(fake.exits().is_empty(), "no exit stream may be opened");

        // A banner that starts with a letter must not stall waiting for a
        // request line that will never come: the five-second bound here is well
        // below the fifteen-second head deadline, so a stall fails this test.
        let mut client = exit
            .connect(route_to("127.0.0.1", 8080))
            .await
            .expect("the adapter opens");
        client
            .write_all(b"SSH-2.0-OpenSSH_8.9\r\n")
            .await
            .expect("the banner is sent");
        let mut ended = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut ended))
            .await
            .expect("a non-HTTP banner ends the flow promptly")
            .expect("the flow ends");
        assert!(fake.lines().is_empty(), "the exit must not be called");
        assert!(fake.exits().is_empty(), "no exit stream may be opened");
    }

    /// A TLS flow through SOCKS: the local CA terminates it, and the request
    /// inside becomes one `https://` exit call. This is the shape the feature
    /// exists for — a browser on port 443 whose only exit is another browser.
    #[tokio::test]
    async fn a_tls_flow_through_socks_is_terminated_and_carried() {
        use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
        use tokio_rustls::TlsConnector;

        let scratch = std::env::temp_dir().join(format!(
            "wsnet-exit-mitm-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&scratch).expect("a scratch directory");
        let ca_cert = scratch.join("ca.pem");
        let ca_key = scratch.join("ca-key.pem");
        let config = wsnet_config::ClientConfig::from_toml(&format!(
            "[client]\nnode_id = \"c\"\n\n[http_inbound]\nca_cert = \"{}\"\nca_key = \"{}\"\n",
            ca_cert.display().to_string().replace('\\', "/"),
            ca_key.display().to_string().replace('\\', "/"),
        ))
        .expect("the CA paths are usable");
        let mitm = crate::http_inbound::build_mitm(&config.http_inbound, true)
            .expect("the anchor loads")
            .expect("the anchor is wanted");

        let fake = FakeExit::new();
        let exit = exit_full(
            &section(&[443]),
            Arc::clone(&fake) as Arc<dyn ExitDialer>,
            Some(mitm),
            &exit_router(&["*"], EXIT),
        );
        let client = exit
            .connect(route_to("example.com", 443))
            .await
            .expect("the adapter opens");

        // A client that trusts the local CA, exactly like an installed browser.
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        for certificate in
            crate::tls::certificates_from_pem(&std::fs::read(&ca_cert).expect("the CA file"))
                .expect("the CA parses")
        {
            roots
                .add(CertificateDer::from(certificate))
                .expect("the CA is a root");
        }
        let tls_config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_config));
        let name = ServerName::try_from("example.com".to_string()).expect("a server name");
        let mut tls = timeout(Duration::from_secs(10), connector.connect(name, client))
            .await
            .expect("the handshake finishes")
            .expect("the MITM certificate verifies against the local CA");

        timeout(
            Duration::from_secs(10),
            tls.write_all(b"GET /secure HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        )
        .await
        .expect("the request is sent")
        .expect("write");
        // The connection ends without a TLS close_notify (the adapter simply
        // drops its end), so the read loop stops on either EOF or that error.
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        timeout(Duration::from_secs(10), async {
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => response.extend_from_slice(&chunk[..read]),
                }
            }
        })
        .await
        .expect("the response arrives");
        let text = String::from_utf8_lossy(&response).to_string();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(
            text.contains("x-url: https://example.com/secure\r\n"),
            "{text}"
        );

        let lines = fake.lines();
        assert_eq!(lines.len(), 1);
        let sent: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
        assert_eq!(sent["url"], "https://example.com/secure");
    }

    /// A head and its body can arrive in one read. The body belongs to the
    /// head buffer then, and waiting for it on the stream would hang until the
    /// read deadline — this test writes nothing at all after the head.
    #[tokio::test]
    async fn a_body_that_arrived_with_the_head_is_not_read_twice() {
        let fake = FakeExit::new();
        let exit = exit_with(Arc::clone(&fake) as Arc<dyn ExitDialer>, &[80]);
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let head = b"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
        let me = Arc::clone(&exit);
        let head_for_task = head.to_vec();
        let task = tokio::spawn(async move {
            me.serve_head(
                &mut server,
                &route_to("example.com", 80),
                &head_for_task,
                false,
            )
            .await
        });
        let mut response = Vec::new();
        timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the response arrives without waiting for more bytes")
            .expect("the response is read");
        assert!(task.await.expect("the serving task finishes"));
        let text = String::from_utf8_lossy(&response).to_string();
        assert!(text.ends_with("\r\n\r\nhello"), "{text}");
        let lines = fake.lines();
        assert_eq!(lines.len(), 1);
        let sent: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
        assert_eq!(sent["body_len"], 5);
    }
}
