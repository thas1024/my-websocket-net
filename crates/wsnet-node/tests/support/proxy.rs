//! A scripted HTTP proxy for the node's carrier tests.
//!
//! The node's shipped carrier is `POST /m` plus `GET /api/stream`, so the interesting
//! failures — a request that hangs, a request that is lost — are injected on the
//! wire rather than by reaching into the node. This proxy sits in front of a real
//! Hub and decides per request.
//!
//! Each request is framed explicitly and answered with `Connection: close`, so the
//! carrier has to open a fresh connection for every one. That is what makes a
//! decision observable: a kept-alive connection would carry later requests past a
//! proxy that only inspected the first one, and a test would pass without ever
//! injecting anything. A response without a `Content-Length` is a stream (the SSE
//! downlink) and falls back to a byte pipe.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What one short write actually did on the wire.
///
/// The counters are updated by the proxy after each real write and cover **only**
/// the requests whose declared body was longer than the prefix that reached the
/// Hub — the requests that were genuinely truncated. A body shorter than the prefix
/// is forwarded whole (the connection is still cut before the response), so counting
/// it as "truncated" would overstate what the wire proves.
#[derive(Debug, Clone, Default)]
pub struct ShortWriteObservation {
    /// Requests whose declared body was strictly longer than the forwarded prefix.
    pub truncated: Arc<AtomicUsize>,
    /// Body bytes actually written to the Hub for those requests.
    pub forwarded: Arc<AtomicUsize>,
    /// Declared `Content-Length` of those requests.
    pub declared: Arc<AtomicUsize>,
}

impl ShortWriteObservation {
    /// How many requests really had their body cut short.
    pub fn truncated(&self) -> usize {
        self.truncated.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Bytes the peer received for those requests.
    pub fn forwarded(&self) -> usize {
        self.forwarded.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Body bytes those requests declared.
    pub fn declared(&self) -> usize {
        self.declared.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// What the proxy should do with one request, given its `Content-Length`.
#[derive(Debug, Clone)]
pub enum ProxyAction {
    /// Relay it to the Hub and copy the response back.
    Forward,
    /// Hold the socket open and never answer, so the caller's retry loop stays
    /// occupied.
    Stall,
    /// Read the body, discard it, and answer `200` with no body — a request that
    /// the peer believes succeeded and the Hub never saw.
    Drop,
    /// Forward the head and only the first `prefix` body bytes, then close both
    /// sockets: a **real short write** on the wire.
    ///
    /// The client is still sending the body when the connection goes away, so its
    /// request fails mid-body — the case a caller must classify as a physical
    /// attempt that definitely did not complete, never as a delivered batch. The
    /// Hub sees an incomplete body and cannot have committed it.
    ShortWrite {
        /// How many body bytes reach the Hub before both sockets are dropped.
        prefix: usize,
        /// What this action actually wrote and what it was asked to write.
        observed: ShortWriteObservation,
    },
    /// Forward the request unchanged and record the **length shape** of its body
    /// (R08 G2).
    ///
    /// A sampler is read-only metadata: it records the declared length, the bytes
    /// actually written, how many length-prefixed records the body held and each
    /// record's length, taken from the bytes that really crossed the socket. It never
    /// decrypts an envelope, never records key/nonce/cipher content, never re-encodes
    /// or reorders a record and never changes what the Hub receives.
    ForwardSampled {
        /// Where this proxy's body samples are collected.
        sampler: PostBodySampler,
    },
    /// Hold the request: consume its declared body, keep the connection open and
    /// never answer, then drop it when [`HoldControl::release`] is called.
    ///
    /// This is an **additive** action; it does not change any existing action's
    /// behaviour. It exists so a test can keep a real carrier reference (and the
    /// staged record it holds) alive without reaching into the node, and release
    /// exactly that reference later.
    Hold {
        /// Arm/release state plus the parked connections themselves.
        control: Arc<HoldControl>,
    },
    /// Forward unchanged and additionally count the bytes of the response body
    /// relayed back to the client (the downlink direction).
    ///
    /// The figure is incremented only after the Hub's bytes were really read, so
    /// it is what the peer sent rather than what this proxy intended to relay. The
    /// request/response forwarding behaviour is identical to [`ProxyAction::Forward`];
    /// the option is additive and unused by every pre-existing case.
    ForwardObserved {
        /// Accumulator for the relayed response body bytes.
        response_bytes: Arc<AtomicUsize>,
    },
}

/// Arms and releases the [`ProxyAction::Hold`] action, and owns the parked sockets.
///
/// `arm` makes later decisions return `Hold`; `release` clears the armed flag and
/// drops every parked connection, which is the true last carrier reference release
/// for the records those requests were carrying. Both operations take the same
/// mutex as `park`, so a request that was already decided as `Hold` cannot be
/// parked after `release` (it is dropped instead).
#[derive(Debug, Default)]
pub struct HoldControl {
    armed: AtomicBool,
    held: Mutex<Vec<TcpStream>>,
    held_total: AtomicUsize,
}

impl HoldControl {
    /// A control that starts disarmed and holds nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes subsequent decisions return `ProxyAction::Hold`.
    pub fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Whether the control is currently armed.
    pub fn armed(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
    }

    /// Disarms and drops every parked connection: the carrier references release.
    pub fn release(&self) {
        let mut held = self.held.lock().expect("hold control mutex");
        self.armed.store(false, Ordering::SeqCst);
        let sockets: Vec<TcpStream> = held.drain(..).collect();
        // Dropping the sockets while no lock is held keeps this a pure release.
        drop(held);
        drop(sockets);
    }

    /// How many requests are parked right now.
    pub fn held(&self) -> usize {
        self.held.lock().expect("hold control mutex").len()
    }

    /// How many requests were ever parked (including ones released already).
    pub fn held_total(&self) -> usize {
        self.held_total.load(Ordering::SeqCst)
    }

    /// Parks one request's connection (or drops it when a release already happened).
    fn park(&self, stream: TcpStream) {
        self.held_total.fetch_add(1, Ordering::SeqCst);
        let mut held = self.held.lock().expect("hold control mutex");
        if self.armed.load(Ordering::SeqCst) {
            held.push(stream);
        } else {
            drop(stream);
        }
    }
}

/// One real POST body as it crossed the proxy, in **lengths only**.
///
/// The instant figures share the sampler's monotonic clock, so the first body byte
/// written to the Hub and the moment the request head arrived can be compared without
/// trusting a local enqueue. Nothing here identifies a record beyond its size: no
/// bytes, no key, no nonce, no ciphertext and no business id is copied or retained.
#[derive(Debug, Clone)]
pub struct PostBodySample {
    /// When the proxy began forwarding this request (ms since the sampler started).
    pub arrival_millis: u128,
    /// The `Content-Length` the node declared.
    pub declared: usize,
    /// Body bytes the proxy actually wrote to the Hub for this request.
    pub forwarded: usize,
    /// Whole length-prefixed records parsed out of the forwarded body.
    pub records: usize,
    /// Every record's length, in wire order (the four-byte prefix excluded).
    pub sizes: Vec<u32>,
    /// Largest record length in the body.
    pub max_envelope: usize,
    /// Smallest record length in the body (0 when there is no record).
    pub min_envelope: usize,
    /// Sum of the record lengths, the four-byte framing excluded.
    pub total_envelope: usize,
    /// When the first body byte was written to the Hub (ms since the sampler
    /// started). No body byte can have reached the Hub before this instant.
    pub first_write_millis: u128,
}

/// A read-only collector for the bodies the shipped proxy forwards (R08 G2).
///
/// The sampler exists so the physical carrier batch can be stated in numbers taken
/// from the wire — declared body bytes, record count, the largest record — instead
/// of inferred from what the application wrote. It holds only lengths and instants,
/// takes no permit, gates no request and cannot change a byte the Hub receives.
#[derive(Debug, Clone)]
pub struct PostBodySampler {
    start: Instant,
    samples: Arc<Mutex<Vec<PostBodySample>>>,
}

impl Default for PostBodySampler {
    fn default() -> Self {
        Self::new()
    }
}

impl PostBodySampler {
    /// A sampler whose clock starts now.
    pub fn new() -> Self {
        PostBodySampler {
            start: Instant::now(),
            samples: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Every body sampled so far, in arrival order.
    pub fn samples(&self) -> Vec<PostBodySample> {
        self.samples.lock().expect("sampler mutex").clone()
    }

    /// How many bodies were sampled.
    pub fn len(&self) -> usize {
        self.samples.lock().expect("sampler mutex").len()
    }

    /// Whether no body has been sampled yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many records of at least `min_envelope` bytes crossed the wire.
    ///
    /// Each record's own parsed length decides, so the figure is exact: a body is
    /// credited only for the records that really carried at least that many bytes,
    /// and a control request whose records are smaller contributes nothing rather
    /// than being rounded in.
    pub fn records_at_least(&self, min_envelope: usize) -> usize {
        self.samples
            .lock()
            .expect("sampler mutex")
            .iter()
            .flat_map(|sample| sample.sizes.iter())
            .filter(|size| **size as usize >= min_envelope)
            .count()
    }

    /// Records one body, **after** it was written to the Hub.
    fn record(
        &self,
        arrival: Instant,
        declared: usize,
        forwarded: usize,
        body: &[u8],
        first_write: Instant,
    ) {
        let sizes = envelope_sizes(body);
        let records = sizes.len();
        let max_envelope = sizes.iter().copied().max().unwrap_or(0) as usize;
        let min_envelope = sizes.iter().copied().min().unwrap_or(0) as usize;
        let total_envelope: usize = sizes.iter().map(|size| *size as usize).sum();
        self.samples
            .lock()
            .expect("sampler mutex")
            .push(PostBodySample {
                arrival_millis: arrival.duration_since(self.start).as_millis(),
                declared,
                forwarded,
                records,
                sizes,
                max_envelope,
                min_envelope,
                total_envelope,
                first_write_millis: first_write.duration_since(self.start).as_millis(),
            });
    }
}

/// Parses the `envelope_len:u32be + envelope` framing of a body into each record's
/// length, in wire order.
///
/// A declared record whose bytes never arrived is not a record — the framing is
/// length-prefixed, so a body cut mid-record yields a strict prefix rather than a
/// partial record. Nothing is copied out of `body` except its records' lengths.
fn envelope_sizes(body: &[u8]) -> Vec<u32> {
    let mut sizes = Vec::new();
    let mut cursor = 0usize;
    while cursor + 4 <= body.len() {
        let len = u32::from_be_bytes([
            body[cursor],
            body[cursor + 1],
            body[cursor + 2],
            body[cursor + 3],
        ]) as usize;
        cursor += 4;
        if body.get(cursor..cursor + len).is_none() {
            break;
        }
        sizes.push(len as u32);
        cursor += len;
    }
    sizes
}

/// Binds a loopback listener and returns it with its port already taken.
pub async fn bound_loopback() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
}

/// Starts a proxy in front of `hub` that decides per request.
pub async fn scripted_proxy<F>(hub: SocketAddr, decide: F) -> SocketAddr
where
    F: Fn(Option<usize>) -> ProxyAction + Send + Sync + 'static,
{
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("proxy addr");
    let decide = std::sync::Arc::new(decide);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let decide = std::sync::Arc::clone(&decide);
            tokio::spawn(async move {
                let Some(head) = read_head(&mut client).await else {
                    return;
                };
                let length = content_length(&head);
                let mut observed: Option<Arc<AtomicUsize>> = None;
                let sampler = match decide(length) {
                    ProxyAction::Stall => {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        return;
                    }
                    ProxyAction::Drop => {
                        // Consume the body so the client's send completes, then
                        // answer as if the batch had been delivered.
                        if let Some(length) = length {
                            let mut body = vec![0u8; length];
                            if client.read_exact(&mut body).await.is_err() {
                                return;
                            }
                        }
                        let _ = client
                            .write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = client.flush().await;
                        return;
                    }
                    ProxyAction::ShortWrite { prefix, observed } => {
                        let Ok(mut upstream) = TcpStream::connect(hub).await else {
                            return;
                        };
                        if upstream.write_all(&head).await.is_err() {
                            return;
                        }
                        if let Some(length) = length {
                            let take = prefix.min(length);
                            let mut body = vec![0u8; take];
                            if client.read_exact(&mut body).await.is_err() {
                                return;
                            }
                            if upstream.write_all(&body).await.is_err() {
                                return;
                            }
                            // Recorded only after the write succeeded, and only when a
                            // real prefix of a longer body reached the peer: the figure
                            // is what the Hub can have seen, not what was intended.
                            if take < length {
                                observed
                                    .truncated
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                observed
                                    .forwarded
                                    .fetch_add(take, std::sync::atomic::Ordering::SeqCst);
                                observed
                                    .declared
                                    .fetch_add(length, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                        // Neither side gets the rest of the body: dropping both
                        // sockets here is the short write.
                        let _ = upstream.flush().await;
                        drop(upstream);
                        drop(client);
                        return;
                    }
                    // Park the request: consume its declared body so the client's
                    // write completes, then keep the connection open and silent.
                    // `HoldControl::release` drops it, which is the last carrier
                    // reference release for whatever staged record it carried.
                    ProxyAction::Hold { control } => {
                        if let Some(length) = length {
                            let mut body = vec![0u8; length];
                            if client.read_exact(&mut body).await.is_err() {
                                return;
                            }
                        }
                        control.park(client);
                        return;
                    }
                    ProxyAction::Forward => None,
                    // Same forwarding path, with the body's length shape recorded
                    // after the Hub really received it (R08 G2).
                    ProxyAction::ForwardSampled { sampler } => Some(sampler),
                    // Same forwarding path, with the response body's real byte count
                    // recorded after it was read from the Hub.
                    ProxyAction::ForwardObserved { response_bytes } => {
                        observed = Some(response_bytes);
                        None
                    }
                };
                let arrival = Instant::now();
                let Ok(mut upstream) = TcpStream::connect(hub).await else {
                    return;
                };
                if upstream.write_all(&head).await.is_err() {
                    return;
                }
                if let Some(length) = length {
                    let mut body = vec![0u8; length];
                    if client.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    // The instant just before the first body byte is written: no body
                    // byte can have reached the Hub earlier than this.
                    let first_write = Instant::now();
                    if upstream.write_all(&body).await.is_err() {
                        return;
                    }
                    // Recorded only after the write succeeded: the figure is what the
                    // Hub can have seen, never what was intended.
                    if let Some(sampler) = sampler.as_ref() {
                        sampler.record(arrival, length, body.len(), &body, first_write);
                    }
                }
                if upstream.flush().await.is_err() {
                    return;
                }
                let Some(response_head) = read_head(&mut upstream).await else {
                    return;
                };
                let response_length = content_length(&response_head);
                if client
                    .write_all(&with_connection_close(&response_head))
                    .await
                    .is_err()
                {
                    return;
                }
                match response_length {
                    Some(length) => {
                        let mut body = vec![0u8; length];
                        if upstream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        // Counted only after the Hub's bytes were really read.
                        if let Some(counter) = observed.as_ref() {
                            counter.fetch_add(length, Ordering::SeqCst);
                        }
                        let _ = client.write_all(&body).await;
                        let _ = client.flush().await;
                    }
                    // A streamed response: hand both halves over as a byte pipe.
                    None => {
                        let _ = client.flush().await;
                        match observed.as_ref() {
                            None => {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                            }
                            Some(counter) => {
                                count_streamed_response(&mut client, &mut upstream, counter).await;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Relays a streamed response both ways and counts the Hub→client bytes.
///
/// This is byte-for-byte the same relay `copy_bidirectional` performs; the only
/// difference is the accumulator, which is incremented after each successful read
/// from the Hub. It is used only by [`ProxyAction::ForwardObserved`].
async fn count_streamed_response(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    counter: &AtomicUsize,
) {
    let mut down = vec![0u8; 8192];
    let mut up = vec![0u8; 8192];
    loop {
        tokio::select! {
            read = upstream.read(&mut down) => match read {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    counter.fetch_add(read, Ordering::SeqCst);
                    if client.write_all(&down[..read]).await.is_err() {
                        break;
                    }
                }
            },
            read = client.read(&mut up) => match read {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if upstream.write_all(&up[..read]).await.is_err() {
                        break;
                    }
                }
            },
        }
    }
    let _ = upstream.shutdown().await;
    let _ = client.shutdown().await;
}

/// Reads up to and including the blank line that ends a message head.
async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }
    Some(head)
}

/// The `Content-Length` a head declares, if any.
pub fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().ok();
        }
    }
    None
}

fn is_chunked(head: &[u8]) -> bool {
    String::from_utf8_lossy(head).split("\r\n").any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    })
}

async fn read_crlf_line(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if stream.read_exact(&mut byte).await.is_err() {
            return None;
        }
        line.push(byte[0]);
        if line.len() > 8192 {
            return None;
        }
    }
    Some(line)
}

/// Forwards an HTTP chunked body while returning its decoded byte count.
async fn forward_chunked_body(client: &mut TcpStream, upstream: &mut TcpStream) -> Option<usize> {
    let mut total = 0usize;
    loop {
        let size_line = read_crlf_line(client).await?;
        let size_text = String::from_utf8_lossy(&size_line);
        let size = usize::from_str_radix(size_text.trim().split(';').next()?, 16).ok()?;
        upstream.write_all(&size_line).await.ok()?;
        if size == 0 {
            loop {
                let trailer = read_crlf_line(client).await?;
                upstream.write_all(&trailer).await.ok()?;
                if trailer == b"\r\n" {
                    return Some(total);
                }
            }
        }
        total = total.checked_add(size)?;
        if total > 2 * 1024 * 1024 {
            return None;
        }
        let mut chunk = vec![0u8; size];
        client.read_exact(&mut chunk).await.ok()?;
        upstream.write_all(&chunk).await.ok()?;
        let mut crlf = [0u8; 2];
        client.read_exact(&mut crlf).await.ok()?;
        if crlf != *b"\r\n" {
            return None;
        }
        upstream.write_all(&crlf).await.ok()?;
    }
}

/// The same head with `Connection: close`, so the peer does not keep it alive.
///
/// Rebuilt from the status line and the headers rather than string-spliced: an
/// earlier version inserted at `len - 2` and produced
/// `\r\rconnection: close\r\n\n\r`, which is not a head any client will parse.
fn with_connection_close(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let Some(end) = text.rfind("\r\n\r\n") else {
        return head.to_vec();
    };
    let mut out = String::new();
    for line in text[..end].split("\r\n") {
        if line.to_ascii_lowercase().starts_with("connection:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("connection: close\r\n\r\n");
    out.into_bytes()
}

/// Request counters collected by the real-carrier recovery proxy.
#[derive(Default)]
pub struct CarrierRequests {
    pub websocket: std::sync::atomic::AtomicUsize,
    pub websocket_bootstrap: std::sync::atomic::AtomicUsize,
    pub websocket_bound: std::sync::atomic::AtomicUsize,
    pub websocket_active: std::sync::atomic::AtomicUsize,
    pub websocket_bootstrap_active: std::sync::atomic::AtomicUsize,
    pub websocket_bound_active: std::sync::atomic::AtomicUsize,
    pub post: std::sync::atomic::AtomicUsize,
    pub post_active: std::sync::atomic::AtomicUsize,
    pub outage_rejections: std::sync::atomic::AtomicUsize,
    pub post_empty: std::sync::atomic::AtomicUsize,
    pub sse: std::sync::atomic::AtomicUsize,
    pub sse_active: std::sync::atomic::AtomicUsize,
    pub sse_closed: std::sync::atomic::AtomicUsize,
}

#[derive(Clone, Copy)]
enum ActiveCarrierKind {
    BootstrapWebSocket,
    BoundWebSocket,
    Sse,
    Post,
}

struct ActiveCarrierGuard {
    requests: std::sync::Arc<CarrierRequests>,
    kind: ActiveCarrierKind,
}

impl ActiveCarrierGuard {
    fn new(requests: std::sync::Arc<CarrierRequests>, kind: ActiveCarrierKind) -> Self {
        let counter = match kind {
            ActiveCarrierKind::BootstrapWebSocket => &requests.websocket_bootstrap_active,
            ActiveCarrierKind::BoundWebSocket => &requests.websocket_bound_active,
            ActiveCarrierKind::Sse => &requests.sse_active,
            ActiveCarrierKind::Post => &requests.post_active,
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if matches!(
            kind,
            ActiveCarrierKind::BootstrapWebSocket | ActiveCarrierKind::BoundWebSocket
        ) {
            requests
                .websocket_active
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Self { requests, kind }
    }
}

impl Drop for ActiveCarrierGuard {
    fn drop(&mut self) {
        let counter = match self.kind {
            ActiveCarrierKind::BootstrapWebSocket => &self.requests.websocket_bootstrap_active,
            ActiveCarrierKind::BoundWebSocket => &self.requests.websocket_bound_active,
            ActiveCarrierKind::Sse => &self.requests.sse_active,
            ActiveCarrierKind::Post => &self.requests.post_active,
        };
        counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        if matches!(
            self.kind,
            ActiveCarrierKind::BootstrapWebSocket | ActiveCarrierKind::BoundWebSocket
        ) {
            self.requests
                .websocket_active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Proxies real HTTP/WebSocket carrier traffic and drops every WebSocket tunnel
/// when `cut` is signalled. POST and SSE continue to the real Hub until `sse_down`
/// is signalled; afterward it closes active SSE streams and refuses new ones.
pub async fn websocket_cutoff_proxy(
    hub: SocketAddr,
    cut: tokio::sync::watch::Receiver<bool>,
    sse_down: tokio::sync::watch::Receiver<bool>,
    requests: std::sync::Arc<CarrierRequests>,
) -> SocketAddr {
    websocket_fault_proxy(hub, cut, sse_down, requests, false).await
}

/// A total carrier outage, with the Node and Hub left running normally. Once
/// signalled, all current pipes are dropped and new /w, /api/stream and /m requests fail
/// at the proxy, without forwarding authentication or stream records to the Hub.
pub async fn websocket_outage_proxy(
    hub: SocketAddr,
    outage: tokio::sync::watch::Receiver<bool>,
    requests: std::sync::Arc<CarrierRequests>,
) -> SocketAddr {
    websocket_fault_proxy(hub, outage.clone(), outage, requests, true).await
}

async fn websocket_fault_proxy(
    hub: SocketAddr,
    cut: tokio::sync::watch::Receiver<bool>,
    sse_down: tokio::sync::watch::Receiver<bool>,
    requests: std::sync::Arc<CarrierRequests>,
    reject_all_after_cut: bool,
) -> SocketAddr {
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("proxy addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let hub = hub;
            let requests = std::sync::Arc::clone(&requests);
            let mut cut = cut.clone();
            let mut sse_down = sse_down.clone();
            tokio::spawn(async move {
                let Some(head) = read_head(&mut client).await else {
                    return;
                };
                let text = String::from_utf8_lossy(&head);
                let first = text.lines().next().unwrap_or_default();
                let path = first.split_whitespace().nth(1).unwrap_or_default();
                let websocket = path == "/ws";
                let bound_websocket = websocket
                    && text.lines().skip(1).any(|line| {
                        line.split_once(':')
                            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("bindproof"))
                    });
                match path {
                    "/ws" => {
                        requests
                            .websocket
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let counter = if bound_websocket {
                            &requests.websocket_bound
                        } else {
                            &requests.websocket_bootstrap
                        };
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    "/m" => {
                        requests
                            .post
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if *sse_down.borrow()
                            && (content_length(&head) == Some(0)
                                || (content_length(&head).is_none() && !is_chunked(&head)))
                        {
                            requests
                                .post_empty
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    "/api/stream" => {
                        requests
                            .sse
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    _ => {}
                }
                let _post_request = (path == "/m").then(|| {
                    ActiveCarrierGuard::new(
                        std::sync::Arc::clone(&requests),
                        ActiveCarrierKind::Post,
                    )
                });
                let outage = reject_all_after_cut
                    && *cut.borrow()
                    && matches!(path, "/ws" | "/api/stream" | "/m");
                if outage || (path == "/api/stream" && *sse_down.borrow()) {
                    if outage {
                        requests
                            .outage_rejections
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = client
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                    return;
                }
                let mut total_outage = cut.clone();
                let relay = async {
                    let Ok(mut upstream) = TcpStream::connect(hub).await else {
                        return;
                    };
                    if upstream.write_all(&head).await.is_err() {
                        return;
                    }
                    let length = content_length(&head);
                    if let Some(length) = length {
                        let mut body = vec![0u8; length];
                        if client.read_exact(&mut body).await.is_err()
                            || upstream.write_all(&body).await.is_err()
                        {
                            return;
                        }
                    } else if is_chunked(&head) {
                        let Some(body_bytes) =
                            forward_chunked_body(&mut client, &mut upstream).await
                        else {
                            return;
                        };
                        if path == "/m" && body_bytes == 0 && *sse_down.borrow() {
                            requests
                                .post_empty
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    if upstream.flush().await.is_err() {
                        return;
                    }
                    let Some(response_head) = read_head(&mut upstream).await else {
                        return;
                    };
                    // A 101 Upgrade response must be forwarded byte-for-byte; other
                    // responses use the same framing and are left unchanged as well.
                    if client.write_all(&response_head).await.is_err() {
                        return;
                    }
                    let _active_carrier = if websocket {
                        let kind = if bound_websocket {
                            ActiveCarrierKind::BoundWebSocket
                        } else {
                            ActiveCarrierKind::BootstrapWebSocket
                        };
                        Some(ActiveCarrierGuard::new(
                            std::sync::Arc::clone(&requests),
                            kind,
                        ))
                    } else if path == "/api/stream" {
                        Some(ActiveCarrierGuard::new(
                            std::sync::Arc::clone(&requests),
                            ActiveCarrierKind::Sse,
                        ))
                    } else {
                        None
                    };
                    if websocket {
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {},
                            _ = cut.changed() => {},
                        }
                        return;
                    }
                    if path == "/api/stream" {
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {},
                            _ = sse_down.changed() => {},
                        }
                        requests
                            .sse_closed
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        return;
                    }
                    match content_length(&response_head) {
                        Some(length) => {
                            let mut body = vec![0u8; length];
                            if upstream.read_exact(&mut body).await.is_ok() {
                                let _ = client.write_all(&body).await;
                                let _ = client.flush().await;
                            }
                        }
                        None => {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    }
                };
                if reject_all_after_cut {
                    // Also cancel an already-running POST body/response, rather
                    // than only rejecting requests whose heads arrive later.
                    if *total_outage.borrow() {
                        return;
                    }
                    tokio::select! {
                        _ = relay => {},
                        _ = total_outage.changed() => {},
                    }
                } else {
                    relay.await;
                }
            });
        }
    });
    addr
}
