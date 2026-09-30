//! The shipped carrier set: `POST /m` for uplink, `GET /e` SSE for downlink.
//!
//! DESIGN.md section 6.1 allows client-to-server data over WebSocket or HTTPS
//! POST and forbids SSE; section 6.2 allows server-to-client data over
//! WebSocket, SSE, or a bounded POST response. This transport implements the
//! POST-uplink plus SSE-downlink pair, which section 5.3 accepts as the required
//! "至少一个可双向收发的组合", and additionally carries downlink envelopes that
//! arrive in the POST responses themselves so a Hub may answer without an SSE
//! subscription.
//!
//! Both directions reuse the carrier encodings of `wsnet-transport`, so the node
//! cannot invent a framing the rest of the workspace does not share.
//!
//! The WebSocket carrier of section 6.1 is *not* implemented here: the node has
//! no WebSocket uplink, so a deployment that disables `POST /m` cannot use this
//! transport. That limitation is deliberate and is reported rather than papered
//! over by silently downgrading to a direct connection.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::Client;
use tokio::sync::mpsc;
use tokio::time::{interval_at, Instant, MissedTickBehavior};
use tracing::{debug, warn};

use wsnet_limits::{
    BIND_PROOF_TTL_SECS, HANDSHAKE_TIMEOUT_MS, MAX_POST_BATCH_BYTES, MAX_POST_BATCH_RECORDS,
};
use wsnet_session::{binding_mac, body_hash, BindProof, BindTarget, BIND_PROOF_HEADER};
use wsnet_transport::{post, SseDecoder};

use crate::carrier::{CarrierIo, CarrierKind};
use crate::endpoint::{BoundSession, HubEndpoint, HubTransport, TransportFactory};
use crate::node::NodeError;
use crate::BoxFuture;

/// Builds the HTTP carrier set for every Hub.
pub struct HttpTransportFactory {
    /// Additional trusted roots, kept as the certificates themselves rather than as
    /// a finished client: `ClientBuilder::build` consumes the builder, so the roots
    /// have to be collected before the client is made. One client is built per
    /// session, which is the only place the settings are needed.
    roots: Vec<reqwest::Certificate>,
    request_timeout: Duration,
}

impl Default for HttpTransportFactory {
    fn default() -> Self {
        HttpTransportFactory {
            roots: Vec::new(),
            request_timeout: Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
        }
    }
}

impl HttpTransportFactory {
    /// Builds a factory with the design's handshake deadline for every request.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the deadline applied to each individual HTTP request.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Trusts one additional root certificate, in PEM form.
    ///
    /// DESIGN.md section 11 keeps the outer TLS in front of the deployment and
    /// requires it to retain certificate verification and forward secrecy, so a
    /// deployment that terminates with its own CA — the common shape behind a
    /// private nginx — cannot be reached while the node trusts only the public
    /// roots. This widens the set of trusted *roots* and nothing else: the hostname
    /// is still verified, and verification is never turned off.
    pub fn with_root_certificate(mut self, pem: &[u8]) -> Result<Self, NodeError> {
        let certificate = reqwest::Certificate::from_pem(pem)
            .map_err(|error| NodeError::Transport(format!("unusable root certificate: {error}")))?;
        self.roots.push(certificate);
        Ok(self)
    }

    /// Builds the client these settings describe.
    ///
    /// A client that cannot be built is reported rather than replaced by an
    /// unconfigured one: silently dropping the operator's roots would be a
    /// downgrade.
    fn client(&self) -> Result<Client, NodeError> {
        let mut builder = Client::builder();
        for root in &self.roots {
            builder = builder.add_root_certificate(root.clone());
        }
        builder
            .build()
            .map_err(|error| NodeError::Transport(format!("cannot build the http client: {error}")))
    }
}

impl TransportFactory for HttpTransportFactory {
    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>> {
        let client = self.client();
        let base = endpoint.url.trim_end_matches('/').to_string();
        let request_timeout = self.request_timeout;
        Box::pin(async move {
            let transport = HttpTransport {
                client: client?,
                base,
                request_timeout,
            };
            Ok(Arc::new(transport) as Arc<dyn HubTransport>)
        })
    }
}

/// One Hub's HTTP carriers.
///
/// The value is created by [`HttpTransportFactory::open`] and holds the client
/// and base URL of exactly one Hub session.
pub struct HttpTransport {
    client: Client,
    base: String,
    request_timeout: Duration,
}

impl HttpTransport {
    /// The `POST /m` endpoint, which DESIGN.md section 4.4 reserves for the
    /// bootstrap before authentication and for protected bodies afterwards.
    fn message_url(&self) -> String {
        format!("{}/m", self.base)
    }

    /// The `GET /e` endpoint, the SSE downlink of section 6.2.
    fn events_url(&self) -> String {
        format!("{}/e", self.base)
    }

    /// Builds the `BindProof` header for one request.
    ///
    /// Section 4.4 makes the proof cover the method, the canonical path, the
    /// session identity, the channel, the *body hash*, and an expiry, and makes
    /// the nonce single-use. A proof is therefore built once per request rather
    /// than once per session, which is why this cannot be a cached header map:
    /// a proof for an empty-body `GET /e` must not be replayable onto a `POST /m`
    /// carrying a batch.
    fn bind_headers(session: &BoundSession, method: &str, path: &str, body: &[u8]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let now = unix_seconds();
        let proof = BindProof {
            session_id: session.session_id,
            channel_id: fresh_channel_id(),
            bind_nonce: fresh_bind_nonce(),
            // Section 4.4 caps the lifetime at 30 seconds and at the session
            // expiry; the session TTL is far longer, so the cap is what binds.
            expires_at: now + BIND_PROOF_TTL_SECS as i64,
            mac: [0u8; 32],
        };
        let target = BindTarget {
            method,
            path,
            hub_id: &session.hub_id,
            session_id: session.session_id,
            session_epoch: session.session_epoch,
            channel_id: proof.channel_id,
            bind_nonce: proof.bind_nonce,
            body_hash: body_hash(body),
            expires_at: proof.expires_at,
        };
        let mac = binding_mac(&session.bind_key, &target);
        let proof = BindProof { mac, ..proof };
        if let Ok(value) = HeaderValue::from_str(&proof.encode()) {
            headers.insert(BIND_PROOF_HEADER, value);
        }
        headers
    }
}

/// A fresh 16-byte carrier channel id.
fn fresh_channel_id() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    bytes
}

/// A fresh 16-byte single-use binding nonce.
fn fresh_bind_nonce() -> [u8; 16] {
    fresh_channel_id()
}

/// UTC Unix seconds, matching the Hub's window arithmetic.
fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

impl HubTransport for HttpTransport {
    fn authenticate(&self, auth: Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, NodeError>> {
        let client = self.client.clone();
        let url = self.message_url();
        let timeout = self.request_timeout;
        Box::pin(async move {
            // Section 4.3 fixes the POST body as a carrier batch, so the `Auth`
            // record is length-prefixed rather than sent bare, and the reply is
            // read back through the same framing. The record itself stays
            // unsealed: section 4.4 reserves unauthenticated `/m` for the
            // bootstrap, where no session key exists yet.
            let body = wsnet_transport::post::encode(std::slice::from_ref(&auth))
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let response = client
                .post(url)
                .header(CONTENT_TYPE, "application/octet-stream")
                .timeout(timeout)
                .body(body)
                .send()
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                return Err(NodeError::Transport(format!(
                    "the hub answered the Auth bootstrap with {status}"
                )));
            }
            let bytes = response
                .bytes()
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let mut envelopes = wsnet_transport::post::decode(&bytes)
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            if envelopes.len() != 1 {
                return Err(NodeError::Transport(format!(
                    "the Auth bootstrap reply carried {} records, expected 1",
                    envelopes.len()
                )));
            }
            Ok(envelopes.remove(0))
        })
    }

    fn bind(&self, session: BoundSession) -> BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
        let client = self.client.clone();
        let message_url = self.message_url();
        let events_url = self.events_url();
        let timeout = self.request_timeout;
        Box::pin(async move {
            let (uplink_tx, uplink_rx) = wsnet_session::outbound_lanes();
            // The POST response is the bounded fallback when SSE is unavailable;
            // polling while SSE is healthy would be needless background traffic.
            let (post_tx, post_rx) = mpsc::unbounded_channel();
            let (sse_tx, sse_rx) = mpsc::unbounded_channel();
            let sse_active = Arc::new(AtomicBool::new(false));

            spawn_post_carrier(
                client.clone(),
                message_url,
                timeout,
                session.clone(),
                uplink_rx,
                post_tx,
                Arc::clone(&sse_active),
            );
            spawn_sse_carrier(client, events_url, session, sse_tx, sse_active);

            Ok(vec![
                CarrierIo::new(CarrierKind::Post, post_rx, uplink_tx),
                // The SSE half gets an outbound channel nobody drains; the
                // session driver drops it, which is what keeps section 6.1's
                // downlink-only rule true by construction.
                CarrierIo::new(CarrierKind::Sse, sse_rx, wsnet_session::outbound_lanes().0),
            ])
        })
    }

    fn health(&self, session: BoundSession) -> BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
        let client = self.client.clone();
        let url = self.message_url();
        let timeout = self.request_timeout;
        let headers = Self::bind_headers(&session, "POST", "/m", &[]);
        Box::pin(async move {
            // Section 5.5 forbids treating a static page as proof of a working
            // proxy, so the check is an authenticated POST into the session
            // queue: only a Hub with a live session answers it successfully.
            let response = client
                .post(url)
                .headers(headers)
                .timeout(timeout)
                .body(Vec::new())
                .send()
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                return Err(NodeError::Transport(format!(
                    "the hub answered the health check with {status}"
                )));
            }
            let body = response
                .bytes()
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            if body.is_empty() {
                return Ok(Vec::new());
            }
            // This response is an ordinary POST answer, so the Hub may have put
            // the session's queued downlink in it and removed it from the queue.
            // The records must reach the session driver; dropping them here
            // would lose exactly the bytes a response-only session depends on.
            wsnet_transport::post::decode(&body)
                .map_err(|error| NodeError::Transport(error.to_string()))
        })
    }
}

/// Adds one envelope if its complete POST framing fits the §4.3 byte and count caps.
///
/// The four-byte length prefix is part of the wire budget. On refusal the envelope
/// is returned intact, so the caller can preserve it as the first record of the
/// next request instead of silently consuming it from the uplink.
///
/// Generic over the element so a batch can carry `wsnet_session::Outbound` — the
/// value that owns section 7.5's queue budget — and hold it for the whole request,
/// retries included. The batch used to hold bare `Vec<u8>`, which released the
/// budget as soon as the body was assembled, so a POST being retried no longer
/// counted against anything.
fn append_post_envelope<E: AsRef<[u8]>>(
    batch: &mut Vec<E>,
    wire_bytes: &mut usize,
    envelope: E,
) -> Result<(), E> {
    let framed = envelope.as_ref().len().saturating_add(4);
    if batch.len() >= MAX_POST_BATCH_RECORDS
        || wire_bytes.saturating_add(framed) > MAX_POST_BATCH_BYTES
    {
        return Err(envelope);
    }
    *wire_bytes += framed;
    batch.push(envelope);
    Ok(())
}

/// The uplink view a POST batch is filled from.
///
/// A trait rather than a concrete receiver because the session's outbound half is
/// a two-lane queue ([`wsnet_session::OutboundQueue`], control first) while some
/// tests feed a plain channel. The batch helpers only ever need "give me the next
/// record", so this is all the abstraction they take on.
trait UplinkSource<E> {
    /// The next record, or `None` when nothing is ready.
    fn try_next(&mut self) -> Option<E>;
}

impl<E> UplinkSource<E> for mpsc::UnboundedReceiver<E> {
    fn try_next(&mut self) -> Option<E> {
        self.try_recv().ok()
    }
}

impl UplinkSource<wsnet_session::Outbound> for wsnet_session::OutboundQueue {
    fn try_next(&mut self) -> Option<wsnet_session::Outbound> {
        self.try_recv().ok()
    }
}

impl UplinkSource<wsnet_session::Outbound> for wsnet_session::OutboundLane {
    fn try_next(&mut self) -> Option<wsnet_session::Outbound> {
        self.try_recv().ok()
    }
}

/// Fills the current batch, leaving the first non-fitting record pending.
fn fill_post_batch<E: AsRef<[u8]>, U: UplinkSource<E>>(
    batch: &mut Vec<E>,
    wire_bytes: &mut usize,
    pending: &mut Option<E>,
    uplink: &mut U,
) {
    while batch.len() < MAX_POST_BATCH_RECORDS {
        let envelope = match pending.take() {
            Some(envelope) => envelope,
            None => match uplink.try_next() {
                Some(envelope) => envelope,
                None => return,
            },
        };
        match append_post_envelope(batch, wire_bytes, envelope) {
            Ok(()) => {}
            Err(envelope) => {
                *pending = Some(envelope);
                return;
            }
        }
    }
}

/// Builds a request from a record the previous batch could not fit.
///
/// Returns `None` when there is no retained record, so the caller can wait for
/// new work instead of sending an empty request. `Some(Err(..))` means the
/// retained record cannot fit a batch at all, which ends the carrier.
///
/// Two properties matter here, and both were wrong when the retained record was
/// folded into the blocking path instead:
///
/// * it is the *oldest* record, so it goes first. Appending it after a newly
///   arrived envelope reordered the uplink stream;
/// * it must not wait for a new uplink item. While SSE is healthy the response
///   poll is disabled, so a retained record could sit unsent forever if nothing
///   else was ever written — even though the bytes were already accepted from
///   the application.
fn retained_post_batch<E: AsRef<[u8]>, U: UplinkSource<E>>(
    pending: &mut Option<E>,
    uplink: &mut U,
) -> Option<Result<Vec<E>, E>> {
    let first = pending.take()?;
    let mut batch = Vec::new();
    let mut wire_bytes = 0usize;
    if let Err(envelope) = append_post_envelope(&mut batch, &mut wire_bytes, first) {
        return Some(Err(envelope));
    }
    fill_post_batch(&mut batch, &mut wire_bytes, pending, uplink);
    Some(Ok(batch))
}

/// The response-only POST fallback's idle poll interval (DESIGN.md section 6.2).
const POST_RESPONSE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Clears the shared liveness flag whenever the SSE task exits.
struct SseActiveGuard(Arc<AtomicBool>);

impl Drop for SseActiveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Batches uplink envelopes into `POST /m`, and feeds bounded response polls back.
///
/// Each request gets a fresh `BindProof` over the body it actually sends. While
/// SSE is healthy, requests are uplink-driven; when SSE fails, bounded empty POSTs
/// keep a response-only downlink available without an unbounded busy poll.
///
/// Section 7.5 makes this **two** loops, one per lane. A single loop serves one
/// request at a time and retries it until it succeeds, so a data `POST` stuck in
/// backoff held every `Progress` behind it — and `Progress` is the message that
/// unblocks the sender whose data is stuck, which is a deadlock rather than a
/// delay. The Hub does not serialise POSTs per session
/// (`wsnet_hub::server::post_carrier` holds no lock across the request and hands
/// each caller its own retained batch), so two concurrent requests are safe; each
/// signs its own one-shot bind proof. The control loop is also the one that runs
/// the response-only poll, because it is the loop that cannot be blocked by data.
fn spawn_post_carrier(
    client: Client,
    url: String,
    timeout: Duration,
    session: BoundSession,
    uplink: wsnet_session::OutboundQueue,
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    sse_active: Arc<AtomicBool>,
) {
    let (control, data) = uplink.split();
    let control_inbound = inbound.clone();
    // The control lane plus the response-only poll.
    let mut polls = interval_at(
        Instant::now() + POST_RESPONSE_POLL_INTERVAL,
        POST_RESPONSE_POLL_INTERVAL,
    );
    polls.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tokio::spawn(run_post_lane(
        client.clone(),
        url.clone(),
        timeout,
        session.clone(),
        control,
        control_inbound,
        PostPoll::Bounded(polls, Arc::clone(&sse_active)),
    ));
    tokio::spawn(run_post_lane(
        client,
        url,
        timeout,
        session,
        data,
        inbound,
        PostPoll::UplinkDriven,
    ));
}

/// How a POST lane decides to send an empty request when it has no uplink work.
enum PostPoll {
    /// A bounded poll, used while SSE is down so a response-only downlink still
    /// exists without an unbounded busy poll.
    Bounded(tokio::time::Interval, Arc<AtomicBool>),
    /// No poll: the lane only sends when it has records.
    UplinkDriven,
}

/// One POST lane's loop: batch, send, retry, feed the response back.
async fn run_post_lane(
    client: Client,
    url: String,
    timeout: Duration,
    session: BoundSession,
    mut uplink: wsnet_session::OutboundLane,
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    mut polls: PostPoll,
) {
    let mut pending = None;
    loop {
        let batch = match retained_post_batch(&mut pending, &mut uplink) {
            // A retained record is the oldest work: send it now rather than
            // waiting for an uplink item that may never arrive.
            Some(Ok(batch)) => batch,
            Some(Err(envelope)) => {
                warn!(bytes = envelope.len(), "a single envelope exceeds the POST batch cap");
                return;
            }
            None => {
                let first = match &mut polls {
                    PostPoll::UplinkDriven => match uplink.recv().await {
                        Some(envelope) => Some(envelope),
                        None => return,
                    },
                    PostPoll::Bounded(polls, sse_active) => tokio::select! {
                        biased;
                        item = uplink.recv() => match item {
                            Some(envelope) => Some(envelope),
                            None => return,
                        },
                        _ = polls.tick(), if !sse_active.load(Ordering::Acquire) => None,
                        _ = inbound.closed() => return,
                    },
                };
                let mut batch = Vec::new();
                let mut wire_bytes = 0usize;
                // `None` is the bounded empty poll of the response-only
                // fallback: a request with no records, which still carries
                // downlink back.
                if let Some(first) = first {
                    if let Err(envelope) = append_post_envelope(&mut batch, &mut wire_bytes, first) {
                        warn!(
                            bytes = envelope.len(),
                            "a single envelope exceeds the POST batch cap"
                        );
                        return;
                    }
                    fill_post_batch(&mut batch, &mut wire_bytes, &mut pending, &mut uplink);
                }
                batch
            }
        };

        let body = match post::encode(&batch) {
            Ok(body) => body,
            Err(error) => {
                // Admission and encoding share the same bounds; if they ever
                // drift, fail the carrier rather than consume and silently drop
                // subsequent uplink records.
                warn!(%error, "admitted post batch failed encoding; ending carrier");
                return;
            }
        };
        if !post_batch(&client, &url, timeout, &session, &inbound, &body).await {
            return;
        }
    }
}

/// Sends one encoded batch, retrying with backoff until it is delivered.
///
/// Returns `false` when the carrier must stop: the session's inbound half is gone.
///
/// The body is borrowed for the whole call, retries included: the envelopes in
/// `batch` hold section 7.5's queue budget, and the caller keeps them until this
/// returns, so a request being retried still counts against the budget.
async fn post_batch(
    client: &Client,
    url: &str,
    timeout: Duration,
    session: &BoundSession,
    inbound: &mpsc::UnboundedSender<Vec<u8>>,
    body: &[u8],
) -> bool {
    let mut retry_delay = Duration::from_millis(100);
    loop {
        // Bind nonces are one-shot, so every network retry signs a fresh
        // proof over the exact same retained body.
        let headers = HttpTransport::bind_headers(session, "POST", "/m", body);
        let response = client
            .post(url)
            .headers(headers)
            .timeout(timeout)
            .body(body.to_vec())
            .send()
            .await;
        let response = match response {
            Ok(response) if response.status().is_success() => response,
            Ok(response) => {
                debug!(status = %response.status(), "post carrier was refused; retaining batch");
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay) => {},
                    _ = inbound.closed() => return false,
                }
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                continue;
            }
            Err(error) => {
                debug!(%error, "post carrier request failed; retaining batch");
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay) => {},
                    _ = inbound.closed() => return false,
                }
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                continue;
            }
        };
        let response_body = match response.bytes().await {
            Ok(body) => body,
            Err(error) => {
                debug!(%error, "post response read failed; retaining batch");
                tokio::time::sleep(retry_delay).await;
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                continue;
            }
        };
        if response_body.is_empty() {
            return true;
        }
        match post::decode(&response_body) {
            Ok(envelopes) => {
                for envelope in envelopes {
                    if inbound.send(envelope).is_err() {
                        return false;
                    }
                }
                return true;
            }
            Err(error) => {
                debug!(%error, "post response was malformed; retaining batch");
                tokio::time::sleep(retry_delay).await;
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
            }
        }
    }
}

/// Streams `GET /e` and feeds every decoded event into the session.
///
/// The request carries no overall deadline: an SSE subscription is a long-lived
/// response by definition, so bounding it with a per-request timeout would end
/// the downlink on a timer. Liveness is instead the section 5.5 health round trip
/// on the POST path.
fn spawn_sse_carrier(
    client: Client,
    url: String,
    session: BoundSession,
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    sse_active: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        // A `GET` carries no body, so the proof commits to the hash of an empty
        // body and to the `/e` path, which is what stops it being reused on `/m`.
        let headers = HttpTransport::bind_headers(&session, "GET", "/e", &[]);
        let request = client
            .get(&url)
            .headers(headers)
            .header(ACCEPT, "text/event-stream")
            .send()
            .await;
        let response = match request {
            Ok(response) => response,
            Err(error) => {
                debug!(%error, "sse carrier could not subscribe");
                return;
            }
        };
        if !response.status().is_success() {
            debug!(status = %response.status(), "sse carrier was refused");
            return;
        }
        // While this subscription is live the POST carrier does not poll: SSE is
        // the downlink and an idle 250 ms POST would be needless traffic.
        sse_active.store(true, Ordering::Release);
        let _guard = SseActiveGuard(Arc::clone(&sse_active));
        let mut decoder = SseDecoder::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                debug!("sse carrier ended with a transport error");
                return;
            };
            match decoder.feed(&chunk) {
                Ok(envelopes) => {
                    for envelope in envelopes {
                        if inbound.send(envelope).is_err() {
                            return;
                        }
                    }
                }
                Err(error) => {
                    debug!(%error, "sse carrier refused an event");
                    return;
                }
            }
        }
        debug!("sse carrier ended");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When the next individually legal record crosses the remaining batch budget,
    /// it must begin the next batch rather than being consumed and lost.
    #[test]
    fn a_record_that_crosses_the_post_byte_cap_is_preserved_for_the_next_batch() {
        let first = vec![1; 85_000];
        let second = vec![2; 85_000];
        // The three envelopes individually fit `MAX_CARRIER_RECORD`; their framed
        // total is exactly one byte past `MAX_POST_BATCH_BYTES`.
        let third_len = MAX_POST_BATCH_BYTES - (first.len() + 4) - (second.len() + 4) - 4 + 1;
        assert!(third_len <= wsnet_limits::MAX_CARRIER_RECORD);
        let third = vec![3; third_len];
        let expected_third = third.clone();

        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(second.clone()).unwrap();
        tx.send(third).unwrap();

        let mut batch = vec![first.clone()];
        let mut bytes = first.len() + 4;
        let mut pending = None;
        fill_post_batch(&mut batch, &mut bytes, &mut pending, &mut rx);

        assert_eq!(batch, vec![first, second]);
        assert!(bytes <= MAX_POST_BATCH_BYTES);
        assert!(post::encode(&batch).is_ok(), "the admitted batch must encode");
        assert_eq!(pending, Some(expected_third.clone()));

        // The non-fitting record is the first record of the next batch, not a
        // record lost to the failed encoding of the previous one.
        let mut next = vec![pending.take().unwrap()];
        let mut next_bytes = next[0].len() + 4;
        fill_post_batch(&mut next, &mut next_bytes, &mut pending, &mut rx);
        assert_eq!(next, vec![expected_third]);
        assert!(next_bytes <= MAX_POST_BATCH_BYTES);
        assert!(post::encode(&next).is_ok());
        assert!(pending.is_none());
        assert!(rx.try_recv().is_err());
    }

    /// The count cap also leaves the first excess record for the next request.
    #[test]
    fn a_record_past_the_post_count_cap_is_preserved() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        for id in 0..=MAX_POST_BATCH_RECORDS {
            tx.send(vec![id as u8]).unwrap();
        }
        let mut batch = vec![rx.try_recv().unwrap()];
        let mut bytes = batch[0].len() + 4;
        let mut pending = None;
        fill_post_batch(&mut batch, &mut bytes, &mut pending, &mut rx);
        assert_eq!(batch.len(), MAX_POST_BATCH_RECORDS);
        assert!(bytes <= MAX_POST_BATCH_BYTES);
        let extra = rx.try_recv().expect("the excess record must remain queued");
        assert_eq!(extra, vec![MAX_POST_BATCH_RECORDS as u8]);
        assert!(post::encode(&batch).is_ok());
        assert!(post::encode(&[extra]).is_ok());
        assert!(rx.try_recv().is_err());
    }

    /// A record the previous batch could not fit is older than anything that
    /// arrived afterwards, so it must lead the next request — and it must not
    /// wait for a new uplink item, which may never come while SSE is healthy.
    #[test]
    fn a_retained_record_leads_the_next_batch_without_waiting() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(vec![2]).unwrap();
        tx.send(vec![3]).unwrap();
        let mut pending = Some(vec![1]);

        let batch = retained_post_batch(&mut pending, &mut rx)
            .expect("there is a retained record")
            .expect("it fits a batch");
        assert_eq!(
            batch,
            vec![vec![1], vec![2], vec![3]],
            "the retained record is the oldest and must go first"
        );
        assert!(pending.is_none());

        // With no retained record the carrier waits for new work instead of
        // building an empty batch, so it cannot block on a record it never sent.
        assert!(retained_post_batch(&mut pending, &mut rx).is_none());
    }

    /// A retained record that cannot fit any batch ends the carrier rather than
    /// being retried forever.
    #[test]
    fn an_unfittable_retained_record_is_reported() {
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let mut pending = Some(vec![0u8; MAX_POST_BATCH_BYTES + 1]);
        let outcome = retained_post_batch(&mut pending, &mut rx).expect("a retained record");
        assert!(outcome.is_err(), "an unfittable record must be reported");
        assert!(
            pending.is_none(),
            "the carrier is ending, so the record is not left for a retry"
        );
    }

    fn session() -> BoundSession {
        BoundSession {
            hub_id: "hub-a".to_string(),
            node_id: "node-a".to_string(),
            session_id: [1u8; 16],
            session_epoch: [2u8; 16],
            bind_key: [3u8; 32],
        }
    }

    /// Answers one HTTP/1.1 request with `body`, then returns.
    async fn answer_one_request(listener: tokio::net::TcpListener, body: Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut socket, _) = listener.accept().await.expect("a connection");
        // Reading exactly the request head is enough: the probe's body is empty.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match socket.read(&mut byte).await {
                Ok(0) | Err(_) => return,
                Ok(_) => head.push(byte[0]),
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.write_all(&body).await;
        let _ = socket.flush().await;
    }

    /// DESIGN.md section 5.5 with section 6.2: the authenticated health probe is
    /// an ordinary bound `POST /m`, so the Hub may answer it with the session's
    /// queued downlink and remove those records from its own queue. A probe that
    /// looked only at the status code would therefore destroy real bytes, so the
    /// records it received must come back to the caller.
    #[tokio::test]
    async fn the_health_probe_returns_the_records_its_answer_carried() {
        let envelope = vec![0x42_u8; 24];
        let body = post::encode(std::slice::from_ref(&envelope)).expect("a carrier batch");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let addr = listener.local_addr().expect("a bound address");
        let serving = tokio::spawn(answer_one_request(listener, body));

        let transport = HttpTransport {
            client: HttpTransportFactory::new().client().expect("a client"),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(5),
        };
        let records = transport
            .health(session())
            .await
            .expect("the probe must succeed");
        assert_eq!(
            records,
            vec![envelope],
            "records the answer carried must reach the session, not be dropped"
        );
        serving.await.expect("the test server finished");
    }

    /// An answer with no records is still a healthy probe, and yields nothing.
    #[tokio::test]
    async fn a_health_probe_with_an_empty_answer_returns_no_records() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let addr = listener.local_addr().expect("a bound address");
        let serving = tokio::spawn(answer_one_request(listener, Vec::new()));

        let transport = HttpTransport {
            client: HttpTransportFactory::new().client().expect("a client"),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(5),
        };
        assert!(transport.health(session()).await.unwrap().is_empty());
        serving.await.expect("the test server finished");
    }
}
