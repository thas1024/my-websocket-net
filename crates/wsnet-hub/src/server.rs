//! Carrier endpoints (DESIGN.md sections 4.3, 4.4, 9.1, 11).
//!
//! Section 11 fixes the paths nginx forwards: `POST /m`, `GET /e`, `GET /w`, and
//! one exact location per configured profile. Everything else belongs to the site,
//! including a real 404 (section 6.5).
//!
//! The stage rule of section 9.1 is enforced structurally here rather than by
//! discipline:
//!
//! * before an upgrade or before SSE headers, a failure is
//!   [`Hub::http_failure_response`], the deployment's ordinary failure page;
//! * after a WebSocket upgrade, a failure is a valid Close whose code comes from
//!   `Site::failure(FailureStage::WsPreAuth)`, and no HTTP bytes are ever written
//!   again;
//! * after SSE headers, the stream only ever emits bounded SSE events.
//!
//! Two carrier details are worth calling out because the design does not fix them:
//!
//! * The WebSocket bootstrap phase carries the `Auth` record as a **hex Text**
//!   frame. Section 4.4 says the unauthenticated peer sends "一次 Auth Text" and
//!   that the carrier switches to Binary only after success, but a record's
//!   framing is binary, so the Text payload needs an encoding; lowercase hex keeps
//!   the frame valid UTF-8 without adding a dependency to the wire contract.
//! * `GET /e` and `GET /w` are bound to a session with the same `BindProof` as
//!   `POST /m`, with an empty body hash, as section 4.4 requires ("空 body hash").

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, Response as HttpResponse, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use http_body::Body as HttpBody;
// `SinkExt` is deliberately NOT imported: the accounted route drives the whole
// unsplit socket through `Sink::poll_ready`/`WsFrameHandoff`, and an unused
// import here would fail the strict all-target lint gate.
use futures_util::sink::Sink;
use futures_util::StreamExt;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast::Receiver;
use wsnet_limits::{
    CARRIER_GRACE_SECS, KEEPALIVE_INTERVAL_SECS, MAX_HTTP_BODY, MAX_POST_BATCH_BYTES,
    MAX_POST_BATCH_RECORDS, WS_AUTH_DEADLINE_SECS,
};
use wsnet_protocol::Record;
use wsnet_session::OutboundPayload;
use wsnet_site::Response as SiteResponse;
use wsnet_transport::{ws as ws_carrier, Carrier};

use crate::bind::{body_hash, BIND_PROOF_HEADER};
use crate::business::{
    drain_accounted_sse, drain_accounted_ws, prepare_accounted_post, LeasedPostBody, RouteKind,
    RouteNomination, WsDrainReport, MAX_ACCOUNTED_BATCH_BYTES, MAX_ACCOUNTED_BATCH_RECORDS,
};
use crate::guard::{ResponsePermit, UnauthenticatedConnection};
use crate::hub::{handshake_budget, Hub, HubTaskKind};
use crate::session::{DownlinkSubscriberPermit, SharedSession};

/// Builds the endpoint router (section 11).
pub(crate) fn router(hub: &Arc<Hub>) -> Router {
    let mut router: Router<Arc<Hub>> = Router::new()
        .route("/m", post(post_carrier))
        .route("/e", get(sse_carrier))
        .route("/w", get(websocket_carrier));
    for (path, _) in hub.profiles().entries() {
        router = router.route(path, post(post_carrier));
    }
    router.fallback(site_fallback).with_state(Arc::clone(hub))
}

// ---------------------------------------------------------------------------
// POST carriers
// ---------------------------------------------------------------------------

/// `POST /m` and every configured profile path.
///
/// One handler serves all of them, because section 6.4's profile paths differ from
/// `/m` only in their encoding: the authentication rules, the binding rules, and
/// the stage behaviour must not be able to drift apart per path.
async fn post_carrier(
    State(hub): State<Arc<Hub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let path = request.uri().path().to_string();
    let headers = request.headers().clone();
    let carrier = hub.carrier_for_path(&path);

    // R13 E1: every POST — bound or not — takes the process-wide body-read
    // charge and the socket-peer pre-auth charge *before* one body byte is
    // collected. A `BindProof` header cannot be verified until the body hash
    // exists, so branching on the header first would leave a free 1 MiB read per
    // forged request; admission cannot be deferred to the authenticated path.
    let _body_read = match hub.begin_body_read() {
        Ok(permit) => permit,
        Err(refusal) => {
            tracing::debug!(
                path = %path,
                refusal = ?refusal,
                "refusing a POST: the process entry budget is full"
            );
            return http_failure(&hub, "POST");
        }
    };
    let mut preauth = match hub.begin_unauthenticated(peer.ip()) {
        Ok(guard) => Some(guard),
        Err(error) => {
            tracing::debug!(
                path = %path,
                reason = ?error,
                "refusing a POST: the source budget is full"
            );
            return http_failure(&hub, "POST");
        }
    };

    // Bound the request body before decoding anything (sections 4.1 and 9.2), and
    // bound how long an unauthenticated peer may take to deliver it. The charge
    // above is already held, so the deadline is covered by the same accounting.
    let body = match tokio::time::timeout(
        handshake_budget(),
        axum::body::to_bytes(request.into_body(), MAX_HTTP_BODY),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return http_failure(&hub, "POST"),
        Err(_) => {
            // The existing 5 s handshake deadline, counted rather than retimed.
            hub.note_body_timeout();
            return http_failure(&hub, "POST");
        }
    };

    hub.reap_expired_sessions();

    match headers
        .get(BIND_PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        Some(proof) => {
            let entry = match hub.verify_binding("POST", &path, proof, body_hash(&body)) {
                Ok(entry) => entry,
                Err(error) => {
                    tracing::debug!(reason = %error.reason(), "refusing a bound carrier request");
                    return http_failure(&hub, "POST");
                }
            };
            // The request is authenticated now, so section 9.2's *unauthenticated*
            // source budget no longer applies to it; the whole body read that
            // preceded this point was charged.
            drop(preauth.take());
            if !entry.note_post_carrier() {
                return http_failure(&hub, "POST");
            }
            // R08 repair-3 admission, taken BEFORE this request subscribes or decodes
            // anything: an authenticated POST is one of `MAX_IN_FLIGHT_DATA_POSTS`
            // concurrent data subscribers, and the permit is held for the whole
            // request so the fan-out receiver count cannot exceed the enforced bound.
            // A refusal is the deployment's ordinary failure appearance, never a
            // silent extra receiver.
            let Some(_subscriber) = entry.admit_data_post_subscriber() else {
                tracing::debug!(
                    session = %hex::encode(entry.session_id),
                    "refusing an authenticated POST: the session's data POST subscriber slots are full"
                );
                return http_failure(&hub, "POST");
            };
            schedule_session_close_if_idle(Arc::downgrade(&hub), Arc::clone(&entry));
            let envelopes = match carrier.decode(&body) {
                Ok(envelopes) => envelopes,
                Err(error) => {
                    tracing::debug!(%error, "refusing a malformed carrier batch");
                    return http_failure(&hub, "POST");
                }
            };
            // Subscribe before feeding, so a reply produced by this batch is still
            // in the fan-out when the response is assembled.
            let mut downlink = entry.downlink.subscribe();
            // The POST response is not a carrier proof: this path already owns its
            // request, so the receipt is not consulted here.
            let _ = hub.feed_records(&entry, &envelopes);
            if entry.retained_post_overflowed() || entry.accounted_backlog_overflowed() {
                // Section 7.5 treats the budget as a limit: an overflowing
                // response-only queue or accounted business backlog fails the
                // session explicitly instead of pretending the discarded records
                // were delivered.
                tracing::warn!(
                    session = %hex::encode(entry.session_id),
                    "a bounded downlink queue exceeded its budget; closing the session"
                );
                hub.close_session(
                    &entry.session_id,
                    &entry.epoch,
                    "response-only downlink overflow",
                );
                return http_failure(&hub, "POST");
            }
            // Single-primary typed route (task15/C): when this session owns
            // accounted business items, exactly one ready carrier drains them. This
            // authenticated POST response is that route for the duration of the
            // request; the response body's first DATA handoff is the charge point,
            // and a body that is dropped, cancelled or refused hands its items
            // straight back to the session backlog with zero start and zero charge.
            if !entry.accounted_backlog_is_empty() {
                let route = entry.nominate_route(RouteKind::PostResponse);
                let items = entry.take_accounted_batch(
                    route,
                    MAX_ACCOUNTED_BATCH_RECORDS,
                    MAX_ACCOUNTED_BATCH_BYTES,
                );
                if !items.is_empty() {
                    match prepare_accounted_post(
                        &entry,
                        entry.handle.submission(),
                        carrier,
                        route,
                        items,
                    ) {
                        // The body keeps the route for its whole lifetime and
                        // releases it (and any unstarted copy) on drop.
                        Ok(body) => return accounted_carrier_response(carrier, body),
                        Err(items) => {
                            entry.requeue_accounted(items);
                            entry.release_route(route);
                        }
                    }
                } else {
                    entry.release_route(route);
                }
            }
            // Records retained while no carrier was subscribed are older than
            // anything this batch produced, so they go out first.
            let mut batch: Vec<OutboundPayload> = Vec::new();
            let mut wire_bytes = 0usize;
            entry.take_retained_post(&mut batch, &mut wire_bytes);
            drain_downlink(&entry, &mut downlink, &mut batch, &mut wire_bytes);
            owned_carrier_response(carrier, batch)
        }
        None => {
            // Section 9.2's per-source budget covers unauthenticated connections.
            // The charge was already taken before the body read; moving it into
            // this arm's binding holds it for the whole unauthenticated request,
            // so the per-source cap covers the read as well as the decode and
            // nothing is charged twice here.
            let _source = preauth.take().expect("charged before the body read");
            // Section 4.4: the unauthenticated mode accepts exactly one `Auth`.
            let envelopes = match carrier.decode(&body) {
                Ok(envelopes) if envelopes.len() == 1 => envelopes,
                _ => return http_failure(&hub, "POST"),
            };
            let record = match Record::decode(&envelopes[0]) {
                Ok(record) => record,
                Err(_) => return http_failure(&hub, "POST"),
            };
            match hub.authenticate(&record, peer.ip()) {
                Ok(success) => match success.authok.encode() {
                    Ok(encoded) => carrier_response(carrier, vec![encoded]),
                    Err(_) => http_failure(&hub, "POST"),
                },
                Err(error) => {
                    // The variant is logged locally and never leaves the process:
                    // section 9.1 requires one appearance for all of them.
                    tracing::debug!(reason = %error.detail(), "refusing an authentication bootstrap");
                    http_failure(&hub, "POST")
                }
            }
        }
    }
}

/// Appends at most one carrier batch of queued downlink records to `batch`.
///
/// A record that does not fit the remaining batch budget is handed back to the
/// session's retained queue rather than dropped: consuming it and then breaking
/// would lose exactly the record that overflowed, and delivery is not confirmation
/// anyway (section 7.3).
fn drain_downlink(
    entry: &SharedSession,
    downlink: &mut Receiver<OutboundPayload>,
    batch: &mut Vec<OutboundPayload>,
    wire_bytes: &mut usize,
) {
    while let Ok(envelope) = downlink.try_recv() {
        let framed = envelope.len() + 4;
        if batch.len() >= MAX_POST_BATCH_RECORDS
            || wire_bytes.saturating_add(framed) > MAX_POST_BATCH_BYTES
        {
            entry.retain_post(envelope);
            return;
        }
        *wire_bytes += framed;
        batch.push(envelope);
    }
}

fn owned_carrier_response(carrier: Carrier, envelopes: Vec<OutboundPayload>) -> Response {
    let source_bytes: Vec<Vec<u8>> = envelopes
        .iter()
        .map(|payload| payload.as_bytes().to_vec())
        .collect();
    match carrier.encode(&source_bytes) {
        Ok(bytes) => {
            let payload = OutboundPayload::encoded(bytes, envelopes);
            match HttpResponse::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, content_type(carrier))
                .header(CACHE_CONTROL, "no-store")
                .body(Body::from(payload.into_bytes()))
            {
                Ok(response) => response,
                Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
            }
        }
        Err(error) => {
            tracing::warn!(%error, "cannot encode a carrier response");
            plain(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn carrier_response(carrier: Carrier, envelopes: Vec<Vec<u8>>) -> Response {
    match carrier.encode(&envelopes) {
        Ok(bytes) => build(StatusCode::OK, content_type(carrier), "no-store", bytes),
        Err(error) => {
            tracing::warn!(%error, "cannot encode a carrier response");
            plain(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// Wraps one already-frozen accounted body in the authenticated POST response.
///
/// The bytes are the immutable carrier framing the core signed; nothing here
/// re-encodes, prunes or copies them into a `Vec`, and the body owns the logical
/// items until its first DATA handoff.
fn accounted_carrier_response(carrier: Carrier, body: LeasedPostBody) -> Response {
    match HttpResponse::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type(carrier))
        .header(CACHE_CONTROL, "no-store")
        .body(Body::new(body))
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

const fn content_type(carrier: Carrier) -> &'static str {
    match carrier {
        Carrier::Post => "application/octet-stream",
        Carrier::JsonProfile => "application/json",
        Carrier::HtmlProfile => "text/html; charset=utf-8",
        Carrier::CssProfile => "text/css; charset=utf-8",
        Carrier::JsProfile => "application/javascript",
        // The downlink carries no SSE or WebSocket body from this handler.
        Carrier::Sse | Carrier::Ws => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// SSE downlink
// ---------------------------------------------------------------------------

/// `GET /e`: the SSE downlink (sections 4.3, 4.4, 6.2).
///
/// The response head is returned immediately and the body is a stream, so nginx'
/// `proxy_buffering off` has something to flush: the first item is an SSE comment
/// that also proves to a client that the subscription is live.
async fn sse_carrier(State(hub): State<Arc<Hub>>, headers: HeaderMap) -> Response {
    let Some(proof) = headers
        .get(BIND_PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return http_failure(&hub, "GET");
    };
    // A subscription has no body, so the proof's body hash is the hash of nothing.
    let entry = match hub.verify_binding("GET", "/e", proof, body_hash(b"")) {
        Ok(entry) => entry,
        Err(error) => {
            tracing::debug!(reason = %error.reason(), "refusing an SSE subscription");
            return http_failure(&hub, "GET");
        }
    };
    let Some(generation) = entry.claim_sse_owner() else {
        return http_failure(&hub, "GET");
    };
    // R08 repair-3: the control subscriber slot is taken before `sse_body`
    // subscribes, and the permit travels inside the stream state so the receiver is
    // dropped before the slot is released (a tuple drops in declaration order).
    let Some(subscriber) = entry.admit_control_subscriber() else {
        if entry.release_sse_owner(generation) {
            schedule_session_close_if_idle(Arc::downgrade(&hub), Arc::clone(&entry));
        }
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            "refusing an SSE subscription: the session's control subscriber slots are full"
        );
        return http_failure(&hub, "GET");
    };
    // An authenticated, live subscription is a ready delivery route. It takes the
    // route only when no other carrier owns it, so a subscription that starts while
    // a POST response or WebSocket is mid-delivery does not yank that route; the
    // body reclaims it later through the same free-route path.
    let route = entry.acquire_route_if_free(RouteKind::Sse);
    match HttpResponse::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-store")
        // A reverse proxy must not buffer an events stream (section 11).
        .header("x-accel-buffering", "no")
        .body(sse_body(
            Arc::clone(&hub),
            entry,
            subscriber,
            generation,
            route,
        )) {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Releases an SSE generation and lets the same-session carrier grace expire.
struct SseOwnerGuard {
    hub: Arc<Hub>,
    entry: SharedSession,
    generation: u64,
    /// The delivery route this subscription currently holds, if any.
    route: Option<RouteNomination>,
}

impl Drop for SseOwnerGuard {
    fn drop(&mut self) {
        if let Some(route) = self.route {
            self.entry.release_route(route);
        }
        if self.entry.release_sse_owner(self.generation) {
            schedule_session_close_if_idle(Arc::downgrade(&self.hub), Arc::clone(&self.entry));
        }
    }
}

/// Closes a session only after its last carrier has been absent for one grace.
fn schedule_session_close_if_idle(hub: Weak<Hub>, entry: SharedSession) {
    if !entry.arm_close_timer() {
        return;
    }
    let Some(task) = hub
        .upgrade()
        .map(|active_hub| active_hub.track_task(HubTaskKind::CarrierGraceTimer))
    else {
        return;
    };
    tokio::spawn(async move {
        let _task = task;
        tokio::time::sleep(Duration::from_secs(CARRIER_GRACE_SECS)).await;
        loop {
            // A refreshed POST or owner-release deadline needs only its remaining
            // wait, not another complete grace after that wait has elapsed.
            let Some(active_hub) = hub.upgrade() else {
                return;
            };
            match entry.mark_closed_if_idle() {
                None => return,
                Some(remaining) if !remaining.is_zero() => {
                    drop(active_hub);
                    tokio::time::sleep(remaining).await;
                }
                Some(_) => {
                    active_hub.close_session(
                        &entry.session_id,
                        &entry.epoch,
                        "carrier grace expired",
                    );
                    return;
                }
            }
        }
    });
}

/// The SSE body: bounded events from the session's downlink fan-out.
fn sse_body(
    hub: Arc<Hub>,
    entry: SharedSession,
    subscriber: DownlinkSubscriberPermit,
    generation: u64,
    route: Option<RouteNomination>,
) -> Body {
    let downlink = entry.downlink.subscribe();
    let guard = SseOwnerGuard {
        hub,
        entry: Arc::clone(&entry),
        generation,
        route,
    };
    let closed = entry.handle.subscribe_submission_closed();
    // Subscribed BEFORE the body's first drain, so the route readiness this body
    // waits on cannot be consumed by another carrier and cannot be missed between
    // its own ownership check and its park.
    let readiness = entry.route_readiness();
    let state = (
        entry, downlink, subscriber, generation, false, guard, closed, readiness,
    );
    Body::from_stream(futures_util::stream::unfold(
        state,
        |(
            entry,
            mut downlink,
            subscriber,
            generation,
            started,
            mut guard,
            mut closed,
            mut readiness,
        )| async move {
            // Idle terminal propagation only; a returned DATA frame is not quiesced.
            if *closed.borrow_and_update() || entry.is_closed() || !entry.owns_sse(generation) {
                return None;
            }
            if !started {
                return Some((
                    Ok::<Bytes, Infallible>(Bytes::from_static(b": connected\n\n")),
                    (
                        entry, downlink, subscriber, generation, true, guard, closed, readiness,
                    ),
                ));
            }
            loop {
                if !entry.owns_sse(generation) || entry.is_closed() {
                    return None;
                }
                // A fresh snapshot BEFORE the readiness re-check and the drain: a
                // publication that lands from here on is observed by `changed`, and
                // one that landed earlier is already visible to this drain.
                readiness.mark_seen();
                // Reclaim delivery only if it is free: a superseded or exited route
                // wakes this body, and this is where the subscription takes it back.
                let held = guard.route;
                if !matches!(held, Some(route) if entry.route_is_current(route)) {
                    guard.route = entry.acquire_route_if_free(RouteKind::Sse);
                }
                if let Some(route) = guard.route {
                    if let Some(event) = drain_accounted_sse(&entry, route) {
                        return Some((
                            Ok(Bytes::from(event)),
                            (
                                entry, downlink, subscriber, generation, true, guard, closed,
                                readiness,
                            ),
                        ));
                    }
                }
                tokio::select! {
                    biased;
                    change = closed.changed() => {
                        if change.is_err() || *closed.borrow_and_update() {
                            return None;
                        }
                    }
                    message = downlink.recv() => match message {
                        Ok(envelope) => match wsnet_transport::sse::encode(&[envelope.as_bytes().to_vec()]) {
                            Ok(bytes) => return Some((
                                Ok(OutboundPayload::encoded(bytes, vec![envelope]).into_bytes()),
                                (entry, downlink, subscriber, generation, true, guard, closed, readiness),
                            )),
                            Err(error) => {
                                tracing::debug!(%error, "dropping an unencodable SSE event");
                                continue;
                            }
                        },
                        Err(RecvError::Lagged(missed)) => {
                            tracing::warn!(
                                session = %hex::encode(entry.session_id),
                                missed,
                                "the SSE carrier fell behind the downlink; ending it"
                            );
                            return None;
                        }
                        Err(RecvError::Closed) => return None,
                    },
                    change = readiness.changed() => {
                        // The session itself is gone when the sender is dropped;
                        // waiting again would spin.
                        if change.is_err() {
                            return None;
                        }
                        continue;
                    }
                    () = tokio::time::sleep(Duration::from_secs(KEEPALIVE_INTERVAL_SECS)) => {
                        return Some((
                            Ok(Bytes::from_static(b": keep-alive\n\n")),
                            (entry, downlink, subscriber, generation, true, guard, closed, readiness),
                        ))
                    }
                }
            }
        },
    ))
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

/// `GET /w`: a WebSocket upgrade (section 4.4).
///
/// A bound upgrade, one that carries a valid `BindProof`, switches straight to
/// Binary records. An unbound upgrade is the bootstrap form: the peer has five
/// seconds to send one `Auth` as a Text frame, and only then does the carrier
/// accept records at all.
async fn websocket_carrier(
    State(hub): State<Arc<Hub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let bound = match headers
        .get(BIND_PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        Some(proof) => match hub.verify_binding("GET", "/w", proof, body_hash(b"")) {
            Ok(entry) => Some(entry),
            Err(error) => {
                tracing::debug!(reason = %error.reason(), "refusing a websocket upgrade");
                return http_failure(&hub, "GET");
            }
        },
        None => None,
    };

    let guard = if bound.is_some() {
        None
    } else {
        match hub.begin_unauthenticated(peer.ip()) {
            Ok(guard) => Some(guard),
            Err(_) => return http_failure(&hub, "GET"),
        }
    };

    // R08 repair-3: state the frame/message admission explicitly instead of
    // inheriting tokio-tungstenite's 64 MiB message / 16 MiB frame defaults. The
    // largest legal carrier body (`MAX_POST_BATCH_BYTES`) admits every existing legal
    // wire frame, so the decoder's pre-decode holding is a shipped finite bound; no
    // protocol size is reduced to make a residence figure smaller.
    upgrade
        .max_message_size(MAX_POST_BATCH_BYTES)
        .max_frame_size(MAX_POST_BATCH_BYTES)
        .on_upgrade(move |socket| run_socket(hub, socket, bound, peer, guard))
}

/// One wake source for the unsplit WebSocket owner task.
enum WsIo {
    /// A frame (or the end of the socket) arrived from the peer.
    Incoming(Option<Result<Message, axum::Error>>),
    /// The accounted sink is writable again.
    Writable,
    /// The sink reported a terminal write error.
    WriteFailed,
    /// A charged frame's owed native flush left the transport buffer.
    Flushed,
}

/// What the WebSocket owner task woke for.
enum WsReady {
    /// Socket-side readiness or an inbound frame.
    Io(WsIo),
    /// One legacy fan-out record is waiting for this carrier.
    Downlink(Result<OutboundPayload, RecvError>),
}

/// Waits until the WebSocket has an inbound frame, or — when `await_write` is
/// set — until its transport reports itself writable again.
///
/// A `tokio-tungstenite` sink registers the polling task's waker when it is not
/// ready, so a full write buffer resumes this task exactly when the transport
/// drains. That is the readiness path the accounted route needs now that live
/// business no longer travels over the legacy fan-out: before this, a Pending
/// native start could only be retried by unrelated incoming or legacy traffic.
///
/// When `flush_owed` is set, the FIRST thing polled is the transport's OWN flush
/// of a frame that was already accepted and charged. `poll_flush` maps
/// `WouldBlock` to `Pending` and registers this task's write waker, so this is a
/// real bounded wait: it never re-sends the frame, never re-charges it and never
/// spins (the sink's `poll_ready` shortcut must not be used here, because
/// `start_send` leaves `ready == true` even while the buffer is still blocked).
async fn wait_ws_io(socket: &mut WebSocket, await_write: bool, flush_owed: bool) -> WsIo {
    futures_util::future::poll_fn(|cx| {
        if flush_owed {
            match Pin::new(&mut *socket).poll_flush(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(WsIo::Flushed),
                Poll::Ready(Err(_)) => return Poll::Ready(WsIo::WriteFailed),
                Poll::Pending => {}
            }
        }
        if let Poll::Ready(incoming) = socket.poll_next_unpin(cx) {
            return Poll::Ready(WsIo::Incoming(incoming));
        }
        if await_write {
            match Pin::new(&mut *socket).poll_ready(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(WsIo::Writable),
                Poll::Ready(Err(_)) => return Poll::Ready(WsIo::WriteFailed),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// Sleeps until the budget's own finite next self-change instant. The arm is
/// guarded by `Option::is_some`, so `None` waits forever rather than inventing a
/// deadline; no refill, lifetime reset or fabricated credit is ever created.
async fn wait_budget_deadline(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => futures_util::future::pending::<()>().await,
    }
}

/// Whether this round must arm the read-only budget-change watch AND its finite
/// next-self-change deadline.
///
/// Only a real budget refusal arms them. A generic transport `Refused` round may
/// have published a budget change through its OWN rollback (a refused start
/// returns its reservation), so arming the watch there would wake on that
/// self-publication and hot-reenter the very same native refusal without waiting
/// for any transport change. `report` is re-derived every round, so a transport
/// refusal also clears the deadline instead of waiting on a stale one; its real
/// waits remain transport readiness, terminal close, route wake and revocation.
pub(crate) fn budget_wake_armed(report: WsDrainReport) -> bool {
    matches!(report, WsDrainReport::BudgetRefused)
}

async fn run_socket(
    hub: Arc<Hub>,
    mut socket: WebSocket,
    bound: Option<SharedSession>,
    peer: SocketAddr,
    guard: Option<UnauthenticatedConnection>,
) {
    // The whole socket stays unsplit: the accounted route hands frames to the
    // inner transport sink directly and then drives that transport's OWN flush
    // outside the sender gate (`tokio-tungstenite` 0.24 queues inside
    // `start_send` and only writes the buffer on `poll_flush`), so the outer
    // `SplitSink` slot is never charged as if a queue insertion were a physical
    // submission. Reading and writing alternate inside one owner task instead of
    // borrowing two halves at once.
    let is_bound_carrier = bound.is_some();
    let (entry, generation) = match bound {
        Some(entry) => {
            // A bound upgrade — the session's carrier after `bind`, or a liveness
            // probe presenting the same `BindProof` — never owns the session. Only
            // the socket that *authenticated* it does, which is what lets a probe
            // come and go without tearing down the session it was checking, and
            // what matches section 6.2's model of several carriers on one session.
            (entry, None)
        }
        None => match bootstrap_auth(&hub, &mut socket, peer).await {
            Some(entry) => {
                // The connection is no longer unauthenticated, so it stops
                // consuming section 9.2's unauthenticated budget. This socket
                // created the session, so its end is what releases it.
                drop(guard);
                let Some(generation) = entry.claim_ws_owner() else {
                    return;
                };
                (entry, Some(generation))
            }
            None => {
                close_with_site(&hub, &mut socket).await;
                return;
            }
        },
    };

    // R08 repair-3 control-subscriber admission: taken before the fan-out receiver
    // exists, before any route nomination, and held for the whole socket, so an
    // unproven probe or a superseded generation cannot become an unaccounted extra
    // receiver. Refusal ends this socket (an optional owner generation is released
    // first) instead of subscribing beyond the enforced bound.
    let Some(_subscriber) = entry.admit_control_subscriber() else {
        if let Some(generation) = generation {
            // The same lifecycle a normal owner exit has: the grace deadline is
            // armed so a session whose only carrier was refused here still ends.
            if entry.release_ws_owner(generation) {
                schedule_session_close_if_idle(Arc::downgrade(&hub), Arc::clone(&entry));
            }
        }
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            "refusing a websocket carrier: the session's control subscriber slots are full"
        );
        return;
    };

    // The authenticated subscription barrier: only a carrier that has exchanged
    // the bootstrap Auth/AuthOk (or presented a verified BindProof) may become the
    // session's single nominated business route. HTTP 101, a local flush and a Pong
    // are never used as that barrier.
    //
    // The socket that AUTHENTICATED the session starts as the route, so a peer
    // that keeps using its bootstrap socket for records is served immediately.
    // A bound upgrade does not: it presents the same `BindProof` as a liveness
    // probe, and the peer only ever reads a probe. A bound socket therefore earns
    // delivery by feeding the Hub a sealed record the ENGINE authenticates and
    // accepts for THIS session — section 5.3's `Hello`/`HelloOk` barrier — not by
    // writing arbitrary Binary bytes. `waiting_for_carrier_proof` is that gate; it
    // is what stops a probe, or an unproven socket, from superseding the live
    // carrier and receiving records it will never read. The proof is read off the
    // `FeedReceipt` of the very `feed` call that consumes the frame, so nothing is
    // decrypted or replayed-twice and no failed frame can move the route.
    let mut waiting_for_carrier_proof = is_bound_carrier;
    let mut route = if is_bound_carrier {
        None
    } else {
        Some(entry.nominate_route(RouteKind::Ws))
    };
    let mut readiness = entry.route_readiness();
    let mut downlink = entry.downlink.subscribe();
    let mut closed = entry.handle.subscribe_submission_closed();
    // Subscribed BEFORE any drain, so a revocation that makes a refused item
    // unrunnable is observed rather than missed. Only armed when the last round
    // was refused by the sender gate rather than by transport writability.
    let mut revocation = entry.handle.subscribe_submission_revocation();
    // The read-only budget-change observer, also subscribed BEFORE any drain. It
    // carries no verdict and no grant: a woken waiter re-runs the fresh sender
    // gate, which stays the only admission authority. Only armed after a budget
    // refusal.
    let mut budget_change = entry.handle.subscribe_submission_budget();
    // A charged frame whose native flush is still owed. While this is set, no
    // further business is started: the owning task finishes the physical flush
    // first, and it never restarts or re-charges the frame.
    let mut flush_owed = false;
    loop {
        // Preserve owner cleanup below on initially-terminal and notified exits.
        // Pending LEGACY writes below remain unaudited: this is idle propagation.
        if *closed.borrow_and_update() || entry.is_closed() {
            break;
        }
        // A fresh readiness snapshot BEFORE the route re-check and the drain. A
        // publication that lands from here on is observed by `readiness.changed`;
        // one that landed before it is already visible to this drain. This is the
        // per-subscriber registration that replaces the shared single permit, so a
        // stale carrier can no longer consume the owner's only wake.
        readiness.mark_seen();
        // Decide this socket's delivery-route state before draining.
        //
        // A bound socket that has not yet shown itself to be the peer's carrier
        // takes nothing: it is a candidate probe. A bound socket that has earned
        // the route and lost it reclaims only a genuinely free one — a route a
        // superseding POST/SSE carrier still owns is not stolen here;
        // `release_route` wakes this task and the reclaim happens then.
        // `drain_accounted_ws` itself refuses to take anything under a nomination
        // that is no longer current.
        match route {
            Some(current) => {
                if !entry.route_is_current(current) {
                    route = if is_bound_carrier {
                        entry.acquire_route_if_free(RouteKind::Ws)
                    } else {
                        // The authenticating socket lost delivery to the peer's
                        // bound carrier. It stays the session's lifetime and never
                        // competes for business delivery again.
                        None
                    };
                }
            }
            None => {
                if is_bound_carrier && !waiting_for_carrier_proof {
                    route = entry.acquire_route_if_free(RouteKind::Ws);
                }
            }
        }
        // The owning task's waker, so a transport that is not writable registers
        // THIS task for readiness instead of a noop waker that can never wake it.
        // Taken with no lock held and before any native start.
        let waker = futures_util::future::poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
        // Drain any owned business item before waiting again. The native start runs
        // outside the session pump lock and outside every engine queue lock.
        //
        // Three refusals/owed states wait on three DIFFERENT genuine changes: a
        // transport that reported itself not writable resumes on socket write
        // readiness; a definite sender-gate refusal resumes on a revocation or
        // terminal change; a budget refusal ADDITIONALLY arms the budget's own real
        // change subscription AND its finite next-expiry deadline, because a pure
        // window exhaustion publishes nothing by itself. Those two budget arms are
        // exclusive to `BudgetRefused`: a generic transport `Refused` may publish a
        // budget change through its own rollback, so arming them there would wake
        // on that self-publication and hot-reenter the same refusal. A sink that
        // answers `Ready(Ok)` and then refuses is classified `Refused`, so this loop
        // cannot spin on its own willingness. An accepted frame whose native flush
        // is owed is finished by `wait_ws_io` before any further business.
        let report = if flush_owed {
            WsDrainReport::FlushPending
        } else if let Some(current) = route {
            let report = drain_accounted_ws(&entry, current, &mut socket, &waker);
            if matches!(report, WsDrainReport::FlushPending) {
                flush_owed = true;
            }
            report
        } else {
            // No delivery route: this socket only carries legacy fan-out and
            // control until the peer proves it is the data carrier.
            WsDrainReport::Drained
        };
        let await_write = matches!(report, WsDrainReport::TransportBlocked);
        // A definite sender-gate refusal (a classified transport error, revocation
        // or close) waits on a genuine revocation/terminal change; a transport that
        // reported itself not writable keeps its own readiness wait, and a
        // superseded route keeps the route wake.
        let await_change = matches!(
            report,
            WsDrainReport::Refused | WsDrainReport::BudgetRefused
        );
        // Only a real budget refusal arms the budget observer arms. A generic
        // transport refusal's own rollback can publish a budget change, and arming
        // on it would hot-reenter this same refusal. See [`budget_wake_armed`].
        let budget_armed = budget_wake_armed(report);
        // The finite, strictly future self-change instant of the shared budget, or
        // `None` when no self-driven change exists. Reading it is not a grant: it
        // expires samples under the same accounting lock and the retry still goes
        // through the fresh gate. No refill, lifetime reset or fabricated credit is
        // created, so real original/progress/close/revocation events remain the
        // wake whenever this is `None`. It is re-derived from THIS round, so a
        // generic refusal never waits on a deadline armed by an earlier round.
        let budget_deadline = if budget_armed {
            entry.handle.next_submission_budget_change()
        } else {
            None
        };
        // Only terminal observation is prioritized. Keep the original unbiased
        // live-direction scheduling, and do not put awaited sends below inside
        // a cancellable close-select future.
        let ready = tokio::select! {
            biased;
            change = closed.changed() => {
                if change.is_err() || *closed.borrow_and_update() {
                    break;
                }
                continue;
            }
            io = wait_ws_io(&mut socket, await_write, flush_owed) => WsReady::Io(io),
            message = downlink.recv() => WsReady::Downlink(message),
            change = readiness.changed() => {
                // A dropped sender means the session is gone; waiting again would
                // spin on the same error.
                if change.is_err() {
                    break;
                }
                continue;
            }
            change = revocation.changed(), if await_change => {
                if change.is_err() {
                    break;
                }
                continue;
            }
            change = budget_change.changed(), if budget_armed => {
                if change.is_err() {
                    break;
                }
                continue;
            }
            () = wait_budget_deadline(budget_deadline), if budget_deadline.is_some() => continue,
        };
        match ready {
            WsReady::Io(WsIo::Incoming(incoming)) => match incoming {
                Some(Ok(Message::Binary(bytes))) => {
                    // The frame is fed FIRST and the barrier reads what that
                    // ingestion actually established. `feed_records` returns a
                    // receipt that is true only for an envelope this engine
                    // authenticated under THIS session's receive key and then
                    // accepted (or explicitly answered as an unknown stream):
                    // arbitrary bytes, a forgery, a cross-session envelope, a
                    // duplicate and a full event FIFO all leave it false. So a
                    // bound socket — the same `BindProof` form a read-only liveness
                    // probe uses — earns the session's single delivery route only
                    // by proving it is the peer's real carrier with an accepted
                    // sealed record (section 5.3's `Hello`/`HelloOk` barrier), not
                    // by writing any one Binary frame. HTTP 101, a Pong and a local
                    // flush were never part of this gate.
                    //
                    // The frame is decrypted exactly once: the receipt is read off
                    // the same `feed` call, so replay/dedup state is consumed once.
                    // A frame that fails the proof is dropped by the engine and
                    // does NOT nominate, release or close anything: an unproven or
                    // malformed probe can neither steal an established route nor
                    // end the session it was checking.
                    let proving = waiting_for_carrier_proof;
                    let receipt = hub.feed_records(&entry, &[bytes]);
                    if proving && receipt.authenticated_record() {
                        waiting_for_carrier_proof = false;
                        route = Some(entry.nominate_route(RouteKind::Ws));
                    }
                }
                Some(Ok(Message::Ping(payload))) => {
                    if socket.send(Message::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Text(_))) => {
                    // Section 4.4: Binary is the only record carrier after the
                    // bootstrap, so a Text record is a protocol violation.
                    close_with_site(&hub, &mut socket).await;
                    break;
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
            },
            // The transport became writable: retry the accounted drain. This is
            // the readiness path that no longer depends on unrelated incoming or
            // legacy fan-out traffic.
            WsReady::Io(WsIo::Writable) => continue,
            // The owed native flush of an already-charged frame finished; normal
            // business draining resumes without a second start of that frame.
            WsReady::Io(WsIo::Flushed) => {
                flush_owed = false;
                continue;
            }
            WsReady::Io(WsIo::WriteFailed) => break,
            WsReady::Downlink(message) => match message {
                Ok(envelope) => {
                    let bytes = envelope.as_bytes().to_vec();
                    if ws_carrier::decode_ref(&bytes).is_ok() {
                        let sent = socket.send(Message::Binary(bytes)).await;
                        // This holds the original shared allocation and its liability
                        // lease through the native websocket send/flush boundary.
                        drop(envelope);
                        if sent.is_err() {
                            break;
                        }
                    }
                }
                Err(RecvError::Lagged(missed)) => {
                    // Same rule as the SSE carrier: the fan-out is bounded, the
                    // design never retransmits on demand, and a gap the peer
                    // cannot see is worse than an explicit failure. Ending the
                    // socket ends the session when it is the owner, which is
                    // §5.3's "存量流 Reset" path.
                    tracing::warn!(
                        session = %hex::encode(entry.session_id),
                        missed,
                        "the websocket carrier fell behind the downlink; ending it"
                    );
                    break;
                }
                Err(RecvError::Closed) => break,
            },
        }
    }

    // A lost nomination must not leave the session believing this socket owns
    // delivery; anything this route had already taken was handed back by the drain.
    if let Some(current) = route {
        entry.release_route(current);
    }
    // Only the current owner may start session retirement. Keep the session through
    // §5.3's shared carrier grace so the existing streams can rebind; the delayed
    // close is protected by the Hub's session/epoch check against a newer lease.
    if generation.is_some_and(|generation| entry.release_ws_owner(generation)) {
        schedule_session_close_if_idle(Arc::downgrade(&hub), Arc::clone(&entry));
    }
}

/// The pre-authentication phase: one `Auth` Text frame inside the deadline.
async fn bootstrap_auth(
    hub: &Arc<Hub>,
    socket: &mut WebSocket,
    peer: SocketAddr,
) -> Option<SharedSession> {
    let deadline = Duration::from_secs(WS_AUTH_DEADLINE_SECS);
    let first = match tokio::time::timeout(deadline, socket.next()).await {
        Ok(Some(Ok(message))) => message,
        _ => return None,
    };
    let Message::Text(text) = first else {
        return None;
    };
    let bytes = hex::decode(text.trim()).ok()?;
    let record = Record::decode(&bytes).ok()?;
    let success = hub.authenticate(&record, peer.ip()).ok()?;
    hub.claim_candidate(&success.entry).ok()?;
    let encoded = success.authok.encode().ok()?;
    socket
        .send(Message::Text(hex::encode(encoded)))
        .await
        .ok()?;
    Some(success.entry)
}

/// Closes a WebSocket with the code the site's failure appearance specifies.
async fn close_with_site(hub: &Hub, socket: &mut WebSocket) {
    let code = hub.ws_failure_close_code();
    let frame = CloseFrame {
        code,
        reason: "".into(),
    };
    let _ = socket.send(Message::Close(Some(frame))).await;
}

// ---------------------------------------------------------------------------
// Site
// ---------------------------------------------------------------------------

/// Serves everything the carriers do not own, including a real 404 (section 6.5).
async fn site_fallback(State(hub): State<Arc<Hub>>, method: Method, uri: Uri) -> Response {
    match hub.site().route(uri.path()) {
        Some(response) => site_response(&hub, &response, method.as_str()),
        // A reserved path with no handler must still not be answered by the site,
        // so the deployment's failure appearance is used rather than a page.
        None => http_failure(&hub, method.as_str()),
    }
}

/// The deployment's ordinary pre-authentication failure appearance.
///
/// R13 E2: the failure appearance has its own 64-holder budget, independent of
/// the normal site's. The body is the Hub's immutable failure page, so the
/// appearance is byte-identical whether the budget admitted this response or not
/// — which is what keeps an over-budget failure from becoming a distinguishable
/// signal. When the budget is exhausted the response is still served, from that
/// one shared buffer, and `failure_refused` counts the over-budget event, so the
/// failure footprint stays bounded by 64 × 16 KiB plus the single page.
fn http_failure(hub: &Hub, method: &str) -> Response {
    let page = hub.failure_page();
    let body = if method.eq_ignore_ascii_case("HEAD") {
        Bytes::new()
    } else {
        page.body
    };
    let status = StatusCode::from_u16(page.status).unwrap_or(StatusCode::NOT_FOUND);
    match hub.begin_failure_response() {
        Ok(permit) => build_permitted(status, page.content_type, page.cache_control, body, permit),
        Err(refusal) => {
            tracing::debug!(
                refusal = ?refusal,
                "serving the ordinary failure appearance without a fresh charge: the failure budget is full"
            );
            build_bytes(status, page.content_type, page.cache_control, body)
        }
    }
}

/// Serves one site page, charged against the normal-site response budget.
///
/// The site body is a real per-request copy (`body_for_method(...).to_vec()`), so
/// this is the path whose bytes actually grow with concurrency: the charge is
/// taken *before* that copy is made. A refusal is answered with the deployment's
/// ordinary failure appearance — the stage-correct pre-auth answer — never with a
/// distinct overload signal and never with an unaccounted extra site body.
fn site_response(hub: &Hub, response: &SiteResponse, method: &str) -> Response {
    let permit = match hub.begin_site_response() {
        Ok(permit) => permit,
        Err(refusal) => {
            tracing::debug!(
                refusal = ?refusal,
                "refusing a site response: the normal-site response budget is full"
            );
            return http_failure(hub, method);
        }
    };
    build_permitted(
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::NOT_FOUND),
        response.content_type,
        response.cache_control,
        Bytes::from(response.body_for_method(method).to_vec()),
        permit,
    )
}

/// A bounded response body that keeps an entry-budget charge alive for exactly as
/// long as the bytes it accounts for.
///
/// Attaching the charge to the response's *extensions* would be wrong: hyper
/// moves those into `MessageHead` and drops them as soon as the head is encoded
/// (`hyper::proto::h1::conn::encode_head` keeps only `head.headers`), which is
/// before the body is written. Wrapping `axum::body::Body` would be wrong too,
/// because that type is not `Send` and `Body::new` requires it.
///
/// The charge therefore belongs to the **bytes**, not to the body wrapper: hyper
/// moves a data frame into its own write queue and drops the body as soon as the
/// frame ends (`hyper::proto::h1::dispatch::poll_write` clears the body on the last
/// frame, and `hyper::proto::h1::conn::write_body_and_end` puts that frame in the
/// write buffer), so a permit owned by the wrapper is released when the frame is
/// merely *queued*, not when the peer's socket has accepted it. `Bytes::from_owner`
/// keeps [`ChargedBodyBytes`] alive until the last clone of that queued frame is
/// dropped, so the charge spans the framework write queue and the kernel send
/// buffer: a peer that stops reading holds the charge, and a second peer's request
/// then takes the ordinary counted refusal. The boundary is still not delivery —
/// the charge ends when the Hub's own socket has accepted the bytes, not when the
/// peer has read them.
struct ChargedBodyBytes {
    bytes: Bytes,
    _permit: ResponsePermit,
}

impl AsRef<[u8]> for ChargedBodyBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct PermittedBytesBody {
    bytes: Option<Bytes>,
}

impl HttpBody for PermittedBytesBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        Poll::Ready(
            self.get_mut()
                .bytes
                .take()
                .map(|bytes| Ok(http_body::Frame::data(bytes))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.bytes.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match &self.bytes {
            Some(bytes) => http_body::SizeHint::with_exact(bytes.len() as u64),
            None => http_body::SizeHint::with_exact(0),
        }
    }
}

fn build(status: StatusCode, content_type: &str, cache_control: &str, body: Vec<u8>) -> Response {
    build_bytes(status, content_type, cache_control, Bytes::from(body))
}

/// Builds a response whose body owns `permit` for exactly its own lifetime.
fn build_permitted(
    status: StatusCode,
    content_type: &str,
    cache_control: &str,
    body: Bytes,
    permit: ResponsePermit,
) -> Response {
    match HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, cache_control)
        .body(Body::new(PermittedBytesBody {
            bytes: Some(Bytes::from_owner(ChargedBodyBytes {
                bytes: body,
                _permit: permit,
            })),
        })) {
        Ok(response) => response,
        // The response could not be built, so nothing is sent; the dropped body
        // releases the charge.
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn build_bytes(
    status: StatusCode,
    content_type: &str,
    cache_control: &str,
    body: Bytes,
) -> Response {
    match HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, cache_control)
        .body(Body::from(body))
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn plain(status: StatusCode) -> Response {
    HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
