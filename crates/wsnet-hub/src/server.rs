//! Carrier endpoints (DESIGN.md sections 4.3, 4.4, 9.1, 11).
//!
//! Section 11 fixes the paths nginx forwards: `POST /m`, `GET /api/stream`, `GET /w`, and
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
//! * `GET /api/stream` and `GET /w` are bound to a session with the same `BindProof` as
//!   `POST /m`, with an empty body hash, as section 4.4 requires ("空 body hash").

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LAST_MODIFIED, SET_COOKIE,
};
use axum::http::{HeaderMap, Method, Response as HttpResponse, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use http_body::Body as HttpBody;
// `SinkExt` is deliberately NOT imported: the accounted route drives the whole
// unsplit socket through `Sink::poll_ready`/`WsFrameHandoff`, and an unused
// import here would fail the strict all-target lint gate.
use futures_util::sink::Sink;
use futures_util::StreamExt;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::broadcast::Receiver;
use tokio_util::io::ReaderStream;
use wsnet_limits::{
    CARRIER_GRACE_SECS, MAX_HTTP_BODY, MAX_POST_BATCH_BYTES, MAX_POST_BATCH_RECORDS,
    WS_AUTH_DEADLINE_SECS,
};
use wsnet_protocol::Record;
use wsnet_session::OutboundPayload;
use wsnet_site::Response as SiteResponse;
use wsnet_transport::{ws as ws_carrier, Carrier};

use crate::assets;
use crate::bind::{body_hash, proof_from_cookie};
use crate::business::{
    drain_accounted_sse, drain_accounted_ws, prepare_accounted_post, LeasedPostBody, RouteKind,
    RouteNomination, WsDrainReport, MAX_ACCOUNTED_BATCH_BYTES, MAX_ACCOUNTED_BATCH_RECORDS,
};
use crate::enroll::MAX_ENROLL_BODY;
use crate::gate::{query_key, CARRIER_PROTOCOL, CARRIER_WS_PATH, ENTER_PATH};
use crate::guard::{ResponsePermit, UnauthenticatedConnection};
use crate::hub::{handshake_budget, Hub, HubTaskKind};
use crate::session::{DownlinkSubscriberPermit, SharedSession};

/// Builds the endpoint router (section 11).
pub(crate) fn router(hub: &Arc<Hub>) -> Router {
    let mut router: Router<Arc<Hub>> = Router::new()
        // `any` rather than `post`/`get`: a method mismatch must not produce a
        // `405`, because a `405` carries an `Allow` header and the sentence "this
        // path exists". The handlers check the method themselves and answer with
        // the ordinary failure appearance, which is the only refusal this
        // deployment is allowed to have.
        .route("/m", any(carrier_endpoint))
        .route("/api/stream", any(sse_carrier))
        .route("/ws", any(websocket_carrier));
    // The gate's one deliberate `401`. Registered here rather than left to the
    // fallback because a browser only shows its credential dialog for a `401`, and
    // the portal is unusable without one. It is *not* gated by the middleware
    // below — it is the door.
    if hub.gate().enter_active() {
        router = router.route(ENTER_PATH, get(gate_enter));
    }
    // §9.3's self-service enrollment. Behind the gate like everything else, which is
    // the whole reason the schema refuses to enable it without one.
    if hub.enrollment_enabled() {
        router = router
            .route("/enroll", post(enroll_request))
            .route("/enroll/*id", get(enroll_poll));
    }
    // §9.4's optional network view: who else is online. Behind the gate like
    // everything else, and absent unless the operator asked for it — the gate key
    // is shared, so a directory of live nodes is a decision, not a default.
    if hub.gate().peers_active() {
        router = router.route("/api/peers", get(peers));
    }
    for (path, _) in hub.profiles().entries() {
        router = router.route(path, any(carrier_endpoint));
    }
    // The Hub's own assets, when the operator wants a self-contained
    // deployment. Registered before the fallback so they win over the site,
    // which answers every other path — including a real 404.
    if hub.portal_enabled() {
        router = router
            // `./main.js` resolves against the *directory*, so the page must be
            // reached with a trailing slash or every relative URL in it breaks.
            .route("/portal", get(portal_redirect))
            .route("/portal/", get(portal_index))
            .route("/portal/*path", get(portal_file))
            .route("/download", get(download_index))
            .route("/download/", get(download_index))
            .route("/download/wsnet", get(download_client))
            .route("/download/extension.zip", get(download_extension))
            // Builds for other platforms, named in `server.downloads`. The two
            // static routes above win over this wildcard (axum matches literal
            // segments first) and the config refuses a name that collides with
            // them, so which handler answers is never in doubt.
            .route("/download/*name", get(download_published));
    }
    router
        .fallback(site_fallback)
        .with_state(Arc::clone(hub))
        // §9.3's front door, applied *outside* every route and the fallback so that
        // there is no path — present or absent — that can be reached without it. A
        // per-handler check would be one forgotten handler away from an ungated
        // endpoint; this cannot be forgotten because it is the only way in.
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(hub),
            front_door,
        ))
}

// ---------------------------------------------------------------------------
// The front door (§9.3)
// ---------------------------------------------------------------------------

/// Refuses a request that does not carry the deployment's gate key.
///
/// The refusal is [`http_failure`] — the deployment's ordinary failure appearance,
/// byte for byte the same response an unknown path gets. That is the entire point:
/// a scanner that has not been told about this Hub cannot tell the port from a host
/// with nothing on it, and a *wrong* key is answered identically to *no* key, so
/// even a guess is not an oracle.
///
/// An admitted request is answered as it stands. There is nothing to hand back:
/// the caller already holds whatever the next request will need, whether that is
/// the raw key, a native Bearer token, or an `/enter` ticket. An earlier revision
/// minted a cookie here, which meant every native client's response carried a
/// `Set-Cookie` for a credential it had just declined to use. The one place a
/// credential *is* minted is [`gate_enter`], on an explicit page load.
async fn front_door(
    State(hub): State<Arc<Hub>>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    let gate = hub.gate();
    if !gate.is_enabled() {
        return next.run(request).await;
    }
    let path = request.uri().path().to_string();
    // `/enter` answers its own challenge: it is the only path that says `401`.
    if gate.enter_active() && path == ENTER_PATH {
        return next.run(request).await;
    }
    if !gate.covers(&path) {
        return next.run(request).await;
    }
    // §6.5: the site itself is public. A deployment that claims to be a website
    // and answers every request — including `GET /` — with the same 404 is not
    // claiming anything a visitor can check; it is just a port that refuses to
    // talk. So the gate protects everything that is *not* the site: the carriers,
    // the portal, the downloads, the node list, the management API. A stranger who
    // finds the port gets a website, which is exactly what the deployment says it
    // is.
    //
    // Read methods only. A site is something you look at; letting an unauthenticated
    // `POST /` through would hand a stranger the fallback handler for free, and the
    // one thing worse than a decoy that hides is a decoy that accepts writes.
    if site_is_public(&hub, request.method(), &path) {
        return next.run(request).await;
    }
    if gate.admits(request.headers(), hub.wall_secs()) {
        return next.run(request).await;
    }
    // The browser presentation: its credential in the upgrade's query string.
    // `WebSocket` cannot set a header, so `wss://…/ws?gate=<value>` is the only
    // way a page — or the extension's offscreen document — can present one at
    // all. R1-d made that value an `/enter` ticket for the portal; the raw
    // deployment key is still valid here for `curl`/admin-style callers. Only the
    // WebSocket carrier reads it: on any other path a query string is not a
    // credential, and treating it as one would widen what the gate protects.
    if path == CARRIER_WS_PATH {
        if let Some(presented) = query_key(request.uri().query()) {
            if gate.key_matches(&presented) || gate.ticket_matches(&presented, hub.wall_secs()) {
                return next.run(request).await;
            }
        }
    }
    let method = request.method().as_str().to_string();
    tracing::debug!(path, "refusing a request without the gate key");
    http_failure(&hub, &method)
}

/// Whether an unauthenticated request may reach the site.
///
/// Read methods on a path the site actually has. Everything else — the carriers,
/// the portal, the downloads, the node list, unknown paths — stays behind the
/// gate, so the public surface is exactly "a website", not "a website plus a
/// fallback handler that will accept anything".
fn site_is_public(hub: &Hub, method: &Method, path: &str) -> bool {
    let reads = method == Method::GET || method == Method::HEAD;
    reads && hub.site().serves(path)
}

/// `GET /enter`: the one path that answers `401`.
///
/// A browser cannot put a credential on a `WebSocket` handshake, and the portal
/// needs one before it may even load. So the portal's entry point is a normal page
/// load: the browser shows its dialog on `401`, resends with `Authorization`, and
/// this handler answers with a redirect that carries a **minted ticket** in the
/// **fragment**.
///
/// The fragment is the whole trick. Browsers never send it to a server, so unlike a
/// query parameter it cannot end up in a proxy's access log; the page reads it,
/// keeps the value in `localStorage`, and scrubs it from the address bar with
/// `replaceState`. From there the page presents that value — `Authorization` on its
/// `fetch` calls, `?gate=` on its `WebSocket`.
///
/// R1-d: the value is no longer the deployment key. Handing that key to every
/// visitor put one permanent, deployment-wide correlation tag into browser
/// history, screenshots and copied links. The ticket is HMAC-derived with a fresh
/// sid per entry and a hard expiry, on a separate domain from the native Bearer
/// token. The portal's `gateKey` field, storage and scrubbing are unchanged —
/// only the value changed, because the fragment is a one-shot copy and any
/// restructuring of when it is persisted is how a reload loses the credential.
///
/// There is no cookie, and that is deliberate: a cookie would be a twelve-hour
/// credential parked in the browser's jar for the convenience of one handshake,
/// and it would do nothing for the background session, whose host is an extension
/// document with no cookie for this origin at all.
async fn gate_enter(State(hub): State<Arc<Hub>>, request: Request) -> Response {
    let gate = hub.gate();
    let headers = request.headers();
    if !gate.admits(headers, hub.wall_secs()) {
        // No `no-store` on the challenge would let a browser cache the 401 and
        // never prompt again; the realm is a constant, not the `hub_id`, because a
        // prompt is shown before anyone has proven they may see this deployment.
        return match HttpResponse::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(CACHE_CONTROL, "no-store")
            .header(axum::http::header::WWW_AUTHENTICATE, gate.challenge())
            .body(Body::from("authorization required\n"))
        {
            Ok(response) => response,
            Err(_) => plain(StatusCode::UNAUTHORIZED),
        };
    }
    // `next` is restricted to a local absolute path: an open redirect handed out by
    // an authentication endpoint is how a credential prompt gets pointed at
    // somebody else's host.
    let mut target = enter_target(request.uri().query(), hub.portal_enabled());
    // Mint, never echo. `gate.key()` must not appear in any response constructor:
    // the caller has already proven it holds the key, and what the page needs is
    // a bounded credential of its own, not a copy of the deployment secret.
    if let Some(ticket) = gate.mint_enter_ticket(hub.wall_secs()) {
        target.push_str("#gate=");
        target.push_str(&percent_encode(&ticket));
    }
    match HttpResponse::builder()
        .status(StatusCode::SEE_OTHER)
        .header(CACHE_CONTROL, "no-store")
        .header(axum::http::header::LOCATION, target)
        .body(Body::empty())
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Percent-encodes everything outside RFC 3986's unreserved set.
///
/// The gate key is hex in practice, so this is defensive rather than load-bearing —
/// but a `Location` header is not the place to find out that someone configured a
/// passphrase with a space in it. Fragments are encoded more loosely than the rest
/// of a URL, so this is stricter than it has to be, which is the safe direction.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Where `/enter?next=…` may send the browser.
///
/// Only a path on this host: one leading slash, no scheme, no `//` (which a browser
/// reads as a scheme-relative URL to another host), and no control characters.
fn enter_target(query: Option<&str>, portal_enabled: bool) -> String {
    let fallback = if portal_enabled { "/portal/" } else { "/" };
    let Some(query) = query else {
        return fallback.to_string();
    };
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name != "next" {
            continue;
        }
        let Some(value) = percent_decode(value) else {
            continue;
        };
        if value.starts_with('/')
            && !value.starts_with("//")
            && !value.contains('\\')
            && !value.chars().any(|c| c.is_control())
        {
            return value;
        }
    }
    fallback.to_string()
}

/// Decodes `%XX` escapes and `+`, returning `None` for anything that is not valid
/// UTF-8.
///
/// Hand-written for the same reason as [`crate::gate`]'s cookie parser: one query
/// parameter is not a dependency.
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let hex = value.get(index + 1..index + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

// ---------------------------------------------------------------------------
// Carrier endpoints
// ---------------------------------------------------------------------------

/// `POST /m`, `GET /m`, and every configured profile path.
///
/// The two methods are one endpoint rather than two, because they answer the same
/// question in the same shape: what is queued for this session. A real site serves
/// a stylesheet with `GET` and receives a beacon with `POST`, so a deployment that
/// claims `/static/app.css` and then refuses `GET` on it is the anomaly the whole
/// profile mechanism exists to avoid. §6.4's rule is that the authentication,
/// binding and stage rules must not drift apart per path, and it applies per
/// method for the same reason.
///
/// The split is exactly where the body is: `POST` carries an uplink batch, `GET`
/// carries nothing. Everything after authentication is shared.
async fn carrier_endpoint(
    State(hub): State<Arc<Hub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let method = request.method().clone();
    if method == Method::POST {
        post_carrier(hub, peer, request).await
    } else if method == Method::GET {
        get_carrier(hub, peer, request).await
    } else {
        // §9.3: a method mismatch is answered like a missing path, not with a
        // `405`. The route is registered with `any` for this reason — axum's
        // `405` carries an `Allow` header, and `Allow: POST, GET` on a path is a
        // sentence about the deployment that no ordinary website says.
        http_failure(&hub, method.as_str())
    }
}

/// `GET` on a carrier path: one downlink batch, no uplink.
///
/// A `GET` has no body, so its `BindProof` covers the empty body's hash. That is
/// not a weakening: §4.4's MAC already covers the method, so a proof minted for
/// `POST /m` cannot be replayed here, and a proof minted for `GET /static/app.css`
/// cannot be replayed on `/m`.
async fn get_carrier(hub: Arc<Hub>, peer: SocketAddr, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let headers = request.headers().clone();
    let carrier = hub.carrier_for_path(&path);

    // The per-source pre-auth budget covers unauthenticated connections, and a
    // `GET` is authenticated only after its proof is checked, so the charge is
    // taken before that check exactly as the `POST` path takes it before the read.
    let mut preauth = match hub.begin_unauthenticated(peer.ip()) {
        Ok(guard) => Some(guard),
        Err(error) => {
            tracing::debug!(
                path = %path,
                reason = ?error,
                "refusing a GET: the source budget is full"
            );
            return http_failure(&hub, "GET");
        }
    };

    hub.reap_expired_sessions();

    let Some(proof) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(proof_from_cookie)
    else {
        // A `GET` without a proof is a stranger asking for a stylesheet. The
        // deployment's answer to strangers is the ordinary failure appearance.
        return http_failure(&hub, "GET");
    };
    let entry = match hub.verify_binding("GET", &path, proof, body_hash(&[])) {
        Ok(entry) => entry,
        Err(error) => {
            tracing::debug!(reason = %error.reason(), "refusing a bound GET carrier request");
            return http_failure(&hub, "GET");
        }
    };
    drop(preauth.take());
    if !entry.note_post_carrier() {
        return http_failure(&hub, "GET");
    }

    serve_downlink(&hub, &entry, carrier, None, "GET").await
}

/// `POST` on a carrier path: one uplink batch in, one downlink batch out.
async fn post_carrier(hub: Arc<Hub>, peer: SocketAddr, request: Request) -> Response {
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
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(proof_from_cookie)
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
            // Everything from the subscriber permit onward is shared with the
            // `GET` carrier, so the two methods cannot disagree about admission,
            // overflow handling, or which queue drains first.
            serve_downlink(&hub, &entry, carrier, Some(&body), "POST").await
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

/// Ordinary polls keep a healthy route stable. Only an accepted recovery request
/// that actually queued retained bytes may authorize an in-request takeover.
pub(crate) fn post_response_route(
    entry: &SharedSession,
) -> Option<crate::business::RouteNomination> {
    if entry.accounted_backlog_is_empty() {
        return None;
    }
    entry.nominate_post_response()
}

/// Assembles one authenticated GET/POST response through the same admission,
/// overflow and single-owner delivery path. Older retained output leaves first.
/// `None` denotes a GET without an uplink body, not an encoded empty POST batch.
async fn serve_downlink(
    hub: &Arc<Hub>,
    entry: &SharedSession,
    carrier: Carrier,
    body: Option<&[u8]>,
    method: &str,
) -> Response {
    // R08 repair-3 admission, taken BEFORE this request subscribes or decodes
    // anything: an authenticated request is one of `MAX_IN_FLIGHT_DATA_POSTS`
    // concurrent data subscribers, and the permit is held for the whole request so
    // the fan-out receiver count cannot exceed the enforced bound. A refusal is the
    // deployment's ordinary failure appearance, never a silent extra receiver.
    let Some(_subscriber) = entry.admit_data_post_subscriber() else {
        tracing::debug!(
            session = %hex::encode(entry.session_id),
            method,
            "refusing an authenticated carrier request: the session's data subscriber slots are full"
        );
        return http_failure(hub, method);
    };
    schedule_session_close_if_idle(Arc::downgrade(hub), Arc::clone(entry));
    let envelopes = match body {
        Some(body) => match carrier.decode(body) {
            Ok(envelopes) => envelopes,
            Err(error) => {
                tracing::debug!(%error, method, "refusing a malformed carrier batch");
                return http_failure(hub, method);
            }
        },
        None => Vec::new(),
    };
    // Subscribe before feeding, so a reply produced by this batch is still in the
    // fan-out when the response is assembled.
    let mut downlink = entry.downlink.subscribe();
    // The response is not a carrier proof: this path already owns its request, so
    // the receipt is not consulted here.
    let recovery_before = entry
        .resume_dispatch_generation
        .load(std::sync::atomic::Ordering::Acquire);
    let _ = hub.feed_records(entry, &envelopes);
    let recovery_requested = entry
        .resume_dispatch_generation
        .load(std::sync::atomic::Ordering::Acquire)
        != recovery_before;
    if entry.retained_post_overflowed() || entry.accounted_backlog_overflowed() {
        // Section 7.5 treats the budget as a limit: an overflowing response-only
        // queue or accounted business backlog fails the session explicitly instead
        // of pretending the discarded records were delivered.
        tracing::warn!(
            session = %hex::encode(entry.session_id),
            "a bounded downlink queue exceeded its budget; closing the session"
        );
        hub.close_session(
            &entry.session_id,
            &entry.epoch,
            "response-only downlink overflow",
        );
        return http_failure(hub, method);
    }
    // Single-primary typed route (task15/C): when this session owns accounted
    // business items, exactly one ready carrier drains them. This authenticated
    // response is that route for the duration of the request; the response body's
    // first DATA handoff is the charge point, and a body that is dropped, cancelled
    // or refused hands its items straight back to the session backlog with zero
    // start and zero charge.
    let response_route = if recovery_requested && !entry.accounted_backlog_is_empty() {
        Some(entry.nominate_route(RouteKind::PostResponse))
    } else {
        post_response_route(entry)
    };
    if let Some(route) = response_route {
        let items = entry.take_accounted_batch(
            route,
            MAX_ACCOUNTED_BATCH_RECORDS,
            MAX_ACCOUNTED_BATCH_BYTES,
        );
        if !items.is_empty() {
            match prepare_accounted_post(entry, entry.handle.submission(), carrier, route, items) {
                // The body keeps the route for its whole lifetime and releases it
                // (and any unstarted copy) on drop.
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
    let mut batch: Vec<OutboundPayload> = Vec::new();
    let mut wire_bytes = 0usize;
    entry.take_retained_post(&mut batch, &mut wire_bytes);
    drain_downlink(entry, &mut downlink, &mut batch, &mut wire_bytes);
    owned_carrier_response(carrier, batch)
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
                .header(CONTENT_TYPE, carrier.content_type())
                .header(CACHE_CONTROL, carrier.cache_control())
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
        Ok(bytes) => build(
            StatusCode::OK,
            carrier.content_type(),
            carrier.cache_control(),
            bytes,
        ),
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
        .header(CONTENT_TYPE, carrier.content_type())
        .header(CACHE_CONTROL, carrier.cache_control())
        .body(Body::new(body))
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// ---------------------------------------------------------------------------
// SSE downlink
// ---------------------------------------------------------------------------

/// `GET /api/stream`: the SSE downlink (sections 4.3, 4.4, 6.2).
///
/// The response head is returned immediately and the body is a stream, so nginx'
/// `proxy_buffering off` has something to flush: the first item is an SSE comment
/// that also proves to a client that the subscription is live.
/// The wait before the next SSE keep-alive comment.
///
/// A fixed interval is a clock, and a clock is a fingerprint: `: keep-alive` at
/// exactly 20.000 s, forever, is a rhythm no chat backend produces. Real ones keep
/// the socket alive every 25–30 s and jitter it so that a fleet does not wake at
/// once. The range here is the same, and the sample comes from the wall clock
/// rather than a seeded generator, so two connections opened in the same
/// millisecond still drift apart.
///
/// Only this carrier is jittered. The WebSocket `Ping` in `wsnet-node` doubles as
/// the RTT probe that seeds `retransmit_timeout`, so moving that clock would
/// change recovery behaviour for the sake of appearance — a bad trade.
fn keepalive_delay() -> Duration {
    const BASE_SECS: u64 = 25;
    const SPREAD_SECS: u64 = 11;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    Duration::from_secs(BASE_SECS + u64::from(nanos / 1000) % SPREAD_SECS)
}

async fn sse_carrier(State(hub): State<Arc<Hub>>, method: Method, headers: HeaderMap) -> Response {
    // §9.3: only a `GET` subscribes. Anything else is answered like a missing path
    // rather than with a `405`, for the reason given on `post_carrier`.
    if method != Method::GET {
        return http_failure(&hub, method.as_str());
    }
    let Some(proof) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(proof_from_cookie)
    else {
        return http_failure(&hub, "GET");
    };
    // A subscription has no body, so the proof's body hash is the hash of nothing.
    let entry = match hub.verify_binding("GET", "/api/stream", proof, body_hash(b"")) {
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
    // A new authenticated subscription is an explicit carrier generation change,
    // unlike an ordinary POST poll. It may replace an attached but blackholed old
    // WS/SSE; stale owner/route drops cannot release this new nomination.
    let route = Some(entry.nominate_route(RouteKind::Sse));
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

#[cfg(test)]
mod sse_scheduling_tests {
    use super::*;
    use crate::hub::NodeSecrets;
    use crate::session::SessionEntry;
    use wsnet_config::{ServerConfig, ServerSection};
    use wsnet_crypto::{Psk, SessionKeys};
    use wsnet_protocol::MessageKind;
    use wsnet_session::{empty_metadata, Session, SessionConfig, Side};

    fn fixture() -> (Arc<Hub>, SharedSession) {
        let hub = Arc::new(
            Hub::new(
                ServerConfig {
                    server: ServerSection {
                        hub_id: "hub-a".into(),
                        listen: "127.0.0.1:8443".into(),
                        ..ServerSection::default()
                    },
                    nodes: Vec::new(),
                    acl: Vec::new(),
                },
                NodeSecrets::new(),
            )
            .unwrap(),
        );
        let keys = SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok");
        let config = SessionConfig::new("hub-a", "node-a", [1; 16], [2; 16], Side::Hub);
        let session = Session::new(
            config,
            SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok"),
        );
        let entry = Arc::new(SessionEntry::new(
            [1; 16],
            [2; 16],
            "node-a".into(),
            "key-a".into(),
            [3; 16],
            [4; 16],
            1_900_000_000,
            Arc::new(keys),
            session,
        ));
        (hub, entry)
    }

    fn enqueue_business(entry: &SharedSession, bytes: &[u8]) {
        entry
            .handle
            .send_business(MessageKind::Data, empty_metadata(), bytes.to_vec(), Some(1))
            .unwrap();
        entry.flush_outbound();
    }

    fn decode_event(event: &[u8]) -> Record {
        let envelopes = wsnet_transport::sse::decode(event).unwrap();
        assert_eq!(envelopes.len(), 1);
        let keys = SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok");
        let direction = wsnet_crypto::Direction::ServerToClient;
        let opened = wsnet_crypto::open(
            keys.message_key(direction),
            &wsnet_crypto::EnvelopeContext::new("hub-a", [1; 16], [2; 16]),
            direction,
            &envelopes[0],
        )
        .unwrap();
        Record::decode(&opened.plaintext).unwrap()
    }

    #[tokio::test]
    async fn sse_control_precedes_a_nonempty_accounted_business_backlog() {
        let (hub, entry) = fixture();
        let generation = entry.claim_sse_owner().unwrap();
        let subscriber = entry.admit_control_subscriber().unwrap();
        let route = entry.nominate_route(RouteKind::Sse);
        let mut body =
            sse_body(hub, entry.clone(), subscriber, generation, Some(route)).into_data_stream();
        assert_eq!(body.next().await.unwrap().unwrap(), ": connected\n\n");
        let mut observer = entry.downlink.subscribe();
        enqueue_business(&entry, b"first");
        enqueue_business(&entry, b"second");
        entry
            .handle
            .send_control_typed(MessageKind::Pong, empty_metadata(), Vec::new(), None)
            .unwrap();
        entry.flush_outbound();
        let control = observer.try_recv().unwrap();
        assert_eq!(entry.accounted_backlog_len(), 2);
        let event = body.next().await.unwrap().unwrap();
        assert_eq!(
            wsnet_transport::sse::decode(&event).unwrap(),
            vec![control.as_bytes().to_vec()],
            "true control must be delivered while business remains queued",
        );
        assert_eq!(entry.accounted_backlog_len(), 2);
        for (remaining, expected) in [(1, b"first".as_slice()), (0, b"second".as_slice())] {
            let event = body.next().await.unwrap().unwrap();
            let record = decode_event(&event);
            assert_eq!(record.kind, MessageKind::Data);
            assert_eq!(record.payload, expected);
            assert_eq!(entry.accounted_backlog_len(), remaining);
        }
    }

    #[tokio::test]
    async fn sse_legacy_business_never_uses_control_priority_or_reorders_fanout() {
        for kind in [
            MessageKind::Data,
            MessageKind::Datagram,
            MessageKind::Fin,
            MessageKind::OpenResult,
            MessageKind::Ready,
        ] {
            let (hub, entry) = fixture();
            let generation = entry.claim_sse_owner().unwrap();
            let subscriber = entry.admit_control_subscriber().unwrap();
            let route = entry.nominate_route(RouteKind::Sse);
            let mut body = sse_body(hub, entry.clone(), subscriber, generation, Some(route))
                .into_data_stream();
            body.next().await.unwrap().unwrap();
            enqueue_business(&entry, b"older");
            entry
                .handle
                .send(kind, empty_metadata(), Vec::new())
                .unwrap();
            entry.flush_outbound();
            entry
                .handle
                .send_control_typed(MessageKind::Pong, empty_metadata(), Vec::new(), None)
                .unwrap();
            entry.flush_outbound();
            let event = body.next().await.unwrap().unwrap();
            let first = decode_event(&event);
            assert_eq!(first.kind, MessageKind::Data);
            assert_eq!(first.payload, b"older");
            let event = body.next().await.unwrap().unwrap();
            assert_eq!(decode_event(&event).kind, kind);
            let event = body.next().await.unwrap().unwrap();
            assert_eq!(decode_event(&event).kind, MessageKind::Pong);
            assert_eq!(entry.accounted_backlog_len(), 0);
        }
    }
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
        entry,
        downlink,
        subscriber,
        generation,
        false,
        guard,
        closed,
        readiness,
        None::<OutboundPayload>,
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
            mut pending,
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
                        pending,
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
                // Only true control may precede the owned business queue. Keep a
                // single legacy business head pending rather than promote it or
                // scan past it, so fan-out FIFO and its bounded ownership survive.
                if pending.is_none() {
                    match downlink.try_recv() {
                        Ok(envelope) => pending = Some(envelope),
                        Err(TryRecvError::Empty) => {}
                        Err(TryRecvError::Closed) => return None,
                        Err(TryRecvError::Lagged(missed)) => {
                            tracing::warn!(
                                missed,
                                "the SSE carrier fell behind the downlink; ending it"
                            );
                            return None;
                        }
                    }
                }
                // Reclaim delivery only if it is free: a superseded or exited route
                // wakes this body, and this is where the subscription takes it back.
                let held = guard.route;
                if !matches!(held, Some(route) if entry.route_is_current(route)) {
                    guard.route = entry.acquire_route_if_free(RouteKind::Sse);
                }
                let event = if pending.as_ref().is_some_and(OutboundPayload::is_control) {
                    pending.take().and_then(encode_sse_payload)
                } else {
                    guard
                        .route
                        .and_then(|route| drain_accounted_sse(&entry, route))
                        .map(Bytes::from)
                        .or_else(|| pending.take().and_then(encode_sse_payload))
                };
                if let Some(event) = event {
                    return Some((
                        Ok(event),
                        (
                            entry, downlink, subscriber, generation, true, guard, closed,
                            readiness, pending,
                        ),
                    ));
                }
                tokio::select! {
                    biased;
                    change = closed.changed() => {
                        if change.is_err() || *closed.borrow_and_update() {
                            return None;
                        }
                    }
                    message = downlink.recv() => match message {
                        Ok(envelope) => {
                            pending = Some(envelope);
                            continue;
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
                    () = tokio::time::sleep(keepalive_delay()) => {
                        return Some((
                            Ok(Bytes::from_static(b": keep-alive\n\n")),
                            (entry, downlink, subscriber, generation, true, guard, closed, readiness, pending),
                        ))
                    }
                }
            }
        },
    ))
}

fn encode_sse_payload(envelope: OutboundPayload) -> Option<Bytes> {
    match wsnet_transport::sse::encode(&[envelope.as_bytes().to_vec()]) {
        Ok(bytes) => Some(OutboundPayload::encoded(bytes, vec![envelope]).into_bytes()),
        Err(error) => {
            tracing::debug!(%error, "dropping an unencodable SSE event");
            None
        }
    }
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
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    // §9.3: this path must not answer a question it was not asked. axum's own
    // rejection for "this is not an upgrade" is a `400` with a plain-text body,
    // which is a perfect fingerprint — it says "this path exists and wants a
    // `Connection: Upgrade`", and no ordinary website says that about a URL a
    // stranger typed. So the rejection is swallowed and answered with the
    // deployment's ordinary failure appearance, byte for byte like a path that is
    // not there.
    //
    // With a gate configured this branch is unreachable from outside — the front
    // door never lets a credential-less request reach a carrier — but an ungated
    // Hub has no front door, and "the operator did not configure a key" must not
    // turn into "the deployment announces its protocol".
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade,
        Err(_) => {
            tracing::debug!("refusing a websocket upgrade that is not one");
            return http_failure(&hub, "GET");
        }
    };

    let bound = match headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(proof_from_cookie)
    {
        Some(proof) => match hub.verify_binding("GET", "/ws", proof, body_hash(b"")) {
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
    // inheriting tokio-tungstenite's 64 MiB message / 16 MiB frame defaults. Since
    // TRAFFIC.md section 6 item 6 the carrier speaks JSON text frames, so the bound
    // is the text form of the largest legal envelope (`max_text_frame_bytes`:
    // base64 expansion plus the object's fixed prefix), not the binary batch size.
    // It is still a shipped finite bound, and no protocol size is reduced to make a
    // residence figure smaller.
    //
    // `protocols` is not decoration: the browser only completes a handshake whose
    // response echoes one of the values it offered, and `chat` is how a carrier
    // token is presented. Selecting it here is what makes the 101 mean
    // "you may talk to this Hub" rather than "the upgrade half-happened".
    upgrade
        .max_message_size(ws_carrier::max_text_frame_bytes())
        .max_frame_size(ws_carrier::max_text_frame_bytes())
        .protocols([CARRIER_PROTOCOL])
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
                Some(Ok(Message::Text(text))) => {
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
                    // by writing any one frame. HTTP 101, a Pong and a local
                    // flush were never part of this gate.
                    //
                    // The frame is decrypted exactly once: the receipt is read off
                    // the same `feed` call, so replay/dedup state is consumed once.
                    // A frame that fails the proof is dropped by the engine and
                    // does NOT nominate, release or close anything: an unproven or
                    // malformed probe can neither steal an established route nor
                    // end the session it was checking.
                    //
                    // TRAFFIC.md section 6 item 6: the record rides in a JSON text
                    // frame. A frame that is not exactly `{"t":"msg","d":"<base64>"}`
                    // is a protocol violation — the decoder refuses rather than
                    // guessing, so a malformed frame can never become a business
                    // command.
                    let decoded = match ws_carrier::decode_text(&text) {
                        Ok((kind, bytes)) if kind == ws_carrier::TEXT_KIND_MESSAGE => Some(bytes),
                        _ => None,
                    };
                    let Some(bytes) = decoded else {
                        close_with_site(&hub, &mut socket).await;
                        break;
                    };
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
                Some(Ok(Message::Binary(_))) => {
                    // Section 4.4: a text frame is the only record carrier after
                    // the bootstrap, so a Binary record is a protocol violation.
                    // Browsers' own applications do not mix the two either.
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
                        // TRAFFIC.md section 6 item 6: one JSON text frame per
                        // record. A frame that cannot be framed is dropped rather
                        // than sent as binary — mixing the two would be a louder
                        // fingerprint than either.
                        let Ok(text) =
                            ws_carrier::encode_text(ws_carrier::TEXT_KIND_MESSAGE, &bytes)
                        else {
                            continue;
                        };
                        let sent = socket.send(Message::Text(text)).await;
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

/// The pre-authentication phase: one `Auth` text frame inside the deadline.
///
/// The frame is `{"t":"auth","d":"<base64>"}` — the same shape as every later
/// record frame, under its own kind. It used to be a bare hex string, which is the
/// one thing no JSON socket ever sends.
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
    let (kind, bytes) = ws_carrier::decode_text(&text).ok()?;
    if kind != ws_carrier::TEXT_KIND_AUTH {
        return None;
    }
    let record = Record::decode(&bytes).ok()?;
    let success = hub.authenticate(&record, peer.ip()).ok()?;
    hub.claim_candidate(&success.entry).ok()?;
    let encoded = success.authok.encode().ok()?;
    socket
        .send(Message::Text(
            ws_carrier::encode_text(ws_carrier::TEXT_KIND_AUTH, &encoded).ok()?,
        ))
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
// The Hub's own assets: the browser client, the client download, the extension
// ---------------------------------------------------------------------------
//
// These routes exist only when `server.portal` is on (see
// [`Hub::portal_enabled`]). They are what makes a deployment self-contained:
// the portal, its wasm core, the client binary and the browser extension are all
// inside the binary already serving the request, so a machine with a browser and
// nothing else can join.
//
// Two rules separate them from the site below:
//
// * **A fixed table, not a document root.** [`assets::find`] resolves against the
//   `&'static` table the build generated, so no request can name a file that was
//   not compiled in. Path traversal is not defended against here; it is
//   unrepresentable.
// * **A slot budget, not a byte budget.** Bodies are `Bytes::from_static` over
//   the binary's own pages, so a response owns no bytes to charge. The asset
//   budget bounds how many such writes may be in flight, which is what stops a
//   download flood from pinning every accepted connection.

/// `GET /portal/` — the browser client itself.
async fn portal_index(State(hub): State<Arc<Hub>>, method: Method, headers: HeaderMap) -> Response {
    serve_asset(&hub, &headers, assets::find(""), method.as_str())
}

/// `GET /portal` — the same page, but at a path relative URLs cannot resolve in.
async fn portal_redirect() -> Response {
    axum::response::Redirect::permanent(assets::PORTAL_MOUNT).into_response()
}

/// `GET /portal/*path` — the page's own files.
async fn portal_file(
    State(hub): State<Arc<Hub>>,
    method: Method,
    headers: HeaderMap,
    AxumPath(path): AxumPath<String>,
) -> Response {
    match assets::find(&path) {
        Some(asset) => serve_asset(&hub, &headers, Some(asset), method.as_str()),
        // A miss inside the mount is a 404 page, not the failure appearance:
        // the browser asked for a file, and a file is what it does not get.
        None => site_response(
            &hub,
            &headers,
            &hub.site().not_found_page(),
            method.as_str(),
        ),
    }
}

/// `GET /download/` — what this Hub hands out.
async fn download_index(
    State(hub): State<Arc<Hub>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let mut items = assets::downloads();
    // Builds for other platforms last: they are the same program, and a person
    // reading the page should meet the one that matches the Hub they reached
    // first — which is the one above, for the platform this Hub runs on.
    for entry in &hub.config().server.downloads {
        items.push(assets::Download {
            href: format!("{}{}", assets::DOWNLOAD_MOUNT, entry.name),
            filename: entry.name.clone(),
            summary: if entry.summary.is_empty() {
                format!("同一个客户端的另一个平台构建（{}）", entry.name)
            } else {
                entry.summary.clone()
            },
        });
    }
    let rows: String = items
        .into_iter()
        .map(|item| {
            format!(
                "<li><a href=\"{href}\">{filename}</a><br><span>{summary}</span></li>",
                href = item.href,
                filename = item.filename,
                summary = item.summary,
            )
        })
        .collect();
    // `/portal/` is not a public address on a deployment with a gate key: it is
    // a 404 until the browser has been through the front door. So the link has to
    // be the front door itself when one is armed, and only falls back to the
    // mount when there is no gate to pass — otherwise this page would hand out a
    // link that 404s on every real deployment.
    let portal_link = if hub.gate().enter_active() {
        ENTER_PATH
    } else {
        assets::PORTAL_MOUNT
    };
    let page = format!(
        "<!doctype html>\n<html lang=\"zh-CN\">\n<head><meta charset=\"utf-8\">\
         <title>下载</title></head>\n<body>\n<h1>下载</h1>\n<ul>{rows}</ul>\n\
         <p><a href=\"{portal_link}\">打开浏览器客户端</a></p>\n</body>\n</html>\n"
    );
    // A generated page is owned bytes, so it is charged against the ordinary
    // site budget — the same budget, and the same 64 KiB ceiling, as any other
    // page this deployment serves.
    site_response(
        &hub,
        &headers,
        &SiteResponse::html(200, page),
        method.as_str(),
    )
}

/// `GET /download/wsnet` — the client binary, which is this binary.
async fn download_client(State(hub): State<Arc<Hub>>, method: Method) -> Response {
    match assets::host_executable() {
        Some(image) => serve_download(
            &hub,
            method.as_str(),
            &assets::client_filename(),
            "application/octet-stream",
            image,
        ),
        None => {
            tracing::warn!(
                "the Hub cannot read its own executable; the client download is unavailable"
            );
            http_failure(&hub, method.as_str())
        }
    }
}

/// `GET /download/extension.zip` — the browser exit arm, as one archive.
async fn download_extension(State(hub): State<Arc<Hub>>, method: Method) -> Response {
    serve_download(
        &hub,
        method.as_str(),
        "wsnet-extension.zip",
        "application/zip",
        assets::extension_archive(),
    )
}

/// `GET /download/<name>` — a build for another platform, from `server.downloads`.
///
/// Streamed from disk rather than read into memory. The Hub's own image is a
/// `&'static [u8]` and costs nothing to hand out, but a file on disk is owned
/// bytes, and eight concurrent 17 MiB downloads would be 136 MiB of heap for no
/// reason. The asset budget still charges a slot: what it counts is what the
/// holder may own, and a stream owns one chunk at a time.
///
/// A name that is not configured gets the same 404 page `/portal/` gives. It is
/// not the pre-auth failure appearance, because a typo in a URL is a typo, not an
/// attempt to probe the deployment.
async fn download_published(
    State(hub): State<Arc<Hub>>,
    method: Method,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let Some(entry) = hub
        .config()
        .server
        .downloads
        .iter()
        .find(|entry| entry.name == name)
    else {
        return site_response(
            &hub,
            &headers,
            &hub.site().not_found_page(),
            method.as_str(),
        );
    };

    let permit = match hub.begin_asset_response() {
        Ok(permit) => permit,
        Err(refusal) => {
            tracing::debug!(
                refusal = ?refusal,
                "refusing a published download: the embedded-asset budget is full"
            );
            return http_failure(&hub, method.as_str());
        }
    };

    let file = match tokio::fs::File::open(&entry.path).await {
        Ok(file) => file,
        Err(error) => {
            // Configured but absent: the file lives outside the binary, so it can
            // disappear between a `hub check` and a request. Say which one, at
            // warn level, because the operator is the only one who can fix it.
            tracing::warn!(
                name = %entry.name,
                path = %entry.path.display(),
                %error,
                "a published download cannot be opened"
            );
            return http_failure(&hub, method.as_str());
        }
    };
    let length = match file.metadata().await {
        Ok(metadata) => metadata.len(),
        Err(error) => {
            tracing::warn!(
                name = %entry.name,
                path = %entry.path.display(),
                %error,
                "a published download cannot be sized"
            );
            return http_failure(&hub, method.as_str());
        }
    };

    let disposition = format!("attachment; filename=\"{}\"", entry.name);
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        // The permit rides inside the stream, so the slot stays charged for
        // exactly as long as bytes can still arrive.
        let stream = ReaderStream::new(file).map(move |chunk| {
            let _hold = &permit;
            chunk
        });
        Body::from_stream(stream)
    };
    match HttpResponse::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(axum::http::header::CONTENT_DISPOSITION, disposition)
        .header(axum::http::header::CONTENT_LENGTH, length)
        // Same reasoning as the binary itself: re-fetching must give whatever the
        // operator has there now, not a copy a proxy remembered.
        .header(CACHE_CONTROL, "no-store")
        .body(body)
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Writes one embedded asset under the asset budget.
/// The build's `Last-Modified`, baked in by the build script: stable for the
/// life of the binary, fresh per release — exactly what a real file server's
/// static content looks like across restarts.
const BUILD_LAST_MODIFIED: &str = env!("WSNET_BUILD_HTTP_DATE");

/// The site's first-visit cookie. A deployment whose every response is
/// cookieless is one more "not a website" signal (the 2026-11-03 capture showed
/// zero `Set-Cookie`/`Cookie` pairs), so a plain GET of the site or the portal
/// hands the browser one ordinary state token. The name is generic on purpose,
/// and the value is a fresh random string that authorizes nothing.
const SITE_COOKIE_NAME: &str = "sid";

/// A strong validator for a static body: the SHA-256 of the bytes, quoted.
///
/// Computed per response rather than cached: the bodies are a few KiB and the
/// hash is what makes a browser's revalidation a 304 instead of a second full
/// download (the 2026-11-03 capture showed `no-cache` assets re-fetching whole
/// on every page load because there was nothing to revalidate against).
fn static_etag(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("\"{}\"", hex::encode(Sha256::digest(body)))
}

/// Whether the request's `If-None-Match` presents this validator.
fn if_none_match_hits(headers: &HeaderMap, etag: &str) -> bool {
    let Some(list) = headers
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    list.split(',')
        .any(|candidate| candidate.trim() == etag || candidate.trim() == "*")
}

/// Whether the request already carries the site's first-visit cookie.
fn site_cookie_present(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(|header| {
            header.split(';').any(|pair| {
                pair.trim()
                    .split_once('=')
                    .is_some_and(|(name, _)| name.trim() == SITE_COOKIE_NAME)
            })
        })
        .unwrap_or(false)
}

/// Mints one first-visit cookie: a generic name, a fresh random value, and the
/// attributes an ordinary site uses. The value authorizes nothing — every real
/// gate stays exactly where it was.
fn mint_site_cookie() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    format!(
        "{SITE_COOKIE_NAME}={}; Path=/; Max-Age=86400; SameSite=Lax",
        hex::encode(bytes)
    )
}

fn serve_asset(
    hub: &Hub,
    headers: &HeaderMap,
    asset: Option<&'static assets::Asset>,
    method: &str,
) -> Response {
    let Some(asset) = asset else {
        // Nothing was bundled (a build without `web/portal`), or the path is not
        // in the table. Both are a 404 for the browser; the startup log already
        // said which.
        return site_response(hub, headers, &hub.site().not_found_page(), method);
    };
    let permit = match hub.begin_asset_response() {
        Ok(permit) => permit,
        Err(refusal) => {
            tracing::debug!(
                refusal = ?refusal,
                "refusing an asset response: the embedded-asset budget is full"
            );
            return http_failure(hub, method);
        }
    };
    // `no-cache`, never a max-age: the portal's wasm core must match the Hub
    // that served it, and a cached copy from the previous release would speak the
    // previous protocol. `no-cache` means the browser revalidates every time —
    // which only stays cheap because the response carries a validator.
    let etag = static_etag(asset.bytes);
    let reads = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
    if reads && if_none_match_hits(headers, &etag) {
        return build_not_modified(&etag, "no-cache", permit);
    }
    let body = if method.eq_ignore_ascii_case("HEAD") {
        Bytes::new()
    } else {
        Bytes::from_static(asset.bytes)
    };
    build_asset_response(
        headers,
        StatusCode::OK,
        asset.content_type,
        "no-cache",
        body,
        &etag,
        permit,
    )
}

/// A `304` with the validators a browser needs to keep trusting its cache.
///
/// The entry-budget charge rides the (empty) body exactly as a full response's
/// does, so a revalidation costs a slot for no longer than the head takes to
/// write — and a `304` never carries a body or a `Content-Type`, which is part
/// of looking like every other web server.
fn build_not_modified(etag: &str, cache_control: &str, permit: ResponsePermit) -> Response {
    match HttpResponse::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(ETAG, etag)
        .header(CACHE_CONTROL, cache_control)
        .body(Body::new(PermittedBytesBody {
            bytes: Some(Bytes::from_owner(ChargedBodyBytes {
                bytes: Bytes::new(),
                _permit: permit,
            })),
        })) {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// A `200` static response with the validators and the first-visit cookie a real
/// site carries: `ETag` from the content, `Last-Modified` from the build, and a
/// `Set-Cookie` only when the browser has not shown one yet.
fn build_asset_response(
    headers: &HeaderMap,
    status: StatusCode,
    content_type: &str,
    cache_control: &str,
    body: Bytes,
    etag: &str,
    permit: ResponsePermit,
) -> Response {
    let mut builder = HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, cache_control)
        .header(ETAG, etag)
        .header(LAST_MODIFIED, BUILD_LAST_MODIFIED);
    // A site sets its cookie once per browser, not once per request: the echo on
    // every later request is what keeps this from being a per-response tell.
    if !site_cookie_present(headers) {
        builder = builder.header(SET_COOKIE, mint_site_cookie());
    }
    match builder.body(Body::new(PermittedBytesBody {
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

/// Writes one download with a filename the browser will keep.
fn serve_download(
    hub: &Hub,
    method: &str,
    filename: &str,
    content_type: &str,
    bytes: &'static [u8],
) -> Response {
    let permit = match hub.begin_asset_response() {
        Ok(permit) => permit,
        Err(refusal) => {
            tracing::debug!(
                refusal = ?refusal,
                "refusing a download: the embedded-asset budget is full"
            );
            return http_failure(hub, method);
        }
    };
    let body = if method.eq_ignore_ascii_case("HEAD") {
        Bytes::new()
    } else {
        Bytes::from_static(bytes)
    };
    let disposition = format!("attachment; filename=\"{filename}\"");
    match HttpResponse::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(axum::http::header::CONTENT_DISPOSITION, disposition)
        // A download is one-shot by nature; re-fetching it must give the build
        // the Hub is running now, not one from an earlier release.
        .header(CACHE_CONTROL, "no-store")
        .body(Body::new(PermittedBytesBody {
            bytes: Some(Bytes::from_owner(ChargedBodyBytes {
                bytes: body,
                _permit: permit,
            })),
        })) {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// ---------------------------------------------------------------------------
// Site
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Self-service enrollment (`[server.enroll]`)
// ---------------------------------------------------------------------------

/// `POST /enroll`: a client asks to be admitted.
///
/// The body is JSON — `{ "node_id": "…", "platform": "…", "note": "…" }` — and the
/// answer is the request id the client polls with. It is deliberately *not* a
/// protocol record: this exchange happens before the client has any key to seal a
/// record with, which is the same reason `Auth` is the first record rather than the
/// last.
///
/// The gate has already been checked by the middleware, so reaching this handler
/// means the requester was told about this deployment.
async fn enroll_request(State(hub): State<Arc<Hub>>, request: Request) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return plain(StatusCode::NOT_FOUND);
    };
    let body = match axum::body::to_bytes(request.into_body(), MAX_ENROLL_BODY).await {
        Ok(body) => body,
        Err(_) => {
            return json_refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body is too large",
            )
        }
    };
    let parsed: EnrollBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(_) => {
            return json_refusal(
                StatusCode::BAD_REQUEST,
                "the request body is not valid JSON",
            )
        }
    };
    match enrollment.request(
        parsed.node_id.trim(),
        parsed.platform.trim(),
        parsed.note.trim(),
        hub.wall_secs(),
    ) {
        Ok(request) => json_reply(
            StatusCode::ACCEPTED,
            &serde_json::json!({
                "request_id": request.request_id,
                "status": "pending",
                "expires_at": request.expires_at,
            }),
        ),
        Err(error) => enroll_refusal(error),
    }
}

/// `GET /enroll/{id}`: the client collects its answer.
///
/// An approved request's PSK is handed over **once**; the second poll finds nothing,
/// which is why the reply carries no "collected" flag to distinguish it from an
/// expired request — both mean "ask again with a new request".
async fn enroll_poll(
    State(hub): State<Arc<Hub>>,
    AxumPath(request_id): AxumPath<String>,
) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return plain(StatusCode::NOT_FOUND);
    };
    match enrollment.poll(&request_id, hub.wall_secs()) {
        crate::enroll::PollReply::Pending => {
            json_reply(StatusCode::OK, &serde_json::json!({ "status": "pending" }))
        }
        crate::enroll::PollReply::Denied => {
            json_reply(StatusCode::OK, &serde_json::json!({ "status": "denied" }))
        }
        crate::enroll::PollReply::Expired => {
            json_reply(StatusCode::OK, &serde_json::json!({ "status": "expired" }))
        }
        crate::enroll::PollReply::Approved { key_id, psk } => json_reply(
            StatusCode::OK,
            &serde_json::json!({
                "status": "approved",
                "key_id": key_id,
                "psk": psk,
            }),
        ),
    }
}

/// `GET /api/peers`: who is online, for the portal's network view.
///
/// The registry is the authority on "here", not the session table: a node is
/// reachable from the moment its `Ready` registers the lease, and a session with
/// no lease is still bootstrapping. The list is unfiltered by ACL — that is the
/// point of a network view, and the reason the route only exists when
/// `server.gate.expose_peers` says so (the gate key is shared by every client).
async fn peers(State(hub): State<Arc<Hub>>) -> Response {
    json_reply(
        StatusCode::OK,
        &serde_json::json!({
            "hub_id": hub.hub_id(),
            "nodes": hub.peer_directory(),
        }),
    )
}

/// The `POST /enroll` document.
#[derive(serde::Deserialize)]
struct EnrollBody {
    node_id: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    note: String,
}

/// Maps an enrollment refusal onto a status and a sentence.
///
/// These are the only refusals on the Hub that are *not* the ordinary failure
/// appearance, and that is correct: the gate has already established that this
/// requester was told about the deployment, so a specific answer here tells an
/// insider nothing a scanner could use.
fn enroll_refusal(error: crate::enroll::EnrollError) -> Response {
    let status = match &error {
        crate::enroll::EnrollError::NotASlug(_) | crate::enroll::EnrollError::TooLong(_, _) => {
            StatusCode::BAD_REQUEST
        }
        crate::enroll::EnrollError::AlreadyAdmitted(_)
        | crate::enroll::EnrollError::AlreadyDecided(_) => StatusCode::CONFLICT,
        crate::enroll::EnrollError::UnknownRequest => StatusCode::NOT_FOUND,
        crate::enroll::EnrollError::Storage { .. } => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_refusal(status, &error.to_string())
}

fn json_reply(status: StatusCode, value: &serde_json::Value) -> Response {
    match HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(value.to_string()))
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn json_refusal(status: StatusCode, message: &str) -> Response {
    json_reply(status, &serde_json::json!({ "error": message }))
}

/// Serves everything the carriers do not own, including a real 404 (section 6.5).
async fn site_fallback(
    State(hub): State<Arc<Hub>>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    match hub.site().route(uri.path()) {
        Some(response) => site_response(&hub, &headers, &response, method.as_str()),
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
fn site_response(
    hub: &Hub,
    headers: &HeaderMap,
    response: &SiteResponse,
    method: &str,
) -> Response {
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
    let body = Bytes::from(response.body_for_method(method).to_vec());
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::NOT_FOUND);
    // Validators and the first-visit cookie belong to real pages only (200): a
    // 404 keeps the exact shape the gate's promises are written against, and a
    // refusal is never answered with a revalidation.
    if status == StatusCode::OK {
        let etag = static_etag(&body);
        let reads = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
        if reads && if_none_match_hits(headers, &etag) {
            return build_not_modified(&etag, response.cache_control, permit);
        }
        return build_asset_response(
            headers,
            status,
            response.content_type,
            response.cache_control,
            body,
            &etag,
            permit,
        );
    }
    build_permitted(
        status,
        response.content_type,
        response.cache_control,
        body,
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
