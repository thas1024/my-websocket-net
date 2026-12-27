//! The shipped carrier set: `POST /m` for uplink, `GET /api/stream` SSE for downlink.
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

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::sync::mpsc;
use tokio::time::{interval_at, Instant, MissedTickBehavior};
use tracing::{debug, warn};
use wreq::header::{
    HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE, COOKIE, HOST, SET_COOKIE, USER_AGENT,
};
use wreq::Client;

/// The site cookies this deployment's "browser" has been given, per Hub base
/// URL (C2.3: a site sets a first-visit cookie; a client that never keeps one
/// is one more "not a website" signal). Values authorize nothing.
pub(crate) type CookieJar = Arc<Mutex<HashMap<String, String>>>;

use wsnet_limits::{
    BIND_PROOF_TTL_SECS, HANDSHAKE_TIMEOUT_MS, MAX_HTTP_BODY, MAX_POST_BATCH_BYTES,
    MAX_POST_BATCH_RECORDS,
};
use wsnet_session::{
    binding_mac, body_hash, AccountedPostBody, BindProof, BindTarget, BusinessRecord, Outbound,
    OutboundPayload, SubmissionError,
};
use wsnet_transport::{post, Carrier, SseDecoder};

use crate::carrier::{
    CarrierIo, CarrierKind, IngressSender, IngressTryError, PostLaneEvent, PostLaneId,
    StagedRecord, STAGED_BYTES_CAPACITY, STAGED_RECORDS_CAPACITY, STAGED_RESPONSE_BYTES,
    STAGED_RESPONSE_RECORDS,
};
use crate::endpoint::{
    BoundSession, CarrierAccounting, HubEndpoint, HubTransport, TransportFactory,
};
use crate::gate::{gate_bearer, GateKeys};
use crate::node::NodeError;
use crate::transport_policy::{path_for_carrier, uplink_carrier, uplink_path, ProfilePlan};
use crate::ws::wait_budget_deadline;
use crate::BoxFuture;

/// The largest HTTP response body this node will buffer, from the shipped cap on an
/// encoded carrier body (`MAX_HTTP_BODY`).
///
/// R08 repair-3: `wreq::Response::bytes()` has **no local bound**, so a peer or a
/// misconfigured proxy could make the node buffer an arbitrary body. Every response
/// read goes through [`read_bounded_response`] with this cap instead. The Hub frames
/// at most one carrier batch per response (`MAX_POST_BATCH_BYTES` of decoded records)
/// and the workspace const asserts the encoded body can never exceed `MAX_HTTP_BODY`,
/// so the cap admits every legal response and refuses only an over-limit one.
///
/// Public and read-only so R08 E1's residence account can carry this
/// application-owned pool as its own term instead of excluding it: one bounded
/// response read per shipped POST lane (`MAX_IN_FLIGHT_DATA_POSTS`), nothing more.
pub const MAX_RESPONSE_BODY_BYTES: usize = MAX_HTTP_BODY;

/// Why one bounded response read did not produce a body.
#[derive(Debug)]
enum ResponseReadError {
    /// The transport failed mid-body.
    Transport(String),
    /// The declared/actual body is larger than the node's bound. The partial bytes
    /// are discarded and the caller must not treat the response as a batch.
    TooLarge {
        /// Bytes observed once the cap was crossed (a lower bound on the real size).
        observed: usize,
        /// The enforced cap.
        cap: usize,
    },
}

impl core::fmt::Display for ResponseReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "response read failed: {error}"),
            Self::TooLarge { observed, cap } => write!(
                f,
                "response body exceeded the {cap}-byte bound (at least {observed} bytes)"
            ),
        }
    }
}

/// Reads one HTTP response body under a hard byte cap.
///
/// The body is streamed and accumulated, and the moment the cap would be crossed the
/// read stops with [`ResponseReadError::TooLarge`] rather than continuing to buffer.
/// This bounds the application-owned response staging without touching the wire
/// contract: a legal Hub response (≤ `MAX_HTTP_BODY` by the workspace's own
/// assertion) is read in full and decoded exactly as before, so signatures, body
/// immutability and control-lane ordering are unaffected.
async fn read_bounded_response(
    response: wreq::Response,
    cap: usize,
) -> Result<Bytes, ResponseReadError> {
    // A declared length past the cap is refused before reading a single body byte.
    if response
        .content_length()
        .is_some_and(|len| len > cap as u64)
    {
        return Err(ResponseReadError::TooLarge {
            observed: cap.saturating_add(1),
            cap,
        });
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| ResponseReadError::Transport(error.to_string()))?;
        let next = body.len().saturating_add(chunk.len());
        if next > cap {
            return Err(ResponseReadError::TooLarge {
                observed: next,
                cap,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(body))
}

/// Builds the HTTP carrier set for every Hub.
pub struct HttpTransportFactory {
    hub_trust: crate::tls::HubTrust,
    scoped_cookies: HashMap<String, CookieJar>,
    /// Additional trusted roots, kept as the certificates themselves rather than as
    /// a finished client: `ClientBuilder::build` consumes the builder, so the roots
    /// have to be collected before the client is made. Recovery retains these
    /// settings when it replaces a session's pooled connections.
    roots: Vec<Vec<u8>>,
    request_timeout: Duration,
    /// The configured profile list (R15, DESIGN.md section 6.4).
    ///
    /// Until R15 `[transport] profiles` was parsed, validated and never read; the
    /// node picks one entry per transport instance here, which is exactly one Hub
    /// session.
    profiles: ProfilePlan,
    /// The stable application identifier sent on every request (DESIGN.md 6.6).
    user_agent: Option<HeaderValue>,
    /// The gate key of every Hub this node may talk to (§9.3). Empty means every
    /// Hub is ungated, which is the case that must stay byte-identical to what this
    /// carrier sent before the gate existed.
    gates: GateKeys,
    /// Fetch the decoy site's shell before the first carrier request
    /// (TRAFFIC.md §5, second layer; `transport.page_load_prefix`).
    page_load_prefix: bool,
    /// The first-visit cookies the Hubs have set, keyed by base URL. One jar per
    /// factory: every transport it opens shares the browser's cookie state, the
    /// way one browser profile would.
    cookies: CookieJar,
}

impl Default for HttpTransportFactory {
    fn default() -> Self {
        HttpTransportFactory {
            hub_trust: Default::default(),
            scoped_cookies: HashMap::new(),
            roots: Vec::new(),
            request_timeout: Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            profiles: ProfilePlan::default(),
            user_agent: None,
            gates: GateKeys::new(),
            page_load_prefix: false,
            cookies: Arc::new(Mutex::new(HashMap::new())),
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

    /// Sets the configured carrier profile list (R15).
    pub fn with_profiles(mut self, profiles: ProfilePlan) -> Self {
        self.profiles = profiles;
        self
    }

    /// Sends one stable application identifier on every request (R15).
    pub fn with_user_agent(mut self, user_agent: HeaderValue) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Fetches the decoy site's shell before the session's first carrier request
    /// (TRAFFIC.md §5, second layer).
    pub fn with_page_load_prefix(mut self, enabled: bool) -> Self {
        self.page_load_prefix = enabled;
        self
    }

    /// Sets the gate keys this carrier presents, one per Hub (§9.3).
    ///
    /// The key is looked up by `hub_id` when a transport is opened, so a node with
    /// several Hubs sends each one its own deployment's key and none to a Hub that
    /// never asked for one.
    pub fn with_gates(mut self, gates: GateKeys) -> Self {
        self.gates = gates;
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
        self.roots.extend(crate::browser_tls::extra_roots(pem)?);
        Ok(self)
    }

    /// Builds the client these settings describe.
    ///
    /// A client that cannot be built is reported rather than replaced by an
    /// unconfigured one: silently dropping the operator's roots would be a
    /// downgrade.
    ///
    /// Redirects are explicitly disabled. The frozen submission-accounting
    /// contract requires it: a `BindProof` covers the method, the canonical path
    /// and the exact signed body, so a one-shot POST body must never be replayed
    /// by the HTTP stack onto another origin, and a 3xx has to be observed and
    /// retried by this carrier like any other refusal. wreq HTTP/2 retries are explicitly disabled; an unstarted-connection
    /// retry still cannot clone the accounted one-shot body.
    /// The client with no gate key, kept for the carrier tests that build one
    /// directly instead of opening a transport.
    #[cfg(test)]
    fn client(&self) -> Result<Client, NodeError> {
        build_http_client(&crate::browser_tls::cert_store(&self.roots)?, None)
    }

    // A URL alone cannot identify the trust boundary: two Hub IDs may
    // point at the same address and accept different certificates.
    pub(crate) fn with_hub_trust(mut self, trust: crate::tls::HubTrust) -> Self {
        self.scoped_cookies = trust
            .hubs()
            .map(|id| (id.to_owned(), CookieJar::default()))
            .collect();
        self.hub_trust = trust;
        self
    }

    fn cookies_for(&self, hub: &str) -> &CookieJar {
        self.scoped_cookies.get(hub).unwrap_or(&self.cookies)
    }

    fn trust_for(&self, hub: &str) -> Result<wreq::tls::CertStore, NodeError> {
        self.hub_trust
            .select(hub, || crate::browser_tls::cert_store(&self.roots))
    }
}

/// Install the Hub's gate as the default on every carrier request. The
/// unauthenticated prefix uses the same TLS store without that header.
fn build_http_client(
    roots: &wreq::tls::CertStore,
    gate: Option<HeaderValue>,
) -> Result<Client, NodeError> {
    let mut builder = crate::browser_tls::client_builder(roots.clone(), false);
    if let Some(gate) = gate {
        let mut headers = HeaderMap::new();
        headers.insert(wreq::header::AUTHORIZATION, gate);
        builder = builder.default_headers(headers);
    }
    builder
        .redirect(wreq::redirect::Policy::none())
        .build()
        .map_err(|error| NodeError::Transport(format!("cannot build the http client: {error}")))
}

/// The session's current pool and the security settings needed to replace it.
/// Existing carrier tasks retain their own client until the driver retires them.
struct HttpClientPool {
    current: Mutex<Client>,
    roots: wreq::tls::CertStore,
    gate: Option<HeaderValue>,
}

impl HttpClientPool {
    fn current(&self) -> Client {
        self.current
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn refresh(&self) -> Result<(), NodeError> {
        let replacement = build_http_client(&self.roots, self.gate.clone())?;
        *self
            .current
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = replacement;
        Ok(())
    }
}

#[cfg(test)]
impl From<Client> for HttpClientPool {
    fn from(client: Client) -> Self {
        Self {
            current: Mutex::new(client),
            roots: crate::browser_tls::cert_store(&[]).expect("default TLS roots"),
            gate: None,
        }
    }
}

impl TransportFactory for HttpTransportFactory {
    fn open(
        &self,
        endpoint: &HubEndpoint,
    ) -> BoxFuture<'static, Result<Arc<dyn HubTransport>, NodeError>> {
        // §9.3: this Hub's derived gate token, or nothing when this Hub is ungated.
        // Resolved here because `open` is the one place that knows *which* Hub this
        // transport will talk to; a factory-wide key would send hub-a's secret to
        // hub-b. One token per transport — and a transport is one session
        // establishment — so every session presents its own value.
        let gate = self.gates.for_hub(&endpoint.hub_id).and_then(gate_bearer);
        let roots = self.trust_for(&endpoint.hub_id);
        let base = endpoint.url.trim_end_matches('/').to_string();
        let request_timeout = self.request_timeout;
        // R15: one profile per transport instance. A transport instance belongs to
        // exactly one Hub session, so this is the session's stable choice — the path
        // and the codec are decided together and can never drift per request.
        let carrier = self.profiles.select(&endpoint.hub_id, &endpoint.url);
        let path = path_for_carrier(carrier).unwrap_or(crate::transport_policy::BINARY_PATH);
        let user_agent = self.user_agent.clone();
        let cookies = Arc::clone(self.cookies_for(&endpoint.hub_id));
        Box::pin(async move {
            let roots = roots?;
            let transport = HttpTransport {
                client: HttpClientPool {
                    current: Mutex::new(build_http_client(&roots, gate.clone())?),
                    roots,
                    gate,
                },
                base,
                request_timeout,
                carrier,
                path,
                user_agent,
                cookies,
            };
            Ok(Arc::new(transport) as Arc<dyn HubTransport>)
        })
    }

    /// The decoy site's shell, once per session establishment.
    ///
    /// Best-effort and unauthenticated (the site is the deployment's public
    /// face, §9.3): a dedicated client **without** the gate default header, so
    /// the four shell requests look exactly like a browser's. Running here —
    /// before any candidate opens a transport — is what keeps a hedged `Auth`
    /// from producing two parallel page loads, the shape the 2026-11-03
    /// capture flagged (F4).
    fn prime_session(&self, endpoint: &HubEndpoint) -> BoxFuture<'static, ()> {
        if !self.page_load_prefix {
            return Box::pin(async {});
        }
        let site_client = self
            .trust_for(&endpoint.hub_id)
            .and_then(|roots| build_http_client(&roots, None));
        let base = endpoint.url.trim_end_matches('/').to_string();
        let user_agent = self.user_agent.clone().unwrap_or_else(|| {
            crate::transport_policy::user_agent_value(None).expect("a static value")
        });
        let jar = Arc::clone(self.cookies_for(&endpoint.hub_id));
        Box::pin(async move {
            if let Ok(site_client) = site_client {
                page_load_prefix(&site_client, &base, &user_agent, PREFIX_BUDGET, &jar).await;
            }
        })
    }
}

/// One Hub's HTTP carriers.
///
/// The value is created by [`HttpTransportFactory::open`] and holds the client
/// and base URL of exactly one Hub session.
pub struct HttpTransport {
    client: HttpClientPool,
    base: String,
    request_timeout: Duration,
    /// The one profile this session uses (R15) — and, since TRAFFIC.md §6 item 7,
    /// the **downlink** codec specifically.
    carrier: Carrier,
    /// The profile's own path, which is the **downlink** path: a `BindProof` for a
    /// `GET` poll covers exactly this, and the writes go to
    /// [`Self::uplink_path`] instead.
    path: &'static str,
    /// The stable application identifier, when one was configured.
    user_agent: Option<HeaderValue>,
    /// The shared first-visit cookie jar (C2.3): the shell's `Set-Cookie` is
    /// echoed on every later request to this Hub, the way one browser would.
    cookies: CookieJar,
}

impl HttpTransport {
    /// The codec this session's **uplink** is framed with (TRAFFIC.md §6 item 7).
    ///
    /// A website reads `/static/*` and writes to one API endpoint, so the three
    /// template profiles are downlink-only: everything this client writes is
    /// framed and addressed as the JSON API carrier.
    fn uplink_carrier(&self) -> Carrier {
        uplink_carrier(self.carrier)
    }

    /// The path this session's writes land on.
    fn uplink_path(&self) -> &'static str {
        uplink_path(self.carrier)
    }

    /// The **uplink** endpoint: the bootstrap `Auth` POST, the bind-acceptance
    /// probe, and every batch the client sends.
    fn uplink_url(&self) -> String {
        format!("{}{}", self.base, self.uplink_path())
    }

    /// The **downlink** endpoint: the response-only `GET` poll.
    ///
    /// This is the profile's own path — `/static/app.js` and friends — because
    /// that is the half a real site serves with `GET`. A poll here and a batch on
    /// [`Self::uplink_url`] is exactly the read/write split a captured session
    /// should show.
    fn poll_url(&self) -> String {
        format!("{}{}", self.base, self.path)
    }

    /// The SSE downlink endpoint of section 6.2.
    fn events_url(&self) -> String {
        format!("{}/api/stream", self.base)
    }

    /// The one stable application identifier, defaulted to this build's own.
    fn user_agent(&self) -> HeaderValue {
        self.user_agent.clone().unwrap_or_else(|| {
            crate::transport_policy::user_agent_value(None).expect("a static value")
        })
    }

    /// The site's first-visit cookie for this Hub, when the shell was given one.
    fn site_cookie(&self) -> Option<String> {
        jar_value(&self.cookies, &self.base)
    }

    /// The body of an *empty* carrier request on `carrier` (R15).
    ///
    /// `Carrier::Post` keeps the shipped zero-length body verbatim. A profile
    /// carrier cannot: every profile path is decoded with the profile's own codec
    /// on the Hub side, and a zero-length body is not a document, so the
    /// response-only poll and the bind-acceptance probe would be refused as
    /// malformed. The encoding of zero envelopes is the profile's own well-formed
    /// empty document, which decodes back to zero records — the same meaning as an
    /// empty POST, expressed in the codec the path is served with.
    ///
    /// `carrier` is the codec of the path the body will be sent on, which is no
    /// longer always the session's profile: since TRAFFIC.md §6 item 7 the uplink
    /// and the downlink can be different carriers.
    fn empty_body(carrier: Carrier) -> Result<Vec<u8>, NodeError> {
        match carrier {
            Carrier::Post => Ok(Vec::new()),
            profile => profile
                .encode(&[])
                .map_err(|error| NodeError::Transport(error.to_string())),
        }
    }

    /// Builds the `BindProof` cookie for one request.
    ///
    /// Section 4.4 makes the proof cover the method, the canonical path, the
    /// session identity, the channel, the *body hash*, and an expiry, and makes
    /// the nonce single-use. A proof is therefore built once per request rather
    /// than once per session, which is why this cannot be a cached header map:
    /// a proof for an empty-body `GET /api/stream` must not be replayable onto a `POST /m`
    /// carrying a batch.
    fn bind_headers(
        session: &BoundSession,
        method: &str,
        path: &str,
        body: &[u8],
        site_cookie: Option<&str>,
    ) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let now = unix_seconds();
        let proof = BindProof {
            session_id: session.session_id,
            channel_id: fresh_channel_id(),
            bind_nonce: fresh_bind_nonce(),
            // Section 4.4 caps the lifetime at 30 seconds and at the session
            // expiry, including the final 30 seconds of an existing session.
            expires_at: (now + BIND_PROOF_TTL_SECS as i64).min(session.expires_at),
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
        // The proof travels as the `Cookie: session=...` pair, not as a custom
        // header: see `wsnet_session::bind` for why. The site's first-visit
        // cookie, when the browser jar holds one, rides the same header — two
        // pairs in one `Cookie` line is the shape every web app's fetch has.
        let mut cookie = String::new();
        if let Some(site) = site_cookie {
            cookie.push_str(site);
            cookie.push_str("; ");
        }
        cookie.push_str(&proof.encode());
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.insert(COOKIE, value);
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

// ---------------------------------------------------------------------------
// The browser's leading headers (R1-a / R1-b)
// ---------------------------------------------------------------------------

/// The authority component of a Hub URL — exactly the `Host` value a browser
/// derives from the URL it navigated to, including a non-default port.
fn url_authority(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, after)| after);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    (!authority.is_empty()).then_some(authority)
}

/// Host from a URL authority, without its optional port or userinfo.
fn authority_host(authority: &str) -> &str {
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(host) = host_port
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
    {
        host
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
}

/// Whether an explicit `Host` is needed to preserve the established H1 order.
///
/// wreq appends its automatic `Host` after the header-order pass, so H1 test
/// fronts addressed by IP/localhost still need the URL-derived value injected
/// first. A DNS authority is the production h2 shape: hyper derives
/// `:authority` from the URL, and an extra plain `host` would become a
/// non-browser HPACK field (V2-9). We deliberately do not force the HTTP
/// version here: an h1 fallback to a DNS name still works, only with the
/// library's default `Host` position.
fn needs_explicit_h1_host(url: &str) -> bool {
    let Some(authority) = url_authority(url) else {
        return false;
    };
    let host = authority_host(authority);
    host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.parse::<std::net::IpAddr>().is_ok()
}

/// Browser leading headers shared by all five request shapes.
///
/// `user_agent` is the session's stable value. Client hints derive their major
/// version from it rather than from a hard-coded 156, so a deployment that
/// overrides `[transport] user_agent` never ships a contradictory persona
/// (R1-b: no false declaration). A non-Chromium UA gets no hints at all.
fn browser_lead(url: &str, user_agent: &HeaderValue) -> HeaderMap {
    let mut headers = HeaderMap::new();
    // Only H1-shaped local/test authorities get the ordering fix. Production
    // DNS carriers must carry :authority alone on h2 (no parallel plain host).
    if needs_explicit_h1_host(url) {
        if let Some(authority) = url_authority(url) {
            if let Ok(value) = HeaderValue::from_str(authority) {
                headers.insert(HOST, value);
            }
        }
    }
    let ua = user_agent.to_str().unwrap_or_default();
    let major = ua
        .split_once("Chrome/")
        .map(|(_, rest)| {
            rest.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .filter(|digits| !digits.is_empty());
    if let Some(major) = major {
        let brand = if ua.contains("Edg/") {
            "Microsoft Edge"
        } else {
            "Google Chrome"
        };
        let hints = [
            (
                "sec-ch-ua",
                format!(
                    "\"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"{major}\", \"{brand}\";v=\"{major}\""
                ),
            ),
            ("sec-ch-ua-mobile", "?0".to_string()),
            ("sec-ch-ua-platform", "\"Windows\"".to_string()),
        ];
        for (name, value) in hints {
            if let Ok(value) = HeaderValue::from_str(&value) {
                headers.insert(name, value);
            }
        }
    }
    // No `Connection`: production nginx negotiates h2, where it is forbidden
    // (RFC 9113 §8.2.2); these headers are fixed before ALPN is even known.
    headers
}

/// Context for a same-origin script fetch, distinct from the page-load prefix.
/// The referrer is restricted to the origin: URL credentials, paths, query and
/// fragments must never become observable headers. No compression is advertised.
fn browser_fetch(url: &str, user_agent: &HeaderValue, post: bool) -> HeaderMap {
    let mut headers = browser_lead(url, user_agent);
    headers.insert(
        "accept-language",
        HeaderValue::from_static(SHELL_ACCEPT_LANGUAGE),
    );
    let Ok(url) = wreq::Url::parse(url) else {
        return headers;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return headers;
    }
    let origin = url.origin().ascii_serialization();
    if let Ok(value) = HeaderValue::from_str(&format!("{origin}/")) {
        headers.insert("referer", value);
    }
    if post {
        if let Ok(value) = HeaderValue::from_str(&origin) {
            headers.insert("origin", value);
        }
    }
    // Chromium sends Fetch Metadata to potentially trustworthy destinations.
    // Loopback HTTP is useful for local deployments and the real-socket gates;
    // ordinary cleartext remote HTTP must not claim secure-context metadata.
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host.ends_with(".localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if url.scheme() == "https" || loopback {
        headers.insert("sec-fetch-dest", HeaderValue::from_static(""));
        headers.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    }
    headers
}

// ---------------------------------------------------------------------------
// The page-load prefix (TRAFFIC.md section 5, second layer)
// ---------------------------------------------------------------------------

/// One request of the shell a browser fetches when it opens the decoy site.
struct ShellRequest {
    /// Path relative to the Hub's origin. Every shipped site template serves
    /// these four; a template that does not answers `404`, exactly as it would
    /// to a browser.
    path: &'static str,
    /// What a browser accepts for this kind of subresource.
    accept: &'static str,
    /// `Sec-Fetch-Dest`, the one header that says *why* the request was made.
    dest: &'static str,
    /// `Sec-Fetch-Mode`. The document is a **navigation** — the only fetch kind
    /// that ever says `navigate`; the 2026-11-03 capture shipped `no-cors` on
    /// `dest=document`, a combination no browser produces and the single rule
    /// `dest==document && mode!=navigate` was enough to flag the client.
    mode: &'static str,
    /// `Sec-Fetch-Site`. A typed/visited URL has no initiator site (`none`);
    /// subresources discovered in the page are `same-origin`.
    site: &'static str,
}

/// `Accept-Language` the shell requests carry.
///
/// A real browser sends it on every request, first or last of the content
/// negotiation pair; its total absence was one of the F4 findings. Pinned to the
/// same English locale a pinned-Chrome UA implies — a deployment that wants a
/// different persona changes both together.
const SHELL_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

/// The four requests of a page load, in the order a browser makes them.
/// This is the whole of TRAFFIC.md section 5's "页面加载前缀": the document,
/// then its stylesheet and script, then the icon. The order matters — a browser
/// discovers the subresources only after parsing the document, so a stylesheet
/// before its document would be the anomaly this prefix exists to avoid.
const SHELL_REQUESTS: [ShellRequest; 4] = [
    ShellRequest {
        path: "/",
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        dest: "document",
        mode: "navigate",
        site: "none",
    },
    ShellRequest {
        path: "/style.css",
        accept: "text/css,*/*;q=0.1",
        dest: "style",
        mode: "no-cors",
        site: "same-origin",
    },
    ShellRequest {
        path: "/app.js",
        accept: "*/*",
        dest: "script",
        mode: "no-cors",
        site: "same-origin",
    },
    ShellRequest {
        path: "/favicon.ico",
        accept: "image/avif,image/webp,image/apng,*/*;q=0.8",
        dest: "image",
        mode: "no-cors",
        site: "same-origin",
    },
];

/// The deadline the whole prefix shares.
///
/// Four requests on a healthy link finish in a few round trips. A link that
/// cannot manage that must not delay the session's first authenticated write,
/// so the prefix is abandoned rather than waited on.
pub(crate) const PREFIX_BUDGET: Duration = Duration::from_secs(3);

/// Fetches the decoy site's shell, best-effort, before the session's first
/// carrier request.
///
/// Every part of this is deliberately unremarkable: no credentials (the site is
/// the public face of the deployment, DESIGN.md section 9.3), no `BindProof`,
/// the same stable `User-Agent` the session uses everywhere, and a `Referer`
/// pointing at the document for the subresources. Failures are swallowed on
/// purpose — the site is not the tunnel, and a Hub that answers `404` or drops
/// the connection still has to be usable, because the deployment may have
/// replaced the decoy site with one that does not ship these files.
///
/// The whole prefix shares one deadline: four requests that cannot finish must
/// not hold up the session's first authenticated write.
pub(crate) async fn page_load_prefix(
    client: &Client,
    base: &str,
    user_agent: &HeaderValue,
    budget: Duration,
    jar: &CookieJar,
) {
    let deadline = Instant::now() + budget;
    let referer = format!("{base}/");
    for request in SHELL_REQUESTS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            debug!("page-load prefix ran out of budget before {}", request.path);
            return;
        }
        let url = format!("{base}{}", request.path);
        let mut builder = client
            .get(url.as_str())
            .headers(browser_lead(&url, user_agent))
            .header(USER_AGENT, user_agent.clone())
            .header(ACCEPT, request.accept)
            .header("accept-language", SHELL_ACCEPT_LANGUAGE)
            .header("sec-fetch-dest", request.dest)
            .header("sec-fetch-mode", request.mode)
            .header("sec-fetch-site", request.site)
            .timeout(remaining);
        if request.path == "/" {
            // A top-level navigation is the one fetch that carries these two:
            // the user-initiator hint, and the "upgrade http→https" marker a
            // real browser puts on every document load. `sec-fetch-*` metadata
            // that contradicts `dest=document` was how the 2026-11-03 capture
            // failed F4; the document is also the referrer and does not refer
            // to itself.
            builder = builder
                .header("sec-fetch-user", "?1")
                .header("upgrade-insecure-requests", "1");
        } else {
            // Subresources were discovered in the document, so they refer to it.
            builder = builder.header("referer", referer.clone());
        }
        // A browser that was handed a cookie on the first response carries it on
        // every later request to the same origin — including the rest of this
        // page load.
        if let Some(cookie) = jar_value(jar, base) {
            builder = builder.header(COOKIE, cookie);
        }
        match builder.send().await {
            // The body is read so the exchange completes the way a browser's
            // does. A prefix whose responses are abandoned mid-body is a shape
            // no page load has.
            Ok(response) => {
                let status = response.status();
                // A first-visit cookie is stored before the body is consumed:
                // the next shell request — and every carrier request — echoes
                // it, exactly as the browser's jar would.
                store_set_cookies(jar, base, response.headers());
                if let Err(error) = read_bounded_response(response, MAX_RESPONSE_BODY_BYTES).await {
                    debug!("page-load prefix: {} body unread: {error}", request.path);
                } else {
                    debug!("page-load prefix: {} -> {status}", request.path);
                }
            }
            Err(error) => {
                debug!("page-load prefix: {} failed: {error}", request.path);
            }
        }
    }
}

/// The cookie pair this origin has been given, if any.
fn jar_value(jar: &CookieJar, base: &str) -> Option<String> {
    jar.lock().expect("cookie jar").get(base).cloned()
}

/// Keeps the first cookie a response hands over. First-wins, like a browser's
/// jar for a `Set-Cookie` the site never changes; a Hub only sets the pair when
/// the request did not present one, so the first value is the sticky one.
fn store_set_cookies(jar: &CookieJar, base: &str, headers: &HeaderMap) {
    let Some(set_cookie) = headers
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return;
    };
    let Some(pair) = set_cookie.split(';').next() else {
        return;
    };
    let pair = pair.trim();
    if pair.is_empty() || !pair.contains('=') {
        return;
    }
    let mut jar = jar.lock().expect("cookie jar");
    jar.entry(base.to_string())
        .or_insert_with(|| pair.to_string());
}

impl HubTransport for HttpTransport {
    fn authenticate(&self, auth: Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, NodeError>> {
        let client = self.client.current();
        // The bootstrap is a write, so it lands on the uplink path — a `POST` to
        // `/static/app.css` would be the anomaly TRAFFIC.md §6 item 7 removes.
        let url = self.uplink_url();
        let timeout = self.request_timeout;
        // The uplink path's own codec, identical to the Hub carrier serving it;
        // for the `binary` profile that is the shipped POST framing.
        let carrier = self.uplink_carrier();
        let user_agent = self.user_agent();
        // The site's first-visit cookie, captured before the 'static future.
        let site_cookie = self.site_cookie();
        // The page load is NOT here. TRAFFIC.md §5 wants it once per session,
        // but the Auth hedge runs two candidates in parallel and each used to
        // own its own transport — so a hedged session opened **two** shells
        // 237 ms apart (the 2026-11-03 capture, F4). The shell is now part of
        // session establishment (`TransportFactory::prime_session`, node.rs),
        // which runs once before any candidate exists.
        Box::pin(async move {
            // Section 4.3 fixes the POST body as a carrier batch, so the `Auth`
            // record is length-prefixed rather than sent bare, and the reply is
            // read back through the same framing. The record itself stays
            // unsealed: section 4.4 reserves unauthenticated `/m` for the
            // bootstrap, where no session key exists yet.
            let body = carrier
                .encode(std::slice::from_ref(&auth))
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            // The bootstrap predates any session, but the browser jar does not:
            // a cookie the page load was handed rides this request too.
            let lead = browser_fetch(&url, &user_agent, true);
            let request = client.post(url).headers(lead);
            let request = match site_cookie {
                Some(cookie) => request.header(COOKIE, cookie),
                None => request,
            };
            let response = request
                .header(CONTENT_TYPE, carrier.content_type())
                .header(USER_AGENT, user_agent)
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
            let bytes = read_bounded_response(response, MAX_RESPONSE_BODY_BYTES)
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let mut envelopes = carrier
                .decode(&bytes)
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

    fn bind(
        &self,
        session: BoundSession,
        accounting: CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
        // Local POST/SSE channels are not evidence of a working uplink. A failed
        // asynchronous POST can otherwise keep its channel alive indefinitely
        // and falsely cancel the driver's original carrier-grace deadline.
        let acceptance = self.health(session.clone());
        let client = self.client.current();
        let uplink_url = self.uplink_url();
        let poll_url = self.poll_url();
        let events_url = self.events_url();
        let timeout = self.request_timeout;
        let downlink_carrier = self.carrier;
        let uplink_carrier = self.uplink_carrier();
        let user_agent = self.user_agent();
        let site_cookie = self.site_cookie();
        Box::pin(async move {
            // One authenticated empty POST per bind attempt establishes actual
            // HTTP acceptance before any carrier is reported as attached.
            let initial_downlink = acceptance.await?;
            let (uplink_tx, uplink_rx) = wsnet_session::outbound_lanes();
            // The POST response is the bounded fallback when SSE is unavailable;
            // polling while SSE is healthy would be needless background traffic.
            let (post_tx, post_rx) = mpsc::unbounded_channel();
            let (sse_tx, sse_rx) = mpsc::unbounded_channel();
            let ingress = accounting.ingress().clone();
            // Both HTTP producers charge the session's own inbound ledger (R08 E2),
            // so a peer pushing response bodies or SSE events faster than the
            // session can authenticate stops at the response read rather than
            // growing an unaccounted staging channel.
            let post_ingress = IngressSender::new(post_tx, ingress.clone());
            let sse_ingress = IngressSender::new(sse_tx, ingress);
            let sse_active = Arc::new(AtomicBool::new(false));
            // The acceptance response may have removed queued sealed records
            // from the Hub. Preserve their order in the ordinary POST inbound
            // lane so the engine still authenticates and replay-checks them.
            for envelope in initial_downlink {
                if post_ingress.send(envelope).await.is_err() {
                    break;
                }
            }

            spawn_post_carrier(PostCarrierConfig {
                client: client.clone(),
                uplink_url,
                poll_url,
                timeout,
                session: session.clone(),
                uplink: uplink_rx,
                inbound: post_ingress,
                sse_active: Arc::clone(&sse_active),
                accounting,
                uplink_carrier,
                downlink_carrier,
                user_agent: user_agent.clone(),
                site_cookie: site_cookie.clone(),
            });
            spawn_sse_carrier(
                client,
                events_url,
                session,
                sse_ingress,
                sse_active,
                user_agent,
                site_cookie,
            );

            Ok(vec![
                CarrierIo::new(CarrierKind::Post, post_rx, uplink_tx),
                // The SSE half gets an outbound channel nobody drains; the
                // session driver drops it, which is what keeps section 6.1's
                // downlink-only rule true by construction.
                CarrierIo::new(CarrierKind::Sse, sse_rx, wsnet_session::outbound_lanes().0),
            ])
        })
    }

    fn rebind(
        &self,
        session: BoundSession,
        accounting: CarrierAccounting,
    ) -> BoxFuture<'static, Result<Vec<CarrierIo>, NodeError>> {
        // A new HTTP request or h2 stream on a restricted TCP connection is not
        // a replacement path. Rotate only when the driver explicitly recovers.
        if let Err(error) = self.client.refresh() {
            return Box::pin(async move { Err(error) });
        }
        self.bind(session, accounting)
    }

    fn health(&self, session: BoundSession) -> BoxFuture<'static, Result<Vec<Vec<u8>>, NodeError>> {
        let client = self.client.current();
        // The probe is a write, so it goes to the uplink path — and the proof, the
        // body and the response codec all follow that path, not the downlink one.
        let url = self.uplink_url();
        let timeout = self.request_timeout;
        // The proof covers the uplink path, and the response is decoded with that
        // path's codec — a proof for `/m` would not verify on `/api/events`, and the
        // Hub's carrier for this path is what framed the body.
        let path = self.uplink_path();
        let carrier = self.uplink_carrier();
        let user_agent = self.user_agent();
        // The probe must be a well-formed request *on this path's codec*, so its
        // body is the profile's empty document rather than a bare zero-length body
        // (see `empty_body`). A codec that cannot express zero records fails the
        // probe as a transport error rather than sending a body the Hub would
        // refuse.
        let probe_body = match Self::empty_body(carrier) {
            Ok(body) => body,
            Err(error) => return Box::pin(async move { Err(error) }),
        };
        // The proof is computed over the bytes actually sent: a profile probe whose
        // signature covered `&[]` while the body was an empty document would be a
        // body-hash mismatch and would come back as the ordinary failure
        // appearance, exactly like a forged request.
        let headers = Self::bind_headers(
            &session,
            "POST",
            path,
            &probe_body,
            self.site_cookie().as_deref(),
        );
        Box::pin(async move {
            // Section 5.5 forbids treating a static page as proof of a working
            // proxy, so the check is an authenticated POST into the session
            // queue: only a Hub with a live session answers it successfully.
            let lead = browser_fetch(&url, &user_agent, true);
            let response = client
                .post(url)
                .headers(lead)
                .headers(headers)
                .header(USER_AGENT, user_agent)
                .header(CONTENT_TYPE, carrier.content_type())
                .timeout(timeout)
                .body(probe_body)
                .send()
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                return Err(NodeError::Transport(format!(
                    "the hub answered the health check with {status}"
                )));
            }
            let body = read_bounded_response(response, MAX_RESPONSE_BODY_BYTES)
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))?;
            if body.is_empty() {
                return Ok(Vec::new());
            }
            // This response is an ordinary POST answer, so the Hub may have put
            // the session's queued downlink in it and removed it from the queue.
            // The records must reach the session driver; dropping them here
            // would lose exactly the bytes a response-only session depends on.
            carrier
                .decode(&body)
                .map_err(|error| NodeError::Transport(error.to_string()))
        })
    }
}

/// The decoded-payload budget one POST batch may carry for `carrier` (R15).
///
/// The binary carrier frames each envelope behind a four-byte length prefix, which
/// is exactly what the shipped `MAX_POST_BATCH_BYTES` bounds. A profile carrier
/// carries the same envelopes base64-encoded inside a document, so the encoded body
/// is larger than the sum of the envelopes; using the binary cap unchanged could
/// build a batch the profile codec's own `MAX_HTTP_BODY` bound then refuses. The
/// profile budget is therefore the binary cap divided by three — base64 expands by
/// 4/3 and the JSON/template framing adds a little more — so every batch stays far
/// inside `MAX_HTTP_BODY`. This is an admission bound, never an encoded-length
/// promise; the codec's own check remains the authority.
fn batch_budget(carrier: Carrier) -> usize {
    match carrier {
        Carrier::Post => MAX_POST_BATCH_BYTES,
        _ => MAX_POST_BATCH_BYTES / 3,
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
    budget: usize,
) -> Result<(), E> {
    let framed = envelope.as_ref().len().saturating_add(4);
    if batch.len() >= MAX_POST_BATCH_RECORDS || wire_bytes.saturating_add(framed) > budget {
        return Err(envelope);
    }
    *wire_bytes += framed;
    batch.push(envelope);
    Ok(())
}

/// The uplink view a POST batch is filled from.
///
/// A trait rather than a concrete receiver because the shipped session lane and the
/// tests' plain channels only ever need "give me the next record", so this is all
/// the abstraction the batch helpers take on.
trait UplinkSource<E> {
    /// The next record, or `None` when nothing is ready.
    fn try_next(&mut self) -> Option<E>;
}

impl<E> UplinkSource<E> for mpsc::UnboundedReceiver<E> {
    fn try_next(&mut self) -> Option<E> {
        self.try_recv().ok()
    }
}

/// One uplink record and the §7.5 rotation entry it was queued under.
///
/// The entry is the tag the *engine* already attached when the producer named a
/// stream (`send_on_stream`) or left it unnamed; it is read-only metadata, not a
/// second buffer and not a re-decision about the record. A POST lane needs it for
/// one reason: when the shared allowance refuses a batch, the lane must be able to
/// serve records of *other* entries without passing a later record of the refused
/// one (R08 F1). `None` is the shared "unnamed" entry that `Fin`/`OpenResult`/
/// `Ready` and the untagged sender use.
#[derive(Debug)]
struct LaneRecord {
    entry: Option<u64>,
    envelope: Outbound,
}

impl LaneRecord {
    /// The sealed bytes this record carries.
    fn bytes(&self) -> &[u8] {
        self.envelope.as_bytes()
    }
}

/// The §7.5 rotation entry one batch record belongs to.
///
/// The batch helpers are generic over the record type so the raw-byte path (the
/// legacy/`Vec<u8>` batch builders) and the typed [`LaneRecord`] path share one
/// implementation. Rotation entries only exist on the typed path; a raw byte record
/// reports the shared "unnamed" entry, which is exactly what it would be queued
/// under.
trait RotationEntry {
    /// The entry this record's rotation belongs to.
    fn rotation_entry(&self) -> Option<u64>;
}

impl RotationEntry for LaneRecord {
    fn rotation_entry(&self) -> Option<u64> {
        self.entry
    }
}

#[cfg(test)]
impl RotationEntry for Vec<u8> {
    fn rotation_entry(&self) -> Option<u64> {
        None
    }
}

impl From<(Option<u64>, Outbound)> for LaneRecord {
    fn from((entry, envelope): (Option<u64>, Outbound)) -> Self {
        LaneRecord { entry, envelope }
    }
}

impl AsRef<[u8]> for LaneRecord {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

/// The POST lane's view of the session's outbound half.
///
/// Wraps [`wsnet_session::OutboundLane`] so the lane keeps the rotation entry the
/// engine attached to each hand-out. It owns no queue and copies nothing: the tag
/// already travelled with the record inside the engine, and this only names the
/// pair `recv_tagged`/`try_recv_tagged` return.
struct TaggedUplink {
    lane: wsnet_session::OutboundLane,
}

impl TaggedUplink {
    /// The next record with its rotation entry.
    async fn recv(&mut self) -> Option<LaneRecord> {
        self.lane.recv_tagged().await.map(LaneRecord::from)
    }
}

impl UplinkSource<LaneRecord> for TaggedUplink {
    fn try_next(&mut self) -> Option<LaneRecord> {
        self.lane.try_recv_tagged().ok().map(LaneRecord::from)
    }
}

/// Fills the current batch, leaving the first non-fitting record pending.
fn fill_post_batch<E: AsRef<[u8]>, U: UplinkSource<E>>(
    batch: &mut Vec<E>,
    wire_bytes: &mut usize,
    pending: &mut Option<E>,
    uplink: &mut U,
    budget: usize,
) {
    while batch.len() < MAX_POST_BATCH_RECORDS {
        let envelope = match pending.take() {
            Some(envelope) => envelope,
            None => match uplink.try_next() {
                Some(envelope) => envelope,
                None => return,
            },
        };
        match append_post_envelope(batch, wire_bytes, envelope, budget) {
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
    budget: usize,
) -> Option<Result<Vec<E>, E>> {
    let first = pending.take()?;
    let mut batch = Vec::new();
    let mut wire_bytes = 0usize;
    if let Err(envelope) = append_post_envelope(&mut batch, &mut wire_bytes, first, budget) {
        return Some(Err(envelope));
    }
    fill_post_batch(&mut batch, &mut wire_bytes, pending, uplink, budget);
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
fn spawn_post_carrier(carrier_config: PostCarrierConfig) {
    let PostCarrierConfig {
        client,
        uplink_url,
        poll_url,
        timeout,
        session,
        uplink,
        inbound,
        sse_active,
        accounting,
        uplink_carrier,
        downlink_carrier,
        user_agent,
        site_cookie,
    } = carrier_config;
    let (control, data) = uplink.split();
    let control_inbound = inbound.clone();
    // The control lane plus the response-only poll.
    let mut polls = interval_at(
        Instant::now() + POST_RESPONSE_POLL_INTERVAL,
        POST_RESPONSE_POLL_INTERVAL,
    );
    polls.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tokio::spawn(run_post_lane(PostLane {
        client: client.clone(),
        uplink_url: uplink_url.clone(),
        poll_url: poll_url.clone(),
        timeout,
        session: session.clone(),
        uplink: TaggedUplink { lane: control },
        inbound: control_inbound,
        polls: PostPoll::Bounded(polls, Arc::clone(&sse_active)),
        accounting: accounting.clone(),
        uplink_carrier,
        downlink_carrier,
        user_agent: user_agent.clone(),
        site_cookie: site_cookie.clone(),
    }));
    tokio::spawn(run_post_lane(PostLane {
        client,
        uplink_url,
        poll_url,
        timeout,
        session,
        uplink: TaggedUplink { lane: data },
        inbound,
        polls: PostPoll::UplinkDriven,
        accounting,
        uplink_carrier,
        downlink_carrier,
        user_agent,
        site_cookie,
    }));
}

/// Everything one POST carrier pair is built from.
struct PostCarrierConfig {
    client: Client,
    /// Where a `POST` (a batch) goes: the API path (TRAFFIC.md §6 item 7).
    uplink_url: String,
    /// Where a response-only `GET` poll goes: the profile's own path.
    poll_url: String,
    timeout: Duration,
    session: BoundSession,
    uplink: wsnet_session::OutboundQueue,
    inbound: IngressSender,
    sse_active: Arc<AtomicBool>,
    /// The session's physical-start authority: an accounted batch is charged
    /// there at its first DATA handoff.
    accounting: CarrierAccounting,
    /// The codec the uplink path is served with (R15, TRAFFIC.md §6 item 7).
    uplink_carrier: Carrier,
    /// The codec the downlink path is served with (R15).
    downlink_carrier: Carrier,
    /// The stable application identifier (R15).
    user_agent: HeaderValue,
    /// The site's first-visit cookie, when the shell was handed one (C2.3).
    site_cookie: Option<String>,
}

/// Everything one POST lane loop is built from.
struct PostLane {
    client: Client,
    /// Where a `POST` (a batch) goes.
    uplink_url: String,
    /// Where a response-only `GET` poll goes.
    poll_url: String,
    timeout: Duration,
    session: BoundSession,
    uplink: TaggedUplink,
    inbound: IngressSender,
    polls: PostPoll,
    accounting: CarrierAccounting,
    /// The codec the uplink path is served with (R15, TRAFFIC.md §6 item 7).
    uplink_carrier: Carrier,
    /// The codec the downlink path is served with (R15).
    downlink_carrier: Carrier,
    /// The stable application identifier (R15).
    user_agent: HeaderValue,
    /// The site's first-visit cookie, when the shell was handed one (C2.3).
    site_cookie: Option<String>,
}

/// How a POST lane decides to send an empty request when it has no uplink work.
enum PostPoll {
    /// A bounded poll, used while SSE is down so a response-only downlink still
    /// exists without an unbounded busy poll.
    Bounded(tokio::time::Interval, Arc<AtomicBool>),
    /// No poll: the lane only sends when it has records.
    UplinkDriven,
}

/// Whether one more record can be held in the lane's bounded carry (R08 F1).
///
/// The carry is the single `pending` slot plus `retained`, so the fixed bound of
/// *held records* per lane is [`MAX_RETAINED_POST_RECORDS`]` + 1` and never grows
/// with the peer or with the application.
fn can_hold_more<E>(pending: &Option<E>, retained: &VecDeque<E>) -> bool {
    (pending.is_none() && retained.is_empty()) || retained.len() < MAX_RETAINED_POST_RECORDS
}

/// Keeps one record for a later batch, in arrival order (R08 F1).
///
/// `pending` is always the oldest not-yet-batched record: the first record goes
/// there and everything later goes behind it in `retained`. Returns `false` when the
/// fixed carry is full; a caller must then stop reading the uplink (backpressure)
/// rather than drop the record.
fn hold_record<E>(pending: &mut Option<E>, retained: &mut VecDeque<E>, record: E) -> bool {
    if pending.is_none() && retained.is_empty() {
        *pending = Some(record);
        true
    } else if retained.len() < MAX_RETAINED_POST_RECORDS {
        retained.push_back(record);
        true
    } else {
        false
    }
}

/// Moves the records the uplink already has into the lane's bounded carry.
///
/// Non-blocking by construction: it stops at the carry's fixed bound, so a stream
/// that keeps writing while its rotation entry waits cannot turn this into an
/// unaccounted queue.
fn absorb_uplink<E, U: UplinkSource<E>>(
    pending: &mut Option<E>,
    retained: &mut VecDeque<E>,
    uplink: &mut U,
) {
    while can_hold_more(pending, retained) {
        match uplink.try_next() {
            Some(record) => {
                if !hold_record(pending, retained, record) {
                    break;
                }
            }
            None => break,
        }
    }
}

/// What one non-blocking batch attempt found in the lane's carry (R08 F1).
enum LaneBatch<E> {
    /// Records no parked body covers, in wire order.
    Ready(Vec<E>),
    /// Nothing independent is buffered; a caller must wait (or serve a parked body).
    Idle,
    /// The oldest available record cannot fit any POST batch at all. Every
    /// engine-minted envelope is ≤ [`wsnet_limits::MAX_CARRIER_RECORD`], far below
    /// [`MAX_POST_BATCH_BYTES`], so this is defensive parity with the raw-record
    /// path's own report rather than a reachable production state; it ends the lane
    /// instead of retrying forever, exactly as `retained_post_batch` did. Only the
    /// size is carried, because the caller's next act is to stop the lane: the
    /// record itself is dropped, as the old path's fatal report did.
    Unfittable { bytes: usize },
}

/// Builds one batch from the records no parked body covers (R08 F1).
///
/// Returns [`LaneBatch::Idle`] when nothing independent is ready. A record whose
/// rotation entry a parked body covers is put back into the carry **in its original
/// order**, so it can never be sent ahead of that entry's parked prefix and is never
/// dropped. The batch is drawn from the carry and from whatever the uplink already
/// has; nothing is awaited here, because a caller that finds nothing independent must
/// be free to serve the parked body instead.
fn take_independent_batch<E: AsRef<[u8]> + RotationEntry, U: UplinkSource<E>>(
    pending: &mut Option<E>,
    retained: &mut VecDeque<E>,
    uplink: &mut U,
    covered: &[Option<u64>],
    budget: usize,
) -> LaneBatch<E> {
    absorb_uplink(pending, retained, uplink);
    let mut batch: Vec<E> = Vec::new();
    let mut wire_bytes = 0usize;
    let mut withheld: VecDeque<E> = VecDeque::new();
    let mut outcome = LaneBatch::Idle;
    loop {
        let record = match pending.take() {
            Some(record) => record,
            None => match retained.pop_front() {
                Some(record) => record,
                None => break,
            },
        };
        if covered.contains(&record.rotation_entry()) {
            withheld.push_back(record);
            continue;
        }
        match append_post_envelope(&mut batch, &mut wire_bytes, record, budget) {
            Ok(()) => {}
            Err(record) => {
                if batch.is_empty() {
                    // Nothing batched and this record can never fit: that is the
                    // old retained-record report, not something to retry forever.
                    let bytes = record.as_ref().len();
                    drop(record);
                    outcome = LaneBatch::Unfittable { bytes };
                    break;
                }
                withheld.push_back(record);
                break;
            }
        }
        if batch.len() >= MAX_POST_BATCH_RECORDS {
            break;
        }
    }
    // The withheld records go back in front, in the order they arrived.
    for record in withheld.into_iter().rev() {
        retained.push_front(record);
    }
    match outcome {
        LaneBatch::Idle if !batch.is_empty() => LaneBatch::Ready(batch),
        other => other,
    }
}

/// One lane's bounded hold of bodies the shared allowance refused (R08 F1).
///
/// Two owners, both fixed shipped caps, and the split is the repair-11 point:
///
/// * `parked` is the retry queue, oldest first, bounded by
///   [`MAX_PARKED_POST_BATCHES`] — the bodies an ordinary retry owns;
/// * `probe` is the single body a **fresh** attempt produced while `parked` was
///   already full, bounded by [`MAX_PARKED_PROBE_BATCHES`]. It exists so the fresh
///   attempt is never gated by the retry queue's length; a refused probe is kept,
///   not dropped, and retried like any other refused body.
///
/// The total is what the caller checks before building fresh work, so the park can
/// never grow past `MAX_PARKED_POST_BATCHES + MAX_PARKED_PROBE_BATCHES` bodies while
/// each body stays the same immutable signed bytes and the same retained
/// identities. Nothing here re-encodes, re-seals, refunds or reorders a record.
#[derive(Default)]
struct PostPark {
    /// Bodies refused by the shared allowance, oldest first.
    parked: VecDeque<ParkedPostBatch>,
    /// The body a fresh probe parked while the retry queue was full.
    probe: Option<ParkedPostBatch>,
}

impl PostPark {
    fn new() -> Self {
        PostPark::default()
    }

    /// Bodies held right now, the fresh-probe slot included.
    fn held(&self) -> usize {
        self.parked.len() + usize::from(self.probe.is_some())
    }

    /// The fixed bound on [`Self::held`].
    fn cap() -> usize {
        MAX_PARKED_POST_BATCHES + MAX_PARKED_PROBE_BATCHES
    }

    /// The rotation entries the held bodies already cover (R08 F1).
    ///
    /// A held body owns a prefix of its entries' records; a later record of one of
    /// those entries must wait for it rather than overtake it. Both owners count.
    fn entries(&self) -> Vec<Option<u64>> {
        let mut covered = Vec::new();
        for batch in self.parked.iter().chain(self.probe.iter()) {
            for entry in &batch.entries {
                if !covered.contains(entry) {
                    covered.push(*entry);
                }
            }
        }
        covered
    }

    /// Takes the oldest held body for a retry, reporting whether it was the probe.
    fn take_oldest(&mut self) -> Option<(ParkedPostBatch, bool)> {
        match self.parked.pop_front() {
            Some(batch) => Some((batch, false)),
            None => self.probe.take().map(|batch| (batch, true)),
        }
    }

    /// Releases every held body whose uplink bytes are **provably no longer wanted by the
    /// peer** (R18O, repaired).
    ///
    /// This is the park's one terminal exit besides delivery, and its premise is about the
    /// bytes' *receiver*, which on an uplink POST lane is the peer Hub rather than the local
    /// engine. `receiver_gone` is therefore asked only questions the peer side can answer —
    /// the peer reset the stream, or this side's accepted `Reset` will be delivered to it
    /// (see [`CarrierAccounting::stream_uplink_receiver_gone`]). A stream the engine merely
    /// forgot locally is **not** such a proof: a clean two-way local end publishes no
    /// terminal record (`SessionStream::drop`'s `ended_cleanly -> close_stream` path), so
    /// discarding the sealed bytes then would truncate a stream the peer still expects,
    /// with no `Reset` to signal it.
    ///
    /// The rule is deliberately one-sided: when a premise cannot be proven, the body stays
    /// parked and keeps its queue permit. Residence is the safe failure mode; a dropped
    /// byte cannot be recovered, so `宁可驻留也不可丢字节`.
    ///
    /// It is **not** a delivery, an acknowledgement or a refund: nothing is marked
    /// sent, no terminal or business identity moves, and the lifetime/rolling charge
    /// the first attempt already spent stays spent. Dropping the [`PostBody`] releases
    /// only the queue permit and the retained identities the body still owned. A body
    /// with a live stream — or with an entry that cannot name a stream at all — is
    /// never touched by this method (see [`ParkedPostBatch::origins_all_unreachable`]).
    ///
    /// Returns how many bodies were released.
    fn release_unreachable(&mut self, receiver_gone: impl Fn(u64) -> bool) -> usize {
        let before = self.held();
        self.parked
            .retain(|batch| !batch.origins_all_unreachable(&receiver_gone));
        if self
            .probe
            .as_ref()
            .is_some_and(|batch| batch.origins_all_unreachable(&receiver_gone))
        {
            self.probe = None;
        }
        before - self.held()
    }

    /// Returns a retried body to the owner it came from, without reordering the rest.
    fn put_back(&mut self, batch: ParkedPostBatch, from_probe: bool) {
        if from_probe {
            debug_assert!(self.probe.is_none(), "the probe slot was not reused");
            self.probe = Some(batch);
        } else {
            self.parked.push_front(batch);
        }
    }

    /// Parks a body the allowance just refused, into the first free fixed slot.
    ///
    /// The caller only builds fresh work while [`Self::held`] is below [`Self::cap`],
    /// and only one task owns this park, so one of the two owners always has room
    /// here. That invariant is stated as `unreachable!` rather than a silent drop:
    /// dropping a refused body would release business bytes the application already
    /// handed over without any refund path, which is exactly what this fix must not
    /// do, and the arm is unreachable for the shipped lane.
    fn park_refused(&mut self, batch: ParkedPostBatch) {
        if self.parked.len() < MAX_PARKED_POST_BATCHES {
            self.parked.push_back(batch);
        } else if self.probe.is_none() {
            self.probe = Some(batch);
        } else {
            unreachable!("the park checked its own room before building fresh work");
        }
    }
}

/// The immutable per-lane facts one POST attempt is made with (R08 F1).
///
/// Grouped rather than passed as five separate arguments so the attempt helpers
/// stay inside the workspace's lint bar; it owns nothing, clones nothing and is
/// copyable, and every field is the same value the lane was built from.
#[derive(Clone, Copy)]
struct PostAttemptContext<'a> {
    client: &'a Client,
    /// Where a `POST` carrying a batch goes.
    uplink_url: &'a str,
    /// Where a response-only `GET` poll goes.
    poll_url: &'a str,
    timeout: Duration,
    session: &'a BoundSession,
    accounting: &'a CarrierAccounting,
    /// The codec the uplink path is served with (R15, TRAFFIC.md §6 item 7).
    ///
    /// For the `binary` profile this is `Carrier::Post`, whose framing is the
    /// shipped POST framing; a profile carrier frames the same envelopes as a
    /// document, which is exactly what the Hub's `carrier_for_path` decodes.
    uplink_carrier: Carrier,
    /// The codec the downlink path is served with — what a `GET` poll's response
    /// is framed in.
    downlink_carrier: Carrier,
    /// The stable application identifier sent on every attempt.
    user_agent: &'a HeaderValue,
    /// The site's first-visit cookie, when the shell was handed one (C2.3).
    site_cookie: Option<&'a str>,
}

/// Sends one built batch and applies the attempt's outcome (R08 F1).
///
/// Returns `false` only when the lane must stop. A refused body is parked **as the
/// same immutable bytes and the same retained identities** — its charge is still the
/// first DATA handoff's, so a later attempt is a new physical attempt of the same
/// originals and nothing was refunded, re-sealed or counted twice. The body is never
/// pruned or re-encoded while parked.
async fn send_batch(
    ctx: &PostAttemptContext<'_>,
    feed: &mut PostInbound,
    batch: Vec<LaneRecord>,
    park: &mut PostPark,
    retry_delay: &mut Duration,
) -> bool {
    // The rotation entries this body owns are captured before the records are moved
    // into the body, so the parked body keeps them for as long as it is parked.
    let entries: Vec<Option<u64>> = batch.iter().map(|record| record.entry).collect();
    // R15: the batch is framed with the codec of the profile this session's path is
    // served with, which is the same codec the Hub's `carrier_for_path` decodes. The
    // `binary` profile keeps the shipped POST framing verbatim (and its borrow of the
    // retained identities); a profile carrier base64-encodes the same envelope bytes
    // inside a document, which is why its batch budget is the smaller one
    // `batch_budget` returns. The copies are of the already-sealed envelope bytes
    // only: no record is re-sealed, re-encoded or re-charged.
    //
    // TRAFFIC.md §6 item 7: a batch is a write, so it is framed with the **uplink**
    // codec — the JSON API carrier for the three template profiles.
    let encoded = match ctx.uplink_carrier {
        Carrier::Post => post::encode(&batch),
        profile => {
            let envelopes: Vec<Vec<u8>> = batch
                .iter()
                .map(|record| record.envelope.as_ref().to_vec())
                .collect();
            profile.encode(&envelopes)
        }
    };
    let encoded = match encoded {
        Ok(body) => body,
        Err(error) => {
            // Admission and encoding share the same bounds; if they ever drift,
            // fail the carrier rather than consume and silently drop subsequent
            // uplink records.
            warn!(%error, "admitted post batch failed encoding; ending carrier");
            return false;
        }
    };
    // The signed bytes are framed ONCE, here, and never re-encoded afterwards.
    let body = PostBody::for_batch(
        batch.into_iter().map(|record| record.envelope).collect(),
        encoded,
    );
    let (outcome, next_delay) = post_attempt(ctx, feed, &body, *retry_delay).await;
    *retry_delay = next_delay;
    match outcome {
        AttemptOutcome::Delivered => true,
        AttemptOutcome::Stop => false,
        AttemptOutcome::BudgetDenied => {
            // The caller only builds fresh work while the park is below its fixed
            // cap, so one of the two owners has room for the refused body here.
            park.park_refused(ParkedPostBatch { body, entries });
            true
        }
    }
}

/// Resolves on the engine's next stream-retirement edge, or never if that channel is
/// closed (R18O).
///
/// The sender lives in the session `Inner` that this lane's [`CarrierAccounting`]
/// keeps alive, so a closed channel means the whole session is gone; the lane's other
/// arms (`feed.closed`, the submission-budget watch) then end it. Waiting forever
/// here — instead of returning an error — keeps this wake from becoming a busy loop
/// and from inventing a stop the engine did not report.
async fn retirement_edge(retirements: &mut tokio::sync::watch::Receiver<u64>) {
    if retirements.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// One POST lane's loop: batch, send, retry, feed the response back.
///
/// R08 F1 changes which work the loop can serve, not what a batch is. A batch the
/// shared allowance refuses used to hold the whole lane inside `post_batch`'s wait,
/// so a later, independent batch on the same lane could not be sent at all. The loop
/// now keeps the refused body (unchanged bytes and identities) in a bounded park and
/// serves independent fresh work first; when nothing independent is ready it waits on
/// the allowance exactly as before. §7.5's per-entry order is preserved by never
/// sending a record whose rotation entry a parked body covers.
async fn run_post_lane(lane: PostLane) {
    let PostLane {
        client,
        uplink_url,
        poll_url,
        timeout,
        session,
        mut uplink,
        inbound,
        mut polls,
        accounting,
        uplink_carrier,
        downlink_carrier,
        user_agent,
        site_cookie,
    } = lane;
    // The oldest not-yet-batched record, then the newer ones behind it (R08 F1).
    let mut pending: Option<LaneRecord> = None;
    let mut retained: VecDeque<LaneRecord> = VecDeque::new();
    // Bodies the shared allowance refused (R08 F1): the retry queue plus the one
    // fresh-probe slot, whose combined bound is a shipped constant.
    let mut park = PostPark::new();
    let mut retry_delay = Duration::from_millis(100);
    // Envelopes this lane has decoded but not yet charged to the session ledger.
    //
    // This is a refinement of an already-read response body, not a second buffer:
    // `wreq` read the whole body before `post::decode` saw it, so the residue
    // only decides *when* each already-resident envelope is charged. It exists so a
    // lane that also carries control is never parked by ingress backpressure:
    // measured on this path, a control/response-only lane that awaited the ledger
    // mid-response delayed the next `Ping` by 1.1–1.6 s while three consumers were
    // paused. The lane stops issuing an empty downlink poll while the residue is
    // non-empty, so the residue cannot grow without uplink work to pay for it.
    // R08 F1 lane observation: the two POST lanes are told apart by their poll
    // shape, which is the same fact `spawn_post_carrier` uses to build them, so a
    // decision count cannot be attributed to the wrong lane.
    let lane = match &polls {
        PostPoll::Bounded(..) => PostLaneId::Control,
        PostPoll::UplinkDriven => PostLaneId::Data,
    };
    let mut feed = PostInbound::new(inbound, lane);
    // The lane's immutable attempt facts, borrowed for the whole loop.
    let ctx = &PostAttemptContext {
        client: &client,
        uplink_url: &uplink_url,
        poll_url: &poll_url,
        timeout,
        session: &session,
        accounting: &accounting,
        uplink_carrier,
        downlink_carrier,
        user_agent: &user_agent,
        site_cookie: site_cookie.as_deref(),
    };
    // R18O repair: the engine's own release edge, subscribed once before the loop. A
    // refused body can be released when the *peer-visible* terminal of every stream it
    // covers is known — the peer reset it, or an accepted `Reset` will be delivered — and
    // the wake is what makes that exit reachable even when the submission allowance has no
    // self-driven change left (`AllowanceExhausted { recheck_at: None }`). It carries a
    // monotone retirement count only; the loop asks the engine for the evidence itself.
    let mut stream_retirements = ctx.accounting.subscribe_stream_retirement();
    loop {
        // R18O repair: a parked body may be discarded only when the peer is provably done
        // with every stream it covers. "The engine forgot the stream" is not that proof on
        // an uplink lane: a clean two-way local close sends no `Reset`, so the peer still
        // expects those bytes and dropping them would truncate its stream. Unprovable
        // means keep — residence is the safe failure mode.
        // The check runs before the retry so a released body is never re-attempted.
        if park.held() > 0 {
            let released = park.release_unreachable(|stream_id| {
                ctx.accounting.stream_uplink_receiver_gone(stream_id)
            });
            if released > 0 {
                feed.note(PostLaneEvent::RetiredPark);
            }
        }
        // Publish the lane's current held-body depth (R08 F1 repair-11): a gauge, read
        // back by tests, that no decision consults.
        feed.note_park_depth(park.held());
        if !feed.drain() {
            feed.note(PostLaneEvent::FatalStop);
            return;
        }
        if !feed.has_room_for_a_response() {
            // The ledger is spent AND the decoded residue has reached the fixed
            // staging bound (R08 E1/E2). Issuing another request could only turn
            // the bound into an unaccounted queue, so this lane parks on a returned
            // charge instead of growing: real backpressure to the Hub, and no
            // decoded envelope is ever discarded to get there. The lane's own
            // outbound work is released the moment the ledger has room again.
            tokio::select! {
                biased;
                () = feed.capacity_returned() => continue,
                () = feed.closed() => {
                    feed.note(PostLaneEvent::FatalStop);
                    return;
                }
                // R18O repair: a peer-visible retirement can make the parked bodies this
                // lane holds releasable; the loop top asks for the evidence again.
                () = retirement_edge(&mut stream_retirements) => continue,
            }
        }

        // R08 F1: a refused body must not block independent fresh work on the same
        // lane. The oldest refused body is retried first — a freeze refusal costs no
        // I/O and no charge — and when it is still refused the lane serves what no
        // held body covers. Only when fresh work would exceed the park's fixed bound
        // does it wait on the shared allowance.
        if park.held() > 0 {
            let (batch, from_probe) = park.take_oldest().expect("the park reported a held body");
            let (outcome, next_delay) =
                post_attempt(ctx, &mut feed, &batch.body, retry_delay).await;
            retry_delay = next_delay;
            match outcome {
                AttemptOutcome::Delivered => continue,
                AttemptOutcome::Stop => {
                    feed.note(PostLaneEvent::FatalStop);
                    return;
                }
                AttemptOutcome::BudgetDenied => {
                    // The retried body goes back to the owner it came from, so a
                    // later record of its entries still cannot overtake it.
                    park.put_back(batch, from_probe);
                    // R18O repair: the body just retried may have become peer-terminated
                    // while its retry was in flight — a `Reset` can be sent or received
                    // during it — so apply the terminal exit here too instead of waiting
                    // for the next wake. The proof is still the peer-visible terminal,
                    // never mere local forgetting.
                    if park.release_unreachable(|stream_id| {
                        ctx.accounting.stream_uplink_receiver_gone(stream_id)
                    }) > 0
                    {
                        feed.note(PostLaneEvent::RetiredPark);
                        continue;
                    }
                    // Independent fresh work, whenever the park is below its fixed
                    // **total** bound — the retry queue's own cap is deliberately not
                    // the gate, so a full retry queue still gets a fresh attempt.
                    if park.held() < PostPark::cap() {
                        if park.parked.len() >= MAX_PARKED_POST_BATCHES {
                            // This is the repair-11 decision: a fresh attempt while
                            // the retry park was already full.
                            feed.note(PostLaneEvent::FreshProbe);
                        }
                        let covered = park.entries();
                        match take_independent_batch(
                            &mut pending,
                            &mut retained,
                            &mut uplink,
                            &covered,
                            batch_budget(uplink_carrier),
                        ) {
                            LaneBatch::Ready(batch) => {
                                if !send_batch(ctx, &mut feed, batch, &mut park, &mut retry_delay)
                                    .await
                                {
                                    feed.note(PostLaneEvent::FatalStop);
                                    return;
                                }
                                continue;
                            }
                            LaneBatch::Unfittable { bytes } => {
                                warn!(bytes, "a single envelope exceeds the POST batch cap");
                                feed.note(PostLaneEvent::FatalStop);
                                return;
                            }
                            LaneBatch::Idle => {}
                        }
                    }
                    // Nothing independent: wait for a returned charge (or new uplink
                    // work) without letting a parked body block the lane's progress.
                    let mut budget_change = accounting.submission().subscribe_budget_change();
                    let deadline = accounting.submission().next_budget_change();
                    let room_for_more = can_hold_more(&pending, &retained);
                    tokio::select! {
                        biased;
                        change = budget_change.changed() => {
                            if change.is_err() {
                                feed.note(PostLaneEvent::FatalStop);
                                return;
                            }
                        }
                        () = wait_budget_deadline(deadline) => {}
                        // R18O repair: this is the self-driven wake for
                        // `recheck_at: None`. The allowance has no future change to wait
                        // for, but a peer-visible stream retirement does; the loop top
                        // then releases any park whose receivers are all provably gone
                        // and returns its queue permit.
                        () = retirement_edge(&mut stream_retirements) => continue,
                        item = uplink.recv(), if room_for_more => match item {
                            Some(record) => {
                                let held = hold_record(&mut pending, &mut retained, record);
                                debug_assert!(held, "the carry checked its own room");
                            }
                            None => {
                                feed.note(PostLaneEvent::FatalStop);
                                return;
                            }
                        },
                        () = feed.closed() => {
                            feed.note(PostLaneEvent::FatalStop);
                            return;
                        }
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                    feed.note(PostLaneEvent::Retry);
                    continue;
                }
            }
        }

        // R08 F1: a withheld record re-joins the ordinary path once no held body
        // covers its entry, and it is older than anything the carry still holds, so
        // the carry is drained in arrival order before anything new.
        match take_independent_batch(
            &mut pending,
            &mut retained,
            &mut uplink,
            &[],
            batch_budget(uplink_carrier),
        ) {
            LaneBatch::Ready(batch) => {
                if !send_batch(ctx, &mut feed, batch, &mut park, &mut retry_delay).await {
                    feed.note(PostLaneEvent::FatalStop);
                    return;
                }
                continue;
            }
            LaneBatch::Unfittable { bytes } => {
                warn!(bytes, "a single envelope exceeds the POST batch cap");
                feed.note(PostLaneEvent::FatalStop);
                return;
            }
            LaneBatch::Idle => {}
        }

        let batch =
            match retained_post_batch(&mut pending, &mut uplink, batch_budget(uplink_carrier)) {
                // A retained record is the oldest work: send it now rather than
                // waiting for an uplink item that may never arrive.
                Some(Ok(batch)) => batch,
                Some(Err(envelope)) => {
                    warn!(
                        bytes = envelope.as_ref().len(),
                        "a single envelope exceeds the POST batch cap"
                    );
                    feed.note(PostLaneEvent::FatalStop);
                    return;
                }
                None => {
                    let first = match &mut polls {
                        PostPoll::UplinkDriven => {
                            if !feed.is_waiting() {
                                match uplink.recv().await {
                                    Some(envelope) => Some(envelope),
                                    None => {
                                        feed.note(PostLaneEvent::FatalStop);
                                        return;
                                    }
                                }
                            } else {
                                // Business backpressure stalls the *downlink poll*; it
                                // is never allowed to stall this lane's own outbound
                                // work, so the select still takes uplink records
                                // (including control) and still drains the residue the
                                // moment a charge comes back.
                                tokio::select! {
                                    biased;
                                    item = uplink.recv() => match item {
                                        Some(envelope) => Some(envelope),
                                        None => {
                                            feed.note(PostLaneEvent::FatalStop);
                                            return;
                                        }
                                    },
                                    () = feed.capacity_returned() => continue,
                                    () = feed.closed() => {
                                        feed.note(PostLaneEvent::FatalStop);
                                        return;
                                    }
                                }
                            }
                        }
                        PostPoll::Bounded(polls, sse_active) => tokio::select! {
                            biased;
                            item = uplink.recv() => match item {
                                Some(envelope) => Some(envelope),
                                None => {
                                    feed.note(PostLaneEvent::FatalStop);
                                    return;
                                }
                            },
                            _ = polls.tick(),
                                if !sse_active.load(Ordering::Acquire)
                                    && !feed.is_waiting() => None,
                            () = feed.capacity_returned(),
                                if feed.is_waiting() => continue,
                            () = feed.closed() => {
                                feed.note(PostLaneEvent::FatalStop);
                                return;
                            }
                        },
                    };
                    let mut batch = Vec::new();
                    let mut wire_bytes = 0usize;
                    // `None` is the bounded empty poll of the response-only
                    // fallback: a request with no records, which still carries
                    // downlink back.
                    if let Some(first) = first {
                        if let Err(envelope) = append_post_envelope(
                            &mut batch,
                            &mut wire_bytes,
                            first,
                            batch_budget(uplink_carrier),
                        ) {
                            warn!(
                                bytes = envelope.as_ref().len(),
                                "a single envelope exceeds the POST batch cap"
                            );
                            feed.note(PostLaneEvent::FatalStop);
                            return;
                        }
                        fill_post_batch(
                            &mut batch,
                            &mut wire_bytes,
                            &mut pending,
                            &mut uplink,
                            batch_budget(uplink_carrier),
                        );
                    }
                    batch
                }
            };

        if !send_batch(ctx, &mut feed, batch, &mut park, &mut retry_delay).await {
            feed.note(PostLaneEvent::FatalStop);
            return;
        }
    }
}

/// One decoded envelope this lane holds until the ledger can charge it, together
/// with the fixed staging guard that keeps it visible in the residence account.
struct StagedEnvelope {
    envelope: Vec<u8>,
    staged: StagedRecord,
}

/// One lane's inbound feed: the ledger-bound sender plus any residue it has
/// decoded but not yet charged.
///
/// The residue exists for one reason and is deliberately per lane rather than per
/// body: a POST body must be fully read before it can be decoded, so a body that
/// arrives while the ledger is spent cannot be left in the transport. Holding the
/// decoded envelopes here keeps the peer's order, keeps every envelope owned by
/// something that will eventually charge it, and — because the drain uses
/// [`IngressSender::try_send`] — never parks the lane's own outbound work behind
/// business backpressure.
///
/// R08 E1 makes the residue **accounted and bounded**: every staged envelope owns a
/// [`StagedRecord`] guard (so the residence is visible from the session ledger) and
/// the lane only issues another request while the residue has room for one whole
/// response ([`PostInbound::has_room_for_a_response`]). Without that gate the residue
/// would be an unbounded `Vec` that grows with the peer's answers.
struct PostInbound {
    sender: IngressSender,
    /// Which of the two POST lanes this feed belongs to (R08 F1 observation).
    lane: PostLaneId,
    pending: VecDeque<StagedEnvelope>,
    /// Framed wire bytes the residue holds, the four-byte prefix included.
    pending_bytes: usize,
}

impl PostInbound {
    fn new(sender: IngressSender, lane: PostLaneId) -> Self {
        PostInbound {
            sender,
            lane,
            pending: VecDeque::new(),
            pending_bytes: 0,
        }
    }

    /// Records one decision of this lane (R08 F1 lane observation).
    ///
    /// Read-only accounting: it takes no permit and touches no budget, so the
    /// counts describe the lane's decisions without being able to change them.
    fn note(&self, event: PostLaneEvent) {
        self.sender.budget().note_post_lane(self.lane, event);
    }

    /// Publishes this lane's current held refused-body depth (R08 F1 repair-11).
    ///
    /// Read-only like [`Self::note`]: the gauge exists so a test can tell "two
    /// refused bodies were held while an eligible fresh entry was served" from a
    /// count of denials, which a lane waiting on one body can also produce.
    fn note_park_depth(&self, depth: usize) {
        self.sender.budget().note_post_park_depth(self.lane, depth);
    }

    /// Whether anything is still waiting for a charge.
    fn is_waiting(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether this lane may issue another request within its fixed staging bound.
    ///
    /// One POST response is at most [`STAGED_RESPONSE_BYTES`] framed bytes and
    /// [`STAGED_RESPONSE_RECORDS`] records — the Hub's own batch admission — so the
    /// residue must have that much room *before* the request goes out. When it does
    /// not, the lane stops issuing requests and waits for a returned charge: that is
    /// real backpressure to the Hub, and it is what makes the staging a fixed bound
    /// instead of a `Vec` that grows with the peer's answers. No decoded envelope is
    /// ever dropped to satisfy it.
    fn has_room_for_a_response(&self) -> bool {
        self.pending_bytes.saturating_add(STAGED_RESPONSE_BYTES) <= STAGED_BYTES_CAPACITY
            && self.pending.len().saturating_add(STAGED_RESPONSE_RECORDS) <= STAGED_RECORDS_CAPACITY
    }

    /// Resolves when the ledger returns room, for a lane that is waiting.
    async fn capacity_returned(&self) {
        self.sender.capacity_returned().await
    }

    /// Resolves when the receiving half of the carrier is gone.
    async fn closed(&self) {
        self.sender.closed().await
    }

    /// Charges and queues every envelope this lane holds, in order.
    ///
    /// Returns `false` when the carrier must stop. A refusal stops the drain and
    /// keeps the envelope (and everything behind it) for the next attempt: the order
    /// the peer framed is the order the session sees, so a residue is never
    /// reordered and never discarded.
    fn drain(&mut self) -> bool {
        while let Some(entry) = self.pending.pop_front() {
            let StagedEnvelope { envelope, staged } = entry;
            let framed = envelope.len().saturating_add(4);
            match self.sender.try_send(envelope) {
                Ok(()) => {
                    // The record now holds a real ledger charge; the staging guard
                    // returns the moment the charge replaces it.
                    self.pending_bytes = self.pending_bytes.saturating_sub(framed);
                    drop(staged);
                }
                Err(IngressTryError::Parked(envelope)) => {
                    self.pending.push_front(StagedEnvelope { envelope, staged });
                    return true;
                }
                Err(IngressTryError::Refused(refused)) => {
                    warn!(
                        ?refused,
                        "a downlink record is larger than the inbound ledger; ending the carrier"
                    );
                    self.pending_bytes = self.pending_bytes.saturating_sub(framed);
                    drop(staged);
                    return false;
                }
                Err(IngressTryError::Closed) => {
                    self.pending_bytes = self.pending_bytes.saturating_sub(framed);
                    drop(staged);
                    return false;
                }
            }
        }
        true
    }

    /// Appends one decoded response in wire order and drains what now fits.
    ///
    /// Each envelope is registered in the session's fixed staging account as it
    /// arrives, so the residence a spent ledger leaves behind is visible next to
    /// the ledger itself rather than hidden in this `VecDeque`.
    fn accept(&mut self, envelopes: Vec<Vec<u8>>) -> bool {
        let budget = self.sender.budget().clone();
        for envelope in envelopes {
            let framed = envelope.len().saturating_add(4);
            self.pending_bytes = self.pending_bytes.saturating_add(framed);
            let staged = budget.stage(framed);
            self.pending.push_back(StagedEnvelope { envelope, staged });
        }
        self.drain()
    }
}

/// The most refused POST bodies one lane keeps for a later attempt (R08 F1).
///
/// One is the oldest refused batch; the second lets the lane try one independent
/// fresh batch without dropping newly refused records. The cap is what makes the
/// pending-retry service bounded: at the cap the lane waits for the shared
/// allowance instead of accumulating bodies. Nothing is ever re-encoded, re-sealed,
/// refunded or dropped to satisfy it. Public so the E1 residence account can carry
/// the pool as its own fixed term.
pub const MAX_PARKED_POST_BATCHES: usize = 2;

/// The additional refused body one lane may hold **only** when its retry park was
/// already full and independent fresh work was attempted anyway (R08 F1
/// repair-11).
///
/// The retry cap alone was a head-of-line gate, not a bound: at two refused bodies
/// the lane stopped trying fresh work altogether, so a later entry whose own batch
/// the allowance *would* fund waited behind two bodies it has nothing to do with.
/// The fix is not a bigger retry depth — the same gate would simply sit one slot
/// later — it is that the fresh attempt no longer depends on the retry queue's
/// length, with the one body a refused probe produces held in this fixed,
/// separately named slot instead of being dropped (its bytes and identities are the
/// same immutable body, so it is retried later like any other parked body).
///
/// The total held-body bound per lane is therefore the shipped
/// `MAX_PARKED_POST_BATCHES + MAX_PARKED_PROBE_BATCHES`, plus the one body in
/// flight, and that product is the E1 term. Public so the residence account and its
/// tests bind the shipped number rather than a literal.
pub const MAX_PARKED_PROBE_BATCHES: usize = 1;

/// The most records one lane retains because a parked body covers their rotation
/// entry (R08 F1).
///
/// §7.5 makes one stream's order a contract, so a record of a refused entry may not
/// overtake it. The carry is the lane's own bounded hold for exactly those records;
/// at the cap the lane stops reading the uplink, so a stream that keeps writing
/// while its entry waits backpressures against this fixed bound instead of growing
/// an unaccounted queue. Together with the lane's single `pending` slot the fixed
/// bound of held records per lane is this value plus one. Public so the E1 residence
/// account can carry the pool as its own fixed term.
pub const MAX_RETAINED_POST_RECORDS: usize = MAX_POST_BATCH_RECORDS;

/// One POST body the shared allowance refused, kept for a later attempt (R08 F1).
///
/// The body is the *same* immutable signed bytes and the *same* retained identities
/// as its first attempt: parking neither re-seals, re-encodes, re-charges nor
/// refunds anything, so a retry stays a new physical attempt of the same originals
/// and a refusal stays "not started". `entries` are the rotation entries its records
/// belong to, so a later record of one of them is never sent ahead of it.
///
/// An entry is a stream id when the producer named one; the R18O retirement exit uses
/// exactly that association to tell "this body's bytes can still be received" from
/// "every receiver is gone".
struct ParkedPostBatch {
    body: PostBody,
    entries: Vec<Option<u64>>,
}

impl ParkedPostBatch {
    /// Whether the peer is provably done with **every** business stream this body's
    /// records belong to (R18O, repaired).
    ///
    /// Deliberately an AND over **all** covered entries, and deliberately strict:
    ///
    /// * one stream whose receiver cannot be proven gone means the body may still have a
    ///   receiver, so discarding it could truncate that stream — the park keeps it;
    /// * an unnamed entry (`None`: control, `Datagram`, the explicitly untagged path)
    ///   is not stream-bound, so its reachability cannot be proven from the stream set
    ///   and the park keeps it too;
    /// * an empty entry list proves nothing and is kept.
    ///
    /// `receiver_gone` is the engine's *peer-visible terminal* question (a forgotten
    /// stream is not enough: the uplink lane's receiver is the peer, and a plain local
    /// close tells it nothing). Only when the list is non-empty, every entry names a
    /// stream, and every one of those streams has a peer-visible terminal does this
    /// report `true`. Dropping the sealed bytes then is terminal cleanup of residence,
    /// never a silent cut: the peer reset the stream itself, or an explicit `Reset`
    /// accepted by the control lane will reach it.
    fn origins_all_unreachable(&self, receiver_gone: impl Fn(u64) -> bool) -> bool {
        !self.entries.is_empty()
            && self
                .entries
                .iter()
                .all(|entry| entry.is_some_and(&receiver_gone))
    }
}

/// The body of one carrier attempt.
///
/// The variants differ in accounting and in the HTTP method they are sent with,
/// never in the meaning of the bytes: `Poll` and `Legacy` both carry exactly what
/// the profile's codec produced for zero records.
enum PostBody {
    /// The response-only poll: no records, no envelopes.
    ///
    /// This is the one body that is sent as a `GET`. A real site serves a resource
    /// with `GET` and receives a beacon with `POST`; a session that has nothing to
    /// submit and still opens a `POST` every poll interval is the pattern the
    /// carrier profiles exist to avoid. The body still has to exist — the profile
    /// codecs refuse an empty document on decode — but it is what a `GET` would
    /// have returned, not what it sends.
    Poll(Bytes),
    /// Explicitly unaccounted bytes that are still real uplink: control records
    /// such as a liability tick. These stay `POST`.
    Legacy(Bytes),
    /// The exact signed bytes of an accounted batch plus the retained identities
    /// the FIRST DATA handoff charges.
    ///
    /// The unstarted pre-reservations are released first and re-established by
    /// each freeze, so a retry is a new physical attempt of the SAME originals
    /// and never a hidden second credit.
    Accounted {
        bytes: Bytes,
        records: Vec<BusinessRecord>,
    },
}

impl PostBody {
    /// Whether this body is the empty poll, which travels as a `GET`.
    fn is_poll(&self) -> bool {
        matches!(self, PostBody::Poll(_))
    }

    /// The exact signed bytes, identical for the body's whole life.
    fn bytes(&self) -> &[u8] {
        match self {
            PostBody::Poll(bytes) | PostBody::Legacy(bytes) => bytes,
            PostBody::Accounted { bytes, .. } => bytes,
        }
    }

    /// Clones the immutable owner-backed bytes into a physical request body.
    fn owned_bytes(&self) -> Bytes {
        match self {
            PostBody::Poll(bytes) | PostBody::Legacy(bytes) => bytes.clone(),
            PostBody::Accounted { bytes, .. } => bytes.clone(),
        }
    }

    /// Splits one admitted batch into its wire bytes and its retained identities.
    ///
    /// A batch with no accounted record is the explicitly unaccounted legacy path
    /// and is sent as plain bytes. An accounted record releases only its
    /// unstarted pre-reservation: the frozen batch is the representation that
    /// charges it, and the ciphertext, packet number and business identity are
    /// unchanged.
    fn for_batch(batch: Vec<Outbound>, encoded: Vec<u8>) -> Self {
        // Recorded before the envelopes are consumed: a batch with no envelope at
        // all is the empty poll, and that is the only body allowed to become a
        // `GET`. A batch that holds control envelopes but no accounted business
        // record is real uplink and stays a `POST`.
        let no_envelopes = batch.is_empty();
        let mut records = Vec::new();
        let mut holds = Vec::with_capacity(batch.len());
        for envelope in batch {
            if let Some(record) = envelope.record() {
                records.push(record.clone());
            }
            // Carry every source envelope owner through the separately encoded
            // signed POST bytes. This includes liability controls as well as data;
            // it is not a prepared-instance conversion or a logical-ACK release.
            holds.push(envelope.into_payload());
        }
        let owned_bytes = OutboundPayload::encoded(encoded, holds).into_bytes();
        if records.is_empty() {
            return if no_envelopes {
                PostBody::Poll(owned_bytes)
            } else {
                PostBody::Legacy(owned_bytes)
            };
        }
        PostBody::Accounted {
            bytes: owned_bytes,
            records,
        }
    }

    /// Builds the owned body for ONE physical attempt.
    ///
    /// An accounted batch is frozen here, which mints this attempt's capability
    /// over the exact retained bytes; the charge happens at the first DATA
    /// handoff under the sender gate. A freeze refusal means nothing started and
    /// nothing was charged. `Ok(None)` is the legacy path, whose bytes are sent
    /// unchanged.
    fn fresh_body(
        &self,
        accounting: &CarrierAccounting,
    ) -> Result<Option<AccountedPostBody>, SubmissionError> {
        match self {
            // Both unaccounted variants own nothing that a freeze could mint a
            // capability over, and the poll never carries a record to charge.
            PostBody::Poll(_) | PostBody::Legacy(_) => Ok(None),
            PostBody::Accounted { bytes, records } => {
                let batch = accounting.freeze_post_batch(bytes.clone(), records.clone())?;
                Ok(Some(batch.into_body()))
            }
        }
    }
}

/// The outcome of one POST attempt (R08 F1).
///
/// The distinction that matters is [`Self::BudgetDenied`]: nothing was started,
/// charged, re-encoded or re-sealed, so the caller may keep the exact same body and
/// either retry it or serve independent fresh work first. It is *not* a carrier
/// failure, and it is *not* proof that the allowance's algorithm is wrong: it is the
/// shared window's own refusal.
enum AttemptOutcome {
    /// The batch was delivered and its response was charged; the lane continues.
    Delivered,
    /// The shared allowance refused the freeze; nothing was started or charged.
    BudgetDenied,
    /// The carrier must stop: the inbound half is gone, or the body can never be
    /// frozen again.
    Stop,
}

/// One POST attempt: sign, freeze, send, read and decode.
///
/// Returns [`AttemptOutcome::BudgetDenied`] **without waiting** when the shared
/// allowance refuses the freeze, so a caller that can serve independent work first
/// is free to do it. [`post_batch`] keeps the original blocking contract on top of
/// this, so the lane that has nothing else to do still waits exactly as before.
///
/// A network/status/decode failure is still retried inside this call with the
/// lane's bounded backoff, because the same retained identities must go out and
/// nothing else can make progress for them. Every retry re-signs a fresh bind proof
/// over the SAME immutable bytes and re-freezes the SAME retained identities as a
/// new physical attempt. The (possibly grown) backoff is returned so a caller keeps
/// pacing across attempts.
async fn post_attempt(
    ctx: &PostAttemptContext<'_>,
    feed: &mut PostInbound,
    body: &PostBody,
    mut retry_delay: Duration,
) -> (AttemptOutcome, Duration) {
    loop {
        // A poll is a read and a batch is a write, so the two halves of the same
        // carrier pair address different paths (TRAFFIC.md §6 item 7): the poll
        // goes to the profile's own resource path, the batch to the API path. The
        // proof, the body hash and the response codec all follow the path the
        // request actually lands on — a proof minted for one path would not verify
        // on the other, and the Hub frames its answer with the path's carrier.
        let poll = body.is_poll();
        let (url, carrier) = if poll {
            (ctx.poll_url, ctx.downlink_carrier)
        } else {
            (ctx.uplink_url, ctx.uplink_carrier)
        };
        // Bind nonces are one-shot, so every network retry signs a fresh
        // proof over the exact same retained body.
        let proof_path = path_for_carrier(carrier).unwrap_or(crate::transport_policy::BINARY_PATH);
        // An empty poll is a `GET` of the downlink path and signs the empty body's
        // hash. The method is part of the MAC (§4.4), so a poll's proof is useless
        // as an uplink proof and vice versa — the change of method costs no
        // authentication strength.
        let method = if poll { "GET" } else { "POST" };
        let signed_bytes: &[u8] = if poll { b"" } else { body.bytes() };
        let headers = HttpTransport::bind_headers(
            ctx.session,
            method,
            proof_path,
            signed_bytes,
            ctx.site_cookie,
        );
        // The owned body for THIS attempt: an accounted batch is frozen here, so
        // the charge happens at the first DATA handoff and an attempt whose body
        // is never polled (connection refused, cancelled, stale, closed gate)
        // costs zero start and zero charge.
        let owned = match body.fresh_body(ctx.accounting) {
            Ok(owned) => owned,
            // An allowance denial is a Pending wait, not a carrier failure: the
            // SAME retained identities may be funded once the shared window frees,
            // and no other body may borrow against them. The caller decides whether
            // to wait on the allowance or serve independent fresh work first.
            Err(SubmissionError::Budget(error)) => {
                debug!(?error, "the accounted post batch is not funded yet");
                feed.note(PostLaneEvent::BudgetWait);
                return (AttemptOutcome::BudgetDenied, retry_delay);
            }
            Err(error) => {
                debug!(
                    %error,
                    "the accounted post batch can no longer be frozen; ending carrier"
                );
                return (AttemptOutcome::Stop, retry_delay);
            }
        };
        let builder = if poll {
            ctx.client.get(url)
        } else {
            ctx.client.post(url)
        };
        let request = builder
            .headers(browser_fetch(url, ctx.user_agent, !poll))
            .headers(headers)
            .header(USER_AGENT, ctx.user_agent.clone())
            .timeout(ctx.timeout);
        // The body is framed in this carrier's codec, so a request that carries
        // one says so: a POST to `/api/events` holding a JSON document while
        // announcing nothing — or announcing `octet-stream` — is the header
        // handing back what the framing just spent. A `GET` poll has no body, and
        // a declared type over no entity is its own anomaly, so only the POST
        // declares one.
        //
        // Both methods still say what they will accept: the answer is framed in the
        // *request path's* carrier (the Hub's `serve_downlink` uses
        // `carrier_for_path`), so a `GET /static/app.css` answers in CSS and a
        // `POST /api/events` answers in JSON. Declaring it costs one header and
        // keeps the pair consistent — TRAFFIC.md §3.1.2's "headers come as a set".
        let request = if poll {
            request.header(ACCEPT, carrier.content_type())
        } else {
            request
                .header(CONTENT_TYPE, carrier.content_type())
                .header(ACCEPT, carrier.content_type())
        };
        let request = match (poll, owned) {
            // A `GET` has no body. Sending one would be a second, louder anomaly:
            // the request would claim to be a resource fetch while carrying an
            // entity a resource fetch never carries.
            (true, _) => request,
            // The owned accounted body: the first DATA handoff commits the whole
            // surviving batch exactly once, and a body that is never polled
            // (connection refused, cancelled, stale, closed gate) costs zero start
            // and zero charge.
            (false, Some(owned)) => request.body(wreq::Body::wrap(owned)),
            // Retain the exact owner-backed encoded bytes through wreq's request
            // body rather than copying them into an unowned Vec.
            (false, None) => request.body(wreq::Body::from(body.owned_bytes())),
        };
        feed.note(PostLaneEvent::Request);
        let response = request.send().await;
        let response = match response {
            Ok(response) if response.status().is_success() => response,
            Ok(response) => {
                debug!(status = %response.status(), "post carrier was refused; retaining batch");
                feed.note(PostLaneEvent::SendError);
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay) => {},
                    () = feed.closed() => return (AttemptOutcome::Stop, retry_delay),
                }
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                feed.note(PostLaneEvent::Retry);
                continue;
            }
            Err(error) => {
                debug!(%error, "post carrier request failed; retaining batch");
                feed.note(PostLaneEvent::SendError);
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay) => {},
                    () = feed.closed() => return (AttemptOutcome::Stop, retry_delay),
                }
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                feed.note(PostLaneEvent::Retry);
                continue;
            }
        };
        let response_body = match read_bounded_response(response, MAX_RESPONSE_BODY_BYTES).await {
            Ok(body) => body,
            Err(ResponseReadError::TooLarge { observed, cap }) => {
                // An over-limit response is a protocol violation, not a batch. The
                // lane stops with its batch retained (the caller's `PostBody` still
                // owns it) instead of decoding a truncated body or silently dropping
                // TCP business.
                debug!(
                    observed,
                    cap, "post response exceeds the node's bounded read; stopping the lane"
                );
                return (AttemptOutcome::Stop, retry_delay);
            }
            Err(error @ ResponseReadError::Transport(_)) => {
                debug!(%error, "post response read failed; retaining batch");
                tokio::time::sleep(retry_delay).await;
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                feed.note(PostLaneEvent::Retry);
                continue;
            }
        };
        if response_body.is_empty() {
            feed.note(PostLaneEvent::ResponseOk);
            return (AttemptOutcome::Delivered, retry_delay);
        }
        match carrier.decode(&response_body) {
            Ok(envelopes) => {
                // The batch is appended in wire order and charged from the front, so
                // the session sees exactly the sequence the peer framed. A residue
                // that does not fit yet stays here — bounded by this lane's own
                // response bodies, and the lane stops polling for more while it is
                // non-empty — instead of parking the lane's outbound work.
                feed.note(PostLaneEvent::ResponseOk);
                return (
                    if feed.accept(envelopes) {
                        AttemptOutcome::Delivered
                    } else {
                        AttemptOutcome::Stop
                    },
                    retry_delay,
                );
            }
            Err(error) => {
                debug!(%error, "post response was malformed; retaining batch");
                tokio::time::sleep(retry_delay).await;
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                feed.note(PostLaneEvent::Retry);
            }
        }
    }
}

/// Sends one encoded batch, retrying with backoff until it is delivered.
///
/// This is the **blocking** contract: an allowance denial keeps the lane waiting on
/// the shared window instead of returning. The shipped lane no longer uses it — a
/// lane that blocks here cannot serve independent fresh work, which is exactly the
/// head-of-line failure R08 F1 removes — so it is kept as the unit-test face of that
/// wait: `an_unfunded_post_batch_waits_instead_of_ending_the_carrier` asserts the
/// lane is *waiting* rather than stopped, while [`run_post_lane`] exercises the
/// non-blocking [`post_attempt`] path that parks the body and serves fresh work.
///
/// Returns `false` when the carrier must stop: the session's inbound half is gone,
/// or an accounted batch can no longer be frozen.
#[cfg(test)]
async fn post_batch(ctx: &PostAttemptContext<'_>, feed: &mut PostInbound, body: &PostBody) -> bool {
    let mut retry_delay = Duration::from_millis(100);
    loop {
        let (outcome, next_delay) = post_attempt(ctx, feed, body, retry_delay).await;
        retry_delay = next_delay;
        match outcome {
            AttemptOutcome::Delivered => return true,
            AttemptOutcome::Stop => return false,
            AttemptOutcome::BudgetDenied => {
                // Nothing was started or charged. Subscribe BEFORE rechecking, then
                // wake on a real budget change or the budget's own finite
                // next-expiry deadline. Nothing is re-encoded, re-sealed or
                // refunded, and the retry re-runs the fresh authoritative gate. The
                // established bounded backoff stays as an extra arm so the lane can
                // never park forever on a budget that has no self-driven change
                // left.
                let mut budget_change = ctx.accounting.submission().subscribe_budget_change();
                let deadline = ctx.accounting.submission().next_budget_change();
                tokio::select! {
                    change = budget_change.changed() => {
                        if change.is_err() {
                            return false;
                        }
                    }
                    () = wait_budget_deadline(deadline) => {}
                    () = feed.closed() => return false,
                    _ = tokio::time::sleep(retry_delay) => {}
                }
                retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(2));
                feed.note(PostLaneEvent::Retry);
            }
        }
    }
}

/// Streams `GET /api/stream` and feeds every decoded event into the session.
///
/// The request carries no overall deadline: an SSE subscription is a long-lived
/// response by definition, so bounding it with a per-request timeout would end
/// the downlink on a timer. Liveness is instead the section 5.5 health round trip
/// on the POST path.
fn spawn_sse_carrier(
    client: Client,
    url: String,
    session: BoundSession,
    inbound: IngressSender,
    sse_active: Arc<AtomicBool>,
    user_agent: HeaderValue,
    site_cookie: Option<String>,
) {
    tokio::spawn(async move {
        // A `GET` carries no body, so the proof commits to the hash of an empty
        // body and to the `/api/stream` path, which is what stops it being reused on `/m`.
        let headers = HttpTransport::bind_headers(
            &session,
            "GET",
            "/api/stream",
            &[],
            site_cookie.as_deref(),
        );
        let request = client
            .get(&url)
            .headers(browser_fetch(&url, &user_agent, false))
            .headers(headers)
            .header(ACCEPT, "text/event-stream")
            .header(USER_AGENT, user_agent)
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
            // R08 repair-3: the decoder appends the whole slice it is handed before
            // it enforces its own per-event bound, so its residue would otherwise be
            // as large as one transport read. Feeding it in `MAX_SSE_EVENT` slices
            // makes the node's own accumulated decoder state
            // `MAX_SSE_EVENT (residue) + MAX_SSE_EVENT (slice)` regardless of the
            // chunk size, and it is byte-identical for a legal stream: a partial
            // line is retained and continued by the next slice exactly as it was by
            // the next chunk. An illegal event still ends the carrier.
            //
            // The chunk `Bytes` itself is the HTTP client's own read buffer, a fixed
            // framework allocation that is dropped at the end of this iteration; it
            // is not a node-owned accumulating pool and no number is invented for
            // it.
            let mut rest: &[u8] = &chunk;
            let mut refused = false;
            while !rest.is_empty() {
                let take = rest.len().min(wsnet_limits::MAX_SSE_EVENT);
                match decoder.feed(&rest[..take]) {
                    Ok(envelopes) => {
                        for envelope in envelopes {
                            // Charged before it is queued; the SSE read pauses when
                            // the session's inbound ledger is spent (R08 E2).
                            if inbound.send(envelope).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        debug!(%error, "sse carrier refused an event");
                        refused = true;
                        break;
                    }
                }
                rest = &rest[take..];
            }
            if refused {
                return;
            }
        }
        debug!("sse carrier ended");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_proof_cannot_outlive_authenticated_session() {
        let mut session = bind_session();
        session.expires_at = unix_seconds() + 5;
        for (method, path) in [("POST", "/m"), ("GET", "/api/stream")] {
            let headers = HttpTransport::bind_headers(&session, method, path, &[], None);
            let value = headers.get(COOKIE).unwrap().to_str().unwrap();
            let proof = BindProof::parse(value).unwrap();
            assert_eq!(proof.expires_at, session.expires_at);
            let target = BindTarget {
                method,
                path,
                hub_id: &session.hub_id,
                session_id: session.session_id,
                session_epoch: session.session_epoch,
                channel_id: proof.channel_id,
                bind_nonce: proof.bind_nonce,
                body_hash: body_hash(b""),
                expires_at: proof.expires_at,
            };
            assert_eq!(proof.mac, binding_mac(&session.bind_key, &target));
        }
    }

    fn bind_session() -> BoundSession {
        BoundSession {
            hub_id: "bind-acceptance".into(),
            node_id: "bind-node".into(),
            session_id: [0x11; 16],
            session_epoch: [0x22; 16],
            expires_at: unix_seconds() + 600,
            bind_key: [0x33; 32],
        }
    }

    fn transport_with(carrier: Carrier) -> HttpTransport {
        HttpTransport {
            client: Client::new().into(),
            base: "https://hub.test".into(),
            request_timeout: Duration::from_secs(1),
            carrier,
            path: path_for_carrier(carrier).expect("a POST-shaped carrier"),
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// TRAFFIC.md section 6 item 7, end to end at the transport's own URLs.
    ///
    /// A template profile is a **read** shape: the response-only poll fetches its
    /// own resource (`/static/app.css`), while every write — the Auth bootstrap,
    /// the bind probe and each batch — lands on the API path. A captured session
    /// that `POST`s to a stylesheet is the anomaly this split removes.
    #[test]
    fn the_downlink_poll_reads_the_profile_path_while_every_write_lands_on_the_api_path() {
        for (carrier, downlink) in [
            (Carrier::CssProfile, "/static/app.css"),
            (Carrier::JsProfile, "/static/app.js"),
            (Carrier::HtmlProfile, "/static/app.html"),
            (Carrier::JsonProfile, "/api/events"),
            (Carrier::Post, "/m"),
        ] {
            let transport = transport_with(carrier);
            assert_eq!(
                transport.poll_url(),
                format!("https://hub.test{downlink}"),
                "{carrier:?} must keep its own read path"
            );
            assert_eq!(
                transport.uplink_url(),
                format!("https://hub.test{}", uplink_path(carrier)),
                "{carrier:?} writes to the wrong path"
            );
            assert!(
                !transport.uplink_url().contains("/static/"),
                "{carrier:?} would write to a static resource path"
            );
        }
    }

    async fn bind_response(
        status: &'static str,
        records: Vec<Vec<u8>>,
    ) -> (
        HttpTransport,
        tokio::task::JoinHandle<tokio::net::TcpListener>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 16 * 1024, "bounded request head");
                let mut byte = [0];
                socket.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            assert!(
                head.starts_with("POST /m HTTP/1.1\r\n"),
                "the accepted POST must precede creation of the SSE carrier"
            );
            let cookie = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("cookie"))
                .expect("the bind acceptance request must carry a cookie")
                .1
                .trim();
            let encoded =
                wsnet_session::proof_from_cookie(cookie).expect("the cookie must carry the proof");
            let proof = BindProof::parse(encoded).unwrap();
            let session = bind_session();
            let target = BindTarget {
                method: "POST",
                path: "/m",
                hub_id: &session.hub_id,
                session_id: session.session_id,
                session_epoch: session.session_epoch,
                channel_id: proof.channel_id,
                bind_nonce: proof.bind_nonce,
                body_hash: body_hash(b""),
                expires_at: proof.expires_at,
            };
            assert_eq!(proof.session_id, session.session_id);
            assert_eq!(proof.mac, binding_mac(&session.bind_key, &target));
            let body = post::encode(&records).unwrap();
            let response = format!("HTTP/1.1 {status}\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
            socket.flush().await.unwrap();
            listener
        });
        (
            HttpTransport {
                client: Client::new().into(),
                base: format!("http://{address}"),
                request_timeout: Duration::from_secs(2),
                carrier: Carrier::Post,
                path: crate::transport_policy::BINARY_PATH,
                user_agent: None,
                cookies: Arc::new(Mutex::new(HashMap::new())),
            },
            server,
        )
    }

    /// A carrier accounting authority over a throwaway session.
    ///
    /// The bind-acceptance tests only observe that the accepted POST precedes any
    /// carrier, so the authority is never asked to start anything; it exists
    /// because the real carrier path requires one.
    fn test_accounting() -> CarrierAccounting {
        use wsnet_crypto::{Psk, SessionKeys};
        use wsnet_session::{Session, SessionConfig, Side};
        let keys = SessionKeys::derive(&Psk::from_bytes([9; 32]), b"auth", b"authok");
        let session = Session::new(
            SessionConfig::new("hub-a", "node-a", [1u8; 16], [2u8; 16], Side::Node),
            keys,
        );
        CarrierAccounting::new(session.handle.clone())
    }

    // --- D: the POST outlet's owned, exact, immutable body -------------------
    //
    // The signature is computed over the frozen bytes, so a retry must re-sign
    // exactly those bytes and a new physical attempt must freeze a fresh batch of
    // the SAME retained identities. A body that is never polled (connection
    // refused, cancelled, stale, closed gate) must cost zero start and zero
    // charge, and re-freezing must never create a hidden second credit.

    /// A node session whose business authority is the real engine's.
    fn outlet_session() -> wsnet_session::Session {
        use wsnet_crypto::{Psk, SessionKeys};
        use wsnet_session::{Session, SessionConfig, Side};
        let keys = SessionKeys::derive(&Psk::from_bytes([3; 32]), b"auth", b"authok");
        Session::new(
            SessionConfig::new("hub-a", "node-a", [1u8; 16], [2u8; 16], Side::Node),
            keys,
        )
    }

    /// One typed Data record as the driver hands it to the outlet, with the
    /// session's own physical-start authority.
    fn accounted_outlet_body() -> (CarrierAccounting, PostBody, Vec<u8>) {
        use wsnet_routing::{Destination, Proto};
        let session = outlet_session();
        let handle = session.handle.clone();
        let (stream_id, _) = handle
            .open(
                Destination::Address {
                    host: "127.0.0.1".to_string(),
                    port: 9,
                },
                Vec::new(),
                Proto::Tcp,
                [0x21; 16],
            )
            .expect("a stream");
        handle
            .send_data_business(stream_id, b"post outlet payload")
            .expect("typed data");
        let mut queue = session.outbound;
        let mut batch = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            if envelope.record().is_some() {
                batch.push(envelope);
            }
        }
        assert_eq!(batch.len(), 1, "one typed Data record in the batch");
        let encoded = post::encode(&batch).expect("the batch encodes");
        let body = PostBody::for_batch(batch, encoded.clone());
        (CarrierAccounting::new(handle), body, encoded)
    }

    /// A staged liability lease remains owned by real encoded POST/request bytes
    /// through refreezing, request-body clones, and drops of all original envelopes.
    #[test]
    fn liability_http_request_owners_hold_actual_snapshot_resources_until_last_drop() {
        use wsnet_session::{Challenge, PingFields, LIABILITY_REQUIRED_CAPABILITIES};

        let mut session = outlet_session();
        let handle = session.handle.clone();
        let capabilities = LIABILITY_REQUIRED_CAPABILITIES
            .iter()
            .map(|capability| (*capability).to_string())
            .collect::<Vec<_>>();
        assert!(handle.liability_activate(capabilities.clone(), capabilities));
        let (stream_id, _) = handle
            .open(
                wsnet_routing::Destination::Address {
                    host: "127.0.0.1".to_string(),
                    port: 9,
                },
                Vec::new(),
                wsnet_routing::Proto::Tcp,
                [0x21; 16],
            )
            .expect("real session stream");
        handle
            .send_data_business(stream_id, b"owned HTTP liability")
            .expect("typed data");
        handle
            .liability_service_attestor(
                1,
                &PingFields {
                    challenge: Challenge::from_bytes([0x33; 16]),
                    round: 1,
                    cut: 0,
                    seen: 0,
                },
            )
            .expect("real attestor queues its staged output");

        let before = handle.liability_ownership_snapshot();
        assert!(
            before.staged_snapshot_instances > 0,
            "the real producer holds a staged snapshot lease"
        );
        assert!(
            before.queued_control_bytes > 0,
            "the real staged bytes are charged"
        );
        handle
            .liability_service_attestor(
                2,
                &PingFields {
                    challenge: Challenge::from_bytes([0x34; 16]),
                    round: 2,
                    cut: 0,
                    seen: 0,
                },
            )
            .expect("a held snapshot is a normal wait for a later round");
        assert_eq!(
            handle
                .liability_ownership_snapshot()
                .staged_snapshot_instances,
            before.staged_snapshot_instances,
            "a later round cannot replace the snapshot still owned by the carrier"
        );
        assert_eq!(
            before.staged_total_instances,
            before.staged_snapshot_instances + before.staged_ordinary_control_instances
        );
        assert!(
            before.core_control_capacity >= before.core_live_control_identities,
            "core capacity is a separate ceiling, not the snapshot slot count"
        );

        let mut batch = Vec::new();
        while let Ok(envelope) = session.outbound.try_recv() {
            batch.push(envelope);
        }
        assert!(
            batch.iter().any(|envelope| envelope.record().is_some()),
            "batch has real business identity"
        );
        let encoded = post::encode(&batch).expect("production POST encoding");
        let body = PostBody::for_batch(batch, encoded.clone());
        assert_eq!(body.bytes(), &encoded[..]);
        let accounting = CarrierAccounting::new(handle.clone());
        let retry = body
            .fresh_body(&accounting)
            .expect("refreeze for retry")
            .expect("accounted body");
        assert_eq!(&retry.bytes()[..], &encoded[..]);

        // Production-compatible signed bytes are shared into wreq Body/Request;
        // dropping the retry and PostBody must not release the other cloned owners.
        let bytes = body.owned_bytes();
        let request_body = wreq::Body::from(bytes.clone());
        let request = wreq::Client::new()
            .post("http://127.0.0.1:9/m")
            .body(request_body)
            .build()
            .expect("wreq request body is built without a socket");
        let retained_clone = bytes.clone();
        drop(bytes);
        drop(body);
        drop(retry);
        let held = handle.liability_ownership_snapshot();
        assert_eq!(
            held.staged_snapshot_instances,
            before.staged_snapshot_instances
        );
        assert_eq!(held.queued_control_bytes, before.queued_control_bytes);
        drop(retained_clone);
        let still_held = handle.liability_ownership_snapshot();
        assert_eq!(
            still_held.staged_snapshot_instances, before.staged_snapshot_instances,
            "dropping one clone does not release the request's owner share"
        );
        drop(request);
        let released = handle.liability_ownership_snapshot();
        assert_eq!(
            released.staged_snapshot_instances, 0,
            "last request owner returns actual snapshot slots"
        );
        assert_eq!(
            released.queued_control_bytes, 0,
            "last request owner returns charged bytes"
        );
    }

    /// Two non-empty snapshot pages remain separately owned by real HTTP bodies.
    #[test]
    fn liability_http_two_real_snapshot_pages_are_independent_request_owners() {
        use wsnet_crypto::{Psk, SessionKeys};
        use wsnet_routing::{Destination, Proto};
        use wsnet_session::{
            Challenge, OpenResultFields, OpenStatus, PingFields, Session, SessionConfig,
            SessionState, Side, LIABILITY_REQUIRED_CAPABILITIES,
        };

        let keys_node = SessionKeys::derive(&Psk::from_bytes([3; 32]), b"auth", b"authok");
        let keys_hub = SessionKeys::derive(&Psk::from_bytes([3; 32]), b"auth", b"authok");
        let mut node = Session::new(
            SessionConfig::new("hub-a", "node-a", [1; 16], [2; 16], Side::Node),
            keys_node,
        );
        let mut hub = Session::new(
            SessionConfig::new("hub-a", "node-a", [1; 16], [2; 16], Side::Hub),
            keys_hub,
        );
        let handle = node.handle.clone();
        handle.set_state(SessionState::Ready);
        hub.handle.set_state(SessionState::Ready);
        let caps = LIABILITY_REQUIRED_CAPABILITIES
            .iter()
            .map(|c| (*c).to_string())
            .collect::<Vec<_>>();
        assert!(handle.liability_activate(caps.clone(), caps));
        let (stream_id, request_id) = handle
            .open(
                Destination::Address {
                    host: "127.0.0.1".into(),
                    port: 9,
                },
                Vec::new(),
                Proto::Tcp,
                [0x21; 16],
            )
            .expect("real Open");
        let open = node.outbound.try_recv().expect("Open envelope");
        hub.handle
            .feed(open.as_bytes())
            .expect("peer accepts authenticated Open");
        hub.handle
            .send_open_result(&OpenResultFields {
                request_id,
                stream_id,
                status: OpenStatus::Ok,
                detail: String::new(),
            })
            .expect("peer accepts stream");
        let accepted = hub.outbound.try_recv().expect("OpenResult envelope");
        handle
            .feed(accepted.as_bytes())
            .expect("node receives accepted OpenResult");
        handle
            .send_data_business(stream_id, b"responsible payload")
            .expect("accepted stream Data");

        let ping = PingFields {
            challenge: Challenge::from_bytes([0x33; 16]),
            round: 1,
            cut: 0,
            seen: 0,
        };
        handle
            .liability_service_attestor(1, &ping)
            .expect("production attestor pump");
        let mut bodies = Vec::new();
        while let Ok(envelope) = node.outbound.try_recv() {
            let encoded = post::encode(std::slice::from_ref(&envelope))
                .expect("encode actual attestor record");
            let body = PostBody::for_batch(vec![envelope], encoded);
            let request = wreq::Client::new()
                .post("http://127.0.0.1:9/m")
                .body(wreq::Body::from(body.owned_bytes()))
                .build()
                .expect("request body");
            bodies.push((body, request));
        }
        let two = handle.liability_ownership_snapshot();
        assert_eq!(
            two.staged_snapshot_instances, 2,
            "non-empty PAGE + COMMIT must yield two actual staged owners"
        );
        assert!(two.queued_control_bytes > 0);
        handle
            .liability_service_attestor(
                2,
                &PingFields {
                    round: 2,
                    challenge: Challenge::from_bytes([0x34; 16]),
                    cut: 0,
                    seen: 0,
                },
            )
            .expect("third snapshot attempt is bounded");
        assert_eq!(
            handle
                .liability_ownership_snapshot()
                .staged_snapshot_instances,
            2,
            "third owner is held back while two real owners remain"
        );
        assert!(
            bodies.len() >= 2,
            "both staged records have independent HTTP body owners"
        );
        let (first_body, first_request) = bodies.remove(0);
        drop(first_body);
        drop(first_request);
        assert_eq!(
            handle
                .liability_ownership_snapshot()
                .staged_snapshot_instances,
            1,
            "dropping one HTTP owner leaves the other PAGE/COMMIT lease"
        );
        drop(bodies);
        assert_eq!(
            handle
                .liability_ownership_snapshot()
                .staged_snapshot_instances,
            0,
            "last request/body owner returns the staged slots"
        );
        handle
            .liability_service_attestor(
                3,
                &PingFields {
                    round: 3,
                    challenge: Challenge::from_bytes([0x35; 16]),
                    cut: 0,
                    seen: 0,
                },
            )
            .expect("attestor resumes after owner release");
    }

    /// The outlet's body always exposes exactly the bytes the signature commits
    /// to, and a batch with no accounted record stays on the legacy byte path.
    #[test]
    fn a_legacy_post_body_is_its_encoded_bytes_and_none_to_freeze() {
        let encoded = vec![1u8, 2, 3, 4];
        let body = PostBody::Legacy(Bytes::from(encoded.clone()));
        assert_eq!(body.bytes(), &encoded[..]);
        let accounting = CarrierAccounting::new(outlet_session().handle);
        assert!(
            body.fresh_body(&accounting)
                .expect("the legacy path never needs a freeze")
                .is_none(),
            "unaccounted bytes must not be frozen as business"
        );
    }

    /// An accounted batch is frozen over the SAME immutable bytes every attempt,
    /// and an attempt whose body is never polled charges nothing — including on a
    /// second, re-frozen attempt.
    #[test]
    fn an_unpolled_accounted_post_body_charges_nothing_across_retries() {
        let (accounting, body, encoded) = accounted_outlet_body();
        assert_eq!(body.bytes(), &encoded[..], "the signed bytes are immutable");

        let first = body
            .fresh_body(&accounting)
            .expect("an accounted batch freezes")
            .expect("the accounted variant owns a body");
        assert_eq!(&first.bytes()[..], &encoded[..]);
        // The request never reached the transport: zero start, zero charge.
        drop(first);
        assert_eq!(accounting.submission().attempts(), 0);
        assert_eq!(accounting.submission().snapshot().original_payload, 0);

        // An ordinary retry is a NEW physical attempt of the same identities: it
        // never re-seals, and re-freezing creates no hidden credit of its own.
        let second = body
            .fresh_body(&accounting)
            .expect("the retry freezes too")
            .expect("the accounted variant owns a body");
        assert_eq!(&second.bytes()[..], &encoded[..]);
        drop(second);
        assert_eq!(
            accounting.submission().attempts(),
            0,
            "re-freezing must not itself count as a physical attempt"
        );
        assert_eq!(accounting.submission().snapshot().original_payload, 0);
    }

    /// One typed POST body the shared allowance can no longer fund.
    ///
    /// The allowance is spent with REAL committed repeats of ONE retained
    /// original, which is what the recovery budget funds: a first submission of a
    /// new original establishes the 20% denominator and costs nothing, while a
    /// repeat (a legal Data recovery of the same identity, exactly what an
    /// ordinary POST retry carries) spends the window's rolling 20% and then the
    /// one-time 64 KiB lifetime supplement. When both are gone the next repeat is
    /// refused by the budget at freeze time.
    fn unfunded_retry_body() -> (CarrierAccounting, PostBody) {
        use wsnet_session::{AuditedSink, BusinessLane, RawStart, StartOutcome};

        struct AcceptingSink;

        impl AuditedSink for AcceptingSink {
            fn start(&mut self, _envelope: &[u8]) -> RawStart {
                RawStart::Accepted
            }
        }

        let session = outlet_session();
        let handle = session.handle.clone();
        let core = handle.submission();
        let plaintext = [0u8; 4096];
        let record = core.new_business_record(plaintext.len() as u64);
        // The first physical submission of the original commits it, so every
        // later recover() of the same identity is a charged repeat.
        let first = core
            .prepare(&record, BusinessLane::Data, &plaintext)
            .expect("a prepared original");
        assert_eq!(
            core.start(first, &mut AcceptingSink).outcome,
            StartOutcome::Accepted
        );

        let mut repeats = 0usize;
        // The wire bytes of the LAST cached repeat that still had credit: this is
        // exactly what an ordinary POST retry of the same original carries, and
        // it is kept because a recovery minted after exhaustion is refused by the
        // budget before it can even produce an envelope.
        let mut retry_wire: Option<Bytes> = None;
        loop {
            let Ok(prepared) = core.recover(&record, BusinessLane::Data, &plaintext) else {
                break;
            };
            let wire = prepared.bytes().clone();
            if core.start(prepared, &mut AcceptingSink).outcome != StartOutcome::Accepted {
                break;
            }
            retry_wire = Some(wire);
            repeats += 1;
            assert!(repeats < 64, "the recovery allowance never exhausted");
        }
        assert!(repeats > 0, "the fixture must spend real recovery credit");

        // The retry body: the SAME original's cached envelope, exactly what an
        // ordinary POST retry carries.
        let wire = retry_wire.expect("a charged repeat produced its envelope");
        let encoded = post::encode(&[wire]).expect("the batch encodes");
        let body = PostBody::Accounted {
            bytes: Bytes::from(encoded),
            records: vec![record],
        };
        let accounting = CarrierAccounting::new(handle);
        assert!(
            matches!(
                body.fresh_body(&accounting),
                Err(SubmissionError::Budget(_))
            ),
            "the fixture must be genuinely unfunded, not merely slow"
        );
        (accounting, body)
    }

    /// One accounted POST batch as the data lane parks it after a budget refusal,
    /// together with the live session that owns the stream its records carry (R18O).
    ///
    /// The body is built exactly as [`send_batch`] builds it, so it owns the same
    /// `OutboundPayload` owners and therefore the same data-queue permits: the
    /// residence figures below are the shipped ones, not a fixture copy.
    ///
    /// The session's outbound queue is returned as well and must stay alive for the
    /// whole test: it is the receiver an outbound sender sees, so dropping it would make
    /// later terminal sends (`Fin`/`Reset`) fail with `Closed` and turn a test of the
    /// release rule into a test of a dead session.
    fn parked_accounted_batch() -> (
        wsnet_session::SessionHandle,
        CarrierAccounting,
        PostPark,
        u64,
        wsnet_session::OutboundQueue,
    ) {
        use wsnet_routing::{Destination, Proto};
        let session = outlet_session();
        let handle = session.handle.clone();
        let (stream_id, _) = handle
            .open(
                Destination::Address {
                    host: "127.0.0.1".to_string(),
                    port: 9,
                },
                Vec::new(),
                Proto::Tcp,
                [0x31; 16],
            )
            .expect("a stream");
        handle
            .send_data_business(stream_id, b"parked residence payload")
            .expect("typed data");
        let mut queue = session.outbound;
        let mut batch = Vec::new();
        let mut entries = Vec::new();
        while let Ok((entry, envelope)) = queue.try_recv_tagged() {
            if envelope.record().is_some() {
                entries.push(entry);
                batch.push(envelope);
            }
        }
        assert_eq!(batch.len(), 1, "one typed Data record in the batch");
        assert_eq!(
            entries,
            vec![Some(stream_id)],
            "the engine tagged the record with its stream"
        );
        let encoded = post::encode(&batch).expect("the batch encodes");
        let body = PostBody::for_batch(batch, encoded);
        let mut park = PostPark::new();
        park.park_refused(ParkedPostBatch { body, entries });
        (
            handle.clone(),
            CarrierAccounting::new(handle),
            park,
            stream_id,
            queue,
        )
    }

    /// R18O, the **no-data-loss** half: while a parked body's stream is still live the
    /// terminal release must not touch it, and its queue permit must stay held. A
    /// release here would discard application bytes whose stream can still receive
    /// them, which is exactly what this exit must never do.
    #[test]
    fn a_parked_body_with_a_live_stream_keeps_its_queue_permit() {
        let (handle, accounting, mut park, stream_id, _queue) = parked_accounted_batch();
        let before = accounting.queue_residency();
        assert!(
            before.data_queued_bytes > 0,
            "the parked body owns the data-queue permit: {before:?}"
        );
        assert_eq!(park.held(), 1);
        assert_eq!(
            handle.stream_retirement_evidence(stream_id),
            None,
            "a live stream has no retirement evidence at all"
        );
        let released = park.release_unreachable(|id| accounting.stream_uplink_receiver_gone(id));
        assert_eq!(
            released, 0,
            "a live stream's sealed bytes must never be discarded"
        );
        assert_eq!(park.held(), 1, "the body is still parked");
        assert_eq!(
            accounting.queue_residency().data_queued_bytes,
            before.data_queued_bytes,
            "releasing nothing must return no permit"
        );
        assert!(
            handle.stream_numbers(stream_id).is_some(),
            "the stream really is still live, so this was the strict case"
        );
    }

    /// R18O repair, the **peer-visible terminal exit**: the owner-cancel path sends a
    /// `Reset`, so once its control record is accepted the peer will be told the stream is
    /// over. The parked data may then be discarded — that is cleanup of residence, not a
    /// delivery — and the session's data-queue permit returns.
    ///
    /// The discriminator against the E1 test below is exactly the engine's evidence:
    /// `ResetQueued` here, `Unproven` there. A live stream and a plain forgotten one both
    /// keep the body.
    #[test]
    fn a_parked_body_is_released_after_the_owner_resets_the_stream() {
        let (handle, accounting, mut park, stream_id, mut queue) = parked_accounted_batch();
        assert!(
            accounting.queue_residency().data_queued_bytes > 0,
            "the parked body holds its permit before the retirement"
        );
        handle
            .send_reset(stream_id, wsnet_session::ResetReason::Canceled)
            .expect("the owner cancel's reset is admitted");
        assert_eq!(
            handle.stream_lifecycle_counts().resets_sent,
            1,
            "the reset really reached the control lane"
        );
        assert!(
            handle.stream_numbers(stream_id).is_none(),
            "the engine has forgotten the stream"
        );
        assert_eq!(
            handle.stream_retirement_evidence(stream_id),
            Some(wsnet_session::StreamRetirement::ResetQueued),
            "the accepted reset is the peer-visible terminal this exit needs"
        );
        let released = park.release_unreachable(|id| accounting.stream_uplink_receiver_gone(id));
        assert_eq!(
            released, 1,
            "a peer-visible terminal release returns the unreachable body"
        );
        assert_eq!(park.held(), 0);
        // The accepted `Reset` envelope is still queued and holds its own transient
        // accounting reservation (control records may draw on the data budget first).
        // Draining it stands in for the delivery the evidence promises; the parked body's
        // permit must already be back by then.
        while queue.try_recv_tagged().is_ok() {}
        assert_eq!(
            accounting.queue_residency().data_queued_bytes,
            0,
            "the body's data-queue permit returns to the session budget"
        );
    }

    /// R18O, the strictness half: a body whose records were queued without a stream
    /// (`Datagram`, control, the explicitly untagged path) cannot be proven
    /// unreachable from the stream set, so it is never released by this exit. An
    /// empty entry list proves nothing either. The predicate is deliberately made
    /// always-true here, so only the entry rules can keep the bodies.
    #[test]
    fn a_parked_body_without_named_streams_is_never_released() {
        let mut park = PostPark::new();
        park.park_refused(ParkedPostBatch {
            body: PostBody::Legacy(Bytes::from_static(b"untagged business")),
            entries: vec![None],
        });
        park.park_refused(ParkedPostBatch {
            body: PostBody::Legacy(Bytes::from_static(b"no entries at all")),
            entries: Vec::new(),
        });
        let released = park.release_unreachable(|_| true);
        assert_eq!(released, 0, "unprovable reachability is not a release");
        assert_eq!(park.held(), 2);
    }

    /// E1 (direction discriminator): a parked body on the **uplink** POST lane whose
    /// stream ends in a plain local teardown must not be discarded.
    ///
    /// The parked body carries `session.outbound` records; the receiver of those bytes is
    /// the peer Hub, not the local engine. A clean two-way local end drops the
    /// application half without a `Reset` (`SessionStream::drop`'s `ended_cleanly` path
    /// calls `close_stream`), so "the local engine forgot the stream" is **not** a proof
    /// that the peer no longer wants the sealed bytes. Dropping them here would truncate
    /// a stream the peer still expects, without any explicit terminal signal.
    ///
    /// The assertion is deliberately the same one the pre-fix code violated: the body
    /// stays parked and its queue permit stays held until the peer is provably done.
    #[test]
    fn e1_a_parked_uplink_body_survives_a_plain_local_close_without_reset() {
        let (handle, accounting, mut park, stream_id, mut queue) = parked_accounted_batch();
        let before = accounting.queue_residency();
        assert!(
            before.data_queued_bytes > 0,
            "the parked body owns the data-queue permit: {before:?}"
        );
        // The clean local end: the application half-closed (a `Fin`, not a `Reset`) and
        // then its owning half went away, so `SessionStream::drop` takes the
        // `ended_cleanly -> close_stream` branch and sends no terminal record.
        handle
            .send_fin(stream_id)
            .expect("the clean half-close is admitted");
        assert_eq!(
            handle.stream_lifecycle_counts().resets_sent,
            0,
            "the clean path must not reset the stream"
        );
        handle.close_stream(stream_id);
        assert!(
            handle.stream_numbers(stream_id).is_none(),
            "the engine has forgotten the stream"
        );
        assert_eq!(
            handle.stream_retirement_evidence(stream_id),
            Some(wsnet_session::StreamRetirement::Unproven),
            "a plain local close records no peer-visible terminal"
        );
        // The accepted `Fin` leaves the queue as a delivery would; what remains charged is
        // exactly the parked body's own permit.
        while queue.try_recv_tagged().is_ok() {}
        let released = park.release_unreachable(|id| accounting.stream_uplink_receiver_gone(id));
        assert_eq!(
            released, 0,
            "a plain local close is not a peer-visible terminal: discarding the sealed \
             uplink bytes here truncates the peer's stream without a Reset"
        );
        assert_eq!(park.held(), 1, "the body is still parked");
        assert_eq!(
            accounting.queue_residency().data_queued_bytes,
            before.data_queued_bytes,
            "keeping the body must keep its queue permit"
        );
    }

    /// E-C (refused-reset discriminator): a `Reset` the **control lane refused** is not a
    /// peer-visible terminal, so the parked uplink body must stay parked with its queue
    /// permit held.
    ///
    /// This is the arm the two existing tests cannot see: the E1 test above covers a clean
    /// local close that sends no terminal record at all, and
    /// [`a_parked_body_is_released_after_the_owner_resets_the_stream`] covers an *accepted*
    /// `Reset` (`ResetQueued`). Here the owner-cancel tries to reset and the lane rejects
    /// the record. The stream is still forgotten locally — teardown is deliberately not
    /// conditional on carrier admission — but the peer was told nothing, so the engine must
    /// record `Unproven` and this exit must keep the sealed bytes. Recording `ResetQueued`
    /// on a refused send would return the body and silently truncate the peer's stream;
    /// the mutation control for this test flips exactly that decision.
    #[test]
    fn e_c_a_refused_reset_leaves_the_stream_unproven_and_keeps_the_parked_body() {
        let (handle, accounting, mut park, stream_id, queue) = parked_accounted_batch();
        let before = accounting.queue_residency();
        assert!(
            before.data_queued_bytes > 0,
            "the parked body owns the data-queue permit: {before:?}"
        );
        assert_eq!(park.held(), 1);
        // Closing the outbound queue makes the control lane refuse every later record,
        // which is the shipped `Closed` refusal a full/closed carrier produces.
        drop(queue);
        let refused = handle
            .send_reset(stream_id, wsnet_session::ResetReason::Canceled)
            .expect_err("a closed control lane must refuse the reset");
        assert!(
            matches!(refused, wsnet_session::SessionError::Closed),
            "the fixture must exercise a refusal, not a different error: {refused:?}"
        );
        assert_eq!(
            handle.stream_lifecycle_counts().resets_sent,
            0,
            "a refused reset was never sent"
        );
        assert!(
            handle.stream_numbers(stream_id).is_none(),
            "local teardown is not conditional on carrier admission"
        );
        assert_eq!(
            handle.stream_retirement_evidence(stream_id),
            Some(wsnet_session::StreamRetirement::Unproven),
            "a refused reset leaves the peer with no terminal signal"
        );
        let released = park.release_unreachable(|id| accounting.stream_uplink_receiver_gone(id));
        assert_eq!(
            released, 0,
            "a refused reset is not a peer-visible terminal: discarding the sealed uplink \
             bytes here truncates the peer's stream without a Reset"
        );
        assert_eq!(park.held(), 1, "the body is still parked");
        assert_eq!(
            accounting.queue_residency().data_queued_bytes,
            before.data_queued_bytes,
            "keeping the body must keep its queue permit"
        );
    }

    /// An allowance denial at freeze is a Pending wait, not a carrier stop: the
    /// lane is still running where the previous implementation returned `false`.
    #[tokio::test]
    async fn an_unfunded_post_batch_waits_instead_of_ending_the_carrier() {
        let (accounting, body) = unfunded_retry_body();
        let (inbound, inbound_rx) = mpsc::unbounded_channel();
        let ingress = IngressSender::new(inbound, crate::carrier::InboundBudget::session_default());
        let mut feed = PostInbound::new(ingress.clone(), PostLaneId::Data);
        let ctx = PostAttemptContext {
            client: &Client::new(),
            uplink_url: "http://127.0.0.1:9/m",
            poll_url: "http://127.0.0.1:9/m",
            timeout: Duration::from_millis(50),
            session: &session(),
            accounting: &accounting,
            uplink_carrier: Carrier::Post,
            downlink_carrier: Carrier::Post,
            user_agent: &crate::transport_policy::user_agent_value(None)
                .expect("the build's own identifier is a legal header value"),
            site_cookie: None,
        };
        let outcome = tokio::time::timeout(
            Duration::from_millis(300),
            post_batch(&ctx, &mut feed, &body),
        )
        .await;
        assert!(
            outcome.is_err(),
            "an allowance denial must wait, not end the carrier: {outcome:?}"
        );
        assert!(
            !feed.is_waiting(),
            "a request that never got a response must leave no residue"
        );
        drop(ingress);
        drop(inbound_rx);
    }

    /// R08 E2: the response residue keeps the peer's framed order, is never
    /// discarded, and never parks the lane that has to send the next control
    /// record. This is the synchronous half of that property; the live half is
    /// `r08_peer_flood_with_paused_consumers_is_bounded_at_the_producer_and_loses_nothing`.
    #[tokio::test]
    async fn a_spent_ledger_residues_response_records_in_wire_order_without_losing_any() {
        let budget = crate::carrier::InboundBudget::new(8, 4);
        let (tx, mut rx) = mpsc::unbounded_channel();
        // Four records, only one of which fits the ledger: the residue must keep the
        // rest, in order, and report that it is still waiting rather than dropping.
        let mut feed = PostInbound::new(IngressSender::new(tx, budget.clone()), PostLaneId::Data);
        assert!(feed.accept(vec![vec![1u8; 8], vec![2u8; 8], vec![3u8; 8], vec![4u8; 8]]));
        let residue: Vec<Vec<u8>> = feed
            .pending
            .iter()
            .map(|entry| entry.envelope.clone())
            .collect();
        assert_eq!(
            residue,
            vec![vec![2u8; 8], vec![3u8; 8], vec![4u8; 8]],
            "the residue keeps the wire order and loses nothing"
        );
        // R08 E1: the residue is visible in the session's fixed staging account,
        // not hidden inside this lane's `VecDeque`.
        assert_eq!(budget.residency().staged_records, 3);
        assert_eq!(budget.residency().staged_bytes, 3 * 12);
        assert!(
            feed.has_room_for_a_response(),
            "three small records leave room"
        );
        assert_eq!(budget.residency().in_flight_records, 1);
        // Taking the record out of the channel is what returns its charge, and the
        // very next record then goes through.
        let first = rx.recv().await.expect("the first record");
        assert_eq!(first.envelope(), &[1u8; 8]);
        drop(first);
        assert!(feed.drain());
        assert_eq!(feed.pending.len(), 2);
        let second = rx.recv().await.expect("the second record");
        assert_eq!(second.envelope(), &[2u8; 8]);
    }

    #[tokio::test]
    async fn recovery_escapes_a_restricted_keepalive_connection_and_keeps_credentials() {
        restricted_pool_recovery(false, false).await;
    }

    #[tokio::test]
    async fn recovery_preserves_private_tls_roots_when_replacing_pool() {
        restricted_pool_recovery(true, false).await;
    }

    #[cfg(feature = "hub-trust")]
    #[tokio::test]
    async fn recovery_preserves_dedicated_hub_trust_when_replacing_pool() {
        restricted_pool_recovery(true, true).await;
    }

    async fn restricted_pool_recovery(tls: bool, dedicated: bool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        trait FixtureSocket: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
        impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> FixtureSocket for T {}

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let certificate =
            tls.then(|| rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap());
        let acceptor = certificate.as_ref().map(|certificate| {
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(
                        certificate.key_pair.serialize_der(),
                    )
                    .into(),
                )
                .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
        });
        let base = if tls {
            format!("https://localhost:{port}")
        } else {
            format!("http://127.0.0.1:{port}")
        };
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&requests);
        let envelope = vec![0x42; 24];
        let response_body = post::encode(std::slice::from_ref(&envelope)).unwrap();
        let serving = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut connection_id = 0;
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let id = connection_id;
                connection_id += 1;
                let observed = Arc::clone(&observed);
                let response_body = response_body.clone();
                let acceptor = acceptor.clone();
                connections.spawn(async move {
                    let mut socket: Box<dyn FixtureSocket> = if let Some(acceptor) = acceptor {
                        match acceptor.accept(socket).await {
                            Ok(socket) => Box::new(socket),
                            Err(_) => return,
                        }
                    } else {
                        Box::new(socket)
                    };
                    let mut request_id = 0;
                    loop {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            let mut byte = [0];
                            if socket.read_exact(&mut byte).await.is_err() {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                        assert!(head.contains("\r\nsec-fetch-dest: \r\n"));
                        assert!(head.contains("\r\nsec-fetch-mode: cors\r\n"));
                        assert!(head.contains("\r\nsec-fetch-site: same-origin\r\n"));
                        assert!(head.contains("\r\naccept-language: en-us,en;q=0.9\r\n"));
                        assert!(head.contains("\r\nreferer: http"));
                        assert_eq!(head.contains("\r\norigin: "), head.starts_with("post "));
                        let length = head.lines().find_map(|line| {
                            line.strip_prefix("content-length: ")
                                .and_then(|value| value.parse::<usize>().ok())
                        }).unwrap_or(0);
                        let mut body = vec![0; length];
                        socket.read_exact(&mut body).await.unwrap();
                        observed.lock().unwrap().push((
                            id,
                            head.lines()
                                .find_map(|line| line.strip_prefix("authorization: bearer "))
                                .is_some_and(|token| wsnet_crypto::gate_token::verify(
                                    "net-limit-fixture", token, unix_seconds(),
                                )),
                            head.contains("user-agent: wsnet-recovery-fixture"),
                            head.contains("site=kept"),
                        ));
                        // This is a connection-specific restriction. It persists
                        // on the established socket while other sockets work.
                        let restricted = id == 0 && request_id > 0;
                        let payload = if id == 0 || head.starts_with("get ") {
                            &[][..]
                        } else {
                            &response_body[..]
                        };
                        let status = if restricted { "503 Service Unavailable" } else { "200 OK" };
                        let reply = format!(
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: application/octet-stream\r\n\r\n",
                            payload.len()
                        );
                        if socket.write_all(reply.as_bytes()).await.is_err()
                            || socket.write_all(payload).await.is_err()
                        {
                            return;
                        }
                        request_id += 1;
                    }
                });
            }
        });
        let mut factory = HttpTransportFactory::new()
            .with_request_timeout(Duration::from_secs(2))
            .with_user_agent(HeaderValue::from_static("wsnet-recovery-fixture"))
            .with_gates(GateKeys::new().with("bind-acceptance", "net-limit-fixture"));
        if let Some(certificate) = certificate {
            let pem = certificate.cert.pem();
            if dedicated {
                let path = std::env::temp_dir()
                    .join(format!("wsnet-pool-{}-{port}.pem", std::process::id()));
                let mut file = std::fs::File::create_new(&path).unwrap();
                std::io::Write::write_all(&mut file, pem.as_bytes()).unwrap();
                drop(file);
                let scoped = crate::tls::HubTrust::load(&std::collections::BTreeMap::from([(
                    "bind-acceptance".to_owned(),
                    vec![path.to_str().unwrap().to_owned()],
                )]))
                .unwrap();
                factory = factory.with_hub_trust(scoped);
                assert!(!Arc::ptr_eq(
                    factory.cookies_for("bind-acceptance"),
                    factory.cookies_for("ordinary")
                ));
                // Recovery must use the same validated snapshot, not reopen a file.
                std::fs::remove_file(path).unwrap();
            } else {
                factory = factory.with_root_certificate(pem.as_bytes()).unwrap();
            }
        }
        factory
            .cookies_for("bind-acceptance")
            .lock()
            .unwrap()
            .insert(base.clone(), "site=kept".into());
        let transport = factory
            .open(&HubEndpoint {
                hub_id: "bind-acceptance".into(),
                url: base,
                key_id: "fixture".into(),
                priority: 1,
            })
            .await
            .unwrap();
        assert!(transport.health(bind_session()).await.unwrap().is_empty());
        let recovered = transport.rebind(bind_session(), test_accounting()).await;
        assert!(
            recovered.is_ok(),
            "recovery must escape the restricted pooled socket"
        );
        let mut carriers = recovered.unwrap();
        let post = carriers
            .iter_mut()
            .find(|io| io.kind == CarrierKind::Post)
            .unwrap();
        let record = tokio::time::timeout(Duration::from_secs(1), post.inbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.envelope(),
            envelope,
            "acceptance data must not be lost"
        );
        drop(record);
        // Later supervisor probes must use the replacement pool too.
        assert_eq!(
            transport.health(bind_session()).await.unwrap(),
            vec![envelope]
        );
        {
            let requests = requests.lock().unwrap();
            assert_eq!(requests[0].0, 0);
            assert!(requests.iter().skip(1).all(|row| row.0 != 0));
            assert!(
                requests.iter().all(|row| row.1 && row.2 && row.3),
                "credential/UA/cookie checks: {requests:?}"
            );
        }
        drop(carriers);
        serving.abort();
        let _ = serving.await;
    }

    #[tokio::test]
    async fn http_bind_refuses_unaccepted_post_before_spawning_any_carrier() {
        let (transport, server) = bind_response("503 Service Unavailable", vec![]).await;
        let result = transport.bind(bind_session(), test_accounting()).await;
        assert!(
            matches!(result, Err(NodeError::Transport(ref error)) if error.contains("503")),
            "a local POST channel must not stand in for accepted HTTP binding"
        );
        let listener = server.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "a refused bind must not start an SSE GET or POST retry task"
        );
    }

    #[tokio::test]
    async fn http_bind_preserves_every_record_consumed_by_acceptance() {
        // Opaque carrier records here: cryptographic validation is still the
        // driver's responsibility, covered by real authenticated fallback tests.
        let expected = vec![vec![1, 3, 5, 7], vec![2, 4, 6, 8, 10]];
        let (transport, server) = bind_response("200 OK", expected.clone()).await;
        let mut carriers = transport
            .bind(bind_session(), test_accounting())
            .await
            .unwrap();
        let listener = server.await.unwrap();
        assert_eq!(carriers.len(), 2);
        let post = carriers
            .iter_mut()
            .find(|carrier| carrier.kind == CarrierKind::Post)
            .unwrap();
        for record in expected {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), post.inbound.recv())
                    .await
                    .unwrap()
                    .unwrap()
                    .envelope(),
                record
            );
        }
        assert!(
            matches!(
                post.inbound.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "acceptance records must be delivered once, in order"
        );
        // No later reply is served by this fixture; pending network attempts and
        // both receivers are dropped only after the initial batch was observed.
        drop(carriers);
        drop(listener);
    }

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
        fill_post_batch(
            &mut batch,
            &mut bytes,
            &mut pending,
            &mut rx,
            MAX_POST_BATCH_BYTES,
        );

        assert_eq!(batch, vec![first, second]);
        assert!(bytes <= MAX_POST_BATCH_BYTES);
        assert!(
            post::encode(&batch).is_ok(),
            "the admitted batch must encode"
        );
        assert_eq!(pending, Some(expected_third.clone()));

        // The non-fitting record is the first record of the next batch, not a
        // record lost to the failed encoding of the previous one.
        let mut next = vec![pending.take().unwrap()];
        let mut next_bytes = next[0].len() + 4;
        fill_post_batch(
            &mut next,
            &mut next_bytes,
            &mut pending,
            &mut rx,
            MAX_POST_BATCH_BYTES,
        );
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
        fill_post_batch(
            &mut batch,
            &mut bytes,
            &mut pending,
            &mut rx,
            MAX_POST_BATCH_BYTES,
        );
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

        let batch = retained_post_batch(&mut pending, &mut rx, MAX_POST_BATCH_BYTES)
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
        assert!(retained_post_batch(&mut pending, &mut rx, MAX_POST_BATCH_BYTES).is_none());
    }

    /// A retained record that cannot fit any batch ends the carrier rather than
    /// being retried forever.
    #[test]
    fn an_unfittable_retained_record_is_reported() {
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let mut pending = Some(vec![0u8; MAX_POST_BATCH_BYTES + 1]);
        let outcome = retained_post_batch(&mut pending, &mut rx, MAX_POST_BATCH_BYTES)
            .expect("a retained record");
        assert!(outcome.is_err(), "an unfittable record must be reported");
        assert!(
            pending.is_none(),
            "the carrier is ending, so the record is not left for a retry"
        );
    }

    /// Builds `count` typed Data envelopes on `count` real streams, as the engine
    /// hands them to a carrier. Each carries a distinct retained identity, so a test
    /// can tell records apart by `BusinessRecord::id` instead of by bytes.
    fn outlet_envelopes(count: usize) -> Vec<Outbound> {
        use wsnet_routing::{Destination, Proto};
        let session = outlet_session();
        let handle = session.handle.clone();
        for index in 0..count {
            let (stream_id, _) = handle
                .open(
                    Destination::Address {
                        host: "127.0.0.1".to_string(),
                        port: 9,
                    },
                    Vec::new(),
                    Proto::Tcp,
                    [0x30 + index as u8; 16],
                )
                .expect("a stream");
            handle
                .send_data_business(stream_id, b"lane record payload")
                .expect("typed data");
        }
        let mut queue = session.outbound;
        let mut envelopes = Vec::new();
        while let Ok(envelope) = queue.try_recv() {
            if envelope.record().is_some() {
                envelopes.push(envelope);
            }
        }
        assert_eq!(envelopes.len(), count, "one typed record per stream");
        envelopes
    }

    /// The retained identity of one lane record, so order can be asserted exactly.
    fn record_id(record: &LaneRecord) -> u64 {
        record
            .envelope
            .record()
            .expect("a typed business record")
            .id()
    }

    /// R08 F1: a record whose rotation entry a parked body covers is never sent ahead
    /// of that body, keeps its arrival order in the lane's bounded carry, and is then
    /// served **before** any newer record once the park is gone.
    ///
    /// This is the whole per-entry ordering rule of the fix. A per-stream byte order
    /// that could be reordered by parking would trade the head-of-line bug for a
    /// protocol bug; the assertion is on retained identities, not on bytes, so a
    /// re-sealed or re-encoded record cannot pass it.
    #[test]
    fn a_parked_entry_is_never_overtaken_and_its_records_stay_in_order() {
        let envelopes = outlet_envelopes(3);
        let ids: Vec<u64> = envelopes
            .iter()
            .map(|envelope| envelope.record().expect("typed").id())
            .collect();
        let (tx, mut rx) = mpsc::unbounded_channel();
        for (index, envelope) in envelopes.into_iter().enumerate() {
            // The first two records belong to stream 7 and the third to stream 9.
            let entry = if index < 2 { Some(7u64) } else { Some(9u64) };
            tx.send(LaneRecord { entry, envelope })
                .expect("the test channel accepts");
        }
        let mut pending = None;
        let mut retained = VecDeque::new();

        // A parked body covers stream 7, so only stream 9's record may go out now.
        let batch = match take_independent_batch(
            &mut pending,
            &mut retained,
            &mut rx,
            &[Some(7u64)],
            MAX_POST_BATCH_BYTES,
        ) {
            LaneBatch::Ready(batch) => batch,
            LaneBatch::Idle => {
                panic!("an independent record of another entry must be serviceable")
            }
            LaneBatch::Unfittable { bytes } => {
                panic!("a legal envelope cannot exceed the batch cap: {bytes}")
            }
        };
        assert_eq!(batch.len(), 1, "only the independent entry is served");
        assert_eq!(record_id(&batch[0]), ids[2], "stream 9's record went out");
        assert!(
            pending.is_none(),
            "the withheld records belong in the bounded carry"
        );
        let carried: Vec<u64> = retained.iter().map(record_id).collect();
        assert_eq!(
            carried,
            vec![ids[0], ids[1]],
            "stream 7's records wait in arrival order, not reversed or merged"
        );

        // With no parked body left, the carry is served oldest first and completely.
        let batch = match take_independent_batch(
            &mut pending,
            &mut retained,
            &mut rx,
            &[],
            MAX_POST_BATCH_BYTES,
        ) {
            LaneBatch::Ready(batch) => batch,
            _ => panic!("the carry was ready"),
        };
        let served: Vec<u64> = batch.iter().map(record_id).collect();
        assert_eq!(
            served,
            vec![ids[0], ids[1]],
            "the parked entry's records are served in order after the park"
        );
        assert!(retained.is_empty(), "the carry released what it served");
    }

    /// R08 F1: the lane's hold on withheld records is a fixed bound, and past it the
    /// lane stops accepting rather than growing an unaccounted queue.
    #[test]
    fn the_lane_record_carry_is_bounded_and_refuses_past_its_cap() {
        // One record past the whole carry: the first is the single `pending` slot and
        // `MAX_RETAINED_POST_RECORDS` fill the deque, so the next must be refused. The
        // raw-byte record type is enough here; the bound is about record count.
        let mut pending: Option<Vec<u8>> = None;
        let mut retained: VecDeque<Vec<u8>> = VecDeque::new();
        for index in 0..=MAX_RETAINED_POST_RECORDS + 1 {
            let held = hold_record(&mut pending, &mut retained, vec![index as u8; 8]);
            if index <= MAX_RETAINED_POST_RECORDS {
                assert!(held, "the carry admits its fixed bound of held records");
            } else {
                assert_eq!(
                    index,
                    MAX_RETAINED_POST_RECORDS + 1,
                    "the carry is exactly one record past its fixed bound"
                );
                assert!(!held, "the carry must refuse rather than grow");
            }
        }
        assert_eq!(
            retained.len(),
            MAX_RETAINED_POST_RECORDS,
            "the deque stops at its fixed bound"
        );
        assert!(
            !can_hold_more(&pending, &retained),
            "a full carry reports no room, which is what makes the lane stop reading"
        );
    }

    /// R08 F1 repair-11: with the retry park already **full**, an eligible fresh entry
    /// is still served — and the body that attempt parks lands in the separately named
    /// probe slot instead of being dropped or growing the retry queue.
    ///
    /// This is the exact structural gap repair-10 left: the fresh attempt was gated on
    /// `parked.len() < MAX_PARKED_POST_BATCHES`, so two unfundable bodies stopped the
    /// lane from trying any other entry at all. The assertions are on retained
    /// identities and on the shipped caps, so a lane that merely waits longer, drops a
    /// body, or re-seals one cannot pass.
    #[test]
    fn a_full_retry_park_still_serves_an_eligible_fresh_entry_within_a_fixed_cap() {
        // Two refused bodies covering entries 7 and 9: the retry park is full.
        let park_body = |entry: u64| ParkedPostBatch {
            body: PostBody::Legacy(Bytes::from(vec![0xA5; 32])),
            entries: vec![Some(entry)],
        };
        let mut park = PostPark::new();
        park.park_refused(park_body(7));
        park.park_refused(park_body(9));
        assert_eq!(
            park.parked.len(),
            MAX_PARKED_POST_BATCHES,
            "the retry queue is at its shipped cap"
        );
        assert!(
            park.held() < PostPark::cap(),
            "a full retry queue must leave the fresh-probe slot available"
        );

        // A third entry's record is real engine-minted business work; it is not one of
        // the parked entries, so it is serviceable now even though the queue is full.
        let envelopes = outlet_envelopes(1);
        let fresh = envelopes.into_iter().next().expect("one envelope");
        let fresh_id = fresh.record().expect("a typed business record").id();
        let (tx, mut uplink) = mpsc::unbounded_channel();
        tx.send(LaneRecord {
            entry: Some(11),
            envelope: fresh,
        })
        .expect("the test channel accepts");
        let mut pending = None;
        let mut retained = VecDeque::new();
        let covered = park.entries();
        assert!(
            !covered.contains(&Some(11)),
            "the fresh record's entry is not covered by any held body"
        );
        let batch = match take_independent_batch(
            &mut pending,
            &mut retained,
            &mut uplink,
            &covered,
            MAX_POST_BATCH_BYTES,
        ) {
            LaneBatch::Ready(batch) => batch,
            _ => panic!("an eligible fresh entry must still be served with a full retry park"),
        };
        assert_eq!(record_id(&batch[0]), fresh_id);

        // The refused probe parks into the probe slot: held bodies stay inside the
        // combined shipped cap and the retry queue itself never grows past its own.
        park.park_refused(ParkedPostBatch {
            body: PostBody::Legacy(Bytes::from(vec![0x5A; 32])),
            entries: vec![Some(11)],
        });
        assert_eq!(
            park.parked.len(),
            MAX_PARKED_POST_BATCHES,
            "the retry queue keeps its own cap"
        );
        assert!(
            park.probe.is_some(),
            "the refused probe is held, not dropped"
        );
        assert_eq!(
            park.held(),
            MAX_PARKED_POST_BATCHES + MAX_PARKED_PROBE_BATCHES,
            "the combined bound is the two shipped caps"
        );
        assert!(
            park.entries().contains(&Some(11)),
            "a held probe covers its entry like any refused body"
        );
        // Order is pinned by *consuming* the park the way the shipped lane does when
        // an attempt completes (`Delivered` returns without `put_back`): the retry
        // queue's own FIFO drains first — entries 7, then 9 — and only then does the
        // probe's body come out. The earlier sequence put every body straight back and
        // so never drained the retry queue at all, which made the "probe last" step
        // unreachable. Putting the taken bodies back afterwards must restore the same
        // three owners in the same order, with nothing dropped or duplicated.
        let (first, from_probe) = park.take_oldest().expect("the oldest body");
        assert!(!from_probe, "the retry queue is drained before the probe");
        assert_eq!(
            first.entries,
            vec![Some(7)],
            "the oldest refused body is retried first"
        );
        let (second, from_probe) = park.take_oldest().expect("the second body");
        assert!(
            !from_probe,
            "the probe is only reached once the retry queue is empty"
        );
        assert_eq!(
            second.entries,
            vec![Some(9)],
            "the retry queue keeps its own arrival order"
        );
        let (probed, from_probe) = park.take_oldest().expect("the probe is the last body");
        assert!(
            from_probe,
            "the probe is retried after the retry queue drains"
        );
        assert_eq!(
            probed.entries,
            vec![Some(11)],
            "the probe carries the refused fresh body it parked"
        );
        assert_eq!(park.held(), 0, "consuming the park empties it");
        // Return every body to the owner it came from: the retry queue first (the
        // newer body pushed back in front of the older one's turn restores the FIFO),
        // the probe last.
        park.put_back(second, false);
        park.put_back(first, false);
        park.put_back(probed, true);
        assert_eq!(
            park.held(),
            MAX_PARKED_POST_BATCHES + MAX_PARKED_PROBE_BATCHES,
            "nothing was dropped or duplicated"
        );
        assert_eq!(
            park.entries(),
            vec![Some(7), Some(9), Some(11)],
            "every body returned to its own owner in the arrival order, retry FIFO then probe"
        );
    }

    /// R08 F1: a record that cannot fit any batch is reported instead of being
    /// retried forever, exactly as the retained-record path did.
    ///
    /// The raw-byte record type is used here because an engine-minted envelope is
    /// capped at `MAX_CARRIER_RECORD` and so cannot reach this branch: the arm is
    /// defensive parity, and this pins its behaviour — report the size and hand the
    /// lane the stop, rather than hold the record and retry it.
    #[test]
    fn an_unfittable_lane_record_is_reported_rather_than_retried() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(vec![0u8; MAX_POST_BATCH_BYTES + 1])
            .expect("the test channel accepts");
        let mut pending = None;
        let mut retained = VecDeque::new();
        match take_independent_batch(
            &mut pending,
            &mut retained,
            &mut rx,
            &[],
            MAX_POST_BATCH_BYTES,
        ) {
            LaneBatch::Unfittable { bytes } => {
                assert_eq!(bytes, MAX_POST_BATCH_BYTES + 1);
            }
            _ => panic!("an over-cap record must be reported, not batched or held"),
        }
        assert!(
            pending.is_none() && retained.is_empty(),
            "the reported record is not silently requeued for the same failure"
        );
    }

    fn session() -> BoundSession {
        BoundSession {
            hub_id: "hub-a".to_string(),
            node_id: "node-a".to_string(),
            session_id: [1u8; 16],
            session_epoch: [2u8; 16],
            expires_at: unix_seconds() + 600,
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
            client: HttpTransportFactory::new()
                .client()
                .expect("a client")
                .into(),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(5),
            carrier: Carrier::Post,
            path: crate::transport_policy::BINARY_PATH,
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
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

    /// The frozen submission-accounting contract requires redirects to be
    /// explicitly disabled: a signed one-shot body is bound to `POST <path>` and
    /// must never be replayed by the HTTP stack onto another origin.
    #[tokio::test]
    async fn the_http_client_does_not_follow_a_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a target listener");
        let target_addr = target.local_addr().expect("a target address");
        let redirect = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a redirect listener");
        let redirect_addr = redirect.local_addr().expect("a redirect address");

        let serving = tokio::spawn(async move {
            let (mut socket, _) = redirect.accept().await.expect("a connection");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match socket.read(&mut byte).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/m\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        });

        let transport = HttpTransport {
            client: HttpTransportFactory::new()
                .client()
                .expect("a client")
                .into(),
            base: format!("http://{redirect_addr}"),
            request_timeout: Duration::from_secs(5),
            carrier: Carrier::Post,
            path: crate::transport_policy::BINARY_PATH,
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
        };
        let error = transport
            .health(session())
            .await
            .expect_err("a 302 is not an accepted probe");
        assert!(
            error.to_string().contains("302"),
            "the redirect itself must be the observed answer: {error}"
        );
        serving.await.expect("the test server finished");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), target.accept())
                .await
                .is_err(),
            "a redirect must never be followed onto another origin"
        );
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
            client: HttpTransportFactory::new()
                .client()
                .expect("a client")
                .into(),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(5),
            carrier: Carrier::Post,
            path: crate::transport_policy::BINARY_PATH,
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
        };
        assert!(transport.health(session()).await.unwrap().is_empty());
        serving.await.expect("the test server finished");
    }

    /// R08 repair-3: the largest **decodable** response is still read in full.
    ///
    /// The node's read cap is `MAX_HTTP_BODY`, deliberately looser than the transport's
    /// own `MAX_POST_BATCH_BYTES` batch cap that `post::decode` enforces, so a response
    /// the node can decode can never be refused by the read bound. This fixture is a
    /// full batch at the transport cap: it must come back complete and in order.
    #[tokio::test]
    async fn a_response_at_the_transport_batch_cap_is_read_in_full() {
        let per_record = 4 * 1024;
        let records: Vec<Vec<u8>> = (0..60).map(|id| vec![id as u8; per_record]).collect();
        let body = post::encode(&records).expect("a legal carrier batch");
        assert!(body.len() <= MAX_POST_BATCH_BYTES);
        // Both sides are shipped constants, so this containment is stated once at
        // compile time: same strength as the old runtime `assert!`, no run-time
        // assertion on constants.
        const _: () = assert!(
            MAX_RESPONSE_BODY_BYTES > MAX_POST_BATCH_BYTES,
            "the read cap must admit every decodable batch"
        );
        let expected = records.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let addr = listener.local_addr().expect("a bound address");
        let serving = tokio::spawn(answer_one_request(listener, body));

        let transport = HttpTransport {
            client: HttpTransportFactory::new()
                .client()
                .expect("a client")
                .into(),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(10),
            carrier: Carrier::Post,
            path: crate::transport_policy::BINARY_PATH,
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
        };
        let decoded = transport
            .health(session())
            .await
            .expect("a legal response must be read in full");
        assert_eq!(
            decoded, expected,
            "every legal record survives the bounded read, in order and unmodified"
        );
        serving.await.expect("the test server finished");
    }

    /// R08 repair-3: a declared response past the node's cap is refused **before** its
    /// body is buffered.
    ///
    /// The declaration alone is the trigger: `Content-Length` past `MAX_HTTP_BODY` is
    /// rejected without reading the body, so a peer cannot make the node allocate the
    /// over-limit document.
    #[tokio::test]
    async fn a_declared_response_past_the_bound_is_refused_without_buffering_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let addr = listener.local_addr().expect("a bound address");
        let serving = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("a connection");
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
                MAX_HTTP_BODY + 1
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        });

        let transport = HttpTransport {
            client: HttpTransportFactory::new()
                .client()
                .expect("a client")
                .into(),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(10),
            carrier: Carrier::Post,
            path: crate::transport_policy::BINARY_PATH,
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
        };
        let error = transport
            .health(session())
            .await
            .expect_err("an over-limit response must not be accepted");
        assert!(
            error.to_string().contains("bound"),
            "the refusal must be the bounded-read error, not a status or decode error: {error}"
        );
        serving.await.expect("the test server finished");
    }

    /// R08 repair-3: the **streamed** path stops as soon as the accumulated body
    /// crosses the cap, so an undeclared over-limit answer cannot be drained into
    /// memory either.
    ///
    /// A chunked answer carries no `Content-Length`, so the only way to refuse it is to
    /// count bytes as they arrive. The fixture sends one full-cap chunk and then one
    /// more byte; the node must stop at the crossing.
    #[tokio::test]
    async fn a_streamed_response_past_the_bound_is_refused_mid_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let addr = listener.local_addr().expect("a bound address");
        let serving = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("a connection");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match socket.read(&mut byte).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if socket.write_all(response).await.is_err() {
                return;
            }
            // Chunk 1: exactly the cap. Chunk 2: the byte that must not be buffered.
            let first = vec![0x5Au8; MAX_HTTP_BODY];
            let framed = format!("{:x}\r\n", first.len());
            if socket.write_all(framed.as_bytes()).await.is_err()
                || socket.write_all(&first).await.is_err()
                || socket.write_all(b"\r\n").await.is_err()
            {
                return;
            }
            if socket.write_all(b"1\r\n\x7f\r\n").await.is_err() {
                return;
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
            let _ = socket.flush().await;
        });

        let transport = HttpTransport {
            client: HttpTransportFactory::new()
                .client()
                .expect("a client")
                .into(),
            base: format!("http://{addr}"),
            request_timeout: Duration::from_secs(10),
            carrier: Carrier::Post,
            path: crate::transport_policy::BINARY_PATH,
            user_agent: None,
            cookies: Arc::new(Mutex::new(HashMap::new())),
        };
        let error = transport
            .health(session())
            .await
            .expect_err("an over-limit streamed response must not be accepted");
        assert!(
            error.to_string().contains("bound"),
            "the refusal must be the bounded-read error: {error}"
        );
        let _ = serving.await;
    }

    /// R08 F1 lane observation: the two POST lanes' decision counts are separate.
    ///
    /// The whole point of the counters is to attribute a bulk-lane stall to the bulk
    /// lane, so a mis-wired `PostInbound` (both feeds reporting as one lane) would turn
    /// the future diagnosis into a wrong root cause. This pins the wiring: the control
    /// feed and the bulk feed write disjoint slots, and a budget wait on one is not
    /// visible as a request on the other. Pure counting — no budget, no request, no
    /// permit is touched.
    #[test]
    fn the_two_post_lanes_keep_separate_decision_counts() {
        let budget = crate::carrier::InboundBudget::new(8, 4);
        let (tx, _rx) = mpsc::unbounded_channel();
        let control = PostInbound::new(
            IngressSender::new(tx.clone(), budget.clone()),
            PostLaneId::Control,
        );
        let data = PostInbound::new(IngressSender::new(tx, budget.clone()), PostLaneId::Data);
        assert_eq!(
            budget.post_lane_counts(),
            crate::carrier::PostLaneCounts::default()
        );

        control.note(PostLaneEvent::Request);
        control.note(PostLaneEvent::ResponseOk);
        data.note(PostLaneEvent::BudgetWait);
        data.note(PostLaneEvent::BudgetWait);
        data.note(PostLaneEvent::FatalStop);

        let counts = budget.post_lane_counts();
        assert_eq!(
            (counts.control_requests, counts.control_responses_ok),
            (1, 1)
        );
        assert_eq!(counts.data_budget_waits, 2);
        assert_eq!(counts.data_fatal_stops, 1);
        assert_eq!(
            (counts.data_requests, counts.data_responses_ok),
            (0, 0),
            "a bulk-lane budget wait must not be attributed to a request: {counts:?}"
        );
        assert_eq!(
            (counts.control_budget_waits, counts.control_fatal_stops),
            (0, 0),
            "the control lane must not inherit the bulk lane's stop: {counts:?}"
        );
    }

    // -----------------------------------------------------------------------
    // The page-load prefix (TRAFFIC.md section 5, second layer)
    // -----------------------------------------------------------------------

    /// One request head, as the fake Hub saw it.
    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    /// Reads exactly one request (head plus its declared body) and answers it.
    ///
    /// One request per connection, with `Connection: close`, so the client opens
    /// a fresh socket for each — which also makes the recorded order the order
    /// on the wire rather than an artefact of connection reuse.
    async fn answer_one_exchange(
        mut socket: tokio::net::TcpStream,
        body: &[u8],
        seen: &Seen,
    ) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match socket.read(&mut byte).await {
                Ok(0) | Err(_) => return false,
                Ok(_) => head.push(byte[0]),
            }
        }
        let text = String::from_utf8_lossy(&head).to_string();
        let length: usize = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().ok())?
            })
            .unwrap_or(0);
        let mut rest = vec![0u8; length];
        if length > 0 && socket.read_exact(&mut rest).await.is_err() {
            return false;
        }
        seen.lock().expect("the recorder").push(text);

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.write_all(body).await;
        let _ = socket.flush().await;
        true
    }

    /// A factory wired against the fake Hub — gate key included, exactly as the
    /// node builds it — plus the heads the fake Hub recorded. The shell, when
    /// enabled, is driven through `prime_session`, the path session
    /// establishment actually takes.
    async fn prefix_rig(enabled: bool) -> (HttpTransportFactory, HubEndpoint, Seen, Vec<u8>) {
        let auth_reply = post::encode(std::slice::from_ref(&vec![0x7a_u8; 16]))
            .expect("a carrier batch carrying one record");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let addr = listener.local_addr().expect("a bound address");
        let seen: Seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let reply = auth_reply.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                if !answer_one_exchange(socket, &reply, &recorder).await {
                    return;
                }
            }
        });

        let factory = HttpTransportFactory::default()
            .with_page_load_prefix(enabled)
            .with_gates(GateKeys::new().with("hub-a", "test-gate-key"));
        let endpoint = HubEndpoint {
            hub_id: "hub-a".to_string(),
            url: format!("http://{addr}"),
            key_id: "k-1".to_string(),
            priority: 1,
        };
        (factory, endpoint, seen, auth_reply)
    }

    fn request_line(head: &str) -> &str {
        head.lines().next().unwrap_or_default()
    }

    fn header_of<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    #[test]
    fn fetch_context_does_not_expose_url_credentials_or_query() {
        let agent = HeaderValue::from_static("Mozilla/5.0 Chrome/156.0.0.0");
        let headers = browser_fetch(
            "https://user:secret@example.com:8443/private/api?token=hidden#fragment",
            &agent,
            true,
        );
        assert_eq!(headers["origin"], "https://example.com:8443");
        assert_eq!(headers["referer"], "https://example.com:8443/");
        for value in headers.values() {
            let text = value.to_str().unwrap();
            assert!(
                !text.contains("secret") && !text.contains("hidden") && !text.contains("private")
            );
        }
        let remote = browser_fetch("http://example.com/api", &agent, false);
        assert!(!remote.contains_key("origin"));
        assert!(!remote.contains_key("sec-fetch-mode"));
        let loopback = browser_fetch("http://[::1]:8080/api", &agent, false);
        assert_eq!(loopback["sec-fetch-site"], "same-origin");
    }

    #[test]
    fn local_ip_authorities_keep_explicit_leading_host() {
        let agent = HeaderValue::from_static("Mozilla/5.0 Chrome/156.0.0.0");
        let ipv4 = browser_lead("https://127.0.0.1:8443/", &agent);
        assert_eq!(ipv4["host"], "127.0.0.1:8443");
        let ipv6 = browser_lead("https://[::1]:8443/", &agent);
        assert_eq!(ipv6["host"], "[::1]:8443");
        let localhost = browser_lead("https://localhost:8443/", &agent);
        assert_eq!(localhost["host"], "localhost:8443");
    }

    #[test]
    fn dns_authorities_omit_plain_host_for_h2() {
        let agent = HeaderValue::from_static("Mozilla/5.0 Chrome/156.0.0.0");
        let headers = browser_lead("https://wsnet.thas.cc:8443/", &agent);
        assert!(
            !headers.contains_key("host"),
            "h2 must use :authority only, never a parallel plain host field"
        );
        assert!(headers.contains_key("sec-ch-ua"));
    }

    /// The prefix is a page load: document, stylesheet, script, icon, in that
    /// order, with the subresources referring to the document — and the session's
    /// first authenticated write comes *after* it.
    #[tokio::test]
    async fn the_page_load_prefix_runs_before_the_first_carrier_request() {
        let (factory, endpoint, seen, reply) = prefix_rig(true).await;
        factory.prime_session(&endpoint).await;
        let transport = factory.open(&endpoint).await.expect("a transport");
        let got = transport
            .authenticate(vec![0x11_u8; 8])
            .await
            .expect("the bootstrap must succeed after the prefix");
        assert_eq!(got, vec![0x7a_u8; 16], "the Auth reply is unchanged");
        assert_eq!(
            reply,
            post::encode(std::slice::from_ref(&vec![0x7a_u8; 16])).unwrap()
        );

        let heads = seen.lock().expect("the recorder").clone();
        let lines: Vec<&str> = heads.iter().map(|head| request_line(head)).collect();
        assert_eq!(
            lines,
            vec![
                "GET / HTTP/1.1",
                "GET /style.css HTTP/1.1",
                "GET /app.js HTTP/1.1",
                "GET /favicon.ico HTTP/1.1",
                "POST /m HTTP/1.1",
            ],
            "a page load, then the session's first write: {lines:?}"
        );

        // The subresources refer to the document, and the document does not
        // refer to itself. A stylesheet fetched without a `Referer` is a request
        // a browser never makes.
        assert!(
            header_of(&heads[0], "referer").is_none(),
            "the document does not refer to itself"
        );
        let base = endpoint.url.clone();
        let auth = &heads[4];
        assert_eq!(header_of(auth, "sec-fetch-dest"), Some(""));
        assert_eq!(header_of(auth, "sec-fetch-mode"), Some("cors"));
        assert_eq!(header_of(auth, "sec-fetch-site"), Some("same-origin"));
        assert_eq!(header_of(auth, "origin"), Some(base.as_str()));
        assert_eq!(
            header_of(auth, "referer"),
            Some(format!("{base}/").as_str())
        );
        assert_eq!(
            header_of(auth, "accept-language"),
            Some(SHELL_ACCEPT_LANGUAGE)
        );
        assert!(header_of(auth, "sec-fetch-user").is_none());
        assert!(header_of(auth, "upgrade-insecure-requests").is_none());
        for head in &heads[1..4] {
            assert_eq!(
                header_of(head, "referer"),
                Some(format!("{base}/").as_str()),
                "every subresource refers to the document"
            );
        }
        assert_eq!(header_of(&heads[1], "sec-fetch-dest"), Some("style"));
        assert_eq!(header_of(&heads[2], "sec-fetch-dest"), Some("script"));
        assert_eq!(header_of(&heads[3], "sec-fetch-dest"), Some("image"));
        assert_eq!(header_of(&heads[0], "sec-fetch-dest"), Some("document"));

        // The fetch semantics are the browser's own, not a made-up blend. A
        // top-level navigation is the *only* fetch that says `navigate` — the
        // 2026-11-03 capture shipped `document + no-cors + same-origin`, a
        // combination no browser produces (F4) — and it is the only fetch that
        // carries the user hint and the https-upgrade marker.
        assert_eq!(header_of(&heads[0], "sec-fetch-mode"), Some("navigate"));
        assert_eq!(header_of(&heads[0], "sec-fetch-site"), Some("none"));
        assert_eq!(header_of(&heads[0], "sec-fetch-user"), Some("?1"));
        assert_eq!(header_of(&heads[0], "upgrade-insecure-requests"), Some("1"));
        for head in &heads[1..4] {
            assert_eq!(header_of(head, "sec-fetch-mode"), Some("no-cors"));
            assert_eq!(header_of(head, "sec-fetch-site"), Some("same-origin"));
            assert!(
                header_of(head, "sec-fetch-user").is_none(),
                "subresources are not user-initiated navigations: {head}"
            );
            assert!(header_of(head, "upgrade-insecure-requests").is_none());
        }
        // A real browser content-negotiates language on every request; a client
        // that never does is one more rule keyed on a missing header.
        for head in &heads[..4] {
            assert!(
                header_of(head, "accept-language").is_some(),
                "a browser sends Accept-Language on every request: {head}"
            );
        }

        // The site is the public face of the deployment (DESIGN.md §9.3): the
        // prefix carries no session credential and no gate key, or it would be
        // four authenticated reads of a public page. The carrier request *does*
        // carry the gate key, so this assertion is not vacuous.
        for head in &heads[..4] {
            assert!(
                header_of(head, "cookie").is_none(),
                "the prefix is not a bound carrier request: {head}"
            );
            assert!(
                header_of(head, "authorization").is_none(),
                "the prefix carries no gate token: {head}"
            );
        }
        assert!(
            header_of(&heads[4], "authorization").is_some(),
            "the carrier request itself still presents the gate token"
        );
        // The one stable application identifier is used everywhere, including
        // the prefix: a page load under a different agent than the session's API
        // calls is itself a fingerprint.
        let agent = header_of(&heads[0], "user-agent").expect("an agent");
        assert_eq!(header_of(&heads[4], "user-agent"), Some(agent));
    }

    /// Off is the default, and off means byte-for-byte what this carrier sent
    /// before the prefix existed: the bootstrap is the first request.
    #[tokio::test]
    async fn without_the_prefix_the_bootstrap_is_the_first_request() {
        let (factory, endpoint, seen, _reply) = prefix_rig(false).await;
        factory.prime_session(&endpoint).await;
        let transport = factory.open(&endpoint).await.expect("a transport");
        transport
            .authenticate(vec![0x11_u8; 8])
            .await
            .expect("the bootstrap must succeed");
        let heads = seen.lock().expect("the recorder").clone();
        assert_eq!(
            heads.len(),
            1,
            "no page load was requested: {:?}",
            heads
                .iter()
                .map(|head| request_line(head))
                .collect::<Vec<_>>()
        );
        assert_eq!(request_line(&heads[0]), "POST /m HTTP/1.1");
    }

    /// The shell belongs to the session, not to a candidate: one establishment
    /// primes once, and both hedged `Auth` candidates follow the same page
    /// load. The 2026-11-03 capture caught the old shape — a shell per
    /// candidate, two parallel page loads 237 ms apart (F4).
    #[tokio::test]
    async fn a_hedged_session_loads_the_shell_once() {
        let (factory, endpoint, seen, _reply) = prefix_rig(true).await;
        // One establishment: the preamble runs once, then both candidates open.
        factory.prime_session(&endpoint).await;
        let first = factory.open(&endpoint).await.expect("candidate one");
        let second = factory.open(&endpoint).await.expect("candidate two");
        first
            .authenticate(vec![0x11_u8; 8])
            .await
            .expect("the winner's bootstrap");
        second
            .authenticate(vec![0x22_u8; 8])
            .await
            .expect("the loser's bootstrap");
        let heads = seen.lock().expect("the recorder").clone();
        let lines: Vec<&str> = heads.iter().map(|head| request_line(head)).collect();
        assert_eq!(
            lines,
            vec![
                "GET / HTTP/1.1",
                "GET /style.css HTTP/1.1",
                "GET /app.js HTTP/1.1",
                "GET /favicon.ico HTTP/1.1",
                "POST /m HTTP/1.1",
                "POST /m HTTP/1.1",
            ],
            "one page load shared by two candidates: {lines:?}"
        );
    }
}
