//! The deployment's front door (DESIGN.md §9.3, and the gate of §11).
//!
//! The Hub has always had two credentials: the node PSK, which authenticates a
//! *session*, and nothing else. That leaves the port itself public: anyone who
//! finds it can send an `Auth` and learn from the answer — even a refusal is an
//! answer — that something wsnet-shaped is listening. This module adds the second
//! credential, and the whole design follows from one requirement: **a request
//! without it must be indistinguishable from a request for a path that does not
//! exist.**
//!
//! # Why not reuse the PSK
//!
//! The PSK is per node and is the input to the session key schedule (§4.2). Put it
//! in a header and it is on every request, in every proxy log, and it cannot be
//! rotated without breaking that node's sessions. The gate key is the opposite: one
//! per deployment, cheap to rotate, and worth nothing if leaked beyond "you may
//! talk to this Hub" — the PSK still has to authenticate, and the gate grants no
//! access to anything.
//!
//! # Four presentations, one decision
//!
//! * `Authorization: Basic …` with the **raw deployment key** — the browser
//!   prompt, `curl -u`, and the admin listener. Either half of the pair is
//!   accepted, because an operator typing the key into the username field of a
//!   credential dialog is a mistake, not an attack. This is the only way to
//!   reach [`ENTER_PATH`] in the first place.
//! * `Authorization: Basic …` with an **`/enter` ticket** — what the portal page
//!   sends on its own `fetch` calls. See below.
//! * `Authorization: Bearer <expiry>.<sid>.<tag>` — the native client. The token
//!   is derived per session from the deployment key ([`wsnet_crypto::gate_token`]);
//!   the key itself never appears in a header. The 2026-11-03 capture is why: the
//!   old `X-Wsnet-Gate` header put the raw deployment key on every request as one
//!   constant 64-hex value that survived Hub restarts — a deployment-wide
//!   correlation tag, collectible by any observer forever.
//! * `?gate=…` on the WebSocket upgrade — the browser page's presentation, in the
//!   one place a browser *can* put a credential on a handshake. Accepts the raw
//!   key or an `/enter` ticket. See below.
//!
//! There is deliberately no cookie. An earlier revision issued one from
//! [`ENTER_PATH`], on the grounds that a cookie is the only credential a browser
//! can put on a `WebSocket` handshake — true, and still the wrong trade. It parked
//! a twelve-hour credential in the browser's jar for the convenience of one
//! handshake, and it did nothing whatsoever for the **background session**, whose
//! host is an offscreen document on `chrome-extension://<id>/` that has no cookie
//! for this origin and never will.
//!
//! # R1-d: `/enter` hands over a ticket, not the key
//!
//! [`ENTER_PATH`] used to put the deployment key itself in the 303's fragment.
//! The 2026-11-04 production capture (C13) showed why that is the same class of
//! mistake as the old header: a single value, identical for every visitor and
//! every Hub restart, that anything able to read a redirect URL can collect once
//! and keep forever. The fragment keeps it out of server logs, but a fragment is
//! still in browser history, screenshots and copied links.
//!
//! So [`ENTER_PATH`] now mints an HMAC ticket
//! ([`wsnet_crypto::enter_ticket`]) with a fresh sid on every successful entry and
//! a hard expiry. It has its own domain, so it cannot be replayed as a native
//! `Bearer` token or the other way round. The portal's field is still called
//! `gateKey`, in the same `localStorage` record, scrubbed from the address bar by
//! the same `replaceState` — **only the value changes**. That is deliberate: the
//! fragment is a one-shot copy, and any restructuring of when it is persisted is
//! how a reload loses the credential (the 2026-11-01 defect).
//!
//! The TTL is 24 h, not minutes. The portal has no silent renewal channel —
//! `/enter` is a 401 challenge — so a minute-scale ticket would break an idle tab
//! on reload. "Short-lived" is relative to a *deployment* key that never changes.
//!
//! **Adjudicated risk, recorded rather than hidden:** the ticket is not
//! single-use. Within its TTL it is a constant, replayable value. Making it
//! one-shot requires server-side nonce state, which conflicts with [`Gate`] being
//! frozen at startup. What changed is that the label is no longer deployment-wide
//! and now has an expiry ceiling. When it expires the portal re-enters via
//! `/enter?next=…`, which already restricts the redirect to a local path.
//!
//! # The WebSocket problem: the credential is in the URL
//!
//! `WebSocket` cannot set headers, from any context, so the value the page holds
//! rides in the upgrade's query string. A query string is part of what `nginx`'s
//! default `log_format` records (`$request`). The ticket does not remove that
//! exposure — a deployment that logs query strings still logs a credential — but
//! the logged value is now bounded in time instead of being the deployment key.
//! The mitigation remains a deployment decision: log a format that omits the
//! query string, or use the native `Bearer` presentation, which needs no URL.
//!
//! An earlier revision minted a 60-second single-use **carrier token** at
//! `/api/carrier-token` and carried it in `Sec-WebSocket-Protocol`. It is gone:
//! it protected the URL from logging, but it cost every caller a second round trip
//! and a re-mint on every reconnect, and a background session could not re-mint at
//! all — so a Hub restart turned into a permanent outage until a human reopened the
//! portal. One credential, presented directly, is the smaller design.
//!
//! # On accepting both the raw key and a ticket
//!
//! This is **not** a cross-version compatibility shim. The raw-key paths are the
//! `/enter` challenge itself, `curl -u` and the admin listener; they are the way
//! an operator proves possession in the first place. Both presentations belong
//! to this one build. There is no config switch, no dual-read of two protocol
//! versions and no fallback from one to the other — a request either presents a
//! value that verifies or it gets the same failure appearance as a missing path.
//!
//! The gate key is still worth only "you may talk to this Hub": the PSK has to
//! authenticate the session, and the gate grants no access to anything.

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::HeaderMap;
use base64::Engine as _;
use wsnet_config::{ConfigError, GateSection};
use wsnet_crypto::mac;

/// Query parameter a browser puts its credential in on a WebSocket upgrade.
///
/// The old `X-Wsnet-Gate` header is gone (2026-11-03 hardening): a product-named
/// header carrying the raw deployment key named the tool on the wire and never
/// rotated. The native client now presents a per-session derived token as
/// `Authorization: Bearer …` — see [`wsnet_crypto::gate_token`]. Since R1-d the
/// browser side presents an `/enter` ticket here rather than the deployment key;
/// see [`wsnet_crypto::enter_ticket`]. The parameter name is unchanged so the
/// portal's `gateKey` field and `gateUrl()` need no migration.
pub const GATE_QUERY: &str = "gate";
/// Realm shown in the browser's credential prompt. Deliberately neither the
/// `hub_id` nor the product name: a prompt is shown before anyone has proven
/// they may see this deployment, and `realm="wsnet"` put a deployment-wide
/// product identifier in every unauthenticated 401 (2026-11-04 capture, C12).
/// A generic word is what an ordinary protected site shows.
pub const GATE_REALM: &str = "restricted";
/// The one path that answers `401` instead of the failure appearance.
pub const ENTER_PATH: &str = "/enter";

/// A shared key, signed into a stateless credential.
///
/// Used for the management listener's cookie: the expiry check and the signing are
/// the same problem as any other signed short-lived value, and having one
/// implementation is what keeps that door as strict as it needs to be.
#[derive(Debug, Clone)]
pub(crate) struct Signer {
    key: String,
    domain: &'static str,
}

impl Signer {
    /// A signer for `key`, with a domain string that separates its tags from every
    /// other cookie this deployment issues.
    pub(crate) fn new(key: impl Into<String>, domain: &'static str) -> Self {
        Signer {
            key: key.into(),
            domain,
        }
    }

    /// `hex(HMAC(key, domain + expiry))`.
    pub(crate) fn tag(&self, expiry: i64) -> String {
        let message = format!("{}{expiry}", self.domain);
        hex::encode(mac(self.key.as_bytes(), message.as_bytes()))
    }

    /// Whether a presented `<expiry>.<tag>` was issued by this signer and has not
    /// expired.
    pub(crate) fn verify(&self, value: &str, now_secs: i64) -> bool {
        let Some((expiry, tag)) = value.split_once('.') else {
            return false;
        };
        let Ok(expiry) = expiry.parse::<i64>() else {
            return false;
        };
        if expiry < now_secs {
            return false;
        }
        ct_eq(self.tag(expiry).as_bytes(), tag.as_bytes())
    }

    /// The `Set-Cookie` value for `name`, valid for `ttl_secs` from `now_secs`.
    pub(crate) fn issue(&self, name: &str, ttl_secs: u64, now_secs: i64) -> String {
        let expiry = now_secs + ttl_secs as i64;
        format!(
            "{name}={}.{}; Path=/; Max-Age={ttl_secs}; HttpOnly; SameSite=Lax",
            expiry,
            self.tag(expiry)
        )
    }
}

/// The gate's decision, frozen at startup.
///
/// Built from [`GateSection`] once, in [`crate::Hub`]'s constructor, so that a
/// missing `key_file` is a startup error rather than a surprise on the first
/// request. Nothing here is mutable afterwards, which is what lets the middleware
/// hold only `&Gate`.
#[derive(Debug, Clone)]
pub(crate) struct Gate {
    /// `None` means the gate is off and every request passes.
    key: Option<String>,
    protect_portal: bool,
    enter: bool,
    /// Whether `/api/peers` exists. See [`GateSection::expose_peers`].
    expose_peers: bool,
}

impl Gate {
    /// Resolves the section into a decision, reading `key_file` if that is the
    /// configured source.
    pub(crate) fn from_section(section: &GateSection) -> Result<Self, ConfigError> {
        let key = section.resolve_key()?;
        Ok(Gate {
            key,
            protect_portal: section.protect_portal,
            enter: section.enter,
            expose_peers: section.expose_peers,
        })
    }

    /// A gate that admits everything, for the Hub built without a `[server.gate]`.
    #[cfg(test)]
    pub(crate) fn open() -> Self {
        Gate {
            key: None,
            protect_portal: true,
            enter: true,
            expose_peers: false,
        }
    }

    /// Whether the gate is configured at all.
    pub(crate) fn is_enabled(&self) -> bool {
        self.key.is_some()
    }

    /// Whether `/enter` exists. It requires the gate: a `401` door on an ungated
    /// deployment would announce exactly what the gate exists to hide.
    pub(crate) fn enter_active(&self) -> bool {
        self.is_enabled() && self.enter
    }

    /// Whether `GET /api/peers` exists. Off unless the operator asked for it,
    /// because the gate key is shared and a directory of live nodes would let any
    /// client enumerate every other one.
    pub(crate) fn peers_active(&self) -> bool {
        self.is_enabled() && self.expose_peers
    }

    /// Whether this path is behind the gate.
    ///
    /// `server.gate.protect_portal = false` is the one way to keep §3's "any
    /// browser can open `/portal/` and download the client" — at the cost of
    /// announcing what this host is, which is why it is off by default.
    ///
    /// The carriers are covered like everything else. A browser page cannot put
    /// a credential in a header, so the *presentation* differs rather than the
    /// decision: the upgrade carries the credential in its query string.
    pub(crate) fn covers(&self, path: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if self.protect_portal {
            return true;
        }
        !(is_portal_path(path) || is_download_path(path))
    }

    /// Whether `presented` is this deployment's gate key.
    ///
    /// One comparison for every presentation — header, basic auth, query string.
    /// A wrong key and no key are the same answer at the call site, and the
    /// comparison is constant-time so the position of the first wrong byte does
    /// not leak through timing.
    pub(crate) fn key_matches(&self, presented: &str) -> bool {
        match &self.key {
            Some(key) => ct_eq(key.as_bytes(), presented.as_bytes()),
            None => false,
        }
    }

    /// Whether this request carries a valid credential in one of its header
    /// presentations.
    ///
    /// A wrong key and no key are the same answer at the call site — the caller
    /// cannot tell them apart because it only ever sees `false` — which is what
    /// keeps the deployment uninteresting to a scanner.
    ///
    /// `now_secs` expires both derived credentials: the native client's Bearer
    /// token and the portal's `/enter` ticket. Only the raw deployment key has no
    /// lifetime to check, and that is exactly the presentation `/enter` needs.
    pub(crate) fn admits(&self, headers: &HeaderMap, now_secs: i64) -> bool {
        let Some(key) = self.key.as_deref() else {
            return true;
        };
        if let Some((user, password)) = basic_credentials(headers) {
            // Either half, so that a key typed into the wrong field of a browser's
            // credential dialog still works. Both halves are compared so the
            // decision does not depend on which field was filled in.
            let password_hit = ct_eq(key.as_bytes(), password.as_bytes());
            let user_hit = ct_eq(key.as_bytes(), user.as_bytes());
            if password_hit | user_hit {
                return true;
            }
            // R1-d: the portal's fetch calls present the ticket `/enter` put in
            // the fragment, not the deployment key. Same `Basic` shape, so the
            // page needed no structural change — only a different value.
            if self.ticket_matches(&password, now_secs) || self.ticket_matches(&user, now_secs) {
                return true;
            }
        }
        if let Some(token) = bearer_token(headers) {
            if wsnet_crypto::gate_token_verify(key, &token, now_secs) {
                return true;
            }
        }
        false
    }

    /// Whether `presented` is an unexpired `/enter` ticket this deployment
    /// minted. Used for the `Basic` and upgrade-query presentations; the raw
    /// deployment key must be checked separately with [`Self::key_matches`].
    pub(crate) fn ticket_matches(&self, presented: &str, now_secs: i64) -> bool {
        match self.key.as_deref() {
            Some(key) => wsnet_crypto::enter_ticket::verify_ticket(key, presented, now_secs),
            None => false,
        }
    }

    /// Mints the credential [`ENTER_PATH`] hands to a caller that has just proven
    /// it holds the deployment key.
    ///
    /// `None` only when the gate is off, and `/enter` does not exist then. The
    /// key itself is never returned to a response constructor again.
    pub(crate) fn mint_enter_ticket(&self, now_secs: i64) -> Option<String> {
        self.key
            .as_deref()
            .map(|key| wsnet_crypto::enter_ticket::mint_ticket(key, now_secs))
    }

    /// The `WWW-Authenticate` value that makes a browser ask for the key.
    pub(crate) fn challenge(&self) -> String {
        format!("Basic realm=\"{GATE_REALM}\", charset=\"UTF-8\"")
    }
}

/// The credential in the upgrade's query string, if present and non-empty.
///
/// This is the presentation a browser uses: `WebSocket` can put nothing in a
/// header, so `wss://hub.example.com/ws?gate=<value>` is the one presentation a
/// `WebSocket` handshake can make. R1-d made `<value>` an `/enter` ticket for
/// the portal; the raw deployment key is still accepted because `curl`/admin
/// callers and the `/enter` challenge itself present it. Only the WebSocket
/// carrier reads it, and only the gate middleware asks — the value is never
/// echoed back.
pub(crate) fn query_key(query: Option<&str>) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name == GATE_QUERY {
            let value = percent_decode(value)?;
            return (!value.is_empty()).then_some(value);
        }
    }
    None
}

/// Decodes `%XX` escapes, or refuses the value outright.
///
/// Strict on purpose, and the strictness is the point rather than a nicety: a
/// gate key is compared byte for byte, so anything this function silently
/// "repairs" becomes a second spelling of a credential. Two cases would do that:
///
/// * a malformed escape (`%zz`, a trailing `%`, `%A`) kept as literal text, which
///   would let a request present `%zz` and be compared as if the key contained
///   those characters;
/// * invalid UTF-8 turned into U+FFFD, which makes *every* distinct invalid byte
///   sequence collapse into the same string — two different requests, one
///   comparison result.
///
/// So a value that does not decode cleanly is not a key at all: `None`, which the
/// caller answers exactly like a missing credential. A `+` is left alone (this is
/// a URI component, not a form field), so a key containing `+` still works.
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes
                .get(index + 1)
                .and_then(|byte| (*byte as char).to_digit(16));
            let low = bytes
                .get(index + 2)
                .and_then(|byte| (*byte as char).to_digit(16));
            let (Some(high), Some(low)) = (high, low) else {
                return None;
            };
            out.push((high * 16 + low) as u8);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).ok()
}

/// Whether a path belongs to the portal or the download page.
fn is_portal_path(path: &str) -> bool {
    path == "/portal" || path.starts_with("/portal/")
}

/// See [`is_portal_path`].
fn is_download_path(path: &str) -> bool {
    path == "/download" || path.starts_with("/download/")
}

/// The subprotocol a browser client offers on the carrier upgrade.
///
/// The server selects this one from the client's `Sec-WebSocket-Protocol` list,
/// which is what makes the handshake complete. It carries no credential.
///
/// The spelling lives in `wsnet_transport::ws`, next to the frame shape, so the
/// Hub and the node cannot disagree about it (TRAFFIC.md section 6 item 6).
pub(crate) const CARRIER_PROTOCOL: &str = wsnet_transport::ws::CARRIER_SUBPROTOCOL;

/// The carrier a browser presents its credential on, in the query string.
///
/// `/m` and `/api/stream` are ordinary HTTP and carry it in a header like
/// everything else; only a WebSocket upgrade cannot set one, so only there does
/// the value move into the URL (`?gate=<value>`).
pub(crate) const CARRIER_WS_PATH: &str = "/ws";

/// The `Authorization: Bearer` presentation — the native client's derived
/// gate token, if present and non-empty.
fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then(|| token.to_string())
}

/// The `Authorization: Basic` presentation, decoded into its two halves.
///
/// `None` for any other scheme, for invalid base64, and for a header that is not
/// visible ASCII — all of which are "this request did not present the key", which
/// is the same answer as presenting the wrong one.
pub(crate) fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    // `user:password`, with the password allowed to contain colons — splitting on
    // the first one is what RFC 7617 says, and what a key containing `:` needs.
    let (user, password) = match text.split_once(':') {
        Some((user, password)) => (user, password),
        None => (text.as_str(), ""),
    };
    Some((user.to_string(), password.to_string()))
}

/// One named cookie's value.
///
/// Written out rather than pulled from a cookie crate: this is the only cookie the
/// Hub reads, and the parser has to be strict about the one thing that matters —
/// the name has to match exactly, so `xwsnet_gate` is not `wsnet_gate`.
pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for header in headers.get_all(COOKIE) {
        let Ok(text) = header.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let pair = pair.trim();
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            if key.trim() == name {
                return Some(value.trim());
            }
        }
    }
    None
}

/// Length-independent byte comparison.
///
/// A length mismatch is folded into the accumulated difference rather than
/// returning early, so the timing of a wrong key does not depend on how wrong it
/// was. Same construction as `wsnet_socks::config`'s credential check, which is the
/// precedent this crate follows for a secret comparison without pulling `subtle`
/// into the Hub's dependency list.
pub(crate) fn ct_eq(expected: &[u8], received: &[u8]) -> bool {
    let mut diff = (expected.len() ^ received.len()) as u8;
    let n = expected.len().max(received.len());
    for i in 0..n {
        let a = expected.get(i).copied().unwrap_or(0);
        let b = received.get(i).copied().unwrap_or(0);
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::HeaderValue;

    const KEY: &str = "0123456789abcdef";
    /// The wall clock the token-expiry checks run against.
    const NOW: i64 = 1_000;

    fn gated() -> Gate {
        Gate {
            key: Some(KEY.to_string()),
            protect_portal: true,
            enter: true,
            expose_peers: false,
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn basic(user: &str, password: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(format!("{user}:{password}").as_bytes());
        format!("Basic {encoded}")
    }

    #[test]
    fn an_unconfigured_gate_admits_everything() {
        let gate = Gate::open();
        assert!(!gate.is_enabled());
        assert!(!gate.covers("/ws"));
        assert!(!gate.enter_active());
        assert!(!gate.peers_active());
        assert!(gate.admits(&HeaderMap::new(), NOW));
    }

    #[test]
    fn the_peer_directory_is_off_until_the_operator_asks_for_it() {
        // The gate key is shared by every client, so an unfiltered node directory
        // must not exist by accident — not even on a gated deployment.
        assert!(
            !Gate::open().peers_active(),
            "an ungated Hub has no directory"
        );
        assert!(!gated().peers_active(), "gated but unasked is still off");
        let asked = Gate {
            expose_peers: true,
            ..gated()
        };
        assert!(asked.peers_active());
    }

    #[test]
    fn a_keyless_request_is_refused() {
        let gate = gated();
        assert!(!gate.admits(&HeaderMap::new(), NOW));
        assert!(
            !gate.admits(
                &headers(&[(AUTHORIZATION.as_str(), "Bearer 1234.aa.bb")]),
                NOW
            ),
            "a forged token shape is refused"
        );
        assert!(!gate.admits(&headers(&[(AUTHORIZATION.as_str(), "Basic !!!")]), NOW));
        // A cookie is not a presentation any more. It used to be, and the browser
        // remembers one for a year unless it is told otherwise, so this line is a
        // regression guard rather than a test of a live feature.
        assert!(!gate.admits(&headers(&[("cookie", "wsnet_gate=1.00")]), NOW));
    }

    #[test]
    fn either_half_of_a_basic_pair_may_hold_the_key() {
        let gate = gated();
        assert!(gate.admits(&headers(&[(AUTHORIZATION.as_str(), &basic("", KEY))]), NOW));
        assert!(gate.admits(&headers(&[(AUTHORIZATION.as_str(), &basic(KEY, ""))]), NOW));
        assert!(gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic("wsnet", KEY))]),
            NOW
        ));
        assert!(!gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic("wsnet", "nope"))]),
            NOW
        ));
    }

    /// The native client's presentation is a *derived* token, not the key: the
    /// deployment key itself never rides a header again (the 2026-11-03 capture
    /// collected it as one constant value across Hub restarts).
    #[test]
    fn the_bearer_presentation_is_a_per_session_derived_token() {
        let gate = gated();
        let sid = wsnet_crypto::gate_token::fresh_sid();
        let token = wsnet_crypto::gate_token::mint(KEY, NOW, 3_600, sid);
        assert!(
            gate.admits(
                &headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {token}"))]),
                NOW
            ),
            "a freshly minted token is admitted"
        );
        // Still valid inside the window, refused one second past it.
        assert!(gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {token}"))]),
            NOW + 3_600
        ));
        assert!(!gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {token}"))]),
            NOW + 3_601
        ));
        // A token minted by another deployment's key is not ours.
        let foreign = wsnet_crypto::gate_token::mint("other-key", NOW, 3_600, sid);
        assert!(!gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {foreign}"))]),
            NOW
        ));
        // The raw key is not a token.
        assert!(
            !gate.admits(
                &headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {KEY}"))]),
                NOW
            ),
            "presenting the key as a bearer token is not a presentation"
        );
    }

    #[test]
    fn the_portal_can_be_left_public() {
        let gate = Gate {
            protect_portal: false,
            ..gated()
        };
        for path in [
            "/portal",
            "/portal/",
            "/portal/main.js",
            "/download",
            "/download/wsnet",
        ] {
            assert!(!gate.covers(path), "{path} must be public");
        }
        // `/enter` is handled separately: it answers its own challenge.
        assert!(gate.enter_active());
    }

    #[test]
    fn the_carriers_are_gated_like_everything_else() {
        // The decision is unchanged: a carrier without a credential is a missing
        // path. What differs is the *presentation* a browser can make — the gate
        // key in the upgrade's query string — not the answer.
        for protect in [true, false] {
            let gate = Gate {
                protect_portal: protect,
                ..gated()
            };
            for path in ["/ws", "/m", "/api/stream"] {
                assert!(
                    gate.covers(path),
                    "{path} must be gated with protect_portal = {protect}"
                );
            }
        }
        assert!(
            !Gate::open().covers("/ws"),
            "an ungated deployment covers nothing"
        );
    }

    /// A browser cannot set a header on a `WebSocket`, so the gate key is
    /// presented in the upgrade's query string instead. One key, one comparison:
    /// there is nothing to mint, to expire, or to re-mint after a reconnect.
    #[test]
    fn the_query_presentation_is_the_same_key() {
        let gate = gated();
        // The middleware's `?gate=` reader is exercised end to end elsewhere; this
        // pins the decision it feeds, which is the part that must not drift.
        assert!(gate.key_matches(KEY), "the deployment key is admitted");
        assert!(!gate.key_matches("nope"), "a wrong key is refused");
        assert!(!gate.key_matches(""), "an empty key is not a key");
        assert!(
            !gate.key_matches(&format!("{KEY} ")),
            "the query value is not trimmed into validity"
        );
        // An ungated Hub has no key at all, so nothing can match it.
        assert!(!Gate::open().key_matches(KEY));
        assert!(!Gate::open().key_matches(""));
    }

    /// The query reader refuses anything it cannot decode *exactly*.
    ///
    /// This is the input contract the gate needs, not a style preference: a
    /// malformed escape or an invalid byte sequence that got "repaired" would be a
    /// second spelling of a credential, and a second spelling is a bypass waiting
    /// for someone to find it. Each case below is a distinct way to get one.
    #[test]
    fn a_malformed_query_value_is_not_a_key() {
        assert_eq!(query_key(Some("gate=plain")), Some("plain".to_string()));
        assert_eq!(
            query_key(Some("gate=%61bc")),
            Some("abc".to_string()),
            "a well-formed escape decodes to the same key"
        );
        assert_eq!(
            query_key(Some("a=1&gate=plain&b=2")),
            Some("plain".to_string()),
            "the parameter is found among others"
        );
        assert_eq!(
            query_key(Some("gate=a+b")),
            Some("a+b".to_string()),
            "`+` is a URI character here, not a form-encoded space"
        );
        // Malformed escapes: kept as literal text they would compare as a key
        // containing those characters, so the whole value is refused instead.
        for bad in [
            "gate=%zz",
            "gate=%",
            "gate=%A",
            "gate=abc%2",
            "gate=%FF",
            "gate=%C3%28",
        ] {
            assert_eq!(
                query_key(Some(bad)),
                None,
                "{bad} must not decode into a key"
            );
        }
        assert_eq!(
            query_key(Some("gate=")),
            None,
            "an empty value is not a key"
        );
        assert_eq!(
            query_key(Some("other=1")),
            None,
            "another parameter is not the key"
        );
        assert_eq!(query_key(None), None, "no query string at all");
    }

    #[test]
    fn a_basic_authenticated_caller_is_admitted_and_handed_nothing() {
        let gate = gated();
        // Someone who typed the key into the browser's dialog on `/portal/` is
        // admitted, full stop. There used to be a second step — minting a cookie
        // so the page's `WebSocket` could carry something — and it is gone: the
        // page keeps the key and presents it in the upgrade URL.
        let basic = headers(&[(AUTHORIZATION.as_str(), &basic("", KEY))]);
        assert!(gate.admits(&basic, NOW));
        let token = wsnet_crypto::gate_token::mint(KEY, NOW, 60, [2u8; 16]);
        assert!(gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {token}"))]),
            NOW
        ));
        assert!(!gate.admits(&HeaderMap::new(), NOW));
    }

    #[test]
    fn the_comparison_is_length_independent() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"", b"a"));
        assert!(ct_eq(b"", b""));
    }

    /// R1-d: `/enter` mints a value that is neither the deployment key nor a
    /// reusable per-deployment label, and the two browser presentations accept
    /// it with a real numeric clock.
    #[test]
    fn an_enter_ticket_is_admitted_on_both_browser_presentations() {
        let gate = gated();
        let first = gate
            .mint_enter_ticket(NOW)
            .expect("a gated Hub mints tickets");
        let second = gate
            .mint_enter_ticket(NOW)
            .expect("a gated Hub mints tickets");
        assert_ne!(first, second, "every /enter has a fresh sid");
        assert!(
            !first.contains(KEY),
            "the deployment key never leaves the Hub"
        );
        assert!(!second.contains(KEY));
        assert!(gate.ticket_matches(&first, NOW));
        assert!(gate.ticket_matches(&second, NOW));
        assert!(!gate.key_matches(&first), "a ticket is not the raw key");
    }

    #[test]
    fn either_half_of_a_basic_pair_may_hold_the_ticket() {
        let gate = gated();
        let ticket = gate.mint_enter_ticket(NOW).unwrap();
        assert!(gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic("", &ticket))]),
            NOW
        ));
        assert!(gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic(&ticket, ""))]),
            NOW
        ));
        assert!(gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic("wsnet", &ticket))]),
            NOW
        ));
        assert!(
            !gate.admits(
                &headers(&[(AUTHORIZATION.as_str(), &basic("wsnet", "nope"))]),
                NOW
            ),
            "a wrong credential still gets the same refusal"
        );
    }

    /// The raw key must keep working: it is how `/enter` is reached at all, and
    /// how `curl -u` and the admin listener authenticate. This is a same-build
    /// multi-presentation decision, not a cross-version fallback.
    #[test]
    fn the_raw_key_still_reaches_enter() {
        let gate = gated();
        assert!(gate.admits(&headers(&[(AUTHORIZATION.as_str(), &basic("", KEY))]), NOW));
        assert!(gate.key_matches(KEY));
        assert!(
            gate.admits(
                &headers(&[(
                    AUTHORIZATION.as_str(),
                    &basic("", &gate.mint_enter_ticket(NOW).unwrap())
                )]),
                NOW
            ),
            "the ticket is an additional presentation, not a replacement"
        );
    }

    #[test]
    fn an_expired_or_forged_ticket_is_refused() {
        let gate = gated();
        let short = wsnet_crypto::enter_ticket::mint_with_ttl(KEY, NOW, 60);
        assert!(gate.ticket_matches(&short, NOW + 60));
        assert!(
            !gate.ticket_matches(&short, NOW + 61),
            "one second past expiry"
        );
        assert!(!gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic("", &short))]),
            NOW + 61
        ));
        // A native Bearer token has a different domain: it must not be usable
        // as a ticket even though the wire shape is identical.
        let token = wsnet_crypto::gate_token::mint(KEY, NOW, 3_600, [9u8; 16]);
        assert!(!gate.ticket_matches(&token, NOW));
        assert!(!gate.admits(
            &headers(&[(AUTHORIZATION.as_str(), &basic("", &token))]),
            NOW
        ));
        // Tampered tag, and a ticket minted by another deployment's key.
        let (expiry, rest) = short.split_once('.').unwrap();
        let (sid, _tag) = rest.split_once('.').unwrap();
        let forged = format!("{expiry}.{sid}.{}", "0".repeat(64));
        assert!(!gate.ticket_matches(&forged, NOW));
        let foreign = wsnet_crypto::enter_ticket::mint_ticket("other-key", NOW);
        assert!(!gate.ticket_matches(&foreign, NOW));
        // An ungated Hub mints nothing and accepts no ticket.
        assert!(Gate::open().mint_enter_ticket(NOW).is_none());
        assert!(!Gate::open().ticket_matches(&short, NOW));
    }

    #[test]
    fn a_keyless_request_is_still_refused_after_r1_d() {
        let gate = gated();
        assert!(!gate.admits(&HeaderMap::new(), NOW));
        assert!(!gate.admits(&headers(&[("cookie", "wsnet_gate=1.00")]), NOW));
    }
}
