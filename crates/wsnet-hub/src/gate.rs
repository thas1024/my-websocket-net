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
//! # Three presentations, one decision
//!
//! * `Authorization: Basic …` — the browser prompt and `curl -u`. Either half of
//!   the pair is accepted, because an operator typing the key into the username
//!   field of a credential dialog is a mistake, not an attack. It is also what the
//!   portal page sends on its own `fetch` calls, once [`ENTER_PATH`] has handed it
//!   the key.
//! * `Authorization: Bearer <expiry>.<sid>.<tag>` — the native client. The token
//!   is derived per session from the deployment key ([`wsnet_crypto::gate_token`]);
//!   the key itself never appears in a header. The 2026-11-03 capture is why: the
//!   old `X-Wsnet-Gate` header put the raw deployment key on every request as one
//!   constant 64-hex value that survived Hub restarts — a deployment-wide
//!   correlation tag, collectible by any observer forever.
//! * `?gate=<key>` on the WebSocket upgrade — the browser page's presentation, in
//!   the one place a browser *can* put a credential on a handshake. See below.
//!
//! There is deliberately no cookie. An earlier revision issued one from
//! [`ENTER_PATH`], on the grounds that a cookie is the only credential a browser
//! can put on a `WebSocket` handshake — true, and still the wrong trade. It parked
//! a twelve-hour credential in the browser's jar for the convenience of one
//! handshake, and it did nothing whatsoever for the **background session**, whose
//! host is an offscreen document on `chrome-extension://<id>/` that has no cookie
//! for this origin and never will.
//!
//! So the page holds the key itself. [`ENTER_PATH`] hands it over in the redirect's
//! fragment — which a browser never sends to a server, unlike a query parameter —
//! and the page keeps it in `localStorage` beside the node PSK that has lived there
//! since the portal could remember a connection at all. Persisting it is a
//! decision, not an oversight: it is the same storage with the same exposure as
//! that PSK, and the alternative is making an operator retype it on every visit.
//!
//! # The WebSocket problem: put the gate key in the URL
//!
//! `WebSocket` cannot set headers, from any context. The obvious answer is the
//! obvious one, and it is what this build does: **the gate key rides in the query
//! string of the upgrade**, exactly as a normal HTTP client would put it in a
//! header. Anything that already holds the key presents it directly, so there is no
//! minting step, no token lifetime, and nothing to renew — a client that has to
//! reconnect after a restart simply sends the same key again.
//!
//! The cost is real and is accepted rather than hidden: a query string is part of
//! what `nginx`'s default `log_format` records (`$request`), so a deployment that
//! keeps this in the URL writes its gate key into its access log. The mitigation is
//! a deployment decision, not a protocol one:
//!
//! * log a format that omits the query string, or
//! * put the gate key in the *fragment* when it is only ever read by the page, and
//!   let the page lift it into the first upgrade's query string, or
//! * the native client presents `Authorization: Bearer <derived token>`, which
//!   needs no URL at all (`wsnet_crypto::gate_token`).
//!
//! An earlier revision minted a 60-second single-use **carrier token** at
//! `/api/carrier-token` and carried it in `Sec-WebSocket-Protocol`. It is gone:
//! it protected the URL from logging, but it cost every caller a second round trip
//! and a re-mint on every reconnect, and a background session could not re-mint at
//! all — so a Hub restart turned into a permanent outage until a human reopened the
//! portal. One credential, presented directly, is the smaller design.
//!
//! The gate key is still worth only "you may talk to this Hub": the PSK has to
//! authenticate the session, and the gate grants no access to anything.

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::HeaderMap;
use base64::Engine as _;
use wsnet_config::{ConfigError, GateSection};
use wsnet_crypto::mac;

/// Query parameter a browser puts the gate key in on a WebSocket upgrade.
///
/// The old `X-Wsnet-Gate` header is gone (2026-11-03 hardening): a product-named
/// header carrying the raw deployment key named the tool on the wire and never
/// rotated. The native client now presents a per-session derived token as
/// `Authorization: Bearer …` — see [`wsnet_crypto::gate_token`].
pub const GATE_QUERY: &str = "gate";
/// Realm shown in the browser's credential prompt. Deliberately not the `hub_id`:
/// a prompt is shown before anyone has proven they may see this deployment.
pub const GATE_REALM: &str = "wsnet";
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
    /// decision: the upgrade carries the key in its query string.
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

    /// Whether this request carries the key in one of its three header
    /// presentations.
    ///
    /// A wrong key and no key are the same answer at the call site — the caller
    /// cannot tell them apart because it only ever sees `false` — which is what
    /// keeps the deployment uninteresting to a scanner.
    ///
    /// `now_secs` expires the native client's derived token (the browser paths —
    /// `Basic` and the upgrade query string — present the raw key, which has no
    /// lifetime to check).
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
        }
        if let Some(token) = bearer_token(headers) {
            if wsnet_crypto::gate_token_verify(key, &token, now_secs) {
                return true;
            }
        }
        false
    }

    /// The key, for [`ENTER_PATH`] to hand to a caller that has just proven it
    /// holds one.
    ///
    /// `None` only when the gate is off, and `/enter` does not exist then.
    pub(crate) fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// The `WWW-Authenticate` value that makes a browser ask for the key.
    pub(crate) fn challenge(&self) -> String {
        format!("Basic realm=\"{GATE_REALM}\", charset=\"UTF-8\"")
    }
}

/// The gate key in the upgrade's query string, if present and non-empty.
///
/// This is the presentation a browser uses: `WebSocket` can put nothing in a
/// header, so `wss://hub.example.com/ws?gate=<key>` is how it carries the same
/// credential the native client carries as `Authorization: Bearer <derived token>`
/// (the query parameter is the one presentation a `WebSocket` handshake can use).
/// Only the WebSocket carrier reads it, and only the gate middleware asks — the
/// key is never echoed back.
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

/// The carrier a browser presents the gate key on, in the query string.
///
/// `/m` and `/api/stream` are ordinary HTTP and carry the key in a header like
/// everything else; only a WebSocket upgrade cannot set one, so only there does
/// the key move into the URL (`?gate=<key>`).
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
            !gate.admits(&headers(&[(AUTHORIZATION.as_str(), "Bearer 1234.aa.bb")]), NOW),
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
            gate.admits(&headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {token}"))]), NOW),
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
            !gate.admits(&headers(&[(AUTHORIZATION.as_str(), &format!("Bearer {KEY}"))]), NOW),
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
}
