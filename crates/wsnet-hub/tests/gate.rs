//! The deployment's front door (§9.3), over a real loopback listener.
//!
//! What is being measured is not "does the key work" — that is a unit test in
//! `wsnet_hub::gate` — but the property the feature exists for: **a request that
//! does not carry the key must be answered exactly like a request for a path that
//! does not exist.** Every assertion below therefore compares two responses rather
//! than checking a status code in isolation, because a distinct status code is
//! precisely the leak.
//!
//! The client is hand-written for the same reason as `tests/hub.rs`: the subject is
//! bytes on a socket.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wsnet_config::{EnrollSection, GateSection, ServerConfig, ServerSection};
use wsnet_hub::{Hub, NodeSecrets};

const KEY: &str = "s3cret-gate-key-0123456789";
const OTHER_KEY: &str = "not-the-key-at-all-9999";
const HUB_ID: &str = "hub-a";
const LISTEN: &str = "127.0.0.1:8443";

// ---------------------------------------------------------------------------
// Hubs under test
// ---------------------------------------------------------------------------

struct Server {
    hub: Arc<Hub>,
    addr: SocketAddr,
    /// Kept alive so the Hub (and its listener) outlives the test body.
    _serve: tokio::task::JoinHandle<()>,
}


/// The native client's presentation: a per-session token derived from the key
/// (`wsnet_crypto::gate_token`). The raw key itself never rides a header.
fn bearer(key: &str) -> String {
    format!("Authorization: Bearer {}\r\n", wsnet_crypto::gate_token_mint(
        key,
        now_secs(),
        3_600,
        [5u8; 16],
    ))
}

/// The wall clock the expiry checks run against — real, never mocked.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_secs() as i64
}

/// A Hub with the gate configured exactly as a real deployment would write it.
async fn start_gated() -> Server {
    start(Some(GateSection {
        key: KEY.to_string(),
        ..GateSection::default()
    }))
    .await
}

/// A Hub with no `[server.gate]`: the behaviour every existing deployment has.
async fn start_ungated() -> Server {
    start(None).await
}

async fn start(gate: Option<GateSection>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = ServerConfig {
        server: ServerSection {
            hub_id: HUB_ID.to_string(),
            listen: LISTEN.to_string(),
            gate: gate.unwrap_or_default(),
            // Enrollment would require the gate, and this test is about the gate.
            enroll: EnrollSection::default(),
            ..ServerSection::default()
        },
        nodes: Vec::new(),
        acl: Vec::new(),
    };
    let secrets = NodeSecrets::new();
    let hub = Arc::new(Hub::new(config, secrets).expect("the Hub must start"));
    let serving = Arc::clone(&hub);
    let serve = tokio::spawn(async move {
        let _ = serving.serve(listener).await;
    });
    Server {
        hub,
        addr,
        _serve: serve,
    }
}

// ---------------------------------------------------------------------------
// A minimal HTTP/1.1 client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn send(addr: SocketAddr, raw: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).await.expect("connect to the hub");
    stream
        .write_all(raw.as_bytes())
        .await
        .expect("write the request");
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(position) = find(&buf, b"\r\n\r\n") {
            break position;
        }
        let read = stream.read(&mut chunk).await.expect("read the response");
        if read == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end.min(buf.len())]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect();
    // `101` has no body and no length; everything the Hub serves otherwise declares
    // one. Reading past the declared length would block on a kept-alive socket.
    let want = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = if buf.len() > head_end + 4 {
        buf[head_end + 4..].to_vec()
    } else {
        Vec::new()
    };
    while body.len() < want {
        let read = stream.read(&mut chunk).await.expect("read the body");
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Reply {
        status,
        headers,
        body,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A `GET` with no credential of any kind.
fn plain_get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
}

/// A WebSocket upgrade, the one request whose *success* is unambiguous: `101`.
///
/// `POST /m` cannot serve as the admitted-case probe, because an empty or invalid
/// batch is itself a pre-auth failure and therefore answers with the very page the
/// gate also produces.
fn upgrade(path: &str, credential: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         {credential}\r\n"
    )
}

fn basic(key: &str) -> String {
    // `Authorization: Basic base64(":" + key)` — the password field, which is what
    // a browser's credential dialog fills in second.
    let encoded = base64_encode(format!(":{key}").as_bytes());
    format!("Authorization: Basic {encoded}\r\n")
}

/// Base64, standard alphabet, with padding. Hand-written to keep the test binary
/// free of a dependency the Hub itself only needs for the same header.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The property the gate exists for
// ---------------------------------------------------------------------------

/// A keyless request and a wrong-key request must both be answered with exactly
/// the bytes an unknown path gets. If any of the three differs, a scanner has a
/// signal.
#[tokio::test]
async fn a_keyless_request_looks_like_a_missing_path() {
    let server = start_gated().await;
    let missing = send(server.addr, &plain_get("/definitely-not-a-path")).await;
    assert_eq!(missing.status, 404, "an unknown path must 404");

    let cases: Vec<(&str, String)> =
        vec![
        ("GET /ws with no key", plain_get("/ws")),
        (
            "GET /ws with a token from the wrong deployment",
            upgrade("/ws", &bearer(OTHER_KEY)),
        ),
        ("GET /ws with a wrong password", upgrade("/ws", &basic(OTHER_KEY))),
        (
            "GET /ws with a cookie (not a presentation any more)",
            upgrade("/ws", "Cookie: wsnet_gate=99999999999.deadbeef\r\n"),
        ),
        (
            "POST /m with no key",
            "POST /m HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ),
        ("GET /api/stream with no key", plain_get("/api/stream")),
        ("GET /portal/ with no key", plain_get("/portal/")),
        ("GET /download/wsnet with no key", plain_get("/download/wsnet")),
    ];
    for (label, request) in cases {
        let reply = send(server.addr, &request).await;
        assert_eq!(
            reply.status, missing.status,
            "{label}: status must match a 404"
        );
        assert_eq!(
            reply.body, missing.body,
            "{label}: the body must be byte-identical to a 404"
        );
        assert_eq!(
            reply.header("content-type"),
            missing.header("content-type"),
            "{label}: the content type must match a 404"
        );
    }
}

/// §6.5: the site is public, the carriers are not.
///
/// A deployment that says it is a website and answers `GET /` with the same 404 it
/// gives an unknown path is not saying anything a visitor can check. So the gate
/// covers everything that is *not* the site — and the site itself is a read-only
/// surface, because a decoy that accepts writes is worse than one that hides.
#[tokio::test]
async fn the_site_is_public_and_the_carriers_are_not() {
    let server = start_gated().await;

    for path in [
        "/",
        "/index.html",
        "/robots.txt",
        "/sitemap.xml",
        "/favicon.ico",
    ] {
        let reply = send(server.addr, &plain_get(path)).await;
        assert_eq!(
            reply.status, 200,
            "GET {path} without a key must be the site"
        );
    }
    let home = send(server.addr, &plain_get("/")).await;
    let text = String::from_utf8_lossy(&home.body);
    assert!(text.contains("<h1>"), "{text}");
    assert_ne!(
        home.header("cache-control"),
        Some("no-store"),
        "the site is a document, not a failure appearance"
    );

    // Everything else stays behind the gate, byte for byte like a missing path.
    let missing = send(server.addr, &plain_get("/definitely-not-a-path")).await;
    for path in ["/ws", "/portal/", "/download/wsnet"] {
        let reply = send(server.addr, &plain_get(path)).await;
        assert_eq!(
            reply.status, missing.status,
            "{path} must stay behind the gate"
        );
        assert_eq!(
            reply.body, missing.body,
            "{path} must look like a missing path"
        );
    }

    // A write is not a read: the site is something you look at.
    let posted = send(
        server.addr,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        posted.status, missing.status,
        "an unauthenticated POST must not reach the fallback"
    );
    assert_eq!(posted.body, missing.body);
}

/// The three presentations all reach the carriers.
#[tokio::test]
async fn the_key_admits_the_carrier() {
    let server = start_gated().await;

    let by_header = send(
        server.addr,
        &upgrade("/ws", &bearer(KEY)),
    )
    .await;
    assert_eq!(
        by_header.status, 101,
        "the header presentation must upgrade"
    );

    let by_basic = send(server.addr, &upgrade("/ws", &basic(KEY))).await;
    assert_eq!(by_basic.status, 101, "the Basic presentation must upgrade");

    // The key in the *username* field: an operator typing into the wrong box is a
    // mistake, not an attack.
    let encoded = base64_encode(format!("{KEY}:").as_bytes());
    let by_user = send(
        server.addr,
        &upgrade("/ws", &format!("Authorization: Basic {encoded}\r\n")),
    )
    .await;
    assert_eq!(
        by_user.status, 101,
        "either half of a Basic pair may hold the key"
    );
}

// ---------------------------------------------------------------------------
// `/enter`: the one deliberate 401
// ---------------------------------------------------------------------------

#[tokio::test]
async fn enter_prompts_then_hands_the_key_over_in_the_fragment() {
    let server = start_gated().await;

    let challenge = send(server.addr, &plain_get("/enter")).await;
    assert_eq!(challenge.status, 401, "/enter must prompt");
    let scheme = challenge
        .header("www-authenticate")
        .expect("a 401 must name its scheme");
    assert!(
        scheme.starts_with("Basic "),
        "the browser only prompts for Basic: {scheme}"
    );
    assert_eq!(
        challenge.header("cache-control"),
        Some("no-store"),
        "a cached 401 would never prompt again"
    );

    let granted = send(server.addr, &upgrade("/enter", &basic(KEY))).await;
    assert_eq!(granted.status, 303, "/enter must redirect after admitting");
    let location = granted.header("location").expect("a 303 must say where");
    let home = if server.hub.portal_enabled() {
        "/portal/"
    } else {
        "/"
    };
    let (path, fragment) = location.split_once('#').unwrap_or((location, ""));
    assert_eq!(path, home, "the door leads to whatever this build serves");
    // R1-d: the credential is handed over in the fragment because a fragment is
    // never sent to a server — a query parameter would land in nginx's `$request`
    // log in cleartext. But the value is now a freshly minted ticket, not the
    // deployment key: one constant value across every visitor and every Hub
    // restart was a deployment-wide correlation tag any redirect observer could
    // keep forever.
    let ticket = fragment
        .strip_prefix("gate=")
        .expect("the fragment carries the gate credential");
    assert!(
        !fragment.contains(KEY),
        "the deployment key must not travel in the fragment"
    );
    assert!(
        wsnet_crypto::enter_ticket::verify_ticket(KEY, ticket, now_secs()),
        "the fragment value is a ticket this deployment just minted"
    );

    // Every entry mints a fresh sid, so two visitors (or two visits) never share
    // a fragment value.
    let second = send(server.addr, &upgrade("/enter", &basic(KEY))).await;
    let second_fragment = second
        .header("location")
        .expect("a 303 must say where")
        .split_once('#')
        .map(|(_, fragment)| fragment)
        .unwrap_or("");
    assert_ne!(
        fragment, second_fragment,
        "two entries must not hand over the same credential"
    );

    // And no cookie. This is the whole point of the change: a cookie would be a
    // twelve-hour credential in the browser's jar for the convenience of one
    // handshake, and it would do nothing for the background session anyway.
    assert_eq!(
        granted.header("set-cookie"),
        None,
        "/enter must not issue a cookie any more"
    );
}

/// An authentication endpoint that redirects off-host is how a credential prompt
/// gets pointed at somebody else's server.
#[tokio::test]
async fn enter_never_redirects_off_host() {
    let server = start_gated().await;
    let home = if server.hub.portal_enabled() {
        "/portal/"
    } else {
        "/"
    };
    for next in [
        "//evil.example/x",
        "https://evil.example/x",
        "%2F%2Fevil.example%2Fx",
        "evil.example",
        "/ok%20path",
    ] {
        let reply = send(
            server.addr,
            &format!(
                "GET /enter?next={next} HTTP/1.1\r\nHost: 127.0.0.1\r\n{}Connection: close\r\n\r\n",
                basic(KEY)
            ),
        )
        .await;
        assert_eq!(reply.status, 303);
        let location = reply.header("location").expect("a 303 must say where");
        // Everything before the fragment is the redirect target; the fragment is
        // always the freshly minted ticket, and is checked by the tests above.
        let path = location.split('#').next().unwrap_or(location);
        let expected = if next == "/ok%20path" {
            "/ok path"
        } else {
            home
        };
        assert_eq!(path, expected, "`{next}` must not be followed");
    }
}

/// The full handover, end to end: enter with the key, then present the minted
/// ticket everywhere a browser does — `Basic` on an ordinary request and the
/// upgrade query string — and watch an expired ticket get the failure appearance.
#[tokio::test]
async fn the_enter_ticket_is_accepted_and_expires() {
    let server = start_gated().await;

    let granted = send(server.addr, &upgrade("/enter", &basic(KEY))).await;
    assert_eq!(granted.status, 303);
    let location = granted.header("location").expect("a 303 must say where");
    let ticket = location
        .split_once("#gate=")
        .map(|(_, value)| value)
        .expect("the fragment carries the ticket");

    let page = send(server.addr, &authed_get("/portal/", ticket)).await;
    assert_eq!(page.status, 200, "the ticket is admitted as Basic");

    let handshake = send(server.addr, &upgrade_with_query("/ws", ticket)).await;
    assert_eq!(handshake.status, 101, "the ticket is admitted in the query");

    // A ticket minted for a moment in the past gets the same bytes as nothing.
    let expired = wsnet_crypto::enter_ticket::mint_with_ttl(KEY, now_secs() - 3_600, 60);
    let missing = send(server.addr, &plain_get("/definitely-not-a-path")).await;
    let stale = send(server.addr, &authed_get("/portal/", &expired)).await;
    assert_eq!(stale.status, missing.status, "an expired ticket: status");
    assert_eq!(
        stale.body, missing.body,
        "an expired ticket must look like a missing path"
    );

    // And the deployment key itself never appears in the redirect.
    assert!(
        !location.contains(KEY),
        "the key must not leave the Hub through /enter"
    );
}

// ---------------------------------------------------------------------------
// The ungated deployment
// ---------------------------------------------------------------------------

/// A Hub that never asked for a gate must behave exactly as it did before this
/// feature existed — including having no `/enter` door to knock on.
#[tokio::test]
async fn an_ungated_hub_has_no_front_door() {
    let server = start_ungated().await;

    let upgraded = send(server.addr, &upgrade("/ws", "")).await;
    assert_eq!(
        upgraded.status, 101,
        "without a gate, a keyless upgrade is the normal case"
    );

    let enter = send(server.addr, &plain_get("/enter")).await;
    assert_eq!(
        enter.status, 404,
        "a 401 door on an ungated deployment would announce what it is"
    );
}

// ---------------------------------------------------------------------------
// The optional network view (`/api/peers`)
// ---------------------------------------------------------------------------

/// A gated Hub that did not ask for the network view must not have the route at
/// all: the gate key is shared by every client, so an unfiltered directory of
/// live nodes is a decision the operator writes down, never a default.
#[tokio::test]
async fn the_peer_directory_does_not_exist_until_it_is_asked_for() {
    let server = start_gated().await;

    let unasked = send(server.addr, &plain_get("/api/peers")).await;
    assert_eq!(
        unasked.status, 404,
        "an unasked-for route must be indistinguishable from an unknown path"
    );
    let unknown = send(server.addr, &plain_get("/api/nope")).await;
    assert_eq!(
        unasked.body, unknown.body,
        "the refusal must be byte-identical to an unknown path"
    );
}

/// With the switch on, the route answers — but only to a caller carrying the key.
/// The directory itself is empty here because no node has authenticated; what is
/// under test is the door, not the registry.
#[tokio::test]
async fn the_peer_directory_answers_only_a_caller_with_the_key() {
    let server = start(Some(GateSection {
        key: KEY.to_string(),
        expose_peers: true,
        ..GateSection::default()
    }))
    .await;

    let keyless = send(server.addr, &plain_get("/api/peers")).await;
    assert_eq!(keyless.status, 404);

    let wrong = send(server.addr, &authed_get("/api/peers", OTHER_KEY)).await;
    assert_eq!(wrong.status, 404, "a wrong key is the same answer as none");

    let admitted = send(server.addr, &authed_get("/api/peers", KEY)).await;
    assert_eq!(admitted.status, 200);
    let body = String::from_utf8_lossy(&admitted.body);
    assert!(
        body.contains("\"hub_id\""),
        "the reply names its Hub: {body}"
    );
    assert!(
        body.contains("\"nodes\""),
        "the reply carries the node list: {body}"
    );
}

/// A `GET` carrying the gate key as `Basic`, the presentation a browser uses.
fn authed_get(path: &str, key: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{}\r\n",
        basic(key)
    )
}

/// A WebSocket upgrade carrying the gate key in its query string.
///
/// This is the shape the extension's offscreen document has to use: it is not
/// same-origin with the Hub, so it has no cookie, and `WebSocket` cannot set a
/// header — the URL is where a page puts a credential on a handshake.
fn upgrade_with_query(path: &str, gate: &str) -> String {
    format!(
        "GET {path}?gate={gate} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
    )
}

// ---------------------------------------------------------------------------
// The query presentation: the same gate key, in the one place a browser can put it
// ---------------------------------------------------------------------------

/// A browser context that cannot set a header still opens the WebSocket, because
/// the key rides in the upgrade URL — the same key every other presentation uses.
#[tokio::test]
async fn the_gate_key_in_the_upgrade_url_admits_a_browser_handshake() {
    let server = start_gated().await;

    let admitted = send(server.addr, &upgrade_with_query("/ws", KEY)).await;
    assert_eq!(
        admitted.status, 101,
        "the query key must admit the handshake"
    );
    assert_eq!(
        admitted.header("sec-websocket-protocol"),
        Some("chat"),
        "the browser only completes a handshake whose response echoes the protocol"
    );

    // A key that is not this deployment's is answered exactly like a missing path.
    // The last four are *malformed* values rather than wrong ones: a query value
    // that cannot be decoded exactly must not be silently repaired into some other
    // spelling of a credential, so it is refused by the same appearance as no key.
    let missing = send(server.addr, &plain_get("/definitely-not-a-path")).await;
    for wrong in [
        "nonsense",
        "",
        &percent_encode(OTHER_KEY),
        "%zz",
        "%",
        "%FF",
        "abc%2",
    ] {
        let reply = send(server.addr, &upgrade_with_query("/ws", wrong)).await;
        assert_eq!(reply.status, missing.status, "wrong key {wrong:?}: status");
        assert_eq!(
            reply.body, missing.body,
            "wrong key {wrong:?}: the body must be byte-identical to a 404"
        );
    }
}

/// The query presentation is for the WebSocket carrier only.
///
/// Accepting it anywhere else would turn a handshake credential into a site
/// credential — the portal and the API keep requiring a header, exactly as before.
#[tokio::test]
async fn the_query_key_is_not_a_site_credential() {
    let server = start(Some(GateSection {
        key: KEY.to_string(),
        expose_peers: true,
        ..GateSection::default()
    }))
    .await;
    for path in ["/portal/", "/api/peers", "/enroll", "/m", "/api/stream"] {
        let reply = send(
            server.addr,
            &format!(
                "GET {path}?gate={KEY} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(reply.status, 404, "{path} must not accept the key in a URL");
    }
}

/// An ungated Hub ignores the parameter entirely: there is no key to compare, and
/// the carrier is open anyway.
#[tokio::test]
async fn an_ungated_hub_still_opens_the_carrier() {
    let server = start_ungated().await;
    let upgraded = send(server.addr, &upgrade("/ws", "")).await;
    assert_eq!(upgraded.status, 101);
    let with_query = send(server.addr, &upgrade_with_query("/ws", "anything")).await;
    assert_eq!(
        with_query.status, 101,
        "an ungated Hub has nothing to refuse"
    );
}

/// Percent-escapes a key the way `encodeURIComponent` would, so the test does not
/// depend on the fixture key being URL-safe.
fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
/// A caller that authenticated with `Basic` gets a page, and only a site cookie.
///
/// This is a regression guard, not a feature test: the front door used to mint a
/// *credential* cookie on every admitted response that lacked one, which meant
/// every *native* client — which presents a `Bearer` token — was answered with a
/// `Set-Cookie` for a credential it had just declined to use. Credentials are
/// still never handed back. The one cookie a page does set is the site's own
/// `sid` session marker: the same anonymous, non-credential cookie a browser
/// visit receives on gated and ungated pages alike (the C2.3 stateful-site work).
#[tokio::test]
async fn an_admitted_page_hands_only_a_site_cookie() {
    let server = start_gated().await;

    let granted = send(server.addr, &authed_get("/portal/", KEY)).await;
    assert_eq!(granted.status, 200);
    let handed = granted.header("set-cookie");
    assert!(
        handed.is_some_and(|value| value.starts_with("sid=")),
        "a page hands back only the site's own sid marker, never a credential: {handed:?}"
    );

    // The same for the native client's presentation: API paths set no cookie.
    let by_header = send(
        server.addr,
        &format!(
            "GET /api/peers HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{}\r\n",
            bearer(KEY)
        ),
    )
    .await;
    assert_eq!(by_header.header("set-cookie"), None);
}

/// Every refusal carries the same headers, not merely the same body.
///
/// The gate's promise is that a request without the key is answered exactly like a
/// request for a path that does not exist. Body equality alone does not keep that
/// promise: one extra header — a `content-length` that differs, a `cache-control`
/// that is cacheable on one path and not the other, an `allow` from a `405` — is
/// enough to separate "this deployment refused me" from "this deployment is not a
/// website". So the comparison here is the header *name set* plus the two headers
/// whose values a scanner reads first.
#[tokio::test]
async fn every_refusal_has_the_same_shape() {
    let server = start_gated().await;
    let missing = send(server.addr, &plain_get("/definitely-not-a-path")).await;
    assert_eq!(missing.status, 404);

    let names = |reply: &Reply| {
        let mut names: Vec<String> = reply
            .headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            // `connection` mirrors the *request* — `close` for a request that asked
            // to close, nothing for one that offered an upgrade that did not
            // happen. Every HTTP/1.1 server behaves this way, so its presence is
            // not a fact about wsnet; comparing it would be comparing the probes,
            // not the answers.
            .filter(|name| name != "connection")
            .collect();
        names.sort();
        names
    };
    let baseline = names(&missing);

    // A carrier, a portal page, a download, a write to the site, a method
    // mismatch, and a request that *looks* like an upgrade. Every one of them is a
    // different handler behind the same door, and none of them may say so.
    let probes: Vec<(&str, String)> = vec![
        ("/ws", plain_get("/ws")),
        ("/portal/", plain_get("/portal/")),
        ("/download/wsnet", plain_get("/download/wsnet")),
        (
            "POST /",
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ),
        (
            "GET /m",
            "GET /m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".to_string(),
        ),
        (
            "GET /ws with upgrade headers",
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                .to_string(),
        ),
        (
            "GET /ws with a wrong key",
            format!(
                "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{}\r\n",
                bearer(OTHER_KEY)
            ),
        ),
    ];

    for (label, raw) in probes {
        let reply = send(server.addr, &raw).await;
        assert_eq!(reply.status, missing.status, "{label}: status");
        assert_eq!(reply.body, missing.body, "{label}: body");
        assert_eq!(names(&reply), baseline, "{label}: header names");
        assert_eq!(
            reply.header("cache-control"),
            missing.header("cache-control"),
            "{label}: cache-control"
        );
        assert_eq!(
            reply.header("content-type"),
            missing.header("content-type"),
            "{label}: content-type"
        );
    }
}

/// An ungated Hub refuses a carrier exactly like a missing path.
///
/// The gate collapses every refusal into one shape, but it is optional: a
/// deployment that configures no key has no front door at all, and then it is the
/// router that has to keep the promise. It used to fail that promise in three
/// distinct ways — `400` from axum's upgrade extractor, `405` from the method
/// router, and a cacheable `404` from the site — each of which names the protocol
/// to anyone who asks.
///
/// The one case that cannot be made uniform is a *valid* upgrade: an ungated Hub
/// answers `101` because that is how its clients connect, and a deployment without
/// a key is by definition one that lets anyone connect. That is why the schema
/// requires a gate for enrollment and why the docs say a public deployment is a
/// gated one.
#[tokio::test]
async fn an_ungated_hub_refuses_a_carrier_like_a_missing_path() {
    let server = start_ungated().await;
    let missing = send(server.addr, &plain_get("/definitely-not-a-path")).await;
    assert_eq!(missing.status, 404);

    let probes: Vec<(&str, String)> = vec![
        ("GET /ws", plain_get("/ws")),
        ("GET /m", "GET /m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".to_string()),
        ("GET /api/stream", plain_get("/api/stream")),
        (
            "POST /api/stream",
            "POST /api/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ),
        (
            "POST /ws",
            "POST /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ),
        (
            "POST /m with junk",
            "POST /m HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                .to_string(),
        ),
    ];

    for (label, raw) in probes {
        let reply = send(server.addr, &raw).await;
        assert_eq!(reply.status, missing.status, "{label}: status");
        assert_eq!(reply.body, missing.body, "{label}: body");
        assert_eq!(
            reply.header("cache-control"),
            missing.header("cache-control"),
            "{label}: cache-control"
        );
    }
}
