//! Self-service enrollment, over a real loopback listener (§9.3).
//!
//! What this target measures is the *conversation*, end to end, through the same
//! routes a client and a browser use:
//!
//! ```text
//! POST /enroll            (the client, carrying the gate key)
//!   -> GET /enroll/{id}   (pending)
//!   -> GET /api/state     (the operator's page: the request, and no keys)
//!   -> POST /api/approve  (the decision)
//!   -> GET /enroll/{id}   (the PSK, exactly once)
//!   -> POST /api/revoke   (and the node is gone)
//! ```
//!
//! Two properties are asserted rather than described:
//!
//! * **the PSK is delivered once** — a second poll is `expired`, not a second copy,
//!   because the Hub cannot re-mint what it no longer holds;
//! * **the page never sees a key** — neither an admitted node's PSK nor the copy
//!   waiting to be collected appears in `/api/state`, which is what keeps the one
//!   secret in this table off a screen.
//!
//! The client is hand-written for the same reason as `tests/gate.rs`: the subject
//! is bytes on a socket.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wsnet_config::{AdminSection, EnrollSection, GateSection, ServerConfig, ServerSection};
use wsnet_hub::{Hub, NodeSecrets};

const GATE: &str = "enrollment-gate-key-0123456789";

/// The native client's presentation: a per-session token derived from the gate
/// key (the raw key itself never rides a header — `wsnet_crypto::gate_token`).
///
/// The Hub verifies the token against its wall clock, so the mint must use the
/// real current time; a fixed past timestamp would be an expired token.
fn gate_bearer_header() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock is after the epoch")
        .as_secs() as i64;
    let token = wsnet_crypto::gate_token_mint(GATE, now, 3_600, [3u8; 16]);
    format!("authorization: Bearer {token}")
}
const ADMIN: &str = "management-key-0123456789ab";
const HUB_ID: &str = "hub-a";
/// The configured listener addresses. The tests bind their own ephemeral ports and
/// hand the listeners to the Hub, so these only have to be *valid*.
const LISTEN: &str = "127.0.0.1:8443";
const ADMIN_LISTEN: &str = "127.0.0.1:8444";

// ---------------------------------------------------------------------------
// The deployment under test
// ---------------------------------------------------------------------------

struct Fixture {
    addr: SocketAddr,
    admin_addr: SocketAddr,
    dir: PathBuf,
    _hub: Arc<Hub>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A Hub with a gate, enrollment on, and a management listener — the shape
/// `USAGE.md` tells an operator to write.
async fn start(tag: &str) -> Fixture {
    start_allowing(tag, Vec::new()).await
}

/// The same, with `[server.admin] allow_from` populated.
async fn start_allowing(tag: &str, allow_from: Vec<String>) -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "wsnet-enroll-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let config = ServerConfig {
        server: ServerSection {
            hub_id: HUB_ID.to_string(),
            listen: LISTEN.to_string(),
            gate: GateSection {
                key: GATE.to_string(),
                ..GateSection::default()
            },
            enroll: EnrollSection {
                enabled: true,
                state_file: Some(dir.join("enroll.json")),
                ..EnrollSection::default()
            },
            admin: AdminSection {
                listen: ADMIN_LISTEN.to_string(),
                key: ADMIN.to_string(),
                allow_from,
                ..AdminSection::default()
            },
            ..ServerSection::default()
        },
        ..ServerConfig::default()
    };

    let hub = Arc::new(Hub::new(config, NodeSecrets::new()).expect("the Hub must start"));
    let serving = Arc::clone(&hub);
    let serve = tokio::spawn(async move {
        let _ = serving.serve(listener).await;
    });
    let administering = Arc::clone(&hub);
    let serve_admin = tokio::spawn(async move {
        let _ = administering.serve_admin(admin_listener).await;
    });

    Fixture {
        addr,
        admin_addr,
        dir,
        _hub: hub,
        _tasks: vec![serve, serve_admin],
    }
}

// ---------------------------------------------------------------------------
// A minimal HTTP/1.1 client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Reply {
    status: u16,
    body: String,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|_| panic!("not JSON ({}): {}", self.status, self.body))
    }

    fn str_field(&self, name: &str) -> Option<String> {
        self.json()
            .get(name)
            .and_then(|value| value.as_str())
            .map(str::to_string)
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
    let want = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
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
        body: String::from_utf8_lossy(&body).to_string(),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A `POST` carrying the gate key and a JSON body.
fn post_with_gate(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         {}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        gate_bearer_header(),
        body.len()
    )
}

/// A `GET` carrying the gate key.
fn get_with_gate(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         {}\r\n\r\n",
        gate_bearer_header()
    )
}

/// A management `POST`, authenticated with the administrator key.
fn post_as_admin(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Authorization: Basic {}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        base64_encode(format!(":{ADMIN}").as_bytes()),
        body.len()
    )
}

fn get_as_admin(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Authorization: Basic {}\r\n\r\n",
        base64_encode(format!(":{ADMIN}").as_bytes())
    )
}

/// Base64, standard alphabet, with padding — hand-written so the test binary does
/// not grow a dependency for one header.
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
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------
// The conversation
// ---------------------------------------------------------------------------

/// The whole loop, in the order a client and an operator perform it.
#[tokio::test]
async fn a_client_enrolls_and_collects_its_key_exactly_once() {
    let fixture = start("loop").await;

    let body =
        r#"{"node_id":"node-laptop-1","platform":"linux-x86_64","note":"the operator's laptop"}"#;
    let submitted = send(fixture.addr, &post_with_gate("/enroll", body)).await;
    // `202`: the request is queued, not decided. The client polls for the answer.
    assert_eq!(submitted.status, 202, "{}", submitted.body);
    let request_id = submitted
        .str_field("request_id")
        .expect("a request id to poll with");

    let pending = send(
        fixture.addr,
        &get_with_gate(&format!("/enroll/{request_id}")),
    )
    .await;
    assert_eq!(pending.str_field("status").as_deref(), Some("pending"));

    // The operator's page: the request is listed, with its claim but no key.
    let state = send(fixture.admin_addr, &get_as_admin("/api/state")).await;
    assert_eq!(state.status, 200, "{}", state.body);
    assert!(
        state.body.contains("node-laptop-1"),
        "the page must show the request: {}",
        state.body
    );
    assert!(
        !state.body.contains("psk"),
        "a pending request has no key to show: {}",
        state.body
    );

    let approved = send(
        fixture.admin_addr,
        &post_as_admin(
            "/api/approve",
            &format!(r#"{{"request_id":"{request_id}"}}"#),
        ),
    )
    .await;
    assert_eq!(approved.status, 200, "{}", approved.body);
    let key_id = approved.json()["node"]["key_id"]
        .as_str()
        .expect("the approval names a key id")
        .to_string();

    // The one delivery.
    let collected = send(
        fixture.addr,
        &get_with_gate(&format!("/enroll/{request_id}")),
    )
    .await;
    assert_eq!(collected.str_field("status").as_deref(), Some("approved"));
    assert_eq!(
        collected.str_field("key_id").as_deref(),
        Some(key_id.as_str())
    );
    let psk = collected.str_field("psk").expect("the key is delivered");
    assert_eq!(psk.len(), 64, "a wsnet key is 32 bytes of hex");
    assert!(
        psk.starts_with(key_id.trim_start_matches("auto-")),
        "the key id is the key's prefix, so an operator can match them: {key_id} / {psk}"
    );

    // And never again: the Hub keeps the node's copy, not the undelivered one.
    let second = send(
        fixture.addr,
        &get_with_gate(&format!("/enroll/{request_id}")),
    )
    .await;
    assert_eq!(
        second.str_field("status").as_deref(),
        Some("expired"),
        "a second poll must not hand the key out again: {}",
        second.body
    );
    assert!(!second.body.contains(&psk), "{}", second.body);

    // The admitted node is on the page, still without its key.
    let state = send(fixture.admin_addr, &get_as_admin("/api/state")).await;
    assert!(state.body.contains("node-laptop-1"), "{}", state.body);
    assert!(
        !state.body.contains(&psk),
        "an admitted node's key must not reach the page: {}",
        state.body
    );
}

/// A second request from the same node does not fill the queue.
#[tokio::test]
async fn a_retried_request_returns_the_one_already_queued() {
    let fixture = start("retry").await;
    let body = r#"{"node_id":"node-retry-1","platform":"linux-x86_64"}"#;

    let first = send(fixture.addr, &post_with_gate("/enroll", body)).await;
    let second = send(fixture.addr, &post_with_gate("/enroll", body)).await;
    assert_eq!(first.status, 202, "{}", first.body);
    assert_eq!(
        first.str_field("request_id"),
        second.str_field("request_id"),
        "a retry must be answered with the existing request, not a new one"
    );

    let state = send(fixture.admin_addr, &get_as_admin("/api/state")).await;
    let requests = state.json()["requests"]
        .as_array()
        .expect("a request list")
        .len();
    assert_eq!(requests, 1, "one node, one queue entry: {}", state.body);
}

/// Revoking removes the node, and the request history with it — an old request id
/// must not still look answerable.
#[tokio::test]
async fn revoking_removes_the_node_and_its_history() {
    let fixture = start("revoke").await;
    let body = r#"{"node_id":"node-revoked-1","platform":"linux-x86_64"}"#;
    let submitted = send(fixture.addr, &post_with_gate("/enroll", body)).await;
    let request_id = submitted.str_field("request_id").unwrap();
    let approved = send(
        fixture.admin_addr,
        &post_as_admin(
            "/api/approve",
            &format!(r#"{{"request_id":"{request_id}"}}"#),
        ),
    )
    .await;
    assert_eq!(approved.status, 200, "{}", approved.body);

    let revoked = send(
        fixture.admin_addr,
        &post_as_admin("/api/revoke", r#"{"node_id":"node-revoked-1"}"#),
    )
    .await;
    assert_eq!(revoked.status, 200, "{}", revoked.body);

    let state = send(fixture.admin_addr, &get_as_admin("/api/state")).await;
    assert_eq!(
        state.json()["nodes"].as_array().expect("a node list").len(),
        0,
        "{}",
        state.body
    );
    assert_eq!(
        state.json()["requests"]
            .as_array()
            .expect("a request list")
            .len(),
        0,
        "a revoked node's request must not linger: {}",
        state.body
    );
    let poll = send(
        fixture.addr,
        &get_with_gate(&format!("/enroll/{request_id}")),
    )
    .await;
    assert_eq!(
        poll.str_field("status").as_deref(),
        Some("expired"),
        "{}",
        poll.body
    );
}

/// The management listener is a separate door with a separate key: the gate key does
/// not open it, and it answers `401` (not the deployment's `404`) because a browser
/// can only show a credential dialog for a `401`.
#[tokio::test]
async fn the_management_port_is_not_the_gate() {
    let fixture = start("doors").await;

    let keyless = send(
        fixture.admin_addr,
        "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(keyless.status, 401);

    let gate_key = send(
        fixture.admin_addr,
        &format!(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
             {}\r\n\r\n",
            gate_bearer_header()
        ),
    )
    .await;
    assert_eq!(
        gate_key.status, 401,
        "the gate key is shared with every node and must not administer anything"
    );

    // And the management key does not open the client-facing port.
    let wrong_way = send(
        fixture.addr,
        &format!(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
             Authorization: Basic {}\r\n\r\n",
            base64_encode(format!(":{ADMIN}").as_bytes())
        ),
    )
    .await;
    assert_eq!(
        wrong_way.status, 404,
        "the admin key is not a gate key; the client port answers as if nothing is there"
    );
}

/// `[server.admin] allow_from` is enforced, not merely parsed.
///
/// The fixture binds loopback and names `10.0.0.0/8`, so every request this test
/// makes arrives from an address the operator did not write down. The answer is
/// `403`, not `401`: a credential prompt that can never accept the right password
/// is the exact failure this check exists to prevent, and an operator who sees one
/// concludes the key is wrong.
#[tokio::test]
async fn a_management_page_outside_allow_from_is_refused_before_the_credential() {
    let refused = start_allowing("admin-allow", vec!["10.0.0.0/8".to_string()]).await;
    let reply = send(refused.admin_addr, &get_as_admin("/")).await;
    assert_eq!(reply.status, 403, "{}", reply.body);
    assert!(
        reply.body.contains("allow_from"),
        "the refusal names the setting that refused it: {}",
        reply.body
    );
    // The state API is behind the same check, not just the page.
    let state = send(refused.admin_addr, &get_as_admin("/api/state")).await;
    assert_eq!(state.status, 403);

    // The same request with nothing named is admitted: an empty list means the bind
    // address was the whole claim, and the default deployment must keep working.
    let admitted = start("admin-allow-ok").await;
    let page = send(admitted.admin_addr, &get_as_admin("/")).await;
    assert_eq!(page.status, 200, "{}", page.body);
}
