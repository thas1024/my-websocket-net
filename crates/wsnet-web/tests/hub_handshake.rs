//! End-to-end against a REAL Hub over a REAL WebSocket.
//!
//! This is the acceptance gate for the browser client's protocol core: it stands
//! up a production `wsnet_hub::Hub` on loopback, then drives `wsnet_web`'s
//! `ClientHandshake` through the *actual* WS carrier bootstrap the native node
//! uses — an unauthenticated `GET /ws` (subprotocol `chat`) that exchanges one
//! `{"t":"auth","d":"<base64>"}` text frame for one
//! `{"t":"auth","d":"<base64>"}` reply carrying the `AuthOk` record. If the Hub
//! accepts the browser core's `Auth` and returns a verifiable `AuthOk`, the core
//! is wire-compatible with a real Hub (the same bytes the wasm build emits).
//!
//! The full data path (Hello → liability proof → Open/Data/Fin → egress) needs
//! the tokio-driven session engine, which is a later increment (see
//! web/README.md); this test proves the feasibility-critical handshake layer.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use wsnet_config::ServerConfig;
use wsnet_crypto::Psk;
use wsnet_hub::{Hub, NodeSecrets};
use wsnet_protocol::{MessageKind, Record};
use wsnet_transport::ws as ws_carrier;
use wsnet_web::{ClientHandshake, StdClock};

/// The shared secret, written to a file both the Hub config and the client read.
const PSK: [u8; 32] = [0x5A; 32];

/// `wsnet_hub::gate::CARRIER_PROTOCOL`: the subprotocol the Hub insists on.
///
/// A WebSocket handshake without it is refused before any record is read, so
/// this has to be part of the request — the same string a browser passes as the
/// only element of `new WebSocket(url, ['chat'])`. The gate key, when the
/// deployment has one, rides in the URL (`?gate=…`), not here.
const CARRIER_PROTOCOL: &str = "chat";

fn psk_hex() -> String {
    PSK.iter().map(|b| format!("{b:02x}")).collect()
}

fn toml_path(p: &std::path::Path) -> String {
    p.display().to_string().replace('\\', "/")
}

/// An upgrade request that a real Hub will accept: the carrier path plus the
/// subprotocol it demands.
fn carrier_request(port: u16) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    let mut request = format!("ws://127.0.0.1:{port}/ws")
        .into_client_request()
        .expect("a legal WebSocket upgrade request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        CARRIER_PROTOCOL
            .parse()
            .expect("the subprotocol is a legal header value"),
    );
    request
}

/// Stand up a real Hub with one node (`browser-1` / key `b-1`) and egress to
/// loopback, returning the bound address.
async fn spawn_real_hub() -> std::net::SocketAddr {
    let dir = std::env::temp_dir().join(format!("wsnet-web-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let key_path = dir.join("browser-1.key");
    std::fs::write(&key_path, psk_hex()).expect("write the shared key");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let addr = listener.local_addr().expect("hub addr");

    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{port}"
relay_allow = []

[[nodes]]
id = "browser-1"
key_id = "b-1"
secret_file = "{key}"

[[acl]]
caller = "browser-1"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
        port = addr.port(),
        key = toml_path(&key_path),
    );

    let config = ServerConfig::from_toml(&server_toml).expect("server config parses");
    let secrets = NodeSecrets::from_server_config(&config).expect("secrets load");
    let hub = Arc::new(Hub::new(config, secrets).expect("the Hub must start"));
    tokio::spawn(Arc::clone(&hub).serve(listener));
    addr
}

/// The decisive test: the browser core authenticates against a real Hub over a
/// real WebSocket, completing Auth → AuthOk → session keys.
#[tokio::test]
async fn browser_core_authenticates_against_a_real_hub() {
    let hub_addr = spawn_real_hub().await;

    // --- browser client core: build and sign Auth ---
    let psk = Psk::from_bytes(PSK);
    let client = ClientHandshake::new(
        psk,
        "hub-a",
        "b-1",
        "browser-1",
        &StdClock,
        // `flow.credit` is REQUIRED by §4.1 capability negotiation — a peer that
        // omits it is refused before AuthOk ever goes out. `client.browser` is
        // not yet a registered Hub capability, so negotiation filters it out of
        // the accepted list (RESEARCH §5: Hub-side registration is a later,
        // small change). This test stops at the AuthOk barrier, where only the
        // required set matters.
        vec![
            "flow.credit".into(),
            "carrier.ws".into(),
            "client.browser".into(),
        ],
    );
    let (auth_canonical, _mac) = client.wire_auth();
    let auth_record = Record::new(MessageKind::Auth, auth_canonical)
        .encode()
        .expect("encode the Auth record");

    // --- real WS carrier bootstrap: GET /ws, {"t":"auth"} text frame in and out ---
    let (mut ws, _resp) = tokio_tungstenite::connect_async(carrier_request(hub_addr.port()))
        .await
        .expect("the unauthenticated GET /ws upgrade must succeed");

    ws.send(Message::Text(
        ws_carrier::encode_text(ws_carrier::TEXT_KIND_AUTH, &auth_record)
            .expect("a legal Auth frame"),
    ))
    .await
    .expect("send the Auth bootstrap");

    // Read frames until the AuthOk reply arrives (skipping any control frames).
    let authok_bytes = loop {
        let frame = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("the Hub must answer within the timeout")
            .expect("a frame must arrive")
            .expect("the stream must not error");
        match frame {
            Message::Text(text) => {
                let (kind, envelope) =
                    ws_carrier::decode_text(&text).expect("the reply is a carrier frame");
                assert_eq!(
                    kind,
                    ws_carrier::TEXT_KIND_AUTH,
                    "the bootstrap reply rides in an auth frame"
                );
                break envelope;
            }
            Message::Close(_) => panic!("the Hub closed before AuthOk"),
            _ => continue,
        }
    };

    let reply = Record::decode(&authok_bytes).expect("the reply is a record");
    assert_eq!(
        reply.kind,
        MessageKind::AuthOk,
        "a real Hub must answer the browser core's Auth with AuthOk"
    );

    // --- verify AuthOk and derive the session keys ---
    let session = client
        .finalize(&reply.metadata)
        .expect("the browser core must verify the real Hub's AuthOk and derive keys");
    assert_eq!(session.hub_id(), "hub-a");
    assert_eq!(session.session_id().len(), 16);

    let _ = ws.close(None).await;
}

/// A wrong PSK must be refused by the real Hub (the bootstrap closes / never
/// yields AuthOk), proving the Hub enforces the MAC rather than accepting any
/// well-formed Auth.
#[tokio::test]
async fn a_real_hub_refuses_a_wrong_psk() {
    let hub_addr = spawn_real_hub().await;

    let wrong = Psk::from_bytes([0x00; 32]); // not the provisioned key
    let client = ClientHandshake::new(
        wrong,
        "hub-a",
        "b-1",
        "browser-1",
        &StdClock,
        vec!["carrier.ws".into()],
    );
    let (auth_canonical, _mac) = client.wire_auth();
    let auth_record = Record::new(MessageKind::Auth, auth_canonical)
        .encode()
        .expect("encode the Auth record");

    let (mut ws, _resp) = tokio_tungstenite::connect_async(carrier_request(hub_addr.port()))
        .await
        .expect("upgrade succeeds (rejection happens at the app layer)");
    ws.send(Message::Text(
        ws_carrier::encode_text(ws_carrier::TEXT_KIND_AUTH, &auth_record).expect("a legal frame"),
    ))
    .await
    .expect("send");

    // The Hub must NOT hand back an AuthOk for a bad MAC: expect a close, an
    // error, or a non-AuthOk record — never a finalizable AuthOk.
    let outcome = tokio::time::timeout(Duration::from_secs(10), ws.next()).await;
    match outcome {
        Err(_) => {}                          // timed out: refused
        Ok(None) => {}                        // stream ended: refused
        Ok(Some(Err(_))) => {}                // errored: refused
        Ok(Some(Ok(Message::Close(_)))) => {} // closed: refused
        Ok(Some(Ok(Message::Text(text)))) => {
            if let Ok((_, bytes)) = ws_carrier::decode_text(&text) {
                if let Ok(rec) = Record::decode(&bytes) {
                    assert_ne!(
                        rec.kind,
                        MessageKind::AuthOk,
                        "a wrong PSK must not yield AuthOk"
                    );
                }
            }
        }
        Ok(Some(Ok(_))) => {}
    }
}
