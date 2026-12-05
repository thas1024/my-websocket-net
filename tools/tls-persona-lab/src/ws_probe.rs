//! Verify an HTTP/1 upgrade without introducing a second tungstenite version.
use anyhow::{ensure, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::{
    tungstenite::{
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
        Message,
    },
    WebSocketStream,
};
use wreq::{header, StatusCode, Version};

async fn connect(
    config: &super::Config,
    trust: bool,
    path: &str,
) -> Result<WebSocketStream<wreq::Upgraded>> {
    let mut config = config.clone();
    config.http1 = true;
    let client = super::client(&config, trust)?;
    upgrade(&client, &config.origin, path).await
}

async fn upgrade(
    client: &wreq::Client,
    origin: &str,
    path: &str,
) -> Result<WebSocketStream<wreq::Upgraded>> {
    let key = generate_key();
    let response = client
        .get(format!("{origin}{path}"))
        .version(Version::HTTP_11)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, &key)
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::SWITCHING_PROTOCOLS,
        "not a 101 response"
    );
    ensure!(
        response.version() == Version::HTTP_11,
        "not an HTTP/1 upgrade"
    );
    ensure!(
        response
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket")),
        "bad upgrade token"
    );
    ensure!(
        response
            .headers()
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v
                .split(',')
                .any(|s| s.trim().eq_ignore_ascii_case("upgrade"))),
        "bad connection token"
    );
    ensure!(
        response
            .headers()
            .get(header::SEC_WEBSOCKET_ACCEPT)
            .and_then(|v| v.to_str().ok())
            == Some(derive_accept_key(key.as_bytes()).as_str()),
        "bad websocket accept proof"
    );
    let config = WebSocketConfig {
        max_message_size: Some(65536),
        max_frame_size: Some(65536),
        ..WebSocketConfig::default()
    };
    Ok(
        WebSocketStream::from_raw_socket(response.upgrade().await?, Role::Client, Some(config))
            .await,
    )
}

pub async fn check(config: &super::Config) -> Result<Value> {
    ensure!(
        connect(config, false, "/ws-echo").await.is_err(),
        "untrusted WS accepted"
    );
    let mut wrong = config.clone();
    wrong.origin = wrong
        .origin
        .replace("lab.wsnet.invalid", "wrong.wsnet.invalid");
    ensure!(
        connect(&wrong, true, "/ws-echo").await.is_err(),
        "wrong WS hostname accepted"
    );
    let bad = connect(config, true, "/ws-bad-accept").await;
    ensure!(
        bad.err()
            .is_some_and(|e| e.to_string().contains("bad websocket accept proof")),
        "bad accept was not rejected for its handshake proof"
    );
    let mut ws_config = config.clone();
    ws_config.http1 = true;
    let client = super::client(&ws_config, true)?;
    let mut socket = upgrade(&client, &config.origin, "/ws-echo").await?;
    for index in 0..4u8 {
        let bytes: Vec<u8> = (0..16384)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(index))
            .collect();
        socket.send(Message::Binary(bytes.clone())).await?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
            .await?
            .context("echo EOF")??;
        ensure!(reply == Message::Binary(bytes), "WS byte/order mismatch");
    }
    socket.send(Message::Ping(b"real-ping".to_vec())).await?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
        .await?
        .context("pong EOF")??;
    ensure!(reply == Message::Pong(b"real-ping".to_vec()), "wrong Pong");
    socket.close(None).await?;
    let close = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
        .await?
        .context("close EOF before peer close")??;
    ensure!(
        matches!(close, Message::Close(_)),
        "peer did not acknowledge close"
    );
    let mut resumed = upgrade(&client, &config.origin, "/ws-echo").await?;
    resumed
        .send(Message::Binary(b"second TLS connection".to_vec()))
        .await?;
    ensure!(
        resumed.next().await.context("second echo EOF")??
            == Message::Binary(b"second TLS connection".to_vec()),
        "second connection did not echo"
    );
    resumed.close(None).await?;
    ensure!(
        matches!(
            resumed.next().await.context("second close EOF")??,
            Message::Close(_)
        ),
        "second close not acknowledged"
    );
    Ok(
        json!({"name":"wreq_upgrade_existing_tungstenite","passed":true,
        "bytes_each_direction":65536,"ordered_messages":4,"ping_pong":true,
        "peer_close":true,"untrusted_and_wrong_hostname_rejected":true,
        "bad_accept_rejected":true,"same_client_second_TLS_connection":true,
        "limits":"isolated socket adapter, no product auth/accounting validation; resumption checked in raw capture"}),
    )
}
