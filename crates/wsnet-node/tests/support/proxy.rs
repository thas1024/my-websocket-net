//! A scripted HTTP proxy for the node's carrier tests.
//!
//! The node's shipped carrier is `POST /m` plus `GET /e`, so the interesting
//! failures — a request that hangs, a request that is lost — are injected on the
//! wire rather than by reaching into the node. This proxy sits in front of a real
//! Hub and decides per request.
//!
//! Each request is framed explicitly and answered with `Connection: close`, so the
//! carrier has to open a fresh connection for every one. That is what makes a
//! decision observable: a kept-alive connection would carry later requests past a
//! proxy that only inspected the first one, and a test would pass without ever
//! injecting anything. A response without a `Content-Length` is a stream (the SSE
//! downlink) and falls back to a byte pipe.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the proxy should do with one request, given its `Content-Length`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAction {
    /// Relay it to the Hub and copy the response back.
    Forward,
    /// Hold the socket open and never answer, so the caller's retry loop stays
    /// occupied.
    Stall,
    /// Read the body, discard it, and answer `200` with no body — a request that
    /// the peer believes succeeded and the Hub never saw.
    Drop,
}

/// Binds a loopback listener and returns it with its port already taken.
pub async fn bound_loopback() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
}

/// Starts a proxy in front of `hub` that decides per request.
pub async fn scripted_proxy<F>(hub: SocketAddr, decide: F) -> SocketAddr
where
    F: Fn(Option<usize>) -> ProxyAction + Send + Sync + 'static,
{
    let listener = bound_loopback().await;
    let addr = listener.local_addr().expect("proxy addr");
    let decide = std::sync::Arc::new(decide);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let decide = std::sync::Arc::clone(&decide);
            tokio::spawn(async move {
                let Some(head) = read_head(&mut client).await else {
                    return;
                };
                let length = content_length(&head);
                match decide(length) {                    ProxyAction::Stall => {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        return;
                    }
                    ProxyAction::Drop => {
                        // Consume the body so the client's send completes, then
                        // answer as if the batch had been delivered.
                        if let Some(length) = length {
                            let mut body = vec![0u8; length];
                            if client.read_exact(&mut body).await.is_err() {
                                return;
                            }
                        }
                        let _ = client
                            .write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = client.flush().await;
                        return;
                    }
                    ProxyAction::Forward => {}
                }
                let Ok(mut upstream) = TcpStream::connect(hub).await else {
                    return;
                };
                if upstream.write_all(&head).await.is_err() {
                    return;
                }
                if let Some(length) = length {
                    let mut body = vec![0u8; length];
                    if client.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if upstream.write_all(&body).await.is_err() {
                        return;
                    }
                }
                if upstream.flush().await.is_err() {
                    return;
                }
                let Some(response_head) = read_head(&mut upstream).await else {
                    return;
                };
                let response_length = content_length(&response_head);
                if client
                    .write_all(&with_connection_close(&response_head))
                    .await
                    .is_err()
                {
                    return;
                }
                match response_length {
                    Some(length) => {
                        let mut body = vec![0u8; length];
                        if upstream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let _ = client.write_all(&body).await;
                        let _ = client.flush().await;
                    }
                    // A streamed response: hand both halves over as a byte pipe.
                    None => {
                        let _ = client.flush().await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                }
            });
        }
    });
    addr
}

/// Reads up to and including the blank line that ends a message head.
async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }
    Some(head)
}

/// The `Content-Length` a head declares, if any.
pub fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().ok();
        }
    }
    None
}

/// The same head with `Connection: close`, so the peer does not keep it alive.
///
/// Rebuilt from the status line and the headers rather than string-spliced: an
/// earlier version inserted at `len - 2` and produced
/// `\r\rconnection: close\r\n\n\r`, which is not a head any client will parse.
fn with_connection_close(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let Some(end) = text.rfind("\r\n\r\n") else {
        return head.to_vec();
    };
    let mut out = String::new();
    for line in text[..end].split("\r\n") {
        if line.to_ascii_lowercase().starts_with("connection:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("connection: close\r\n\r\n");
    out.into_bytes()
}
