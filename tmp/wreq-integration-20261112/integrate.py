from pathlib import Path

def read(path): return Path(path).read_text(encoding='utf-8')
def write(path, text): Path(path).write_text(text, encoding='utf-8', newline='\n')

p='docs/DEVELOPMENT-PLAN.md'
s=read(p)
entry='''### 2026-11-12 wreq 产品接入尝试

用户明确“尝试接入 wreq”，恢复 wreq 产品接入，覆盖此前候选传输库暂停中属于 wreq 的部分；wreq-util 仍不接入。沿用前述产品写域及不变量，固定已通过隔离双平台实验的 wreq 0.15.3、自行编写的 Edge157 TLS/H2 配置，MSRV 1.88 不变。Node HTTP/SSE/POST 和 WSS Upgrade 使用该传输；既有 tungstenite0.24 carrier pump、签名 body 的 owner/首次 poll 提交边界、共享预算、nonce/replay/FIFO 和期限不变。显式禁用 redirect/HTTP2 自动重试，恢复仍换新池。两载体显式共享锁定的 Mozilla 完整 DER 根集合并追加私有根，不回退系统信任；旧 rustls TLS-only API 仅保留兼容，不能冒称新生产信任证据。修改前文件与 SHA 保存在 `tmp/wreq-integration-20261112/before/`、`before.json`。

出口为实际 HTTP/WSS/TLS/恢复链路、Node库/受影响真实载体、严格 lint/MSRV、真实二进制 >=90s 伪装与隔离 TLS/H2 观察；结果按门记录。单执行者自检，不冒称独立验收；不提交、不替换本机常驻 Client/远端 Hub、不更新公开下载或放行 NO-GO。当前处于实现阶段，尚无产品 PASS。

'''
s=s.replace('### 2026-11-11 流量证据接续',entry+'### 2026-11-11 流量证据接续',1);write(p,s)

p='crates/wsnet-node/Cargo.toml';s=read(p);s=s.replace('reqwest.workspace = true','''reqwest.workspace = true
# Frozen, independently configured transport; no wreq-util presets.
wreq = { version = "=0.15.3", default-features = false, features = ["stream"] }
# Full certificates, explicitly shared by HTTP and WSS (no system fallback).
webpki-root-certs = "=1.0.11"''');write(p,s)
p='crates/wsnet-node/src/lib.rs';s=read(p).replace('pub mod background;','pub(crate) mod browser_tls;\npub mod background;');write(p,s)

s=read('tools/tls-persona-lab/profile.rs')
s=s.replace('//! Experimental profile authored from the recorded Edge157 wire observations.\n//! No preset source from wreq-util is used. This is not a product configuration.','//! TLS/H2 profile authored from recorded Edge157 wire observations.\n//! No preset source from wreq-util is used; HTTP and WSS share explicit trust.')
s+='''
/// Construct the same explicit trust base for both outer carriers. Full X.509
/// DER certificates are needed by BoringSSL; rustls' trust-anchor fragments are
/// insufficient. Never silently substitute OS/default paths or discard extras.
fn cert_store(extra: &[Vec<u8>]) -> Result<wreq::tls::CertStore, crate::NodeError> {
    let mut builder = wreq::tls::CertStore::builder();
    for certificate in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        builder = builder.add_der_cert(certificate.as_ref());
    }
    for certificate in extra {
        builder = builder.add_der_cert(certificate.as_slice());
    }
    builder.build().map_err(|error| crate::NodeError::Transport(format!(
        "cannot construct outer TLS trust store: {error}"
    )))
}

pub(crate) fn extra_roots(pem: &[u8]) -> Result<Vec<Vec<u8>>, crate::NodeError> {
    let roots = crate::tls::certificates_from_pem(pem)
        .map_err(|detail| crate::NodeError::Transport(format!("unusable root certificate: {detail}")))?;
    if roots.is_empty() {
        return Err(crate::NodeError::Transport("CA input contains no certificates".into()));
    }
    // Validate every certificate before accepting configuration.
    cert_store(&roots)?;
    Ok(roots)
}

pub(crate) fn client_builder(extra: &[Vec<u8>], websocket: bool)
    -> Result<wreq::ClientBuilder, crate::NodeError>
{
    let mut builder = wreq::Client::builder()
        .emulation(if websocket { observed_edge157_ws() } else { observed_edge157() })
        .cert_store(cert_store(extra)?)
        .redirect(wreq::redirect::Policy::none())
        // Retry authority belongs to the carrier and its physical-submission
        // accounting, never to a transparent retry of a signed BindProof/body.
        .http2_max_retry_count(0);
    if websocket { builder = builder.http1_only(); }
    Ok(builder)
}
'''
write('crates/wsnet-node/src/browser_tls.rs',s)

p='crates/wsnet-node/src/http.rs';s=read(p).replace('reqwest::','wreq::').replace('Vec<wreq::Certificate>','Vec<Vec<u8>>').replace('&[wreq::Certificate]','&[Vec<u8>]')
s=s.replace('''        let certificate = wreq::Certificate::from_pem(pem)
            .map_err(|error| NodeError::Transport(format!("unusable root certificate: {error}")))?;
        self.roots.push(certificate);''','''        self.roots.extend(crate::browser_tls::extra_roots(pem)?);''')
s=s.replace('''    let mut builder = Client::builder();
    for root in roots {
        builder = builder.add_root_certificate(root.clone());
    }''','''    let mut builder = crate::browser_tls::client_builder(roots, false)?;''')
# Authority is supplied by the HTTP stack from the URL for either protocol.
# Do not emit both host and :authority on H2. H1 still gets its required Host.
s=s.replace('''    if let Some(authority) = url_authority(url) {
        if let Ok(value) = HeaderValue::from_str(authority) {
            headers.insert(HOST, value);
        }
    }''','''    let _ = url; // The HTTP stack derives Host/:authority from the URL.''')
s=s.replace('COOKIE, HOST, SET_COOKIE','COOKIE, SET_COOKIE')
write(p,s)

p='crates/wsnet-node/src/ws.rs';s=read(p)
s=s.replace('use tokio::net::TcpStream;\n','').replace('use tokio_tungstenite::Connector;\n','')
s=s.replace('use tokio_tungstenite::{connect_async_tls_with_config, MaybeTlsStream, WebSocketStream};','use tokio_tungstenite::WebSocketStream;\nuse tokio_tungstenite::tungstenite::protocol::Role;\nuse tokio_tungstenite::tungstenite::handshake::derive_accept_key;')
s=s.replace('WebSocketStream<MaybeTlsStream<TcpStream>>','WebSocketStream<wreq::Upgraded>')
s=s.replace('''        crate::tls::certificates_from_pem(pem).map_err(|detail| {
            NodeError::Transport(format!("unusable root certificate: {detail}"))
        })?;''','''        crate::browser_tls::extra_roots(pem)?;''')
s=s.replace('fn connector_from_roots(roots: &[Vec<u8>]) -> Result<Connector, NodeError> {\n    Ok(Connector::Rustls(crate::tls::client_config(extra_der(\n        roots,\n    )?)?))\n}', '''fn connector_from_roots(roots: &[Vec<u8>]) -> Result<wreq::Client, NodeError> {
    crate::browser_tls::client_builder(&extra_der(roots)?, true)?
        .build()
        .map_err(|error| NodeError::Transport(format!("cannot build WSS client: {error}")))
}''')
s=s.replace('connector: Connector','connector: wreq::Client')
start=s.index('        // `disable_nagle = false`')
end=s.index('\n    }\n}',start)
s=s[:start]+'''        match tokio::time::timeout(timeout, upgrade_socket(request, connector, config)).await {
            Ok(result) => result,
            Err(_) => Err(NodeError::Transport(
                "the websocket upgrade did not complete inside the handshake deadline".to_string(),
            )),
        }'''+s[end:]
insert=s.index('\nimpl HubTransport for WsTransport')
s=s[:insert]+'''
/// Negotiate using the same fingerprint/trust implementation as HTTPS, then
/// retain the existing tungstenite codec and bounded audited carrier pump.
async fn upgrade_socket(
    request: Request,
    client: wreq::Client,
    config: WebSocketConfig,
) -> Result<Socket, NodeError> {
    let refuse = |message: &str| NodeError::Transport(format!("websocket upgrade refused: {message}"));
    let (parts, _) = request.into_parts();
    let key = parts.headers.get("sec-websocket-key")
        .ok_or_else(|| refuse("missing request key"))?;
    let expected = derive_accept_key(key.as_bytes());
    let uri = parts.uri.to_string();
    let url = if let Some(rest) = uri.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = uri.strip_prefix("ws://") {
        format!("http://{rest}")
    } else { return Err(refuse("invalid WebSocket URL")); };
    let response = client.get(url).version(wreq::Version::HTTP_11)
        .headers(parts.headers.clone()).send().await
        .map_err(|error| refuse(&error.to_string()))?;
    if response.status() != wreq::StatusCode::SWITCHING_PROTOCOLS
        || response.version() != wreq::Version::HTTP_11 {
        return Err(refuse("expected HTTP/1.1 101"));
    }
    verify_upgrade_headers(response.headers(), &expected, &parts.headers)?;
    let stream = response.upgrade().await.map_err(|error| refuse(&error.to_string()))?;
    Ok(WebSocketStream::from_raw_socket(stream, Role::Client, Some(config)).await)
}

fn verify_upgrade_headers(headers: &HeaderMap, accept: &str, offered: &HeaderMap)
    -> Result<(), NodeError>
{
    let invalid = || NodeError::Transport("invalid WebSocket upgrade headers".into());
    let one = |name: &'static str| -> Result<&str, NodeError> {
        let mut values = headers.get_all(name).iter();
        let value = values.next().ok_or_else(invalid)?;
        if values.next().is_some() { return Err(invalid()); }
        value.to_str().map_err(|_| invalid())
    };
    if !one("upgrade")?.eq_ignore_ascii_case("websocket")
        || !headers.get_all("connection").iter().any(|value|
            value.to_str().is_ok_and(|value| value.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))))
        || one("sec-websocket-accept")? != accept
        || headers.contains_key("sec-websocket-extensions") {
        return Err(invalid());
    }
    match offered.get(SEC_WEBSOCKET_PROTOCOL) {
        Some(protocols) => {
            let selected = one("sec-websocket-protocol")?;
            if !protocols.to_str().map_err(|_| invalid())?.split(',')
                .any(|protocol| protocol.trim() == selected) {
                return Err(invalid());
            }
        }
        None if headers.contains_key(SEC_WEBSOCKET_PROTOCOL) => return Err(invalid()),
        None => {}
    }
    Ok(())
}
'''+s[insert:]
write(p,s)
