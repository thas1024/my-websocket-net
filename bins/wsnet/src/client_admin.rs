//! `wsnet run` — the client admin management listener (`[client_admin]`).
//!
//! Mirrors the Hub's `[server.admin]` management page, but for the client side.
//! It is a **separate port** with a **separate credential**, so the page an
//! operator uses to manage `client.toml` can never be reached through the
//! SOCKS5 or HTTP-inbound listener.
//!
//! The admin page manages the **overlay** — a JSON file beside `client.toml`
//! that overrides selected fields at runtime. The TOML file stays the
//! bootstrap: it is loaded at startup, the overlay is applied on top, and the
//! merged result is what the node runs. The admin page shows both side by side,
//! with bootstrap fields marked as immutable.
//!
//! Off unless `listen` and a key (or `key_file`) are both configured in
//! `[client_admin]`.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Method, Response as HttpResponse, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use ipnet::IpNet;
use serde::Deserialize;

use wsnet_config::{ClientAdminSection, ClientConfig, ClientOverlay};
use wsnet_hub::assets;

/// The cookie the client management page rides on.
pub const ADMIN_COOKIE: &str = "wsnet_client_admin";
/// Realm shown in the browser's prompt.
pub const ADMIN_REALM: &str = "wsnet client admin";
/// Domain separation for the admin cookie's MAC.
const ADMIN_COOKIE_DOMAIN: &str = "client-admin-cookie|";
/// Longest admin request body.
const MAX_ADMIN_BODY: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// A minimal HMAC-SHA256 signer for the stateless admin cookie.
//
// The Hub's gate module has a `Signer` that does exactly this, but it is
// `pub(crate)`. Rather than widening the Hub's API for a second consumer, the
// client admin page uses its own copy of the same three-function shape: issue,
// verify, and constant-time compare. The cookie format is identical to the
// Hub's (`name=expiry.tag`), so a browser session opened on either page works
// the same way — but the MAC domain differs, so a cookie from one is never
// valid on the other.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Signer {
    key: Vec<u8>,
}

impl Signer {
    fn new(key: &str, domain: &str) -> Self {
        // The domain prefix is mixed into the key so a tag from one domain
        // cannot verify in another, even if the human-chosen key is the same.
        let mut material = Vec::with_capacity(domain.len() + key.len());
        material.extend_from_slice(domain.as_bytes());
        material.extend_from_slice(key.as_bytes());
        Signer { key: material }
    }

    fn issue(&self, name: &str, ttl_secs: u64, now_secs: i64) -> String {
        let expiry = now_secs + ttl_secs as i64;
        let tag = self.tag(expiry, name);
        format!("{name}={expiry}.{tag}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl_secs}")
    }

    fn verify(&self, raw: &str, now_secs: i64) -> bool {
        // Expected shape: `<expiry>.<hex_tag>`
        let Some((exp_str, tag)) = raw.split_once('.') else {
            return false;
        };
        let Ok(expiry) = exp_str.parse::<i64>() else {
            return false;
        };
        if expiry < now_secs {
            return false;
        }
        let expected = self.tag(expiry, ADMIN_COOKIE);
        ct_eq(expected.as_bytes(), tag.as_bytes())
    }

    fn tag(&self, expiry: i64, name: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"wsnet-cookie-v1|");
        hasher.update(&self.key);
        hasher.update(expiry.to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(b"|");
        let result = hasher.finalize();
        // 16 bytes hex = 32 chars, enough for a cookie tag.
        hex::encode(&result[..16])
    }
}

fn ct_eq(expected: &[u8], received: &[u8]) -> bool {
    if expected.len() != received.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (a, b) in expected.iter().zip(received.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(axum::http::header::AUTHORIZATION)?;
    let text = value.to_str().ok()?;
    let rest = text
        .strip_prefix("Basic ")
        .or_else(|| text.strip_prefix("basic "))?;
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, rest).ok()?;
    let text = std::str::from_utf8(&decoded).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let value = headers.get(axum::http::header::COOKIE)?;
    let text = value.to_str().ok()?;
    for pair in text.split(';') {
        let pair = pair.trim();
        if let Some(rest) = pair.strip_prefix(&format!("{name}=")) {
            return Some(rest);
        }
    }
    None
}

/// The management listener's credential, resolved at startup.
#[derive(Debug, Clone)]
pub struct AdminCredential {
    key: String,
    signer: Signer,
    cookie_ttl_secs: u64,
    allow: Vec<IpNet>,
}

/// The state carried by the client admin router.
pub struct AdminState {
    credential: AdminCredential,
    bootstrap: ClientConfig,
    overlay_path: PathBuf,
}

impl AdminCredential {
    fn from_section(section: &ClientAdminSection) -> Result<Option<Self>, anyhow::Error> {
        if !section.is_enabled() {
            return Ok(None);
        }
        let key = section.resolve_key()?.unwrap_or_default();
        Ok(Some(AdminCredential {
            signer: Signer::new(&key, ADMIN_COOKIE_DOMAIN),
            key,
            cookie_ttl_secs: section.cookie_ttl_secs,
            allow: parse_allow(&section.allow_from),
        }))
    }

    fn admits(&self, headers: &HeaderMap, now_secs: i64) -> bool {
        if let Some((user, password)) = basic_credentials(headers) {
            if ct_eq(self.key.as_bytes(), password.as_bytes())
                | ct_eq(self.key.as_bytes(), user.as_bytes())
            {
                return true;
            }
        }
        match cookie_value(headers, ADMIN_COOKIE) {
            Some(value) => self.signer.verify(value, now_secs),
            None => false,
        }
    }

    fn admits_source(&self, peer: IpAddr) -> bool {
        if self.allow.is_empty() {
            return true;
        }
        let peer = match peer {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        self.allow.iter().any(|net| match (net, peer) {
            (IpNet::V4(net), IpAddr::V4(ip)) => net.contains(&ip),
            (IpNet::V6(net), IpAddr::V6(ip)) => net.contains(&ip),
            _ => false,
        })
    }

    fn issue_cookie(&self, now_secs: i64) -> String {
        self.signer
            .issue(ADMIN_COOKIE, self.cookie_ttl_secs, now_secs)
    }
}

fn parse_allow(entries: &[String]) -> Vec<IpNet> {
    entries
        .iter()
        .filter_map(|entry| match entry.parse::<IpNet>() {
            Ok(net) => Some(net),
            Err(_) => {
                tracing::warn!(entry, "ignoring an allow_from entry that is not a CIDR");
                None
            }
        })
        .collect()
}

/// Returns the resolved credential and bind address when `[client_admin]` is
/// enabled, or `None` when it is not.
pub fn resolve(config: &ClientConfig) -> Result<Option<(AdminCredential, String)>, anyhow::Error> {
    let section = &config.client_admin;
    let Some(cred) = AdminCredential::from_section(section)? else {
        return Ok(None);
    };
    Ok(Some((cred, section.listen.trim().to_string())))
}

/// The overlay path for a given `client.toml` path.
pub fn overlay_path_for(config_path: &Path) -> PathBuf {
    config_path.with_extension("overlay.json")
}

/// Serves the client management listener until the process ends.
pub async fn serve(
    bootstrap: ClientConfig,
    overlay_path: PathBuf,
    credential: AdminCredential,
    listener: tokio::net::TcpListener,
) -> std::io::Result<()> {
    let local = listener.local_addr().ok();
    tracing::info!(
        admin = ?local,
        "the client management page is listening; it is a separate port with a separate credential"
    );
    let state = Arc::new(AdminState {
        credential,
        bootstrap,
        overlay_path,
    });
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

fn router(state: Arc<AdminState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/api/config", get(api_config))
        .route("/api/config/update", post(api_config_update))
        .fallback(not_found)
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(state, require_admin))
}

async fn require_admin(
    axum::extract::State(state): axum::extract::State<Arc<AdminState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let source = peer.map(|ConnectInfo(addr)| addr.ip());
    let permitted = match source {
        Some(ip) => state.credential.admits_source(ip),
        None => state.credential.allow.is_empty(),
    };
    if !permitted {
        tracing::warn!(
            peer = ?source,
            "the client management page refused a source address that allow_from does not name"
        );
        return text(
            StatusCode::FORBIDDEN,
            "source address not permitted by [client_admin] allow_from\n",
        );
    }
    let now = unix_seconds();
    if !state.credential.admits(request.headers(), now) {
        return match HttpResponse::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(CACHE_CONTROL, "no-store")
            .header(
                WWW_AUTHENTICATE,
                format!("Basic realm=\"{ADMIN_REALM}\", charset=\"UTF-8\""),
            )
            .body(Body::from("authorization required\n"))
        {
            Ok(response) => response,
            Err(_) => plain(StatusCode::UNAUTHORIZED),
        };
    }
    let mut response = next.run(request).await;
    if let Ok(value) = axum::http::HeaderValue::from_str(&state.credential.issue_cookie(now)) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Static assets — reuse the Hub's admin page (same HTML/JS/CSS)
// ---------------------------------------------------------------------------

async fn index(method: Method) -> Response {
    asset(assets::find_admin(""), &method)
}

async fn app_js(method: Method) -> Response {
    asset(assets::find_admin("app.js"), &method)
}

async fn style_css(method: Method) -> Response {
    asset(assets::find_admin("style.css"), &method)
}

fn asset(asset: Option<&'static assets::Asset>, method: &Method) -> Response {
    let Some(asset) = asset else {
        return plain(StatusCode::NOT_FOUND);
    };
    let body = if method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from_static(asset.bytes)
    };
    match HttpResponse::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, asset.content_type)
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(body))
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND)
}

// ---------------------------------------------------------------------------
// The API
// ---------------------------------------------------------------------------

async fn api_config(
    axum::extract::State(state): axum::extract::State<Arc<AdminState>>,
) -> Response {
    let overlay = match ClientOverlay::load_from_path(&state.overlay_path) {
        Ok(overlay) => overlay,
        Err(error) => {
            return json_refusal(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("loading overlay: {error}"),
            )
        }
    };

    let mut effective = state.bootstrap.clone();
    overlay.apply(&mut effective);

    // Redact sensitive fields.
    let mut effective_json = serde_json::to_value(&effective).unwrap_or(serde_json::Value::Null);
    let mut bootstrap_json =
        serde_json::to_value(&state.bootstrap).unwrap_or(serde_json::Value::Null);
    for doc in [&mut effective_json, &mut bootstrap_json] {
        if let Some(obj) = doc.as_object_mut() {
            if let Some(servers) = obj.get_mut("servers").and_then(|v| v.as_array_mut()) {
                for server in servers {
                    if let Some(s) = server.as_object_mut() {
                        s.remove("gate");
                        if s.get("gate_file").is_some() {
                            s.insert("has_gate".to_string(), serde_json::Value::Bool(true));
                        }
                    }
                }
            }
            if let Some(client_admin) = obj.get_mut("client_admin").and_then(|v| v.as_object_mut())
            {
                client_admin.remove("key");
                if client_admin.get("key_file").is_some() {
                    client_admin.insert("has_key".to_string(), serde_json::Value::Bool(true));
                }
            }
        }
    }

    json(
        StatusCode::OK,
        &serde_json::json!({
            "bootstrap": bootstrap_json,
            "effective": effective_json,
            "overlay": overlay,
            "overlay_path": state.overlay_path.display().to_string(),
            "kind": "client",
        }),
    )
}

#[derive(Deserialize)]
struct ConfigUpdateBody {
    overlay: ClientOverlay,
}

async fn api_config_update(
    axum::extract::State(state): axum::extract::State<Arc<AdminState>>,
    body: Bytes,
) -> Response {
    if body.len() > MAX_ADMIN_BODY {
        return json_refusal(StatusCode::BAD_REQUEST, "body too large");
    }
    let body: ConfigUpdateBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => {
            return json_refusal(
                StatusCode::BAD_REQUEST,
                &format!("expected {{ overlay }}: {error}"),
            )
        }
    };
    // Validate by applying to a clone of the bootstrap and running validation.
    let mut test = state.bootstrap.clone();
    body.overlay.apply(&mut test);
    if let Err(error) = test.validate() {
        return json_refusal(StatusCode::BAD_REQUEST, &error.to_string());
    }
    if let Err(error) = body.overlay.save_to_path(&state.overlay_path) {
        return json_refusal(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("saving overlay: {error}"),
        );
    }
    json(
        StatusCode::OK,
        &serde_json::json!({
            "saved": true,
            "note": "the overlay will be applied on next start; restart the client to take effect"
        }),
    )
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json(status: StatusCode, value: &serde_json::Value) -> Response {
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
    json(status, &serde_json::json!({ "error": message }))
}

fn plain(status: StatusCode) -> Response {
    match HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::empty())
    {
        Ok(response) => response,
        Err(_) => {
            let mut fallback = HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR);
            fallback.headers_mut().insert(
                CONTENT_TYPE,
                axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            fallback.map(|_| Body::empty())
        }
    }
}

fn text(status: StatusCode, message: &'static str) -> Response {
    match HttpResponse::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(message))
    {
        Ok(response) => response,
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
