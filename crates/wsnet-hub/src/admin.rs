//! The management listener (`[server.admin]`).
//!
//! Approving a client means minting the PSK it will authenticate with, so this page
//! is the most powerful surface the deployment has. It is therefore **not** on the
//! client port:
//!
//! * a separate listener (`127.0.0.1:18444` by default, configurable, and
//!   loopback-only unless `allow_from` says otherwise), because a page that mints
//!   PSKs has no business sharing a router — or a TLS certificate, or an nginx
//!   `location` — with client traffic;
//! * a separate credential (`[server.admin] key`), because the gate key is shared
//!   with every client and an operator's authority must not be;
//! * the page is only reachable from the addresses the operator named: the schema
//!   refuses a non-loopback `listen` without `allow_from`, and the listener then
//!   *enforces* that list on every request rather than trusting the bind address to
//!   be the whole story. A name the listener never checks is not a boundary.
//!
//! This is the one listener where an address check is meaningful. The client port
//! sits behind a reverse proxy on the deployment this was built for, so every peer
//! there arrives as `127.0.0.1` and the source list could only ever be a lie; the
//! management port is reached directly, so the peer address is real.
//!
//! The credential works like the gate's: `Authorization: Basic` once, then a
//! stateless signed cookie, so a reload does not re-prompt and no session table has
//! to be reaped. The cookie's MAC domain differs from the gate's, so a gate cookie
//! can never be replayed here even if the two keys were somehow the same.

use std::net::{IpAddr, SocketAddr};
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

use wsnet_config::{AdminSection, HubOverlay};
use wsnet_routing::AclRule;

use crate::assets;
use crate::enroll::{EnrollError, MAX_ENROLL_BODY};
use crate::gate::{basic_credentials, cookie_value, ct_eq, Signer};
use crate::hub::Hub;

/// The cookie the management page rides on.
pub const ADMIN_COOKIE: &str = "wsnet_admin";
/// Realm shown in the browser's prompt. Distinct from the gate's, so an operator
/// who has both open can tell the two dialogs apart.
pub const ADMIN_REALM: &str = "wsnet admin";
/// Domain separation for the admin cookie's MAC.
const ADMIN_COOKIE_DOMAIN: &str = "admin-cookie|";
/// Longest admin request body.
const MAX_ADMIN_BODY: usize = 16 * 1024;

/// The management listener's credential, resolved at startup.
#[derive(Debug, Clone)]
pub(crate) struct Admin {
    key: String,
    signer: Signer,
    cookie_ttl_secs: u64,
    /// Source CIDRs the operator named, already parsed. Empty means "whatever the
    /// bound address already restricts this listener to" — a loopback bind is then
    /// the whole boundary, which is the default and the honest default.
    allow: Vec<IpNet>,
}

impl Admin {
    /// Resolves `[server.admin]` into a credential, reading `key_file` if used.
    pub(crate) fn from_section(
        section: &AdminSection,
    ) -> Result<Option<Self>, crate::HubStartError> {
        if !section.is_enabled() {
            return Ok(None);
        }
        let key = section
            .resolve_key()
            .map_err(crate::HubStartError::Config)?
            .unwrap_or_default();
        Ok(Some(Admin {
            signer: Signer::new(key.clone(), ADMIN_COOKIE_DOMAIN),
            key,
            cookie_ttl_secs: section.cookie_ttl_secs,
            allow: parse_allow(&section.allow_from),
        }))
    }

    /// Whether these headers carry the administrator key, as `Basic` or as a cookie.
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

    /// Whether a connection from `peer` is inside the list the operator wrote.
    ///
    /// An empty list admits everything, because then the bind address is the only
    /// thing that was ever claimed. A v4-mapped v6 peer is matched against v4 rules:
    /// it is the same host, and an operator writing `192.168.0.0/16` means it.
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

/// Parses `allow_from`, dropping anything that is not a CIDR.
///
/// `wsnet-config` already refuses those at load time, so an entry only reaches here
/// unparseable if the section was built in code. Dropping it narrows the list, and a
/// narrower list can only admit fewer peers — the failure direction that cannot leak.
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

/// Serves the management listener until the process ends.
///
/// A failure here is reported, never fatal to the Hub: a client that cannot connect
/// because the *management* port failed to bind would be a much worse outcome than
/// an operator who has to restart with a different port.
pub(crate) async fn serve(hub: Arc<Hub>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    let local = listener.local_addr().ok();
    tracing::info!(
        admin = ?local,
        "the management page is listening; it is a separate port with a separate credential"
    );
    // Connect info is what makes `allow_from` enforceable: without it the router
    // cannot see who is asking, and the list would be decoration.
    axum::serve(
        listener,
        router(hub).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

/// Builds the management router.
fn router(hub: Arc<Hub>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/api/state", get(api_state))
        .route("/api/config", get(api_config))
        .route("/api/config/update", post(api_config_update))
        .route("/api/approve", post(api_approve))
        .route("/api/deny", post(api_deny))
        .route("/api/revoke", post(api_revoke))
        .route("/api/acl/add", post(api_acl_add))
        .route("/api/acl/remove", post(api_acl_remove))
        .fallback(not_found)
        .with_state(hub.clone())
        .layer(axum::middleware::from_fn_with_state(hub, require_admin))
}

/// Refuses anything without the administrator key, from an address the operator
/// did not name.
///
/// The source check runs first and answers `403`, not `401`: an operator whose
/// browser sits outside `allow_from` would otherwise see a credential prompt that
/// never accepts the correct password, which is the single most confusing failure
/// this listener can produce. `403` names the reason; the credential is still
/// required behind it.
///
/// Unlike the gate, this answers on every path rather than the deployment's failure
/// appearance: this listener is not a secret — it is a locked door on a port the
/// operator chose — and a browser cannot show a credential dialog for a `404`.
async fn require_admin(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(admin) = hub.admin() else {
        return plain(StatusCode::NOT_FOUND);
    };
    // `None` only when the router was built without connect info, which means the
    // list is unenforceable. That is fine while no list was written — the bind
    // address was the whole claim — and a refusal once one was: a named boundary
    // that silently admits everyone is worse than a page that will not load.
    let source = peer.map(|ConnectInfo(addr)| addr.ip());
    let permitted = match source {
        Some(ip) => admin.admits_source(ip),
        None => admin.allow.is_empty(),
    };
    if !permitted {
        tracing::warn!(
            peer = ?source,
            "the management page refused a source address that allow_from does not name"
        );
        return text(
            StatusCode::FORBIDDEN,
            "source address not permitted by [server.admin] allow_from\n",
        );
    }
    if !admin.admits(request.headers(), hub.wall_secs()) {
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
    // A request that authenticated with `Basic` gets the cookie, so the page's own
    // `fetch` calls do not have to repeat the credential.
    if let Ok(value) = axum::http::HeaderValue::from_str(&admin.issue_cookie(hub.wall_secs())) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

// ---------------------------------------------------------------------------
// The page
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

/// Serves one embedded file.
///
/// No caching: this page is opened rarely, and a stale `app.js` talking to a newer
/// Hub is a bug report nobody can reproduce.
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

/// The response of `GET /api/config`: the effective configuration and the
/// bootstrap (TOML) configuration side by side, plus the overlay itself, so the
/// page can mark which fields came from the file and which were overridden.
///
/// The effective config is `bootstrap` with the overlay applied. Sensitive
/// fields (admin keys, PSKs) are redacted — the page shows the *shape* of the
/// configuration, not the secrets in it.
async fn api_config(axum::extract::State(hub): axum::extract::State<Arc<Hub>>) -> Response {
    let bootstrap = hub.bootstrap_config();
    let overlay = match hub.overlay_path() {
        Some(path) => match HubOverlay::load_from_path(path) {
            Ok(overlay) => overlay,
            Err(error) => {
                return json_refusal(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("loading overlay: {error}"),
                )
            }
        },
        None => HubOverlay::default(),
    };

    // The effective config is what the Hub is running now. We build it from
    // the bootstrap clone and apply the overlay so the page sees the merged
    // result without touching the Hub's frozen `config`.
    let mut effective = bootstrap.clone();
    overlay.apply(&mut effective);

    // Redact sensitive fields before serialising. The admin key and gate key
    // are never shown on screen — the page indicates their *presence*, not
    // their value.
    let mut effective_json = serde_json::to_value(&effective).unwrap_or(serde_json::Value::Null);
    let mut bootstrap_json = serde_json::to_value(bootstrap).unwrap_or(serde_json::Value::Null);
    for doc in [&mut effective_json, &mut bootstrap_json] {
        if let Some(obj) = doc.as_object_mut() {
            if let Some(server) = obj.get_mut("server").and_then(|v| v.as_object_mut()) {
                if let Some(admin) = server.get_mut("admin").and_then(|v| v.as_object_mut()) {
                    admin.remove("key");
                    if admin.get("key_file").is_some() {
                        admin.insert("has_key".to_string(), serde_json::Value::Bool(true));
                    }
                }
                if let Some(gate) = server.get_mut("gate").and_then(|v| v.as_object_mut()) {
                    gate.remove("key");
                    if gate.get("key_file").is_some() {
                        gate.insert("has_key".to_string(), serde_json::Value::Bool(true));
                    }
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
            "overlay_path": hub.overlay_path().map(|p| p.display().to_string()),
        }),
    )
}

/// Updates the overlay. The body is a `HubOverlay` JSON document — partial is
/// fine, `null` on a field means "clear the override and use the bootstrap
/// value again".
///
/// The overlay is written to disk before it takes effect: a crash between
/// "write" and "apply" is safe because the next start loads the file and
/// applies it again. The Hub's in-memory config is not mutated here — the
/// fields the overlay controls (gate, enroll, admin) are read live from their
/// own structures, and the fields that would need a restart (like
/// `decoy_site`) are marked as such in the response.
#[derive(Deserialize)]
struct ConfigUpdateBody {
    overlay: HubOverlay,
}

async fn api_config_update(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    body: Bytes,
) -> Response {
    let Some(body) = parse::<ConfigUpdateBody>(&body) else {
        return json_refusal(StatusCode::BAD_REQUEST, "expected { overlay }");
    };
    let Some(path) = hub.overlay_path() else {
        return json_refusal(
            StatusCode::NOT_FOUND,
            "no overlay path is configured; the admin page cannot write overrides",
        );
    };
    // Validate the overlay by applying it to a clone of the bootstrap and
    // running the config validation. A bad overlay (e.g. an unparseable CIDR
    // in `admin_allow_from`) is refused here rather than saved for the next
    // restart to discover.
    let mut test = hub.bootstrap_config().clone();
    body.overlay.apply(&mut test);
    if let Err(error) = test.validate() {
        return json_refusal(StatusCode::BAD_REQUEST, &error.to_string());
    }
    if let Err(error) = body.overlay.save_to_path(path) {
        return json_refusal(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("saving overlay: {error}"),
        );
    }
    json(
        StatusCode::OK,
        &serde_json::json!({
            "saved": true,
            "note": "some fields require a restart to take effect; the overlay will be applied on next start"
        }),
    )
}

#[derive(Deserialize)]
struct RequestIdBody {
    request_id: String,
}

#[derive(Deserialize)]
struct NodeIdBody {
    node_id: String,
}

#[derive(Deserialize)]
struct RuleBody {
    rule: AclRule,
}

#[derive(Deserialize)]
struct IndexBody {
    index: usize,
}

/// Everything the page shows, in one call.
///
/// One document rather than several endpoints because the page renders the tables
/// together: three requests would let an approval land between two of them and
/// leave the page showing a request that no longer exists. The live directory is
/// here for the same reason — a rule is written against node and service names,
/// and an operator who has to type them from memory gets them wrong.
///
/// The directory is *not* gated by `server.gate.expose_peers`. That switch exists
/// because the gate key is shared by every client, so an unfiltered node list on
/// the client port would let any of them enumerate the rest. This port has its own
/// credential and only the operator holds it, which is exactly the audience the
/// list is for.
async fn api_state(axum::extract::State(hub): axum::extract::State<Arc<Hub>>) -> Response {
    // Unfiltered on purpose: the page must be able to name a node that publishes
    // nothing (it is still a valid ACL `caller`), and a service the operator may
    // not reach (they are about to write the rule that lets them).
    let online = hub.peer_directory();
    let Some(enrollment) = hub.enrollment() else {
        return json(
            StatusCode::OK,
            &serde_json::json!({
                "requests": [],
                "nodes": [],
                "acl": [],
                "enrollment": false,
                "online": online,
            }),
        );
    };
    json(
        StatusCode::OK,
        &serde_json::json!({
            "enrollment": true,
            "requests": redacted(&enrollment.list(hub.wall_secs())),
            "nodes": redacted(&enrollment.nodes()),
            "acl": enrollment.acl_rules(),
            "online": online,
        }),
    )
}

/// The table as the page may see it: everything except the keys.
///
/// Two secrets would otherwise reach a browser here — the PSK every admitted node
/// authenticates with, and the copy of a freshly minted one waiting to be
/// collected. Neither belongs on a screen: a page that renders them puts every
/// node's credential into a screenshot, a screen share, and whatever the operator
/// pastes into a chat when asking why a node will not connect.
///
/// Removed by name rather than by building a view type, so a field added to either
/// record later is shown by default instead of silently missing from the page. The
/// names listed here are the ones that must not be.
fn redacted<T: serde::Serialize>(items: &[T]) -> serde_json::Value {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let mut value = serde_json::to_value(item).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(map) = &mut value {
            map.remove("psk");
        }
        out.push(value);
    }
    serde_json::Value::Array(out)
}

async fn api_approve(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    body: Bytes,
) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return json_refusal(StatusCode::NOT_FOUND, "enrollment is not enabled");
    };
    let Some(body) = parse::<RequestIdBody>(&body) else {
        return json_refusal(StatusCode::BAD_REQUEST, "expected { request_id }");
    };
    match enrollment.approve(&body.request_id, hub.wall_secs()) {
        Ok(node) => json(
            StatusCode::OK,
            &serde_json::json!({
                "node": {
                    "node_id": node.node_id,
                    "key_id": node.key_id,
                }
            }),
        ),
        Err(error) => enroll_refusal(error),
    }
}

async fn api_deny(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    body: Bytes,
) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return json_refusal(StatusCode::NOT_FOUND, "enrollment is not enabled");
    };
    let Some(body) = parse::<RequestIdBody>(&body) else {
        return json_refusal(StatusCode::BAD_REQUEST, "expected { request_id }");
    };
    match enrollment.deny(&body.request_id) {
        Ok(()) => json(StatusCode::OK, &serde_json::json!({ "denied": true })),
        Err(error) => enroll_refusal(error),
    }
}

async fn api_revoke(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    body: Bytes,
) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return json_refusal(StatusCode::NOT_FOUND, "enrollment is not enabled");
    };
    let Some(body) = parse::<NodeIdBody>(&body) else {
        return json_refusal(StatusCode::BAD_REQUEST, "expected { node_id }");
    };
    match enrollment.revoke(&body.node_id) {
        Ok(()) => json(StatusCode::OK, &serde_json::json!({ "revoked": true })),
        Err(error) => enroll_refusal(error),
    }
}

async fn api_acl_add(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    body: Bytes,
) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return json_refusal(
            StatusCode::NOT_FOUND,
            "access rules are stored with the enrollment state, which is not enabled",
        );
    };
    let Some(body) = parse::<RuleBody>(&body) else {
        return json_refusal(StatusCode::BAD_REQUEST, "expected { rule }");
    };
    // Compiled before it is stored: a rule with an unparseable `host_cidr` must be
    // refused here, not discovered at the next restart when the Hub refuses to
    // start because of a rule somebody added from a browser.
    if let Err(error) = wsnet_routing::AclTable::new(vec![body.rule.clone()]) {
        return json_refusal(StatusCode::BAD_REQUEST, &error.to_string());
    }
    match enrollment.add_acl(body.rule) {
        Ok(index) => {
            // In force for the next `Open`, not the next restart. A failure here
            // cannot come from this rule — it was just compiled on its own — so it
            // can only be the combined table, and the previous one stays in use.
            if let Err(error) = hub.reload_acl() {
                return json_refusal(StatusCode::INTERNAL_SERVER_ERROR, &error);
            }
            json(StatusCode::OK, &serde_json::json!({ "index": index }))
        }
        Err(error) => enroll_refusal(error),
    }
}

async fn api_acl_remove(
    axum::extract::State(hub): axum::extract::State<Arc<Hub>>,
    body: Bytes,
) -> Response {
    let Some(enrollment) = hub.enrollment() else {
        return json_refusal(StatusCode::NOT_FOUND, "access rules are not enabled");
    };
    let Some(body) = parse::<IndexBody>(&body) else {
        return json_refusal(StatusCode::BAD_REQUEST, "expected { index }");
    };
    match enrollment.remove_acl(body.index) {
        Ok(()) => {
            if let Err(error) = hub.reload_acl() {
                return json_refusal(StatusCode::INTERNAL_SERVER_ERROR, &error);
            }
            json(StatusCode::OK, &serde_json::json!({ "removed": true }))
        }
        Err(error) => enroll_refusal(error),
    }
}

fn parse<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Option<T> {
    if body.len() > MAX_ADMIN_BODY || body.len() > MAX_ENROLL_BODY * 4 {
        return None;
    }
    serde_json::from_slice(body).ok()
}

fn enroll_refusal(error: EnrollError) -> Response {
    let status = match &error {
        EnrollError::NotASlug(_) | EnrollError::TooLong(_, _) => StatusCode::BAD_REQUEST,
        EnrollError::AlreadyAdmitted(_) | EnrollError::AlreadyDecided(_) => StatusCode::CONFLICT,
        EnrollError::UnknownRequest => StatusCode::NOT_FOUND,
        EnrollError::Storage { .. } => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_refusal(status, &error.to_string())
}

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

/// A plain-text refusal whose body says why.
///
/// Only the source-address check uses this: a `401` has a prompt to carry the
/// reason, but a refused address has nothing else to explain itself with.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> Admin {
        Admin {
            key: "0123456789abcdef".to_string(),
            signer: Signer::new("0123456789abcdef", ADMIN_COOKIE_DOMAIN),
            cookie_ttl_secs: 600,
            allow: Vec::new(),
        }
    }

    fn gated(entries: &[&str]) -> Admin {
        Admin {
            allow: parse_allow(&entries.iter().map(|e| e.to_string()).collect::<Vec<_>>()),
            ..admin()
        }
    }

    #[test]
    fn an_empty_allow_list_leaves_the_bind_address_as_the_boundary() {
        // The default: loopback bind, nothing named, everything the socket accepts
        // is admitted. This is the shape `[server.admin]` has unless the operator
        // writes `allow_from`, so it must not start refusing the page.
        let admin = admin();
        assert!(admin.admits_source("127.0.0.1".parse().unwrap()));
        assert!(admin.admits_source("192.168.100.5".parse().unwrap()));
    }

    #[test]
    fn a_named_list_admits_only_what_it_names() {
        let admin = gated(&["192.168.100.0/24", "10.0.0.0/8"]);
        assert!(admin.admits_source("192.168.100.7".parse().unwrap()));
        assert!(admin.admits_source("10.4.5.6".parse().unwrap()));
        assert!(
            !admin.admits_source("192.168.101.7".parse().unwrap()),
            "one octet outside the named /24 is outside the named /24"
        );
        assert!(!admin.admits_source("8.8.8.8".parse().unwrap()));
        assert!(
            !admin.admits_source("127.0.0.1".parse().unwrap()),
            "a named list is exhaustive: loopback is admitted only if it is named"
        );
    }

    #[test]
    fn a_v4_mapped_v6_peer_is_matched_against_v4_rules() {
        // `::ffff:192.168.100.7` is the same host as `192.168.100.7`. A dual-stack
        // socket reports the former, and an operator writing a v4 CIDR means it.
        let admin = gated(&["192.168.100.0/24"]);
        assert!(admin.admits_source("::ffff:192.168.100.7".parse().unwrap()));
        assert!(!admin.admits_source("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn an_unparseable_entry_narrows_rather_than_widens() {
        // `wsnet-config` refuses these at load time; this covers a section built in
        // code. Dropping the entry can only admit fewer peers.
        let admin = gated(&["not-a-cidr", "10.0.0.0/8"]);
        assert_eq!(admin.allow.len(), 1);
        assert!(admin.admits_source("10.1.1.1".parse().unwrap()));
        assert!(!admin.admits_source("8.8.8.8".parse().unwrap()));
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn the_administrator_key_is_not_the_gate_cookie() {
        let admin = admin();
        // A cookie this listener issued works here.
        let cookie = admin.issue_cookie(1_000);
        let pair = cookie.split(';').next().unwrap();
        assert!(admin.admits(&headers(&[("cookie", pair)]), 1_000));
        // The same expiry and tag under the gate's domain does not.
        let gate_style = Signer::new("0123456789abcdef", "gate-cookie|").tag(4_600);
        let forged = format!("{ADMIN_COOKIE}=4600.{gate_style}");
        assert!(
            !admin.admits(&headers(&[("cookie", &forged)]), 1_000),
            "a tag from another domain must not verify"
        );
    }

    #[test]
    fn the_cookie_expires() {
        let admin = admin();
        let cookie = admin.issue_cookie(1_000);
        let pair = cookie.split(';').next().unwrap();
        assert!(admin.admits(&headers(&[("cookie", pair)]), 1_599));
        assert!(!admin.admits(&headers(&[("cookie", pair)]), 1_601));
    }

    #[test]
    fn a_missing_credential_is_refused() {
        let admin = admin();
        assert!(!admin.admits(&HeaderMap::new(), 0));
        assert!(!admin.admits(&headers(&[("cookie", "wsnet_admin=1.00")]), 0));
    }

    #[test]
    fn the_state_view_carries_no_keys() {
        // The page shows the table; it must not show the credentials in it. The two
        // shapes that carry one are an admitted node (its PSK) and an approved
        // request whose PSK has not been collected yet.
        let nodes = vec![crate::enroll::EnrolledNode {
            node_id: "node-1".to_string(),
            key_id: "auto-1".to_string(),
            psk: "11".repeat(32),
            approved_at: 1,
            note: String::new(),
        }];
        let rendered = serde_json::to_string(&redacted(&nodes)).unwrap();
        assert!(!rendered.contains("psk"), "{rendered}");
        assert!(!rendered.contains(&"11".repeat(32)), "{rendered}");
        assert!(
            rendered.contains("auto-1"),
            "the key id is shown, the key is not"
        );

        let requests = vec![crate::enroll::EnrollRequest {
            request_id: "r-1".to_string(),
            node_id: "node-1".to_string(),
            platform: "linux-x86_64".to_string(),
            note: String::new(),
            created_at: 1,
            expires_at: 2,
            status: crate::enroll::RequestStatus::Approved,
            key_id: Some("auto-1".to_string()),
            psk: Some("22".repeat(32)),
        }];
        let rendered = serde_json::to_string(&redacted(&requests)).unwrap();
        assert!(!rendered.contains(&"22".repeat(32)), "{rendered}");
        assert!(rendered.contains("approved"), "{rendered}");
    }
}
