//! Decoy site and stage-uniform failure appearance (DESIGN.md §6.5, §9.1).
//!
//! §6.5 asks for a site that behaves like a site: a browsable home page, real
//! `robots.txt`/`sitemap.xml`/`favicon.ico`, and a genuine 404  "未知路径按正常
//! 站点状态码/Content-Type 处理，不统一伪造 HTTP 200".
//!
//! §9.1 then fixes what a failure must look like, *per protocol stage*:
//!
//! | stage | contract |
//! | --- | --- |
//! | HTTP not upgraded, SSE headers not sent | one deployment-appropriate HTML/JSON failure response; no auth/replay reason |
//! | WS upgraded, not yet authenticated | only valid WS public messages or a Close |
//! | SSE already started | only bounded public SSE events or a normal end |
//!
//! [`Site::failure`] takes only a [`FailureStage`], never a reason. That is the
//! point: §9.1 requires unauthenticated, expired, replayed, and binding failures
//! to be indistinguishable, so the API makes it impossible to leak the
//! distinction by accident rather than relying on every call site to be careful.
//!
//! The design is explicit that this is *not* an indistinguishability guarantee
//! "这只是减少特定错误差异，不是不可区分性保证" — so nothing here is presented
//! as one.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use wsnet_limits::{FAILURE_MAX_BODY, MAX_SITE_RESOURCE};

/// A bounded HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// `Content-Type` value.
    pub content_type: &'static str,
    /// `Cache-Control` value.
    pub cache_control: &'static str,
    /// Response body; empty for `HEAD`.
    pub body: Vec<u8>,
    /// Full length of the entity, including the body omitted for `HEAD`.
    pub content_length: usize,
}

impl Response {
    /// Builds a response whose entity is the given body.
    pub fn new(
        status: u16,
        content_type: &'static str,
        cache_control: &'static str,
        body: Vec<u8>,
    ) -> Self {
        let content_length = body.len();
        Response {
            status,
            content_type,
            cache_control,
            body,
            content_length,
        }
    }

    /// Builds a response that must not be cached.
    ///
    /// §11 requires "所有业务/profile响应 no-store"; the carrier endpoints use
    /// this, while ordinary site assets may be cached normally.
    pub fn no_store(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Response::new(status, content_type, "no-store", body)
    }

    /// Builds a `text/html` response.
    pub fn html(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Response::new(status, "text/html; charset=utf-8", "no-cache", body.into())
    }

    /// The body to actually write, given the request method.
    pub fn body_for_method(&self, method: &str) -> &[u8] {
        if method.eq_ignore_ascii_case("HEAD") {
            &[]
        } else {
            &self.body
        }
    }
}

/// How a deployment chooses to look when it fails.
///
/// [`FailureAppearance::Json`] exists for tests and for callers that embed this
/// crate; it is deliberately **not** reachable from `server.toml`, and it must
/// stay that way. `{"error":"not_found"}` is a far stronger fingerprint than any
/// HTML page: a generic "not found" document is what every web server in the world
/// returns, while a fixed-shape JSON refusal narrows the field to the handful of
/// APIs that spell it that way. A deployment that wants to be mistaken for a
/// website has to fail like a website, which means the site's own page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailureAppearance {
    /// Serve the site's own HTML 404 page, as §9.1's first option allows.
    #[default]
    Html,
    /// Serve a small JSON error body.
    ///
    /// Not configurable on purpose — see the type's documentation.
    Json,
}

/// The protocol stage a failure happened in (§9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureStage {
    /// HTTP request that was never upgraded and never started SSE.
    HttpPreAuth,
    /// WebSocket upgraded but authentication not yet successful.
    WsPreAuth,
    /// SSE response headers already sent.
    SseStarted,
}

/// A stage-appropriate failure action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageResponse {
    /// Write this HTTP response.
    Http(Response),
    /// Send a WebSocket Close with this status code (§9.1: 1000 normal, 1002
    /// protocol error).
    WsClose(u16),
    /// Send this bounded SSE comment/event and then end the stream.
    SseComment(Vec<u8>),
}

/// Errors from site construction.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SiteError {
    /// A configured resource exceeded its bound.
    #[error("site resource is {actual} bytes, limit is {limit}")]
    ResourceTooLarge {
        /// Observed size.
        actual: usize,
        /// Enforced bound.
        limit: usize,
    },
    /// A template shipped no `index.html`.
    ///
    /// Refused rather than defaulted: a deployment that chose a personality and
    /// got a blank page instead would have no way to tell that from a template it
    /// picked wrongly, and the home page is the one thing the personality exists
    /// to provide.
    #[error("site template `{0}` has no index.html")]
    MissingHome(String),
    /// A file path was not a request path.
    #[error("`{path}` is not a servable site path: {reason}")]
    BadPath {
        /// The offending path.
        path: String,
        /// Why it was refused.
        reason: &'static str,
    },
    /// A directory could not be read.
    #[error("cannot read `{path}`: {message}")]
    Io {
        /// Path that failed.
        path: String,
        /// Operating-system message.
        message: String,
    },
    /// A template file collides with a path the proxy owns.
    ///
    /// The alternative is a site that appears to serve an asset it will never be
    /// asked for, because the carrier endpoint answers first. A collision is a
    /// template bug, and it is reported as one.
    #[error("site template ships `{path}`, which the carrier endpoints own")]
    ReservedCollision {
        /// The colliding path.
        path: String,
    },
}

/// One file a site template ships.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Request path, with a leading slash.
    pub path: String,
    /// The file itself.
    pub body: Vec<u8>,
}

impl File {
    /// Builds a file from a path and its bytes.
    pub fn new(path: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        File {
            path: path.into(),
            body: body.into(),
        }
    }
}

/// One extra static file the site serves beyond its five named resources.
#[derive(Debug, Clone)]
struct StaticAsset {
    content_type: &'static str,
    cache_control: &'static str,
    body: Vec<u8>,
}

/// The deployment's public site plus its failure appearance.
#[derive(Debug, Clone)]
pub struct Site {
    /// Which personality this site is, for diagnostics and tests.
    template: &'static str,
    home: Vec<u8>,
    not_found: Vec<u8>,
    robots: Vec<u8>,
    sitemap: Vec<u8>,
    favicon: Vec<u8>,
    /// Type of the favicon. The built-in one is a GIF because that is the
    /// smallest valid icon a site can ship; a template that brings a real `.ico`
    /// gets labelled as one.
    favicon_type: &'static str,
    /// Everything else the template ships, keyed by request path.
    assets: BTreeMap<String, StaticAsset>,
    /// Paths owned by the proxy, which the site must never serve.
    reserved: BTreeSet<String>,
    appearance: FailureAppearance,
}

/// Paths the carrier endpoints own (§11's nginx example).
pub const RESERVED_PATHS: [&str; 3] = ["/m", "/api/stream", "/ws"];

impl Default for Site {
    fn default() -> Self {
        Site::builtin()
    }
}

impl Site {
    /// The built-in decoy site.
    pub fn builtin() -> Self {
        Site {
            template: "builtin",
            home: BUILTIN_HOME.to_vec(),
            not_found: BUILTIN_NOT_FOUND.to_vec(),
            // No carrier path is named here. `robots.txt` is a public document —
            // §6.5 makes the site public — and a Disallow line is an advertisement
            // to anyone who reads it. The carriers answer 404 to a crawler anyway,
            // so the only thing naming them would buy is a list of paths worth
            // trying.
            robots: b"User-agent: *\nAllow: /\n".to_vec(),
            sitemap:
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n  <url><loc>/</loc></url>\n</urlset>\n"
                    .to_vec(),
            // A 1x1 transparent GIF is a valid, if boring, favicon.
            favicon: [
                0x47u8, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
                0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01,
                0x00, 0x3b,
            ]
            .to_vec(),
            favicon_type: "image/gif",
            assets: BTreeMap::from([(
                "/style.css".to_string(),
                StaticAsset {
                    content_type: "text/css; charset=utf-8",
                    cache_control: "public, max-age=3600",
                    body: BUILTIN_STYLE.to_vec(),
                },
            )]),
            reserved: RESERVED_PATHS.iter().map(|p| p.to_string()).collect(),
            appearance: FailureAppearance::Html,
        }
    }

    /// Builds a site from a template's files.
    ///
    /// `template` is only a label, used by diagnostics and tests; the files are
    /// the site. Five paths are promoted to their own fields because they carry
    /// their own caching rules and one of them (`404.html`) is also the failure
    /// appearance, and everything else becomes a static asset served with a
    /// cache policy derived from its type.
    ///
    /// A template without `index.html` is refused: see [`SiteError::MissingHome`].
    pub fn from_files(template: &'static str, files: Vec<File>) -> Result<Self, SiteError> {
        let mut site = Site {
            template,
            ..Site::builtin()
        };
        site.assets.clear();
        let mut home = None;
        let mut not_found = None;
        for file in files {
            let path = normalize_path(&file.path)?;
            Site::check_size(file.body.len())?;
            if site.reserved.contains(&path) {
                return Err(SiteError::ReservedCollision { path });
            }
            match path.as_str() {
                "/" | "/index.html" => home = Some(file.body),
                "/404.html" => not_found = Some(file.body),
                "/robots.txt" => site.robots = file.body,
                "/sitemap.xml" => site.sitemap = file.body,
                "/favicon.ico" => {
                    site.favicon = file.body;
                    site.favicon_type = content_type_for(&path);
                }
                _ => {
                    let content_type = content_type_for(&path);
                    site.assets.insert(
                        path,
                        StaticAsset {
                            content_type,
                            cache_control: cache_for(content_type),
                            body: file.body,
                        },
                    );
                }
            }
        }
        site.home = home.ok_or(SiteError::MissingHome(template.to_string()))?;
        site.not_found = not_found.unwrap_or_else(|| BUILTIN_NOT_FOUND.to_vec());
        Ok(site)
    }

    /// Builds a site from a directory on disk.
    ///
    /// The runtime counterpart to the embedded templates: an operator who wants a
    /// site this build never anticipated points `[server.site] directory` at a
    /// tree and gets the same treatment. Files are read in sorted order so the
    /// result is reproducible, dotfiles are skipped, and every file is bounded by
    /// the same limit the embedded path enforces.
    pub fn from_dir(directory: &Path) -> Result<Self, SiteError> {
        let mut files = Vec::new();
        collect_dir(directory, "", &mut files)?;
        files.sort_by(|left, right| left.path.cmp(&right.path));
        Site::from_files("custom", files)
    }

    /// Which personality this site is.
    pub fn template(&self) -> &'static str {
        self.template
    }

    /// Whether the template ships a file at this path.
    ///
    /// The Hub asks before reserving a carrier path: a template that ships
    /// `/static/app.js` and a configuration that also claims it would otherwise
    /// produce a site whose own asset silently stopped being served.
    pub fn has_asset(&self, path: &str) -> bool {
        self.assets.contains_key(path)
    }

    /// Every static asset path the template ships, in sorted order.
    pub fn asset_paths(&self) -> impl Iterator<Item = &str> {
        self.assets.keys().map(String::as_str)
    }

    /// How many resources the site answers: the five named ones plus its assets.
    ///
    /// Reported by `wsnet hub check` because "I set a personality" and "the
    /// personality has files" are different facts, and a template that embedded
    /// nothing but its home page would otherwise look configured.
    pub fn file_count(&self) -> usize {
        self.assets.len() + 5
    }

    /// Replaces the home page, so deployments can inject their own content
    /// rather than sharing one fixed template (§6.5).
    pub fn with_home(mut self, html: impl Into<Vec<u8>>) -> Result<Self, SiteError> {
        let html = html.into();
        Self::check_size(html.len())?;
        self.home = html;
        Ok(self)
    }

    /// Replaces the 404 page.
    pub fn with_not_found(mut self, html: impl Into<Vec<u8>>) -> Result<Self, SiteError> {
        let html = html.into();
        Self::check_size(html.len())?;
        self.not_found = html;
        Ok(self)
    }

    /// Selects the failure appearance.
    pub fn with_appearance(mut self, appearance: FailureAppearance) -> Self {
        self.appearance = appearance;
        self
    }

    /// Reserves an additional path for the proxy.
    pub fn reserve_path(&mut self, path: impl Into<String>) {
        self.reserved.insert(path.into());
    }

    /// Whether the proxy owns this path.
    pub fn is_reserved(&self, path: &str) -> bool {
        self.reserved.contains(path)
    }

    /// Whether the site has a resource at this path.
    ///
    /// The same decision [`Site::route`] makes, without building the response:
    /// the gate asks this on every request that arrives without a credential, and
    /// cloning the home page to answer a yes/no question would charge the site's
    /// own memory budget for a stranger's probe.
    ///
    /// An unknown path is **not** served — it is a 404, and it takes the failure
    /// appearance rather than this path, because an unauthenticated 404 must stay
    /// `no-store` while the site's own 404 page is a normal cacheable document.
    pub fn serves(&self, path: &str) -> bool {
        let path = strip_query(path);
        if self.is_reserved(path) {
            return false;
        }
        matches!(
            path,
            "/" | "/index.html" | "/robots.txt" | "/sitemap.xml" | "/favicon.ico"
        ) || self.assets.contains_key(path)
    }

    fn check_size(actual: usize) -> Result<(), SiteError> {
        if actual > MAX_SITE_RESOURCE {
            return Err(SiteError::ResourceTooLarge {
                actual,
                limit: MAX_SITE_RESOURCE,
            });
        }
        Ok(())
    }

    /// The deployment's 404 page, as a response.
    ///
    /// The same page [`Site::route`] answers an unknown path with. It is exposed
    /// separately because a route that owns its own namespace (the Hub's
    /// `/portal/` mount, say) needs the page without going through path routing —
    /// and a 404 for "not in that namespace" must look like every other 404 this
    /// deployment serves, not like the pre-authentication failure appearance.
    ///
    /// `no-store`, and that is a decision about uniformity rather than freshness.
    /// The deployment's refusals are produced in two places — this page for a path
    /// the site lacks, and [`Site::failure`] for everything the proxy refused — and
    /// a stranger must not be able to tell which one answered. The failure
    /// appearance is already `no-store` (§9.2: a cached failure outlives the
    /// condition that produced it), so a cacheable 404 here would be the one
    /// header that separates "no such page" from "no such page, and also this is
    /// not a plain website". Nothing is lost: the site's own resources are fixed at
    /// build time and cached by their own headers.
    pub fn not_found_page(&self) -> Response {
        Response::no_store(404, "text/html; charset=utf-8", self.not_found.clone())
    }

    /// Routes a public request by path.
    ///
    /// Returns `None` for a reserved path: the proxy handles it, and it must not
    /// be answered by the site even if it looks like an unknown page.
    ///
    /// There is no `method` parameter because routing does not depend on it. The
    /// returned [`Response`] always carries the full entity; the caller writes
    /// [`Response::body_for_method`], so HEAD handling lives in exactly one place
    /// instead of being applied here and then repeated by every transport.
    pub fn route(&self, path: &str) -> Option<Response> {
        let path = strip_query(path);
        if self.is_reserved(path) {
            return None;
        }
        Some(match path {
            "/" | "/index.html" => Response::html(200, self.home.clone()),
            "/robots.txt" => Response::new(
                200,
                "text/plain; charset=utf-8",
                "public, max-age=3600",
                self.robots.clone(),
            ),
            "/sitemap.xml" => Response::new(
                200,
                "application/xml",
                "public, max-age=3600",
                self.sitemap.clone(),
            ),
            "/favicon.ico" => Response::new(
                200,
                self.favicon_type,
                "public, max-age=86400",
                self.favicon.clone(),
            ),
            _ => match self.assets.get(path) {
                Some(asset) => Response::new(
                    200,
                    asset.content_type,
                    asset.cache_control,
                    asset.body.clone(),
                ),
                None => self.not_found_page(),
            },
        })
    }

    /// The stage-appropriate failure action.
    ///
    /// Deliberately takes no reason: see the module docs.
    pub fn failure(&self, stage: FailureStage) -> StageResponse {
        match stage {
            FailureStage::HttpPreAuth => StageResponse::Http(self.failure_response()),
            // §9.1: after an upgrade only WS frames or a Close are legal.
            FailureStage::WsPreAuth => StageResponse::WsClose(1000),
            // §9.1: after SSE headers only public bounded events are legal.
            FailureStage::SseStarted => StageResponse::SseComment(b": ok\n\n".to_vec()),
        }
    }

    fn failure_response(&self) -> Response {
        let body = match self.appearance {
            FailureAppearance::Html => self.not_found.clone(),
            FailureAppearance::Json => br#"{"error":"not_found"}"#.to_vec(),
        };
        // §9.2 caps the unauthenticated failure appearance at 16 KiB.
        let body = if body.len() > FAILURE_MAX_BODY {
            body[..FAILURE_MAX_BODY].to_vec()
        } else {
            body
        };
        let content_type = match self.appearance {
            FailureAppearance::Html => "text/html; charset=utf-8",
            FailureAppearance::Json => "application/json",
        };
        // A failure must not be cacheable, or a stale 404 would outlive the
        // condition that produced it.
        Response::new(404, content_type, "no-store", body)
    }
}

fn strip_query(path: &str) -> &str {
    match path.split_once('?') {
        Some((path, _)) => path,
        None => path,
    }
}

/// The `Content-Type` a browser must see for a site file.
///
/// One table, used by both the embedded templates (which carry no type of their
/// own) and [`Site::from_dir`]. Two tables would drift, and the drift would show
/// up as a stylesheet the browser refuses to apply.
pub fn content_type_for(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "gif" => "image/gif",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// How long a browser may keep a static asset.
///
/// Images are the expensive ones to re-fetch and the least likely to change, so
/// they get a day; everything else gets an hour. The home page and the 404 page
/// are excluded from caching by [`Response::html`], because they are the two
/// responses that say something about the deployment's current state.
fn cache_for(content_type: &str) -> &'static str {
    if content_type.starts_with("image/") {
        "public, max-age=86400"
    } else {
        "public, max-age=3600"
    }
}

/// Turns a template file path into a request path.
///
/// The point is not tidiness: a path that could escape the template's own
/// namespace would make the site serve something the template never shipped, and
/// the embedded table has no `..` to begin with. Refusing one here keeps the
/// on-disk loader and the embedded loader honest about the same rule.
fn normalize_path(path: &str) -> Result<String, SiteError> {
    let path = path.replace('\\', "/");
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(SiteError::BadPath {
            path,
            reason: "empty",
        });
    }
    if trimmed
        .split('/')
        .any(|part| part == ".." || part == "." || part.is_empty())
    {
        return Err(SiteError::BadPath {
            path,
            reason: "`.` and `..` are not part of a request path",
        });
    }
    Ok(format!("/{trimmed}"))
}

/// Reads `directory` into [`File`]s, recursively.
fn collect_dir(directory: &Path, prefix: &str, out: &mut Vec<File>) -> Result<(), SiteError> {
    let entries = std::fs::read_dir(directory).map_err(|error| SiteError::Io {
        path: directory.display().to_string(),
        message: error.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| SiteError::Io {
            path: directory.display().to_string(),
            message: error.to_string(),
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let child = format!("{prefix}/{name}");
        if path.is_dir() {
            collect_dir(&path, &child, out)?;
            continue;
        }
        let body = std::fs::read(&path).map_err(|error| SiteError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        out.push(File::new(child, body));
    }
    Ok(())
}

const BUILTIN_HOME: &[u8] = b"<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Home</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n</head>\n<body>\n<main>\n<h1>Home</h1>\n<p>This site is up.</p>\n</main>\n</body>\n</html>\n";

const BUILTIN_NOT_FOUND: &[u8] = b"<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Not Found</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n</head>\n<body>\n<main>\n<h1>404 Not Found</h1>\n<p>The requested resource is not available.</p>\n</main>\n</body>\n</html>\n";

/// The built-in site's stylesheet.
///
/// The page links it, so the site has to serve it: a home page whose own
/// `<link rel=stylesheet>` is a 404 is the smallest possible version of "this
/// deployment is not what it says it is", and since §6.5 made the site public that
/// 404 is now the first thing a visitor's browser asks for.
const BUILTIN_STYLE: &[u8] = b":root{color-scheme:light dark}\n\
body{margin:0;background:#fbfaf6;color:#16181d;\n\
font:16px/1.6 ui-sans-serif,system-ui,-apple-system,\"Segoe UI\",sans-serif}\n\
main{max-width:34rem;margin:18vh auto 0;padding:0 1.5rem}\n\
h1{margin:0 0 .5rem;font-size:1.6rem;font-weight:600;letter-spacing:-.01em}\n\
p{margin:0;color:#5b6270}\n\
@media (prefers-color-scheme:dark){body{background:#111417;color:#e6e9ee}p{color:#8b95a3}}\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_routes_the_expected_resources() {
        let site = Site::builtin();
        assert_eq!(site.route("/").unwrap().status, 200);
        assert_eq!(site.route("/index.html").unwrap().status, 200);
        assert_eq!(
            site.route("/robots.txt").unwrap().content_type,
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            site.route("/sitemap.xml").unwrap().content_type,
            "application/xml"
        );
        assert_eq!(
            site.route("/favicon.ico").unwrap().content_type,
            "image/gif"
        );
    }

    /// §6.5: unknown paths get a real 404, not a faked 200.
    #[test]
    fn unknown_paths_are_404_not_200() {
        let site = Site::builtin();
        let response = site.route("/no/such/page").unwrap();
        assert_eq!(response.status, 404);
        assert_eq!(response.content_type, "text/html; charset=utf-8");
    }

    /// Reserved carrier paths must never be answered by the site, even though
    /// they are not files on disk.
    #[test]
    fn reserved_paths_are_not_served_by_the_site() {
        let site = Site::builtin();
        for path in RESERVED_PATHS {
            assert!(site.is_reserved(path), "{path} should be reserved");
            assert!(
                site.route(path).is_none(),
                "{path} must be handled by the proxy, not the site"
            );
        }
        // A profile path can be reserved as well.
        let mut site = Site::builtin();
        site.reserve_path("/static/app.html");
        assert!(site.route("/static/app.html").is_none());
    }

    #[test]
    fn query_strings_do_not_change_routing() {
        let site = Site::builtin();
        assert_eq!(site.route("/robots.txt?v=2").unwrap().status, 200);
        assert_eq!(site.route("/nope?x=1").unwrap().status, 404);
    }

    #[test]
    fn head_omits_the_body_but_keeps_the_length() {
        let site = Site::builtin();
        let response = site.route("/").unwrap();
        // The entity is intact; only the writer decides what a HEAD sends.
        assert!(response.content_length > 0);
        assert_eq!(response.body.len(), response.content_length);
        assert!(response.body_for_method("HEAD").is_empty());
        assert_eq!(
            response.body_for_method("GET").len(),
            response.content_length
        );
    }

    /// §9.1: every pre-auth failure looks the same, because the API cannot
    /// express a reason.
    #[test]
    fn pre_auth_failures_are_identical_regardless_of_cause() {
        let site = Site::builtin();
        let first = site.failure(FailureStage::HttpPreAuth);
        // There is no way to ask for "expired" or "replayed" separately.
        for _ in 0..8 {
            assert_eq!(site.failure(FailureStage::HttpPreAuth), first);
        }
        match first {
            StageResponse::Http(response) => {
                assert_eq!(response.status, 404);
                assert!(!String::from_utf8_lossy(&response.body).contains("auth"));
                assert_eq!(response.cache_control, "no-store");
            }
            other => panic!("expected an HTTP failure, got {other:?}"),
        }
    }

    /// §9.1: after a WS upgrade only frames or a Close are legal, never HTML.
    #[test]
    fn ws_stage_failures_use_close_not_html() {
        let site = Site::builtin();
        assert_eq!(
            site.failure(FailureStage::WsPreAuth),
            StageResponse::WsClose(1000)
        );
    }

    /// §9.1: after SSE has started, only bounded events are legal.
    #[test]
    fn sse_stage_failures_use_events_not_status_codes() {
        let site = Site::builtin();
        match site.failure(FailureStage::SseStarted) {
            StageResponse::SseComment(bytes) => {
                let text = String::from_utf8(bytes).unwrap();
                assert!(text.starts_with(':'), "must be an SSE comment: {text}");
                assert!(text.ends_with("\n\n"), "must terminate the event: {text}");
            }
            other => panic!("expected an SSE event, got {other:?}"),
        }
    }

    #[test]
    fn json_appearance_is_selectable() {
        let site = Site::builtin().with_appearance(FailureAppearance::Json);
        match site.failure(FailureStage::HttpPreAuth) {
            StageResponse::Http(response) => {
                assert_eq!(response.content_type, "application/json");
                assert!(String::from_utf8_lossy(&response.body).contains("not_found"));
            }
            other => panic!("expected an HTTP failure, got {other:?}"),
        }
    }

    /// §9.2: the failure appearance is bounded.
    #[test]
    fn failure_body_is_bounded() {
        let site = Site::builtin()
            .with_not_found(vec![b'x'; FAILURE_MAX_BODY + 5_000])
            .unwrap();
        match site.failure(FailureStage::HttpPreAuth) {
            StageResponse::Http(response) => {
                assert_eq!(response.body.len(), FAILURE_MAX_BODY);
            }
            other => panic!("expected an HTTP failure, got {other:?}"),
        }
    }

    /// §6.5: content is injectable, so instances need not share one template.
    #[test]
    fn home_content_can_be_injected() {
        let site = Site::builtin()
            .with_home(b"<html>custom</html>".to_vec())
            .unwrap();
        let response = site.route("/").unwrap();
        assert_eq!(response.body, b"<html>custom</html>");
    }

    #[test]
    fn oversized_injected_resources_are_rejected() {
        assert!(matches!(
            Site::builtin().with_home(vec![b'x'; MAX_SITE_RESOURCE + 1]),
            Err(SiteError::ResourceTooLarge { .. })
        ));
        assert!(matches!(
            Site::builtin().with_not_found(vec![b'x'; MAX_SITE_RESOURCE + 1]),
            Err(SiteError::ResourceTooLarge { .. })
        ));
    }

    /// Ordinary site assets may be cached; the failure page must not be.
    #[test]
    fn caching_policy_differs_between_assets_and_failures() {
        let site = Site::builtin();
        assert!(site
            .route("/robots.txt")
            .unwrap()
            .cache_control
            .contains("max-age"));
        match site.failure(FailureStage::HttpPreAuth) {
            StageResponse::Http(response) => assert_eq!(response.cache_control, "no-store"),
            other => panic!("expected an HTTP failure, got {other:?}"),
        }
    }

    #[test]
    fn favicon_is_a_gif() {
        let site = Site::builtin();
        let response = site.route("/favicon.ico").unwrap();
        assert!(response.body.starts_with(b"GIF89a"));
    }

    /// The built-in page links a stylesheet, so the built-in site serves one.
    ///
    /// A public home page whose own `<link rel=stylesheet>` answers 404 is the
    /// smallest possible way for a deployment to contradict itself, and §6.5 made
    /// that 404 the first thing a visitor's browser asks for.
    #[test]
    fn the_builtin_page_links_a_stylesheet_it_actually_serves() {
        let site = Site::builtin();
        let home = String::from_utf8(site.route("/").unwrap().body).unwrap();
        assert!(home.contains(r#"href="/style.css""#), "{home}");
        let css = site.route("/style.css").expect("the home page links it");
        assert_eq!(css.status, 200);
        assert_eq!(css.content_type, "text/css; charset=utf-8");
        assert!(site.serves("/style.css"));
        // And the 404 page is styled by the same sheet.
        let missing = String::from_utf8(site.route("/nope").unwrap().body).unwrap();
        assert!(missing.contains(r#"href="/style.css""#), "{missing}");
    }

    /// The site is public (§6.5), so `robots.txt` must not name the carrier paths:
    /// a Disallow line is a published list of paths worth trying, and the carriers
    /// answer a crawler with a 404 regardless.
    #[test]
    fn robots_does_not_name_the_carrier_paths() {
        let site = Site::builtin();
        let text = String::from_utf8(site.route("/robots.txt").unwrap().body).unwrap();
        for path in RESERVED_PATHS {
            assert!(
                !text.contains(path),
                "robots.txt must not advertise {path}: {text}"
            );
        }
    }

    /// The gate's question, answered without building a response.
    #[test]
    fn serves_agrees_with_route_about_what_the_site_has() {
        let site = Site::from_files("forum", template()).unwrap();
        for path in [
            "/",
            "/index.html",
            "/style.css",
            "/static/app.js",
            "/robots.txt",
        ] {
            assert!(site.serves(path), "{path} is a resource");
            assert!(site.route(path).is_some(), "{path} routes");
        }
        for path in ["/nope", "/ws", "/m", "/api/stream"] {
            assert!(!site.serves(path), "{path} is not a resource");
        }
        // Query strings do not change the answer, and the 404 page is a document
        // rather than a resource with a path of its own.
        assert!(site.serves("/style.css?v=2"));
        assert!(!site.serves("/404.html"));
    }

    // -----------------------------------------------------------------------
    // Templates (§6.5's personalities)
    // -----------------------------------------------------------------------

    fn template() -> Vec<File> {
        vec![
            File::new("/index.html", "<html>forum</html>"),
            File::new("/404.html", "<html>gone</html>"),
            File::new("/style.css", "body{}"),
            File::new("/static/app.js", "console.log(1)"),
            File::new("/img/logo.svg", "<svg/>"),
        ]
    }

    #[test]
    fn a_template_becomes_a_site() {
        let site = Site::from_files("forum", template()).unwrap();
        assert_eq!(site.template(), "forum");
        assert_eq!(site.route("/").unwrap().body, b"<html>forum</html>");
        assert_eq!(site.route("/index.html").unwrap().status, 200);
        // Its own 404 page, not the built-in one.
        let missing = site.route("/nope").unwrap();
        assert_eq!(missing.status, 404);
        assert_eq!(missing.body, b"<html>gone</html>");
        // Assets carry the type their extension implies.
        let script = site.route("/static/app.js").unwrap();
        assert_eq!(script.status, 200);
        assert_eq!(script.content_type, "text/javascript; charset=utf-8");
        assert_eq!(
            site.route("/img/logo.svg").unwrap().content_type,
            "image/svg+xml"
        );
        // And the paths are enumerable, which is what the Hub uses to detect a
        // collision with a carrier path.
        let paths: Vec<&str> = site.asset_paths().collect();
        assert_eq!(paths, ["/img/logo.svg", "/static/app.js", "/style.css"]);
        assert!(site.has_asset("/style.css"));
        assert!(!site.has_asset("/404.html"));
    }

    #[test]
    fn a_template_without_a_home_page_is_refused() {
        let files = vec![File::new("/style.css", "body{}")];
        assert_eq!(
            Site::from_files("forum", files).unwrap_err(),
            SiteError::MissingHome("forum".to_string())
        );
    }

    #[test]
    fn a_template_may_not_ship_a_carrier_path() {
        let files = vec![
            File::new("/index.html", "<html/>"),
            File::new("/ws", "not a carrier"),
        ];
        assert_eq!(
            Site::from_files("forum", files).unwrap_err(),
            SiteError::ReservedCollision {
                path: "/ws".to_string()
            }
        );
    }

    #[test]
    fn template_paths_cannot_escape_their_namespace() {
        for bad in ["", "/", "../etc/passwd", "/a/../b", "/a//b", "./x"] {
            let files = vec![File::new("/index.html", "<html/>"), File::new(bad, "x")];
            assert!(
                matches!(
                    Site::from_files("forum", files).unwrap_err(),
                    SiteError::BadPath { .. }
                ),
                "`{bad}` should not be a request path"
            );
        }
    }

    #[test]
    fn a_reserved_path_wins_over_an_asset() {
        // Not a template concern any more (from_files refuses the collision), but
        // the ordering still matters for paths the Hub reserves afterwards.
        let mut site = Site::from_files("forum", template()).unwrap();
        site.reserve_path("/static/app.js");
        assert!(site.route("/static/app.js").is_none());
    }

    #[test]
    fn oversized_template_files_are_rejected() {
        let files = vec![
            File::new("/index.html", "<html/>"),
            File::new("/big.css", vec![b'x'; MAX_SITE_RESOURCE + 1]),
        ];
        assert!(matches!(
            Site::from_files("forum", files),
            Err(SiteError::ResourceTooLarge { .. })
        ));
    }

    #[test]
    fn a_directory_becomes_the_same_site() {
        let dir = std::env::temp_dir().join(format!(
            "wsnet-site-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("static")).unwrap();
        std::fs::write(dir.join("index.html"), "<html>disk</html>").unwrap();
        std::fs::write(dir.join("404.html"), "<html>gone</html>").unwrap();
        std::fs::write(dir.join("static/app.js"), "console.log(2)").unwrap();
        // Dotfiles are not part of a site.
        std::fs::write(dir.join(".hidden"), "x").unwrap();

        let site = Site::from_dir(&dir).unwrap();
        assert_eq!(site.template(), "custom");
        assert_eq!(site.route("/").unwrap().body, b"<html>disk</html>");
        assert_eq!(site.route("/nope").unwrap().body, b"<html>gone</html>");
        assert_eq!(
            site.route("/static/app.js").unwrap().content_type,
            "text/javascript; charset=utf-8"
        );
        assert_eq!(site.asset_paths().collect::<Vec<_>>(), ["/static/app.js"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_directory_is_an_io_error() {
        let missing = std::env::temp_dir().join("wsnet-site-does-not-exist-here");
        assert!(matches!(
            Site::from_dir(&missing),
            Err(SiteError::Io { .. })
        ));
    }

    #[test]
    fn content_types_cover_what_a_site_ships() {
        assert_eq!(content_type_for("/a.html"), "text/html; charset=utf-8");
        assert_eq!(content_type_for("/a.css"), "text/css; charset=utf-8");
        assert_eq!(content_type_for("/a.ICO"), "image/x-icon");
        assert_eq!(content_type_for("/a.woff2"), "font/woff2");
        assert_eq!(content_type_for("/a.unknown"), "application/octet-stream");
        assert_eq!(
            content_type_for("/no-extension"),
            "application/octet-stream"
        );
    }
}
