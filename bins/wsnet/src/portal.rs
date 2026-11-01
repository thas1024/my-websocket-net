//! `wsnet portal` — serve the browser portal from this binary.
//!
//! The portal is a pure static site (wasm core + `main.js` + the MV3
//! extension), and since the Hub is the distribution point it is **compiled into
//! the binary** (`crates/wsnet-hub/build.rs`). So a release needs no Python, no
//! nginx, and no `portal/` directory to run it: this module is the whole server,
//! and `--dir` exists only to point it at a checkout while developing.
//!
//! Two things it adds over `python -m http.server`:
//!
//! * **`/bootstrap.json`** — the connection parameters (`hub`, `key_id`,
//!   `node_id`, `psk`) read from `client.toml`, so the page opens already
//!   connected instead of asking a person to paste a 64-character hex key. It
//!   is served **only to loopback peers** and never cached; the page clears the
//!   URL after reading it, so the key never lands in browser history.
//! * **It is the shipped binary.** No interpreter, no extra file to explain.
//!
//! Deliberately minimal: GET/HEAD only, no directory listing, no range
//! requests, `..` refused. This is a local convenience server for a portal that
//! holds a PSK — it must never be exposed to a network.

use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// Connection parameters handed to the page through `/bootstrap.json`.
pub struct Prefill {
    /// Absolute Hub base URL (`https://host:8443`).
    pub hub: String,
    /// Key identifier registered for this node.
    pub key_id: String,
    /// Node identity registered on the Hub.
    pub node_id: String,
    /// The node's pre-shared key, hex.
    pub psk: String,
    /// Optional service this browser publishes as an exit node.
    pub exit_service: String,
    /// Services the page should publish, one `kind:name[:target]` each.
    ///
    /// Same compact form the page's `#svc=` fragment uses, so the CLI and a
    /// hand-written link cannot disagree about what a catalogue entry is.
    pub services: Vec<String>,
}

/// Everything `wsnet portal` needs to run.
pub struct Options {
    /// Serve the portal from this directory instead of the compiled-in copy.
    ///
    /// `None` is the normal case: the assets are in the binary. This exists for
    /// working on the page, where recompiling the binary per keystroke would be
    /// absurd.
    pub dir: Option<PathBuf>,
    /// Loopback address to bind.
    pub listen: SocketAddr,
    /// Connection parameters for `/bootstrap.json`; `None` disables it.
    pub prefill: Option<Prefill>,
    /// Open the default browser at the portal URL.
    pub open: bool,
}

/// Where the bytes come from.
enum Root {
    /// The asset table compiled into the binary.
    Bundled,
    /// A directory on disk (development).
    Dir(PathBuf),
}

/// Serves the portal until interrupted.
pub async fn serve(options: Options) -> anyhow::Result<()> {
    let root = match options.dir {
        Some(dir) => {
            let dir = dir
                .canonicalize()
                .with_context(|| format!("resolving portal directory {}", dir.display()))?;
            if !dir.join("index.html").is_file() {
                bail!(
                    "{} does not look like the portal (no index.html); pass --dir",
                    dir.display()
                );
            }
            Root::Dir(dir)
        }
        // No `--dir`: use what the build put inside the binary. A build that
        // carried no portal (a checkout where the wasm was never built) falls
        // back to the source tree so `wsnet portal` still works while developing.
        None if wsnet_hub::assets::is_bundled() => Root::Bundled,
        None => match default_dir() {
            Some(dir) => Root::Dir(dir),
            None => bail!(
                "this build carries no portal and no `web/portal` was found; \
                 run `bash scripts/build-wasm.sh` and rebuild, or pass --dir"
            ),
        },
    };
    // The portal holds the PSK and can drive arbitrary fetches through the exit
    // arm, so binding it anywhere but loopback is refused rather than warned
    // about (DESIGN.md section 9.3's default-deny posture).
    if !options.listen.ip().is_loopback() {
        bail!(
            "refusing to bind {} — the portal carries a PSK and may only listen on loopback",
            options.listen
        );
    }

    let listener = TcpListener::bind(options.listen)
        .await
        .with_context(|| format!("binding {}", options.listen))?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}/");
    println!("portal      : {url}");
    match &root {
        Root::Bundled => println!("serving     : compiled into this binary"),
        Root::Dir(dir) => println!("serving     : {}", display_path(dir)),
    }
    match &options.prefill {
        Some(prefill) => println!(
            "bootstrap   : /bootstrap.json (hub {}, node {}, key {})",
            prefill.hub, prefill.node_id, prefill.key_id
        ),
        None => println!("bootstrap   : off — connect from the page"),
    }
    println!("stop        : Ctrl-C");

    if options.open {
        if let Err(error) = open_browser(&url) {
            eprintln!("could not open a browser ({error}); open {url} yourself");
        }
    }

    let root = Arc::new(root);
    let prefill = options.prefill.map(Arc::new);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // One refused connection must not stop the portal.
                eprintln!("accept failed: {error}");
                continue;
            }
        };
        let root = Arc::clone(&root);
        let prefill = prefill.clone();
        tokio::spawn(async move {
            let _ = handle(stream, peer, &root, prefill.as_deref()).await;
        });
    }
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    root: &Root,
    prefill: Option<&Prefill>,
) -> anyhow::Result<()> {
    let mut buffer = vec![0u8; 8 * 1024];
    let mut filled = 0;
    loop {
        let read = stream.read(&mut buffer[filled..]).await?;
        if read == 0 {
            return Ok(());
        }
        filled += read;
        if buffer[..filled]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            break;
        }
        if filled == buffer.len() {
            return respond(
                &mut stream,
                431,
                "text/plain; charset=utf-8",
                b"header too large",
            )
            .await;
        }
    }

    let head = String::from_utf8_lossy(&buffer[..filled]);
    let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or("/");
    if !matches!(method, "GET" | "HEAD") {
        return respond(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            b"only GET and HEAD are served",
        )
        .await;
    }
    let head_only = method == "HEAD";
    let path = target.split(['?', '#']).next().unwrap_or("/");

    // The one dynamic route. Loopback-only, and only when the operator asked for
    // it: it carries the PSK.
    if path == "/bootstrap.json" {
        let Some(prefill) = prefill else {
            return respond(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                b"no bootstrap",
            )
            .await;
        };
        if !peer.ip().is_loopback() {
            return respond(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                b"bootstrap is loopback-only",
            )
            .await;
        }
        let services: Vec<String> = prefill.services.iter().map(|spec| json(spec)).collect();
        let body = format!(
            r#"{{"hub":{},"key_id":{},"node_id":{},"psk":{},"exit_service":{},"services":[{}]}}"#,
            json(&prefill.hub),
            json(&prefill.key_id),
            json(&prefill.node_id),
            json(&prefill.psk),
            json(&prefill.exit_service),
            services.join(",")
        );
        return respond(
            &mut stream,
            200,
            "application/json; charset=utf-8",
            body.as_bytes(),
        )
        .await;
    }

    let Some(relative) = safe_relative(path) else {
        return respond(&mut stream, 400, "text/plain; charset=utf-8", b"bad path").await;
    };

    // The compiled-in copy first: that is what a release has, and it is a fixed
    // table, so nothing outside it can be named.
    if let Root::Bundled = root {
        let name = path.trim_start_matches('/');
        return match wsnet_hub::assets::find(name) {
            Some(asset) => {
                respond_bytes(&mut stream, 200, asset.content_type, asset.bytes, head_only).await
            }
            None => {
                respond(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"not part of the compiled-in portal",
                )
                .await
            }
        };
    }

    let Root::Dir(dir) = root else {
        unreachable!("the bundled case returned above");
    };
    let mut file = dir.join(&relative);
    if file.is_dir() {
        file = file.join("index.html");
    }
    match tokio::fs::read(&file).await {
        Ok(body) => {
            let content_type = mime_of(&file);
            respond_bytes(&mut stream, 200, content_type, &body, head_only).await
        }
        Err(_) => {
            // A single-page-style fallback keeps a typo from looking like a
            // broken deployment, but only for paths with no extension.
            let index = dir.join("index.html");
            match (file.extension().is_none(), tokio::fs::read(&index).await) {
                (true, Ok(body)) => {
                    respond_bytes(
                        &mut stream,
                        200,
                        "text/html; charset=utf-8",
                        &body,
                        head_only,
                    )
                    .await
                }
                _ => {
                    respond(
                        &mut stream,
                        404,
                        "text/plain; charset=utf-8",
                        b"not found in the portal directory",
                    )
                    .await
                }
            }
        }
    }
}

/// A path without Windows' verbatim prefix, for printing.
fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

/// Rejects anything that could escape the portal directory.
fn safe_relative(path: &str) -> Option<PathBuf> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::from("index.html"));
    }
    let candidate = Path::new(trimmed);
    for component in candidate.components() {
        match component {
            Component::Normal(_) => {}
            _ => return None,
        }
    }
    Some(candidate.to_path_buf())
}

fn mime_of(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        // A wrong type here makes `instantiateStreaming` refuse the module.
        "wasm" => "application/wasm",
        "json" | "map" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn respond(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    respond_bytes(stream, status, content_type, body, false).await
}

async fn respond_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> anyhow::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    stream.write_all(&head).await?;
    head.clear();
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Minimal JSON string escaping — the values are URLs, slugs and hex keys, so
/// this only has to be correct, not general.
fn json(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Opens `url` with the platform's default handler.
fn open_browser(url: &str) -> anyhow::Result<()> {
    let (program, arguments): (&str, &[&str]) = if cfg!(target_os = "windows") {
        ("cmd", &["/C", "start", ""])
    } else if cfg!(target_os = "macos") {
        ("open", &[])
    } else {
        ("xdg-open", &[])
    };
    let mut command = std::process::Command::new(program);
    command.args(arguments);
    command.arg(url);
    command
        .spawn()
        .with_context(|| format!("launching {program}"))?;
    Ok(())
}

/// The loopback address a `--listen` value resolves to, defaulting to
/// `127.0.0.1:8080`.
pub fn parse_listen(value: &str) -> anyhow::Result<SocketAddr> {
    value
        .parse::<SocketAddr>()
        .with_context(|| format!("`{value}` is not an ip:port address"))
}

/// The portal directory shipped next to the binary, if it is there.
///
/// A release lays the portal out beside the executable (`<exe>/portal`); a
/// development checkout keeps it under `web/portal`. Returning `None` lets the
/// caller produce one clear error instead of a stack of path guesses.
pub fn default_dir() -> Option<PathBuf> {
    if let Ok(from_env) = std::env::var("WSNET_PORTAL_DIR") {
        let path = PathBuf::from(from_env);
        if path.join("index.html").is_file() {
            return Some(path);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let base = exe.parent()?;
    [base.join("portal"), base.join("../../web/portal")]
        .into_iter()
        .find(|candidate| candidate.join("index.html").is_file())
}
