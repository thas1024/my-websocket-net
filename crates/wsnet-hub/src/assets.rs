//! The deployment's own files, compiled into the Hub.
//!
//! A wsnet deployment ships exactly one file: the `wsnet` binary. Everything a
//! client needs in order to join — the browser portal, its wasm protocol core,
//! the browser extension, and the client binary itself — is served *by* the Hub
//! that binary runs, so there is nothing else to download, copy, or keep in sync
//! between the Hub and its users.
//!
//! Three properties follow from that, and each one is a design decision rather
//! than an implementation detail:
//!
//! * **Assets are a fixed table, not a directory.** [`find`] looks a path up in a
//!   `&'static [Asset]` generated at build time by this crate's `build.rs`, so a
//!   request can never name a file the build did not put there. There is no
//!   document root, no `..` to traverse, and no symlink to follow — the usual
//!   static-file vulnerabilities are absent because the mechanism is absent.
//! * **Bodies are shared, not copied.** Every response body is a `&'static [u8]`
//!   inside the binary's own pages, handed out as `Bytes::from_static`. Serving a
//!   12 MiB download allocates nothing; the entry budget charges a slot, not
//!   bytes.
//! * **The client binary is this binary.** [`host_executable`] reads the running
//!   image from disk once, so `/download/` hands out the same file that is
//!   serving it. A Hub operator cannot accidentally distribute a client that
//!   speaks a different protocol version than the Hub it talks to.
//!
//! Whether these routes exist at all is the operator's choice
//! (`server.portal`, see [`wsnet_config::ServerSection`]): a Hub that serves a
//! browser client is, by that very fact, not a plain decoy site (DESIGN.md §6.5).

use std::borrow::Cow;
use std::sync::OnceLock;

/// One file the Hub serves from its own binary.
#[derive(Debug, PartialEq, Eq)]
pub struct Asset {
    /// Path relative to the mount point, e.g. `portal/index.html`.
    pub path: &'static str,
    /// `Content-Type` the browser must see.
    pub content_type: &'static str,
    /// The file itself.
    pub bytes: &'static [u8],
}

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

/// One file of a site template, compiled into the Hub.
///
/// No `content_type`: a site file's type follows its extension, and the one table
/// that decides that lives in `wsnet-site`. Two tables would drift, and the drift
/// would show up as a stylesheet a browser refuses to apply.
#[derive(Debug, PartialEq, Eq)]
pub struct SiteFile {
    /// Which template this file belongs to, e.g. `forum`.
    pub template: &'static str,
    /// Request path inside that template, e.g. `/style.css`.
    pub path: &'static str,
    /// The file itself.
    pub bytes: &'static [u8],
}

/// The template names this build carries, sorted.
pub fn site_templates() -> &'static [&'static str] {
    SITE_TEMPLATES
}

/// The files of `template`, or `None` when this build does not carry it.
///
/// `None` is not "an empty site": the Hub refuses to start on it, because a
/// deployment that asked for a personality and silently got the built-in one
/// would look configured and behave unconfigured.
pub fn site_files(template: &str) -> Option<Vec<wsnet_site::File>> {
    let mut files = Vec::new();
    for file in SITE_FILES {
        if file.template == template {
            files.push(wsnet_site::File::new(file.path, file.bytes));
        }
    }
    if files.is_empty() {
        None
    } else {
        Some(files)
    }
}

/// The page a browser gets at `/portal/`.
pub const PORTAL_INDEX: &str = "portal/index.html";

/// Where the portal is mounted.
pub const PORTAL_MOUNT: &str = "/portal/";

/// Where the downloads are listed.
pub const DOWNLOAD_MOUNT: &str = "/download/";

/// The page a browser gets at the management listener's `/`.
pub const ADMIN_INDEX: &str = "admin/index.html";

/// The path the extension archive is served at.
pub const EXTENSION_PATH: &str = "/download/extension.zip";

/// The path the client binary is served at.
pub const CLIENT_PATH: &str = "/download/wsnet";

/// Whether this build carries a portal at all.
///
/// A build without `web/portal` (see `build.rs`) still answers the routes, but
/// with a 404 and a log line rather than an empty page, because "the portal is
/// missing" and "the portal is broken" must not look the same to a person
/// debugging a deployment.
pub fn is_bundled() -> bool {
    !ASSETS.is_empty()
}

/// Looks a path up in the bundled table.
///
/// `path` is the part after the mount point (`""` and `"/"` mean the index).
/// Returns `None` for anything the build did not embed, which is every path a
/// request could otherwise use to escape.
pub fn find(path: &str) -> Option<&'static Asset> {
    let path = normalize(path)?;
    // The table is keyed `portal/...`, so a lookup is always inside the portal
    // subtree: `../etc/passwd` is rejected by `normalize` before it can be
    // joined, and nothing outside the table can be named at all.
    let key: Cow<'_, str> = if path.is_empty() {
        Cow::Borrowed(PORTAL_INDEX)
    } else {
        Cow::Owned(format!("portal/{path}"))
    };
    ASSETS.iter().find(|asset| asset.path == key.as_ref())
}

/// Looks a path up in the management page's own subtree.
///
/// Deliberately a separate table walk rather than a flag on [`find`]: the portal and
/// the management page are served on two different listeners with two different
/// credentials, and a shared lookup is how one of them eventually serves the other's
/// files.
pub fn find_admin(path: &str) -> Option<&'static Asset> {
    let path = normalize(path)?;
    let key: Cow<'_, str> = if path.is_empty() {
        Cow::Borrowed(ADMIN_INDEX)
    } else {
        Cow::Owned(format!("admin/{path}"))
    };
    ASSETS.iter().find(|asset| asset.path == key.as_ref())
}

/// Whether this build carries a management page at all.
pub fn admin_bundled() -> bool {
    ASSETS.iter().any(|asset| asset.path == ADMIN_INDEX)
}

/// The extension's files, named as they should appear inside the archive.
pub fn extension_entries() -> Vec<(&'static str, &'static [u8])> {
    ASSETS
        .iter()
        .filter_map(|asset| {
            asset
                .path
                .strip_prefix("extension/")
                .map(|name| (name, asset.bytes))
        })
        .collect()
}

/// The extension as a `.zip`, built once and then served from static memory.
///
/// Unzip it and "load unpacked": that is the whole installation story, because
/// the extension is deliberately not distributed through a store.
pub fn extension_archive() -> &'static [u8] {
    static ARCHIVE: OnceLock<Vec<u8>> = OnceLock::new();
    ARCHIVE.get_or_init(|| crate::zip::store(&extension_entries()))
}

/// The running executable, read once.
///
/// `None` means the image could not be read (a deleted binary, a permission
/// problem); the download route then answers with the ordinary failure
/// appearance rather than a truncated file, because a half-downloaded client
/// binary is worse than an obvious refusal.
pub fn host_executable() -> Option<&'static [u8]> {
    static IMAGE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    IMAGE
        .get_or_init(|| std::fs::read(std::env::current_exe().ok()?).ok())
        .as_deref()
}

/// The filename the client download should carry.
pub fn client_filename() -> String {
    let target = env!("WSNET_BUILD_TARGET");
    if target.contains("windows") {
        format!("wsnet-{target}.exe")
    } else {
        format!("wsnet-{target}")
    }
}

/// One row of the `/download/` listing.
///
/// Owned strings because the list is not purely compiled in: the operator may
/// publish builds for other platforms (`server.downloads`), and those arrive as
/// configuration rather than as bytes in this binary.
pub struct Download {
    /// Path to fetch.
    pub href: String,
    /// Filename it arrives as.
    pub filename: String,
    /// One line describing what it is for.
    pub summary: String,
}

/// The downloads this Hub produces from its own binary, in reading order.
pub fn downloads() -> Vec<Download> {
    vec![
        Download {
            href: CLIENT_PATH.to_string(),
            filename: client_filename(),
            summary: "wsnet 客户端（就是这个二进制本身）：进来是 SOCKS5，出去是 wsnet。"
                .to_string(),
        },
        Download {
            href: EXTENSION_PATH.to_string(),
            filename: "wsnet-extension.zip".to_string(),
            summary: "浏览器出口扩展臂——解压后“加载已解压的扩展程序”。".to_string(),
        },
    ]
}

/// Rejects anything that is not a plain relative path.
///
/// The table lookup already makes traversal impossible; this exists so the
/// *route* cannot be used to probe for oddities (empty segments, Windows drive
/// letters, NUL bytes) that would otherwise be silently 404s with no way to tell
/// a typo from an attack.
fn normalize(path: &str) -> Option<&str> {
    let path = path.trim_start_matches('/');
    if path.is_empty() {
        return Some("");
    }
    // 128 is far longer than the deepest bundled path and keeps the joined
    // `portal/...` key comfortably inside a single allocation.
    if path.len() > 128 {
        return None;
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
        if segment.contains(['\\', ':', '\0']) {
            return None;
        }
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_is_reachable_as_the_mount_root() {
        let asset = find("").expect("the portal index is bundled");
        assert_eq!(asset.path, PORTAL_INDEX);
        assert_eq!(asset.content_type, "text/html; charset=utf-8");
        assert_eq!(find("/"), Some(asset));
        assert_eq!(find("index.html"), Some(asset));
    }

    /// The wasm body must be served as `application/wasm` or the browser refuses
    /// to compile it — this is the assertion that keeps that true.
    #[test]
    fn the_wasm_core_is_typed_as_wasm() {
        let asset = find("pkg-web/wsnet_web_bg.wasm").expect("the wasm core is bundled");
        assert_eq!(asset.content_type, "application/wasm");
        // A wasm module starts with the magic `\0asm`.
        assert_eq!(&asset.bytes[..4], b"\0asm");
    }

    #[test]
    fn traversal_and_oddities_are_refused() {
        for path in [
            "../etc/passwd",
            "pkg-web/../../etc/passwd",
            "/../etc/passwd",
            "..",
            "pkg-web//wsnet_web.js",
            "pkg-web/./wsnet_web.js",
            "C:/windows/win.ini",
            "pkg-web\\wsnet_web.js",
        ] {
            assert!(find(path).is_none(), "{path} must not resolve");
        }
    }

    #[test]
    fn unknown_files_are_not_invented() {
        assert!(find("nope.html").is_none());
        // The screenshots live in `web/portal` but are not servable.
        assert!(find("portal-live.png").is_none());
    }

    #[test]
    fn the_extension_archive_holds_every_extension_file() {
        let archive = extension_archive();
        assert_eq!(&archive[..4], b"PK\x03\x04");
        for (name, _) in extension_entries() {
            assert!(
                archive
                    .windows(name.len())
                    .any(|window| window == name.as_bytes()),
                "{name} should appear in the archive"
            );
        }
    }

    #[test]
    fn the_client_download_is_named_for_this_build() {
        let name = client_filename();
        assert!(name.starts_with("wsnet-"), "{name}");
        assert!(name.contains(env!("WSNET_BUILD_TARGET")), "{name}");
    }
}
