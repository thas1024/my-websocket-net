//! `wsnet init` — write a working `client.toml` and its key file.
//!
//! The hand-written path (copy a config, generate a key, paste a path, guess
//! whether `socks_listen` collides with something) is the main reason a first
//! run fails. This module produces a configuration that is **validated by the
//! same parser the daemon uses** before anything is written, so a typo in a node
//! id or an unsupported URL fails here rather than at the first connection.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _};

use wsnet_config::ClientConfig;

/// What `wsnet init` should generate.
pub struct Options {
    /// Directory to write into (created if needed).
    pub out: PathBuf,
    /// Hub URL as a person would paste it — `https://host:port`,
    /// `wss://host:port/ws`, or `ws://…`.
    pub hub: String,
    /// Hub identity (must match the Hub's `hub_id`).
    pub hub_id: String,
    /// This node's identity, as registered on the Hub.
    pub node_id: String,
    /// Key identifier registered for this node.
    pub key_id: String,
    /// Local SOCKS5 address.
    pub socks: String,
    /// Overwrite an existing configuration.
    pub force: bool,
    /// Existing key file to adopt (e.g. the one `wsnet hub node add` created).
    pub secret: Option<PathBuf>,
    /// The key itself, hex — for a key an operator received out of band.
    pub psk_hex: Option<String>,
    /// The deployment's gate key, written into the `[[servers]]` entry.
    ///
    /// Without it the generated client is complete but unable to speak to a gated
    /// Hub at all: the gate answers every keyless request as a 404, so the failure
    /// looks like a wrong URL rather than a missing key.
    ///
    /// Like the PSK, it is written to its own 0600 file (`gate.key`) and referenced
    /// as `gate_file` — a shared deployment secret has no business in a document
    /// whose header promises it can be committed.
    pub gate_key: Option<String>,
}

/// The files `wsnet init` produced.
pub struct Written {
    /// Absolute path to `client.toml`.
    pub config: PathBuf,
    /// Absolute path to the key file.
    pub key: PathBuf,
    /// The key, hex (printed once so an operator can paste it into the Hub).
    pub psk: String,
}

/// Generates the configuration and key.
pub fn run(options: &Options) -> anyhow::Result<Written> {
    let hub = normalize_hub_url(&options.hub)?;
    std::fs::create_dir_all(&options.out)
        .with_context(|| format!("creating {}", options.out.display()))?;
    let out = options
        .out
        .canonicalize()
        .with_context(|| format!("resolving {}", options.out.display()))?;
    // `canonicalize` returns a verbatim path on Windows (`\\?\C:\…`). TOML has no
    // escape for that prefix, and the daemon does not need it, so it is dropped
    // before the path is written into the document.
    let out = strip_verbatim(out);
    let config_path = out.join("client.toml");
    let key_path = out.join(format!("{}.key", options.node_id));
    if config_path.exists() && !options.force {
        bail!(
            "{} already exists; pass --force to replace it",
            config_path.display()
        );
    }

    let hex = resolve_key(options)?;
    let gate_path = write_gate_key(&out, options)?;

    let document = render(&hub, &key_path, gate_path.as_deref(), options);
    // Validate before writing: a bad slug or URL is the operator's typo, and it
    // should not leave a half-configured directory behind.
    ClientConfig::from_toml(&document).context("the generated configuration is not valid")?;

    std::fs::write(&key_path, format!("{hex}\n"))
        .with_context(|| format!("writing {}", key_path.display()))?;
    restrict(&key_path)?;
    std::fs::write(&config_path, document)
        .with_context(|| format!("writing {}", config_path.display()))?;

    Ok(Written {
        config: config_path,
        key: key_path,
        psk: hex,
    })
}

/// Writes the gate key to `<out>/gate.key`, returning its path when there is one.
///
/// A separate file rather than an inline `gate = "…"` for the same reason the PSK
/// lives in `<node>.key`: the configuration is meant to be copyable, and the gate
/// key is a deployment-wide secret that a copied configuration would otherwise
/// carry to every machine it reaches.
fn write_gate_key(out: &Path, options: &Options) -> anyhow::Result<Option<PathBuf>> {
    let Some(key) = options.gate_key.as_deref().map(str::trim) else {
        return Ok(None);
    };
    if key.is_empty() {
        bail!("the gate key is empty");
    }
    // Caught here rather than at the Hub: a header value with a line break is
    // dropped by the client, and a dropped gate key is answered as a 404 — the
    // exact symptom of a wrong URL.
    if key.chars().any(char::is_control) {
        bail!("the gate key contains a control character and cannot be sent in a header");
    }
    let path = out.join("gate.key");
    std::fs::write(&path, format!("{key}\n"))
        .with_context(|| format!("writing {}", path.display()))?;
    restrict(&path)?;
    Ok(Some(path))
}

/// Produces the key this node will use, in hex.
///
/// Three sources, because the key normally originates on the Hub: an operator
/// runs `wsnet hub node add` there, then either ships the file here (`--secret`) or
/// reads the hex out to the person (`--psk-hex`). Generating locally is the
/// third case — fine for a self-hosted Hub, where the same hex is pasted back
/// into `server.toml`.
fn resolve_key(options: &Options) -> anyhow::Result<String> {
    if let Some(hex) = options.psk_hex.as_deref() {
        return validate_key(hex.trim()).map(|_| hex.trim().to_ascii_lowercase());
    }
    if let Some(path) = options.secret.as_deref() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        return validate_key(text.trim()).map(|_| text.trim().to_ascii_lowercase());
    }
    let psk = wsnet_crypto::Psk::generate();
    Ok(psk
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// A wsnet key is exactly 32 bytes, written as 64 hex characters; checking here
/// turns a truncated paste into a clear message instead of an authentication
/// failure later.
fn validate_key(hex: &str) -> anyhow::Result<()> {
    if hex.len() != 64 {
        bail!(
            "a wsnet key is 64 hex characters (32 bytes); this one is {}",
            hex.len()
        );
    }
    if !hex.chars().all(|character| character.is_ascii_hexdigit()) {
        bail!("the key contains characters that are not hexadecimal");
    }
    Ok(())
}

/// Removes Windows' verbatim prefix (`\\?\`) from a canonicalised path.
fn strip_verbatim(path: PathBuf) -> PathBuf {
    let text = path.display().to_string();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path,
    }
}

/// A TOML basic-string literal.
///
/// Windows paths are the reason this exists: `C:\Users\…` in a basic string is
/// an invalid escape sequence, so every backslash has to be doubled.
fn toml_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn toml_path(path: &Path) -> String {
    toml_string(&path.display().to_string())
}

fn render(hub: &str, key_path: &Path, gate_path: Option<&Path>, options: &Options) -> String {
    // The gate line is absent, not empty, when there is no gate: `gate = ""` would
    // fail validation on the Hub's side and read as an operator mistake.
    let gate = match gate_path {
        Some(path) => format!("gate_file = {}\n", toml_path(path)),
        None => String::new(),
    };
    format!(
        r#"# wsnet client configuration — generated by `wsnet init`.
#
# Neither key is in this file: `secret_file` and `gate_file` point at 0600 files,
# so the configuration can be copied, shared or committed without leaking either.
#
# Validate any change with:  wsnet check --config <this file>

[client]
node_id = "{node_id}"
socks_listen = "{socks}"

[[servers]]
hub_id = "{hub_id}"
url = "{hub}"
key_id = "{key_id}"
secret_file = {secret}
{gate}priority = 1

[router]
final = "server"
"#,
        node_id = options.node_id,
        socks = options.socks,
        hub_id = options.hub_id,
        hub = hub,
        key_id = options.key_id,
        secret = toml_path(key_path),
        gate = gate,
    )
}

/// Accepts the URL shapes people actually have at hand.
///
/// The portal needs `wss://host:port/ws`, a `[[servers]]` entry needs
/// `https://host:port`, and pasting the wrong one is the most common
/// first-run mistake — so both are accepted and normalised here.
pub fn normalize_hub_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("a Hub URL is required (e.g. https://hub.example.com:8443)");
    }
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => bail!("`{raw}` has no scheme; use https://host:port"),
    };
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix("/ws").unwrap_or(rest);
    let rest = rest.strip_suffix("/w").unwrap_or(rest);
    let rest = rest.strip_suffix("/m").unwrap_or(rest);
    let rest = rest.strip_suffix("/api/stream").unwrap_or(rest);
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        bail!("`{raw}` has no host");
    }
    let normalized = match scheme.as_str() {
        "https" | "wss" => format!("https://{rest}"),
        "http" | "ws" => format!("http://{rest}"),
        other => bail!("`{other}://` is not a Hub scheme; use https:// or http://"),
    };
    // The carrier paths are added by the client; a URL that still carries one
    // would produce `https://host/ws/ws`.
    Ok(normalized)
}

#[cfg(unix)]
fn restrict(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)
        .with_context(|| format!("restricting {}", path.display()))
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> anyhow::Result<()> {
    // Windows has no mode bits; the file inherits the user profile's ACL, which
    // is already per-user. `icacls` could tighten it further, but shelling out
    // to it here would be a surprise during `init`.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_shapes_people_paste() {
        assert_eq!(
            normalize_hub_url("https://wsnet.thas.cc:8443").unwrap(),
            "https://wsnet.thas.cc:8443"
        );
        assert_eq!(
            normalize_hub_url("wss://wsnet.thas.cc:8443/w").unwrap(),
            "https://wsnet.thas.cc:8443"
        );
        assert_eq!(
            normalize_hub_url("wss://hub.example.com/w/").unwrap(),
            "https://hub.example.com"
        );
        assert_eq!(
            normalize_hub_url(" http://127.0.0.1:18443/ws ").unwrap(),
            "http://127.0.0.1:18443"
        );
        assert_eq!(
            normalize_hub_url("https://hub.example.com/api/stream").unwrap(),
            "https://hub.example.com"
        );
    }

    #[test]
    fn refuses_what_it_cannot_normalise() {
        assert!(normalize_hub_url("").is_err());
        assert!(normalize_hub_url("wsnet.thas.cc:8443").is_err());
        assert!(normalize_hub_url("ftp://host").is_err());
        assert!(normalize_hub_url("https://").is_err());
    }

    /// A scratch directory that removes itself, so the tests below can exercise
    /// `run` (which writes two files) rather than only `render`.
    fn scratch(tag: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "wsnet-init-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn options_into(out: &Path) -> Options {
        Options {
            out: out.to_path_buf(),
            hub: "wss://hub.example.com:8443/w".into(),
            hub_id: "hub-a".into(),
            node_id: "laptop-1".into(),
            key_id: "l-1".into(),
            socks: "127.0.0.1:1080".into(),
            force: false,
            secret: None,
            psk_hex: None,
            gate_key: None,
        }
    }

    #[test]
    fn generated_configuration_parses_and_validates() {
        let directory = scratch("plain");
        let options = options_into(&directory);
        let written = run(&options).expect("init writes a valid configuration");
        let document = std::fs::read_to_string(&written.config).unwrap();
        let parsed = ClientConfig::from_toml(&document).expect("generated config is valid");
        assert_eq!(parsed.client.node_id, "laptop-1");
        assert_eq!(parsed.client.socks_listen, "127.0.0.1:1080");
        assert_eq!(parsed.servers.len(), 1);
        assert_eq!(parsed.servers[0].url, "https://hub.example.com:8443");
        assert_eq!(parsed.servers[0].key_id, "l-1");
        assert!(
            parsed.servers[0].gate.is_none() && parsed.servers[0].gate_file.is_none(),
            "no --gate must not leave an empty `gate = \"\"` behind"
        );
        assert!(
            !directory.join("gate.key").exists(),
            "an ungated Hub must not get a gate key file"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_gate_key_is_written_beside_the_configuration_not_inside_it() {
        let directory = scratch("gate");
        let options = Options {
            gate_key: Some("0123456789abcdef".into()),
            ..options_into(&directory)
        };
        let written = run(&options).expect("init writes a valid configuration");
        let document = std::fs::read_to_string(&written.config).unwrap();
        let parsed = ClientConfig::from_toml(&document).expect("generated config is valid");
        assert_eq!(
            parsed.servers[0].resolve_gate().unwrap().as_deref(),
            Some("0123456789abcdef")
        );
        assert_eq!(
            std::fs::read_to_string(directory.join("gate.key"))
                .unwrap()
                .trim(),
            "0123456789abcdef"
        );
        // The document's header promises it can be copied or committed; a gate key
        // inlined here would make that promise false.
        assert!(
            !document.contains("0123456789abcdef"),
            "the gate key must not appear in client.toml"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_gate_key_with_a_line_break_is_refused() {
        // A control character cannot be put in a header. The client would drop the
        // header, and the Hub answers a keyless request exactly as it answers a
        // missing path — so this must fail here, loudly, and not at the first
        // connection as a 404 that looks like a typo in the URL.
        let directory = scratch("bad-gate");
        let options = Options {
            // In the middle, where `trim` cannot rescue it: a key pasted from a
            // wrapped terminal line looks exactly like this.
            gate_key: Some("0123456789\nabcdef".into()),
            ..options_into(&directory)
        };
        assert!(run(&options).is_err());
        assert!(!directory.join("client.toml").exists());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_trailing_line_break_on_the_gate_key_is_only_whitespace() {
        // The opposite mistake: `$(cat gate.key)` keeps the file's final newline,
        // and that is not a reason to refuse a correct key.
        let directory = scratch("gate-newline");
        let options = Options {
            gate_key: Some("0123456789abcdef\n".into()),
            ..options_into(&directory)
        };
        let written = run(&options).expect("a trailing newline is trimmed, not rejected");
        let document = std::fs::read_to_string(&written.config).unwrap();
        let parsed = ClientConfig::from_toml(&document).unwrap();
        assert_eq!(
            parsed.servers[0].resolve_gate().unwrap().as_deref(),
            Some("0123456789abcdef")
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}
