#![forbid(unsafe_code)]
//! `wsnet` TOML configuration schema and load-time validation.
//!
//! DESIGN.md section 10 defines two configuration documents:
//!
//! * [`ServerConfig`] for `server.toml`, the Hub side.
//! * [`ClientConfig`] for `client.toml`, the node side.
//!
//! Both reuse the routing crate's types rather than mirroring them: [`AclRule`]
//! for `[[acl]]`, [`Router`] for `[router]`, and [`Destination`] for a forward's
//! target, so a document cannot describe a shape the rest of the workspace is
//! unable to enforce.
//!
//! Parsing is tolerant and validation is strict. Every field has a serde
//! default, so a bare document parses; [`ServerConfig::validate`] and
//! [`ClientConfig::validate`] then refuse a document that would be unsafe to
//! serve. The cross-cutting rules implemented here are the ones the design wants
//! answered *before* a process starts:
//!
//! * the accepted clock skew window stays inside the budget DESIGN.md section 5.1
//!   fixes;
//! * names are normalised ASCII slugs (DESIGN.md section 7.6);
//! * hop chains, destinations, ACLs, and router patterns are compiled once at
//!   load instead of failing per connection;
//! * a non-loopback listener without a source allowlist is rejected, which is the
//!   acceptance item in USAGE.md section 12;
//! * credentials are only ever named by path — an inline `secret` key is an
//!   unknown field and therefore a parse error, never a silently ignored one.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use wsnet_limits::{
    AUTH_NONCE_PER_NODE_MAX, AUTH_WINDOW_DEFAULT_SECS, AUTH_WINDOW_MAX_SECS, AUTH_WINDOW_MIN_SECS,
    BACKGROUND_BUDGET_BYTES_PER_SEC, BACKGROUND_JITTER_MAX_SECS, BACKGROUND_JITTER_MIN_SECS,
    CARRIER_GRACE_SECS, CONTROL_QUEUE_BYTES, FLOW_WINDOW_BYTES, MAX_AUTH_CANDIDATES, MAX_PADDING,
    MAX_UDP_PAYLOAD, SESSION_WINDOW_BYTES, UDP_MAX_PAYLOAD_DEFAULT, UDP_QUEUE_TTL_DEFAULT_MS,
    UDP_QUEUE_TTL_MAX_MS, UDP_QUEUE_TTL_MIN_MS,
};
use wsnet_routing::dest::is_slug;
use wsnet_routing::{
    validate_chain, AclError, AclRule, AclTable, Destination, DestinationError, Proto, RelayAllow,
    RouteError, Router, RouterTable,
};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Everything a configuration document can be rejected for.
///
/// The variants carry the field path (`server.listen`, `forwards[0].via`, ...) so
/// an operator can fix the document without re-reading the binary, and the
/// wrapped routing errors are kept whole rather than flattened to a string so a
/// caller can still match on the underlying rule.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    /// The document is not valid TOML, or not shaped like the schema.
    #[error("invalid TOML: {0}")]
    Toml(String),
    /// The document could not be read from disk.
    #[error("cannot read `{path}`: {message}")]
    Io {
        /// Path that failed.
        path: String,
        /// Operating-system message.
        message: String,
    },
    /// The document could not be written to disk.
    ///
    /// Deliberately separate from [`ConfigError::Io`]. The two shared one
    /// variant at first, whose message always said "cannot read", so a failed
    /// overlay save was reported as a read failure — and whoever read the log
    /// went looking at read permissions on the wrong side of the operation.
    #[error("cannot write `{path}`: {message}")]
    IoWrite {
        /// Path that failed.
        path: String,
        /// Operating-system message.
        message: String,
    },
    /// An overlay file on disk is not valid JSON, or not shaped like an overlay.
    ///
    /// Separate from [`ConfigError::InvalidValue`] because this is the one
    /// failure a caller may recover from: the file is written by the management
    /// page, so a document that will not parse carries no usable information
    /// and can be moved aside instead of taking the daemon down with it.
    #[error("invalid JSON overlay: {0}")]
    OverlayJson(String),
    /// `auth_window_secs` is outside the window DESIGN.md section 5.1 allows.
    #[error("server.auth_window_secs {value} is outside {min}..={max}")]
    AuthWindowOutOfRange {
        /// Configured value.
        value: u64,
        /// Inclusive minimum.
        min: u64,
        /// Inclusive maximum.
        max: u64,
    },
    /// A listener address was not `host:port`.
    #[error("{field}: `{value}` is not a `host:port` address")]
    InvalidListen {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A fixed port was zero.
    #[error("{field}: port 0 is not usable in `{value}`")]
    ZeroPort {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A field is present but unusable, with the reason spelled out.
    ///
    /// Used where the rule is not worth a dedicated variant but the operator
    /// still has to be told exactly what to change.
    #[error("{field}: {message}")]
    InvalidValue {
        /// Field path.
        field: String,
        /// What is wrong with it.
        message: String,
    },
    /// A service target was not a usable `host:port`.
    #[error("{field}: `{value}` is not a usable `host:port` target")]
    InvalidTarget {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A setting that must be an IP socket address was not one.
    #[error("{field}: `{value}` is not a usable `address:port` socket address")]
    InvalidSocketAddr {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// An `allow_from` entry was not a CIDR.
    #[error("{field}: `{value}` is not a valid CIDR")]
    InvalidCidr {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A name that must be a normalised ASCII slug was not one.
    #[error("{field}: `{value}` is not a normalised ASCII slug")]
    NotASlug {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A site personality this build does not carry.
    ///
    /// The valid names are listed in the message, because the operator's next
    /// question is always "then what can I write here".
    #[error("{field}: `{value}` is not a site this build carries (known: {known})")]
    UnknownSite {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
        /// The names that would have been accepted.
        known: String,
    },
    /// A required string was empty.
    #[error("{field}: must not be empty")]
    EmptyField {
        /// Field path.
        field: String,
    },
    /// A setting required by another configured option was omitted.
    #[error("{field}: is required by the configured nonce authority")]
    RequiredField {
        /// Field path.
        field: String,
    },
    /// A `secret_file` was empty; the schema has no inline-secret alternative.
    #[error("{field}: must name a file; inline secrets are not accepted")]
    EmptySecretFile {
        /// Field path.
        field: String,
    },
    /// Two settings that cannot both decide the same thing were both given.
    #[error("{}: these settings conflict; keep one", fields.join(" and "))]
    ConflictingFields {
        /// Field paths, in the order the operator should read them.
        fields: Vec<String>,
    },
    /// A name was used twice in one list.
    #[error("{field}: `{value}` appears more than once")]
    Duplicate {
        /// Field path.
        field: String,
        /// Repeated value.
        value: String,
    },
    /// Two `[[servers]]` entries named the same hub.
    #[error("servers: hub_id `{value}` is declared more than once")]
    DuplicateHubId {
        /// Repeated hub id.
        value: String,
    },
    /// A `[[server.downloads]]` entry was not a plain filename.
    #[error(
        "{field}: `{value}` must be one filename — no `/`, `\\`, `:`, `..`, or whitespace, \
         and not one of the names the Hub already serves (`wsnet`, `extension.zip`)"
    )]
    InvalidDownloadName {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A non-loopback listener had no source allowlist (USAGE.md section 12).
    #[error("{field}: `{value}` is not loopback, so allow_from must list source CIDRs")]
    NonLoopbackWithoutAllowlist {
        /// Field path.
        field: String,
        /// Offending listener.
        value: String,
    },
    /// A URL was not an absolute `http`/`https` URL.
    #[error("{field}: `{value}` must be an absolute http:// or https:// URL")]
    InvalidUrl {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// A forward named a hub that no `[[servers]]` entry declares.
    #[error("{field}: `{value}` is neither `auto` nor a declared [[servers]] hub_id")]
    UnknownHub {
        /// Field path.
        field: String,
        /// Offending hub name.
        value: String,
    },
    /// A number was outside the range its budget permits.
    #[error("{field}: {value} is outside {min}..={max}")]
    OutOfRange {
        /// Field path.
        field: String,
        /// Configured value.
        value: u64,
        /// Inclusive minimum.
        min: u64,
        /// Inclusive maximum.
        max: u64,
    },
    /// A value that must be strictly positive was zero.
    #[error("{field}: {value} must be at least 1")]
    NotPositive {
        /// Field path.
        field: String,
        /// Configured value.
        value: u64,
    },
    /// A per-session window exceeded the session window it is carved out of.
    #[error("{field}: {value} exceeds the session window {session}")]
    WindowExceedsSession {
        /// Field path.
        field: String,
        /// Configured value.
        value: u64,
        /// The session window it must fit inside.
        session: u64,
    },
    /// The decoy jitter range was inverted.
    #[error("decoy.interval_min_secs {min} must not exceed decoy.interval_max_secs {max}")]
    InvertedDecoyInterval {
        /// Configured minimum.
        min: u64,
        /// Configured maximum.
        max: u64,
    },
    /// A configured User-Agent was not a legal, stable HTTP header value (R15).
    #[error("{field}: `{value}` is not a usable User-Agent value ({reason})")]
    InvalidUserAgent {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
        /// Why it was refused.
        reason: String,
    },
    /// The UDP payload bound was unusable.
    #[error("{field}: {value} is outside 1..={max}")]
    UdpPayloadOutOfRange {
        /// Field path.
        field: String,
        /// Configured value.
        value: usize,
        /// Largest payload DESIGN.md section 7.4 allows.
        max: usize,
    },
    /// A UDP flow was configured while the client has UDP disabled.
    #[error("{field} uses proto `udp` but client.udp_enabled is false")]
    UdpDisabled {
        /// Field path.
        field: String,
    },
    /// A `[[forwards]]` entry did not name a destination.
    #[error("{field}: a forward must name exactly one destination")]
    MissingDestination {
        /// Field path.
        field: String,
    },
    /// The carrier profile list was empty.
    #[error("{field}: at least one carrier profile is required")]
    EmptyProfiles {
        /// Field path.
        field: String,
    },
    /// A carrier profile name is not one DESIGN.md section 6.4 defines.
    #[error("{field}: `{value}` is not a known carrier profile")]
    UnknownProfile {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// The SOCKS service namespace suffix was malformed.
    #[error("{field}: `{value}` is not a valid DNS suffix")]
    InvalidSuffix {
        /// Field path.
        field: String,
        /// Offending value.
        value: String,
    },
    /// An `[[acl]]` rule could not be compiled.
    #[error("acl[{index}]: {source}")]
    Acl {
        /// Index of the offending rule.
        index: usize,
        /// The routing crate's diagnosis.
        #[source]
        source: AclError,
    },
    /// A `[router]` rule could not be compiled.
    #[error("router: {0}")]
    Router(#[source] RouteError),
    /// A hop chain was invalid.
    #[error("{name}: {source}")]
    Chain {
        /// Field path of the chain.
        name: String,
        /// The routing crate's diagnosis.
        #[source]
        source: RouteError,
    },
    /// A destination was invalid.
    #[error("{name}: {source}")]
    Destination {
        /// Field path of the destination.
        name: String,
        /// The routing crate's diagnosis.
        #[source]
        source: DestinationError,
    },
}

// ---------------------------------------------------------------------------
// Atomic overlay writes
// ---------------------------------------------------------------------------

/// Writes `text` to `path` through a sibling temporary file, so a save that
/// fails part-way leaves whatever was already on disk untouched.
///
/// The temporary file has to sit in the same directory as `path` for the
/// rename that publishes it to be atomic: across volumes a rename degrades to
/// a copy, and a copy can be interrupted half-written.
fn write_atomically(path: &Path, text: &str) -> Result<(), ConfigError> {
    let scratch = scratch_sibling(path);
    if let Err(error) = fs::write(&scratch, text) {
        let _ = fs::remove_file(&scratch);
        return Err(ConfigError::IoWrite {
            path: path.display().to_string(),
            message: error.to_string(),
        });
    }
    if let Err(error) = fs::rename(&scratch, path) {
        let _ = fs::remove_file(&scratch);
        return Err(ConfigError::IoWrite {
            path: path.display().to_string(),
            message: error.to_string(),
        });
    }
    Ok(())
}

/// A scratch name next to `path`.
///
/// The process id and a counter keep two saves that overlap from writing the
/// same scratch file, and the leading dot keeps it out of the way in a
/// listing. It is only ever visible if the process dies between the write and
/// the rename.
fn scratch_sibling(path: &Path) -> PathBuf {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    let name = match path.file_name().and_then(|name| name.to_str()) {
        Some(name) => format!(".{name}.{}.{serial}.tmp", std::process::id()),
        None => format!(".overlay.{}.{serial}.tmp", std::process::id()),
    };
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

// ---------------------------------------------------------------------------
// Shared default values
// ---------------------------------------------------------------------------

/// Default Hub identity, so a document that omits `hub_id` still parses.
fn default_hub_id() -> String {
    "hub".to_string()
}

/// Default node identity, so a document that omits `node_id` still parses.
fn default_node_id() -> String {
    "node".to_string()
}

/// Default Hub listener: loopback only, because USAGE.md section 3.1 expects
/// nginx to be the public face of the Hub.
fn default_server_listen() -> String {
    "127.0.0.1:8443".to_string()
}

/// Default SOCKS listener, loopback only (DESIGN.md section 9.3).
fn default_socks_listen() -> String {
    "127.0.0.1:1080".to_string()
}

/// Default decoy site selector.
fn default_decoy_site() -> String {
    "builtin".to_string()
}

/// The Hub serves its own browser client and downloads unless told not to.
fn default_portal() -> bool {
    true
}

/// DESIGN.md section 5.1 default acceptance window.
fn default_auth_window() -> u64 {
    AUTH_WINDOW_DEFAULT_SECS
}

/// DESIGN.md section 5.1 default per-node nonce cap.
fn default_nonce_max() -> usize {
    AUTH_NONCE_PER_NODE_MAX
}

/// DESIGN.md section 7.4 default maximum payload accepted from SOCKS5.
fn default_udp_max_payload() -> usize {
    UDP_MAX_PAYLOAD_DEFAULT
}

/// DESIGN.md section 7.4 default queue TTL for relayed datagrams.
fn default_udp_queue_ttl() -> u64 {
    UDP_QUEUE_TTL_DEFAULT_MS
}

/// DESIGN.md section 6.4: a fallback carrier is required in v1.
fn default_data_fallback() -> bool {
    true
}

/// DESIGN.md section 6.7 default number of authentication candidates.
fn default_max_candidates() -> usize {
    MAX_AUTH_CANDIDATES
}

/// DESIGN.md section 5.3 default carrier recovery grace.
fn default_resume_grace() -> u64 {
    CARRIER_GRACE_SECS
}

/// DESIGN.md section 7.5 default per-stream flow window.
fn default_flow_window() -> u64 {
    FLOW_WINDOW_BYTES
}

/// DESIGN.md section 7.5 default session-wide window.
fn default_session_window() -> u64 {
    SESSION_WINDOW_BYTES
}

/// DESIGN.md section 7.5 default control reserve.
fn default_control_reserve() -> usize {
    CONTROL_QUEUE_BYTES
}

/// The profile set a document gets when it says nothing about `profiles`.
///
/// The four HTTP-shaped carriers are the default, not an opt-in: a request line
/// is one of the few things a reverse proxy's access log records, so a default
/// session must look like a site fetching its own resources (DESIGN.md section
/// 6.4, TRAFFIC.md section 2). `binary` remains available — a deployment that
/// wants the bare POST carrier names it explicitly, which is also the only way
/// to keep a pre-R15 traffic shape byte-identical.
fn default_profiles() -> Vec<String> {
    vec![
        "json".to_string(),
        "html".to_string(),
        "js".to_string(),
        "css".to_string(),
    ]
}

/// Lower bound of the background-request jitter range (DESIGN.md section 6.4).
fn default_decoy_interval_min() -> u64 {
    BACKGROUND_JITTER_MIN_SECS
}

/// Upper bound of the background-request jitter range (DESIGN.md section 6.4).
fn default_decoy_interval_max() -> u64 {
    BACKGROUND_JITTER_MAX_SECS
}

/// Global background-request bandwidth budget (DESIGN.md section 6.4).
fn default_decoy_budget() -> u64 {
    BACKGROUND_BUDGET_BYTES_PER_SEC as u64
}

/// Upper bound of the per-record padding sample (R15, DESIGN.md section 6.8).
///
/// A `uniform` sample over `0..=512` has a mean of about 256 B per newly sealed
/// record; at the ~2 carrier records/s seen in the 2026-11-05 real-binary
/// capture that is roughly +0.5 KiB/s of uplink. That stays well inside the
/// 4096 B/s shared extra-byte budget (`BACKGROUND_BUDGET_BYTES_PER_SEC`) and
/// below the historical 1 KiB padding ceiling older peers accept, so the
/// default is wire-compatible. The capture showed a fixed-size uplink (only 9
/// distinct POST body sizes across 182 requests); that observation motivates
/// shipping a bounded producer on by default. Setting the key to `0` still
/// disables padding.
fn default_padding_max_bytes() -> u64 {
    512
}

/// Default virtual-service suffix (USAGE.md section 10).
fn default_namespace_suffix() -> String {
    "wsnet.invalid".to_string()
}

/// Streams are the common case when a service does not say otherwise.
fn default_proto() -> Proto {
    Proto::Tcp
}

/// Hub selection is automatic unless a forward pins one.
fn default_hub() -> String {
    "auto".to_string()
}

/// Lower priority numbers are tried first (DESIGN.md section 8).
fn default_priority() -> u32 {
    1
}

/// Carrier profiles DESIGN.md section 6.4 gives a bounded encoding for.
const SUPPORTED_PROFILES: [&str; 5] = ["binary", "json", "html", "js", "css"];

/// Largest number of additional CA files one document may name (R15).
const MAX_EXTRA_CA_FILES: usize = 8;
/// Longest path one `transport.extra_ca_files` entry may carry (R15).
const MAX_TRUST_PATH_BYTES: usize = 4096;
/// Longest legal User-Agent value (R15).
///
/// A header value, not a place for data: DESIGN.md section 6.6 asks for a stable
/// application identifier and nothing here fabricates a browser fingerprint.
const MAX_USER_AGENT_BYTES: usize = 128;

/// Validates the optional `transport.user_agent` (R15).
///
/// A wire-visible header value may not carry CR/LF or any other control
/// character, so a document cannot use it to inject a second header line.
fn validate_user_agent(value: &str) -> Result<(), ConfigError> {
    let field = "transport.user_agent".to_string();
    if value.trim().is_empty() {
        return Err(ConfigError::EmptyField { field });
    }
    if value.len() > MAX_USER_AGENT_BYTES {
        return Err(ConfigError::OutOfRange {
            field,
            value: value.len() as u64,
            min: 1,
            max: MAX_USER_AGENT_BYTES as u64,
        });
    }
    if let Some(bad) = value.chars().find(|c| c.is_control()) {
        return Err(ConfigError::InvalidUserAgent {
            field,
            value: value.to_string(),
            reason: format!("contains control character U+{:04X}", bad as u32),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Field-level helpers
// ---------------------------------------------------------------------------

/// Splits `host:port`, accepting the bracketed `[v6]:port` form.
///
/// Returns `None` for anything that is not a listener-shaped address, including
/// a host carrying a scheme, path, userinfo, or whitespace: this is also the gate
/// that keeps a target like `tcp://127.0.0.1:80` out of the configuration.
fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let (host, port_text) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host, tail.strip_prefix(':')?)
    } else {
        let (host, port_text) = value.rsplit_once(':')?;
        if host.contains(':') {
            // An unbracketed IPv6 literal is ambiguous with the port separator.
            return None;
        }
        (host, port_text)
    };
    if host.is_empty()
        || host
            .contains(|c: char| c.is_whitespace() || c == '/' || c == '@' || c == '?' || c == '#')
    {
        return None;
    }
    Some((host.to_string(), port_text.parse().ok()?))
}

/// Whether `host` denotes this machine.
///
/// `localhost` is accepted as a name for loopback so a developer document does
/// not need an allowlist it cannot meaningfully use. `127.0.0.0/8` and `::1` are
/// loopback; `0.0.0.0` and `::` are not, because binding them is what makes a
/// listener reachable off-host.
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        })
        .unwrap_or(false)
}

/// Validates `allow_from` entries as CIDRs, reporting the offending index.
fn check_allow_from(field: &str, allow_from: &[String]) -> Result<(), ConfigError> {
    for (index, entry) in allow_from.iter().enumerate() {
        if entry.parse::<IpNet>().is_err() {
            return Err(ConfigError::InvalidCidr {
                field: format!("{field}.allow_from[{index}]"),
                value: entry.clone(),
            });
        }
    }
    Ok(())
}

/// Validates a listener address, its allowlist, and the USAGE.md section 12
/// non-loopback rule.
///
/// `port_zero_allowed` exists for `[[forwards]].listen` only: USAGE.md section
/// 5.1 documents `127.0.0.1:0` as "let the operating system assign the port",
/// while `[server].listen` and `[client].socks_listen` must name the port they
/// will be reached on.
fn check_listener(
    field: &str,
    value: &str,
    allow_from: &[String],
    port_zero_allowed: bool,
) -> Result<(), ConfigError> {
    let Some((host, port)) = parse_host_port(value) else {
        return Err(ConfigError::InvalidListen {
            field: field.to_string(),
            value: value.to_string(),
        });
    };
    if port == 0 && !port_zero_allowed {
        return Err(ConfigError::ZeroPort {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    check_allow_from(field, allow_from)?;
    if !is_loopback_host(&host) && allow_from.is_empty() {
        return Err(ConfigError::NonLoopbackWithoutAllowlist {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Ok(())
}

/// Validates a name that DESIGN.md section 7.6 requires to be a normalised ASCII
/// slug.
fn check_slug(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(ConfigError::EmptyField {
            field: field.to_string(),
        });
    }
    if !is_slug(value) {
        return Err(ConfigError::NotASlug {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Ok(())
}

/// Validates a string that must carry something, such as a key id.
fn check_non_empty(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::EmptyField {
            field: field.to_string(),
        });
    }
    Ok(())
}

/// Validates a credential path. The configuration never carries the secret
/// itself, so an empty path means the entry has no usable credential.
fn check_secret_file(field: &str, path: &Path) -> Result<(), ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::EmptySecretFile {
            field: field.to_string(),
        });
    }
    Ok(())
}

/// Validates an absolute `http`/`https` URL.
fn check_url(field: &str, value: &str) -> Result<(), ConfigError> {
    let authority = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"));
    match authority {
        Some(authority)
            if !authority.is_empty()
                && !authority.starts_with('/')
                && !authority.contains(char::is_whitespace) =>
        {
            Ok(())
        }
        _ => Err(ConfigError::InvalidUrl {
            field: field.to_string(),
            value: value.to_string(),
        }),
    }
}

/// Validates one numeric bound, inclusive on both ends.
fn check_range(field: &str, value: u64, min: u64, max: u64) -> Result<(), ConfigError> {
    if !(min..=max).contains(&value) {
        return Err(ConfigError::OutOfRange {
            field: field.to_string(),
            value,
            min,
            max,
        });
    }
    Ok(())
}

/// Validates a window carved out of the session window (DESIGN.md section 7.5).
fn check_window(field: &str, value: u64, session: u64) -> Result<(), ConfigError> {
    if value == 0 {
        return Err(ConfigError::NotPositive {
            field: field.to_string(),
            value,
        });
    }
    if value > session {
        return Err(ConfigError::WindowExceedsSession {
            field: field.to_string(),
            value,
            session,
        });
    }
    Ok(())
}

/// Whether `value` is a legal DNS suffix for the virtual service namespace
/// (USAGE.md section 10).
fn is_valid_dns_suffix(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates the shared `[[acl]]` list: slugs first, then the CIDR compile the
/// routing crate would perform (USAGE.md section 11).
fn check_acl(rules: &[AclRule]) -> Result<(), ConfigError> {
    for (index, rule) in rules.iter().enumerate() {
        check_slug(&format!("acl[{index}].caller"), &rule.caller)?;
        if let Some(node) = &rule.node {
            check_slug(&format!("acl[{index}].node"), node)?;
        }
        if let Some(service) = &rule.service {
            check_slug(&format!("acl[{index}].service"), service)?;
        }
        if let Some(cidr) = &rule.host_cidr {
            if cidr.parse::<IpNet>().is_err() {
                return Err(ConfigError::Acl {
                    index,
                    source: AclError::InvalidCidr(cidr.clone()),
                });
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// server.toml
// ---------------------------------------------------------------------------

/// The `server.toml` document (DESIGN.md section 10).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The `[server]` table.
    #[serde(default)]
    pub server: ServerSection,
    /// `[[nodes]]`: the identities and credential files the Hub accepts.
    #[serde(default)]
    pub nodes: Vec<NodeConfig>,
    /// `[[acl]]`: default-deny authorisation rules (DESIGN.md section 9.3).
    #[serde(default)]
    pub acl: Vec<AclRule>,
}

impl ServerConfig {
    /// Parses `server.toml` without validating it.
    ///
    /// Useful for tooling that must show what a document *says* even when it
    /// would be refused; anything that will serve traffic should call
    /// [`ServerConfig::from_toml`] instead.
    pub fn parse_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|error| ConfigError::Toml(error.to_string()))
    }

    /// Parses and validates `server.toml` (DESIGN.md section 10).
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config = Self::parse_toml(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Reads, parses, and validates a `server.toml` from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|error| ConfigError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        Self::from_toml(&text)
    }

    /// Enforces every load-time rule of DESIGN.md section 10 and USAGE.md
    /// section 12.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.server.validate()?;

        let mut node_ids: Vec<&str> = Vec::with_capacity(self.nodes.len());
        for (index, node) in self.nodes.iter().enumerate() {
            node.validate(index)?;
            if node_ids.contains(&node.id.as_str()) {
                return Err(ConfigError::Duplicate {
                    field: format!("nodes[{index}].id"),
                    value: node.id.clone(),
                });
            }
            node_ids.push(node.id.as_str());
        }

        // `relay_allow` is a node-id list, so it obeys the same slug rule as any
        // other identity (DESIGN.md section 9.3).
        for (index, node) in self.server.relay_allow.iter().enumerate() {
            check_slug(&format!("server.relay_allow[{index}]"), node)?;
        }

        // The extra downloads are served by name, so the names have to be names:
        // one path segment each, unique, and never one of the two the Hub already
        // produces from its own binary.
        let mut download_names: Vec<&str> = Vec::with_capacity(self.server.downloads.len());
        for (index, download) in self.server.downloads.iter().enumerate() {
            download.validate(index)?;
            if download_names.contains(&download.name.as_str()) {
                return Err(ConfigError::Duplicate {
                    field: format!("server.downloads[{index}].name"),
                    value: download.name.clone(),
                });
            }
            download_names.push(download.name.as_str());
        }

        check_acl(&self.acl)
    }

    /// Compiles `[[acl]]` into the default-deny table of DESIGN.md section 9.3.
    pub fn acl_table(&self) -> Result<AclTable, AclError> {
        AclTable::new(self.acl.clone())
    }

    /// The Hub's relaying capability switch (DESIGN.md section 9.3).
    pub fn relay_allow(&self) -> RelayAllow {
        RelayAllow::new(self.server.relay_allow.clone())
    }
}

/// One extra file the Hub publishes under `/download/`.
///
/// See [`ServerSection::downloads`] for why this exists. The short version: the
/// Hub can hand out its own binary, but not a binary for a platform it is not
/// running on, so those are named here instead.
///
/// `name` is the whole security boundary — it is both the URL segment and the
/// filename the browser saves, so it must be exactly one plain filename. The
/// route is generated from this list, so nothing outside it is reachable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadEntry {
    /// Filename it is served and saved as. One path segment.
    #[serde(default)]
    pub name: String,
    /// The file on this host. Read at request time, never cached.
    #[serde(default)]
    pub path: PathBuf,
    /// One line describing it, shown in the `/download/` listing.
    #[serde(default)]
    pub summary: String,
}

impl DownloadEntry {
    fn validate(&self, index: usize) -> Result<(), ConfigError> {
        check_download_name(&format!("server.downloads[{index}].name"), &self.name)?;
        check_secret_file(&format!("server.downloads[{index}].path"), &self.path)
    }
}

/// The two names the Hub already produces from its own binary.
///
/// A configured entry may not shadow them: `/download/wsnet` must keep meaning
/// "the binary that is running", because that is the property that makes version
/// skew impossible. Another platform's build gets its own name — the target
/// triple, which is what `scripts/release.sh` already calls it.
const RESERVED_DOWNLOAD_NAMES: [&str; 2] = ["wsnet", "extension.zip"];

/// Rejects anything that is not a single, plain filename.
fn check_download_name(field: &str, name: &str) -> Result<(), ConfigError> {
    let rejected = name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':', '\0'])
        || name.contains(char::is_whitespace)
        || RESERVED_DOWNLOAD_NAMES.contains(&name);
    if rejected {
        return Err(ConfigError::InvalidDownloadName {
            field: field.to_string(),
            value: name.to_string(),
        });
    }
    Ok(())
}

/// Explicit Hub-wide limits for optional downlink length privacy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownlinkPrivacy {
    /// Per-record ceiling. Keep within the original 1 KiB limit.
    pub max_padding_bytes: u16,
    /// Shared by every authenticated session on this Hub.
    pub max_bytes_per_sec: u64,
}

/// The `[server]` table (DESIGN.md section 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// Identity this Hub authenticates as.
    #[serde(default = "default_hub_id")]
    pub hub_id: String,
    /// Address the Hub backend listens on.
    #[serde(default = "default_server_listen")]
    pub listen: String,
    /// Source CIDRs permitted to connect.
    ///
    /// Required whenever `listen` is not loopback; see USAGE.md section 12.
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// Node ids permitted to relay for others; empty means nobody may.
    #[serde(default)]
    pub relay_allow: Vec<String>,
    /// Accepted clock skew for `Auth.ts`, in seconds.
    #[serde(default = "default_auth_window")]
    pub auth_window_secs: u64,
    /// Per-node cap on retained authentication nonce records.
    #[serde(default = "default_nonce_max")]
    pub auth_nonce_max_per_node: usize,
    /// Where nonce records are persisted, if they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_nonce_store: Option<PathBuf>,
    /// A §5.1 *shared* registry several Hub instances authenticate against.
    ///
    /// Distinct from `auth_nonce_store`, and not a synonym for it: the log there
    /// protects one instance (it takes an exclusive lock, so a second one refuses to
    /// start), while this is a transactional database whose uniqueness unit is the
    /// nonce key itself. Setting both would leave the operator with two authorities
    /// and no rule for which one decides, so the schema refuses the combination.
    ///
    /// It is also a **same-host** answer, because its locking is the filesystem's: two
    /// instances that cannot see this file are not sharing anything. For that case use
    /// [`Self::auth_nonce_dsn`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_nonce_db: Option<PathBuf>,
    /// A §5.1 shared registry reached over the network, as a PostgreSQL connection
    /// string.
    ///
    /// The third and last authority, for the case neither of the others covers: two Hub
    /// instances on two hosts that share no filesystem. Same uniqueness unit, same
    /// transaction, same fail-closed rule as `auth_nonce_db` — only the transport
    /// differs, which is exactly why it is a separate key rather than a scheme prefix on
    /// the path.
    ///
    /// The connection string may contain a password. It is never logged: the store
    /// redacts it before an endpoint reaches an error message, and the field is skipped
    /// when empty. `sslmode` is honoured by the driver, but this build speaks plain
    /// PostgreSQL, so a DSN across an untrusted network carries its credentials in the
    /// clear — the Hub says so at startup rather than pretending otherwise.
    ///
    /// Only one of the three authority keys may be set; two would leave the operator
    /// with no rule for which one decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_nonce_dsn: Option<String>,
    /// Per-Hub-host persistent witness for the PostgreSQL nonce authority.
    ///
    /// Required with `auth_nonce_dsn`. This path must live in a durable local state
    /// directory and be unique per Hub host; it must survive Hub and machine restarts.
    /// SQLite stores its recovery witness beside `auth_nonce_db` automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_nonce_witness: Option<PathBuf>,
    /// Which public face this deployment presents.
    ///
    /// `builtin` is the minimal site compiled into `wsnet-site`; every other name
    /// selects a template under `web/site/` that `crates/wsnet-hub/build.rs`
    /// embedded into this binary (see [`SITE_TEMPLATES`]). It decides what an
    /// unauthenticated or unrecognised request sees — and, because §6.4 keeps
    /// ordinary GETs out of the data path, nothing else.
    ///
    /// A name this build does not carry is refused at load time rather than served
    /// as `builtin`. A deployment that asked for a personality and silently got the
    /// default would look configured and behave unconfigured, which is the one
    /// failure mode a decoy cannot afford.
    #[serde(default = "default_decoy_site")]
    pub decoy_site: String,
    /// Serve the built-in browser client and the downloads from this Hub.
    ///
    /// On by default, because it is what makes a deployment self-contained: a
    /// machine with nothing but a browser can open `https://<hub>/portal/` and
    /// join, and `/download/` hands out the client binary and the browser
    /// extension — all of it inside the binary the Hub is already running, so
    /// there is no second artifact to ship or keep in step.
    ///
    /// Turning it off restores the pure decoy deployment of DESIGN.md §6.5. The
    /// two are genuinely different postures and the choice is the operator's: a
    /// Hub that serves a wsnet client is, by that fact, identifiable as a wsnet
    /// Hub, and a Hub that does not cannot be a distribution point.
    #[serde(default = "default_portal")]
    pub portal: bool,
    /// Extra files published under `/download/`.
    ///
    /// The Hub already hands out the two things that come from its own binary —
    /// the client (which *is* the binary) and the extension archive. This covers
    /// the one case that cannot come from it: a build for **another platform**. A
    /// Linux Hub cannot hand out a Windows client by reading its own image, so the
    /// operator drops that file on disk and names it here.
    ///
    /// Publishing is per-file and by name, never a directory: the route only
    /// exists for the names listed below, so a request cannot ask for a file this
    /// Hub was not told to publish. That is the same property the embedded assets
    /// have ("there is no document root, so traversal is unrepresentable"),
    /// reached the other way around.
    ///
    /// Each entry is one build of the same program. The version a client gets
    /// this way is whatever the operator put on disk, so it is the operator's job
    /// to replace it when the Hub moves — the two are separate files here, which
    /// is exactly the coupling the single-binary design removes for the Hub's own
    /// platform.
    #[serde(default)]
    pub downloads: Vec<DownloadEntry>,
    /// Per-stream flow-control window for the sessions this Hub serves, in bytes.
    ///
    /// The Hub is the receiving side of the node's business `Open`s, and DESIGN.md
    /// section 7.5 makes that a budget decision on both ends: a session ledger that
    /// cannot fund a stream's initial credit must refuse the `Open` rather than
    /// install a stream the peer's legal data would overrun. The default is the
    /// shipped [`FLOW_WINDOW_BYTES`], so an unchanged document keeps today's
    /// behaviour; widening it (or the session window below) is an operator
    /// capacity choice, never a protocol change.
    #[serde(default = "default_flow_window")]
    pub flow_window_bytes: u64,
    /// Session-wide flow ledger for the sessions this Hub serves, in bytes.
    ///
    /// The sum of concurrently granted flow windows may not exceed this minus the
    /// control reserve. The default is the shipped [`SESSION_WINDOW_BYTES`].
    #[serde(default = "default_session_window")]
    pub session_window_bytes: u64,
    /// Absent by default so legacy Hub configurations emit no padding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length_privacy: Option<DownlinkPrivacy>,
    /// The deployment's front door: one key, shared by every client, carried in
    /// an HTTP header and never used for content encryption.
    ///
    /// Off unless a key is configured, so an existing `server.toml` keeps
    /// behaving exactly as it did. See [`GateSection`].
    #[serde(default)]
    pub gate: GateSection,
    /// Self-service enrollment: a client asks to join, an operator approves, the
    /// Hub mints the node's PSK. See [`EnrollSection`].
    #[serde(default)]
    pub enroll: EnrollSection,
    /// The management listener — a **separate port** with its own credential,
    /// so the page an operator uses can never be reached through the surface a
    /// client uses. See [`AdminSection`].
    #[serde(default)]
    pub admin: AdminSection,
}

impl Default for ServerSection {
    fn default() -> Self {
        ServerSection {
            hub_id: default_hub_id(),
            listen: default_server_listen(),
            allow_from: Vec::new(),
            relay_allow: Vec::new(),
            auth_window_secs: default_auth_window(),
            auth_nonce_max_per_node: default_nonce_max(),
            auth_nonce_store: None,
            auth_nonce_db: None,
            auth_nonce_dsn: None,
            auth_nonce_witness: None,
            decoy_site: default_decoy_site(),
            portal: default_portal(),
            downloads: Vec::new(),
            flow_window_bytes: default_flow_window(),
            session_window_bytes: default_session_window(),
            length_privacy: None,
            gate: GateSection::default(),
            enroll: EnrollSection::default(),
            admin: AdminSection::default(),
        }
    }
}

impl ServerSection {
    /// Validates the Hub's own listener, identity, and budgets.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_slug("server.hub_id", &self.hub_id)?;
        if let Some(policy) = &self.length_privacy {
            check_range(
                "server.length_privacy.max_padding_bytes",
                policy.max_padding_bytes.into(),
                8,
                1024,
            )?;
            check_range(
                "server.length_privacy.max_bytes_per_sec",
                policy.max_bytes_per_sec,
                1,
                BACKGROUND_BUDGET_BYTES_PER_SEC as u64,
            )?;
        }
        check_listener("server.listen", &self.listen, &self.allow_from, false)?;
        // The clock-skew window has its own variant because it is the budget an
        // operator is most likely to move, and the design fixes both ends
        // (DESIGN.md section 5.1).
        if !(AUTH_WINDOW_MIN_SECS..=AUTH_WINDOW_MAX_SECS).contains(&self.auth_window_secs) {
            return Err(ConfigError::AuthWindowOutOfRange {
                value: self.auth_window_secs,
                min: AUTH_WINDOW_MIN_SECS,
                max: AUTH_WINDOW_MAX_SECS,
            });
        }
        check_range(
            "server.auth_nonce_max_per_node",
            self.auth_nonce_max_per_node as u64,
            1,
            AUTH_NONCE_PER_NODE_MAX as u64,
        )?;
        if let Some(store) = &self.auth_nonce_store {
            if store.as_os_str().is_empty() {
                return Err(ConfigError::EmptyField {
                    field: "server.auth_nonce_store".to_string(),
                });
            }
        }
        if let Some(db) = &self.auth_nonce_db {
            if db.as_os_str().is_empty() {
                return Err(ConfigError::EmptyField {
                    field: "server.auth_nonce_db".to_string(),
                });
            }
        }
        if let Some(dsn) = &self.auth_nonce_dsn {
            if dsn.trim().is_empty() {
                return Err(ConfigError::EmptyField {
                    field: "server.auth_nonce_dsn".to_string(),
                });
            }
        }
        if let Some(witness) = &self.auth_nonce_witness {
            if witness.as_os_str().is_empty() {
                return Err(ConfigError::EmptyField {
                    field: "server.auth_nonce_witness".to_string(),
                });
            }
        }
        // §5.1 has one authority per `hub_id`.  Two of them would leave the operator
        // with no rule for which one decides, so the schema refuses the combination
        // rather than picking one silently. Stated as "at most one of the set" rather
        // than as a pair per combination: with three keys the pairwise spelling is
        // three checks that a fourth key would silently escape, and the error message
        // below names exactly the keys the operator actually set.
        let authorities: Vec<String> = [
            ("server.auth_nonce_store", self.auth_nonce_store.is_some()),
            ("server.auth_nonce_db", self.auth_nonce_db.is_some()),
            ("server.auth_nonce_dsn", self.auth_nonce_dsn.is_some()),
        ]
        .into_iter()
        .filter(|(_, set)| *set)
        .map(|(field, _)| field.to_string())
        .collect();
        if authorities.len() > 1 {
            return Err(ConfigError::ConflictingFields {
                fields: authorities,
            });
        }
        if self.auth_nonce_dsn.is_some() && self.auth_nonce_witness.is_none() {
            return Err(ConfigError::RequiredField {
                field: "server.auth_nonce_witness".to_string(),
            });
        }
        if self.auth_nonce_dsn.is_none() && self.auth_nonce_witness.is_some() {
            return Err(ConfigError::ConflictingFields {
                fields: vec![
                    "server.auth_nonce_witness".to_string(),
                    "server.auth_nonce_dsn".to_string(),
                ],
            });
        }
        // DESIGN.md section 7.5's two windows are one decision on the Hub too. A
        // zero session ledger would make every honest inbound `Open` a refusal, and
        // a flow window outside its session ledger is not a budget anyone means to
        // write, so the same window arithmetic the node's `[transport]` uses is
        // enforced here.
        if self.session_window_bytes == 0 {
            return Err(ConfigError::NotPositive {
                field: "server.session_window_bytes".to_string(),
                value: 0,
            });
        }
        check_window(
            "server.flow_window_bytes",
            self.flow_window_bytes,
            self.session_window_bytes,
        )?;
        // The three newer sections are validated here rather than lazily at first
        // use: a gate key that is too short, or an admin listener with no
        // credential, is a mistake to hear about at startup, not the first time a
        // stranger knocks. `enroll` takes the gate because enrollment without it is
        // an approval queue with no reason to believe anyone.
        self.gate.validate()?;
        self.enroll.validate(&self.gate)?;
        self.admin.validate()?;
        if !SITE_TEMPLATES.contains(&self.decoy_site.as_str()) {
            return Err(ConfigError::UnknownSite {
                field: "server.decoy_site".to_string(),
                value: self.decoy_site.clone(),
                known: SITE_TEMPLATES.join(", "),
            });
        }
        Ok(())
    }
}

/// The site personalities this build carries.
///
/// `builtin` is the one that needs no files: it is compiled into `wsnet-site`, and
/// a Hub with nothing else configured serves it. The rest name directories under
/// `web/site/`, which `crates/wsnet-hub/build.rs` embeds.
///
/// Kept here rather than derived from the embedded table because this is what
/// `wsnet hub check` validates against, and it runs before any Hub exists. A
/// template directory that is not listed here is therefore invisible to
/// configuration, and `crates/wsnet-hub` has a test that fails when the two lists
/// disagree — so adding a directory without adding a name here breaks the build
/// instead of producing a personality nobody can select.
pub const SITE_TEMPLATES: [&str; 5] = ["builtin", "forum", "ai-relay", "netdisk", "cdn"];

/// The deployment's front door (`[server.gate]`).
///
/// One key, shared by every client of this deployment, sent as an HTTP header and
/// **never** used for content encryption. It answers one question — "does this
/// request come from someone who was told about this Hub?" — and it answers it
/// before any protocol byte is read, which is what makes the deployment
/// uninteresting to a scanner: a request without the key is answered exactly like
/// a request for a path that does not exist.
///
/// Why a second key rather than reusing the node PSK: the PSK is per node and is
/// the input to the session's key schedule (DESIGN.md §4.2). Presenting it in a
/// header would put the session's root secret on every request, and it could not
/// be rotated without breaking that node's sessions. The gate key is the opposite:
/// deployment-wide, cheap to rotate, and useless if leaked beyond "you may talk to
/// this Hub" — the PSK still has to authenticate.
///
/// Configured by either `key` (inline) or `key_file`. An empty section means the
/// gate is **off**, so an existing document keeps its current behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateSection {
    /// The key itself, inline. Convenient for a test deployment; a real one uses
    /// `key_file` so the secret is not in the config's history.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// File holding the key. Trailing whitespace and newlines are trimmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Whether `/portal/` and `/download/` sit behind the gate too.
    ///
    /// On by default, because the point of the gate is that the deployment cannot
    /// be discovered. Turning it off keeps the distribution story of §3 (any
    /// browser can open `/portal/` and download the client) at the cost of
    /// announcing what this host is.
    #[serde(default = "default_true")]
    pub protect_portal: bool,
    /// Whether `/enter` exists. That is the one path that answers `401` instead of
    /// `404`, because a browser only shows its credential prompt for a `401` —
    /// without it, a browser could never present the key. It is the single
    /// deliberate exception to "everything 404s", and an operator who does not
    /// want it sets `enter = false` and reaches the portal some other way.
    #[serde(default = "default_true")]
    pub enter: bool,
    /// Whether the portal may ask who else is online (`GET /api/peers`).
    ///
    /// Off by default, and the reason is the gate key itself: it is shared by every
    /// client in the deployment, so an unfiltered directory of live nodes on a
    /// gated port would let any client enumerate every other one. An operator who
    /// wants the portal's network view says so here, accepting that trade.
    #[serde(default)]
    pub expose_peers: bool,
}

/// A defaulted gate is an **off** gate: no key, so nothing is checked.
///
/// Spelled out rather than derived so that "the section is absent" and "the section
/// is present and empty" produce the same thing. A derived `Default` would leave
/// the booleans at `false`, which would silently unprotect the portal — an empty
/// document would then open the front door, which is not what "off by default"
/// means.
impl Default for GateSection {
    fn default() -> Self {
        Self {
            key: String::new(),
            key_file: None,
            protect_portal: true,
            enter: true,
            expose_peers: false,
        }
    }
}

impl GateSection {
    /// Whether the gate is configured at all.
    pub fn is_enabled(&self) -> bool {
        !self.key.trim().is_empty() || self.key_file.is_some()
    }

    /// The key to compare presented credentials against, or `None` when the gate
    /// is off.
    ///
    /// Trimmed on both sides of the comparison's input: a `key_file` written by
    /// `echo` ends in a newline, and an operator pasting a key into a header will
    /// not have typed one.
    pub fn resolve_key(&self) -> Result<Option<String>, ConfigError> {
        if let Some(path) = &self.key_file {
            let text = fs::read_to_string(path).map_err(|error| ConfigError::Io {
                path: path.display().to_string(),
                message: error.to_string(),
            })?;
            let text = text.trim();
            if text.is_empty() {
                return Err(ConfigError::EmptyField {
                    field: format!("server.gate.key_file ({})", path.display()),
                });
            }
            return Ok(Some(text.to_string()));
        }
        let key = self.key.trim();
        Ok((!key.is_empty()).then(|| key.to_string()))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.key.trim().is_empty() && self.key_file.is_some() {
            return Err(ConfigError::InvalidValue {
                field: "server.gate".to_string(),
                message: "set `key` or `key_file`, not both — two sources leave no rule for which one decides"
                    .to_string(),
            });
        }
        if self.is_enabled()
            && self.key.trim().len() < GATE_KEY_MIN_CHARS
            && self.key_file.is_none()
        {
            return Err(ConfigError::InvalidValue {
                field: "server.gate.key".to_string(),
                message: format!(
                    "the gate key must be at least {GATE_KEY_MIN_CHARS} characters; it is the only \
                     thing standing between a scanner and the protocol endpoint"
                ),
            });
        }
        if let Some(path) = &self.key_file {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::EmptyField {
                    field: "server.gate.key_file".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Self-service enrollment (`[server.enroll]`).
///
/// The manual path — `wsnet hub node add` on the Hub, carry the PSK to the client
/// — is fine for three machines and miserable for thirty. This replaces it: a
/// client presents the gate key, says "I am node X, please let me in", an operator
/// approves it on the management page, and the Hub mints that node's PSK and hands
/// it over exactly once.
///
/// Enrollment is **off unless a gate key is configured**, because without the gate
/// there is nothing that distinguishes "a client that was told about this Hub"
/// from "anyone who found the port", and an approval queue full of strangers is
/// not a security control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollSection {
    /// Whether `POST /enroll` exists.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Where the enrollment state lives: pending requests, approved nodes and
    /// their PSKs, and the ACL rules an operator adds from the management page.
    ///
    /// A separate file rather than `server.toml`, because this is *state*, not
    /// configuration: rewriting the operator's document on every approval would
    /// throw away its comments and ordering, and two writers to one file is how
    /// configurations get corrupted. `None` keeps the state in memory, which is
    /// fine for a test and wrong for anything else — the Hub says so at startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_file: Option<PathBuf>,
    /// How long a pending request stays answerable, in seconds.
    #[serde(default = "default_enroll_ttl")]
    pub ttl_secs: u64,
    /// Approve requests as they arrive, without an operator.
    ///
    /// Off by default and it should stay off: the gate key is shared, so
    /// auto-approval means anyone holding it joins without ever appearing in front
    /// of a human. It exists for a lab where the gate key *is* the admission
    /// decision.
    #[serde(default)]
    pub auto_approve: bool,
}

/// An **absent** `[server.enroll]` means enrollment is off, while a **present**
/// section turns it on (`enabled` defaults to `true` inside the section).
///
/// That asymmetry is the point: adding a gate key must not silently open an
/// approval endpoint that strangers can queue into. Turning enrollment on is
/// something an operator writes down.
impl Default for EnrollSection {
    fn default() -> Self {
        EnrollSection {
            enabled: false,
            state_file: None,
            ttl_secs: default_enroll_ttl(),
            auto_approve: false,
        }
    }
}

impl EnrollSection {
    fn validate(&self, gate: &GateSection) -> Result<(), ConfigError> {
        if self.enabled && !gate.is_enabled() {
            return Err(ConfigError::InvalidValue {
                field: "server.enroll".to_string(),
                message:
                    "enrollment needs `[server.gate]`: without it, the request carries no proof \
                          of having been told about this Hub"
                        .to_string(),
            });
        }
        if let Some(path) = &self.state_file {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::EmptyField {
                    field: "server.enroll.state_file".to_string(),
                });
            }
        }
        check_range("server.enroll.ttl_secs", self.ttl_secs, 60, 86_400)?;
        Ok(())
    }
}

/// The management listener (`[server.admin]`).
///
/// A **separate port with a separate credential**, on purpose. The page that
/// approves nodes can mint PSKs, so it must not be reachable through the surface a
/// client uses: one listener terminates client traffic and answers 404 to anything
/// unrecognised, the other answers only the management page and its API. Sharing a
/// port would mean sharing a router, and the two have nothing in common to share.
///
/// Off unless `listen` and a key are both configured, and loopback-only unless
/// `allow_from` says otherwise — the same rule `[server] listen` follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSection {
    /// Address the management page listens on. Defaults to loopback when a key is
    /// configured and this is left empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen: String,
    /// The administrator key, inline.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// File holding the administrator key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Source CIDRs permitted to reach the management listener.
    ///
    /// Required whenever `listen` is not loopback, exactly as for `server.listen`:
    /// exposing the page that mints PSKs to the world is a decision that has to be
    /// written down.
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// How long an admin session cookie stays valid, in seconds.
    #[serde(default = "default_admin_cookie_ttl")]
    pub cookie_ttl_secs: u64,
}

/// An empty admin section is an **off** admin section: no key, no listener.
///
/// Spelled out for the same reason as [`GateSection`]: a derived `Default` would
/// leave `cookie_ttl_secs` at `0`, so the day an operator added just a key would be
/// the day the schema started rejecting a field they never wrote.
impl Default for AdminSection {
    fn default() -> Self {
        Self {
            listen: String::new(),
            key: String::new(),
            key_file: None,
            allow_from: Vec::new(),
            cookie_ttl_secs: default_admin_cookie_ttl(),
        }
    }
}

impl AdminSection {
    /// Whether the management listener should be started.
    pub fn is_enabled(&self) -> bool {
        !self.key.trim().is_empty() || self.key_file.is_some()
    }

    /// The key to compare presented credentials against.
    ///
    /// `None` only when the section is disabled; `validate` already refused a
    /// listener without a key, so an enabled section always resolves one.
    pub fn resolve_key(&self) -> Result<Option<String>, ConfigError> {
        if let Some(path) = &self.key_file {
            let text = fs::read_to_string(path).map_err(|error| ConfigError::Io {
                path: path.display().to_string(),
                message: error.to_string(),
            })?;
            let text = text.trim();
            if text.is_empty() {
                return Err(ConfigError::EmptyField {
                    field: format!("server.admin.key_file ({})", path.display()),
                });
            }
            return Ok(Some(text.to_string()));
        }
        let key = self.key.trim();
        Ok((!key.is_empty()).then(|| key.to_string()))
    }

    /// The address to bind, defaulting to loopback.
    pub fn bind_address(&self) -> String {
        if self.listen.trim().is_empty() {
            default_admin_listen()
        } else {
            self.listen.trim().to_string()
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.key.trim().is_empty() && self.key_file.is_some() {
            return Err(ConfigError::InvalidValue {
                field: "server.admin".to_string(),
                message: "set `key` or `key_file`, not both".to_string(),
            });
        }
        if !self.is_enabled() {
            if !self.listen.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "server.admin".to_string(),
                    message:
                        "`listen` is set but no key is: the management listener would have no \
                              credential, so it is refused rather than started open"
                            .to_string(),
                });
            }
            return Ok(());
        }
        check_listener(
            "server.admin.listen",
            &self.bind_address(),
            &self.allow_from,
            false,
        )?;
        check_range(
            "server.admin.cookie_ttl_secs",
            self.cookie_ttl_secs,
            COOKIE_MIN_SECS,
            COOKIE_MAX_SECS,
        )?;
        Ok(())
    }
}

/// Shortest gate key the schema will accept.
///
/// Not a strength claim — the key is a shared secret, so its strength is the
/// operator's business — but a 6-character key is a typo, not a decision.
pub const GATE_KEY_MIN_CHARS: usize = 16;
/// Bounds on a cookie's lifetime: a minute is the shortest that is usable, a week
/// is the longest a stolen cookie should live.
///
/// The gate has no cookie any more — it presents the key itself — so this now
/// bounds the management listener's alone.
pub const COOKIE_MIN_SECS: u64 = 60;
/// See [`COOKIE_MIN_SECS`].
pub const COOKIE_MAX_SECS: u64 = 7 * 24 * 3600;
fn default_enroll_ttl() -> u64 {
    3600
}

fn default_admin_cookie_ttl() -> u64 {
    3600
}

fn default_admin_listen() -> String {
    "127.0.0.1:18444".to_string()
}

fn default_true() -> bool {
    true
}

/// One `[[nodes]]` entry: an accepted identity and where its PSK lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Node identity.
    #[serde(default = "default_node_id")]
    pub id: String,
    /// Key identifier presented during authentication.
    #[serde(default)]
    pub key_id: String,
    /// File holding the pre-shared key. The secret itself is never inline.
    #[serde(default)]
    pub secret_file: PathBuf,
}

impl NodeConfig {
    fn validate(&self, index: usize) -> Result<(), ConfigError> {
        check_slug(&format!("nodes[{index}].id"), &self.id)?;
        check_non_empty(&format!("nodes[{index}].key_id"), &self.key_id)?;
        check_secret_file(&format!("nodes[{index}].secret_file"), &self.secret_file)
    }
}

// ---------------------------------------------------------------------------
// client.toml
// ---------------------------------------------------------------------------

/// The `client.toml` document (DESIGN.md section 10).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// The `[client]` table.
    #[serde(default)]
    pub client: ClientSection,
    /// `[[servers]]`: the Hubs this node may connect to.
    #[serde(default)]
    pub servers: Vec<ServerEntry>,
    /// `[router]`: ordered route selection (DESIGN.md section 7.1).
    #[serde(default)]
    pub router: Router,
    /// `[[services]]`: services this node publishes.
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
    /// `[[forwards]]`: local listeners bound to a destination (USAGE.md section
    /// 5).
    #[serde(default)]
    pub forwards: Vec<ForwardConfig>,
    /// `[[acl]]`: default-deny authorisation rules (USAGE.md section 11).
    #[serde(default)]
    pub acl: Vec<AclRule>,
    /// `[socks_service_namespace]`: the optional virtual domain layer.
    #[serde(default)]
    pub socks_service_namespace: SocksNamespace,
    /// `[http_inbound]`: the optional transparent HTTP/HTTPS entry proxy.
    #[serde(default)]
    pub http_inbound: HttpInboundSection,
    /// `[browser_exit]`: the optional browser-exit route for HTTP/WS traffic.
    #[serde(default)]
    pub browser_exit: BrowserExitSection,
    /// `[transport]`: carrier selection and flow budgets.
    #[serde(default)]
    pub transport: TransportSection,
    /// `[decoy]`: background-request bounds (DESIGN.md section 6.4).
    #[serde(default)]
    pub decoy: DecoySection,
    /// `[client_admin]`: the node's optional management listener.
    #[serde(default)]
    pub client_admin: ClientAdminSection,
}

impl ClientConfig {
    /// Parses `client.toml` without validating it.
    pub fn parse_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|error| ConfigError::Toml(error.to_string()))
    }

    /// Parses and validates `client.toml` (DESIGN.md section 10).
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config = Self::parse_toml(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Reads, parses, and validates a `client.toml` from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|error| ConfigError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        Self::from_toml(&text)
    }

    /// Enforces every load-time rule of DESIGN.md section 10, USAGE.md section
    /// 5, and USAGE.md section 12.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.client.validate()?;

        let mut hub_ids: Vec<&str> = Vec::with_capacity(self.servers.len());
        for (index, entry) in self.servers.iter().enumerate() {
            entry.validate(index)?;
            if hub_ids.contains(&entry.hub_id.as_str()) {
                return Err(ConfigError::DuplicateHubId {
                    value: entry.hub_id.clone(),
                });
            }
            hub_ids.push(entry.hub_id.as_str());
        }

        // Compiling the router now turns a bad match pattern into a load error
        // instead of a per-destination surprise (DESIGN.md section 7.1).
        RouterTable::new(&self.router).map_err(ConfigError::Router)?;
        // A rule picks intermediate hops before any destination is known, so the
        // hop rules run against a placeholder address destination. `Address`
        // names no node, which leaves exactly the self-loop, duplicate, slug, and
        // hop-count checks to apply (USAGE.md section 5.3).
        let placeholder = Destination::address("chain-check.invalid", 1);
        for (index, rule) in self.router.rules.iter().enumerate() {
            validate_chain(&self.client.node_id, &rule.via, &placeholder).map_err(|source| {
                ConfigError::Chain {
                    name: format!("router.rules[{index}].via"),
                    source,
                }
            })?;
            // A rule that names a browser exit has a second destination the
            // chain can reach: the exit service itself. Checking against it is
            // what rejects `via` that names the exit's own publisher, which
            // §7.6 makes the final leg rather than an intermediate hop.
            if let Some(exit) = &rule.exit {
                let service = Destination::service(exit.node(), exit.service());
                validate_chain(&self.client.node_id, &rule.via, &service).map_err(|source| {
                    ConfigError::Chain {
                        name: format!("router.rules[{index}].via"),
                        source,
                    }
                })?;
            }
        }

        let mut service_names: Vec<&str> = Vec::with_capacity(self.services.len());
        for (index, service) in self.services.iter().enumerate() {
            service.validate(index)?;
            if service.proto == Proto::Udp && !self.client.udp_enabled {
                return Err(ConfigError::UdpDisabled {
                    field: format!("services[{index}]"),
                });
            }
            if service_names.contains(&service.name.as_str()) {
                return Err(ConfigError::Duplicate {
                    field: format!("services[{index}].name"),
                    value: service.name.clone(),
                });
            }
            service_names.push(service.name.as_str());
        }

        let mut forward_names: Vec<&str> = Vec::with_capacity(self.forwards.len());
        let mut forward_listens: Vec<&str> = Vec::with_capacity(self.forwards.len());
        for (index, forward) in self.forwards.iter().enumerate() {
            forward.validate(
                index,
                &self.client.node_id,
                &hub_ids,
                self.client.udp_enabled,
            )?;
            if forward_names.contains(&forward.name.as_str()) {
                return Err(ConfigError::Duplicate {
                    field: format!("forwards[{index}].name"),
                    value: forward.name.clone(),
                });
            }
            forward_names.push(forward.name.as_str());
            // USAGE.md section 12 rejects a duplicate listener. Port 0 is
            // excluded because the operating system owns that choice (USAGE.md
            // section 5.1), so two such forwards do not actually collide.
            let chosen_port = parse_host_port(&forward.listen).map(|(_, port)| port);
            if chosen_port != Some(0) {
                if forward_listens.contains(&forward.listen.as_str()) {
                    return Err(ConfigError::Duplicate {
                        field: format!("forwards[{index}].listen"),
                        value: forward.listen.clone(),
                    });
                }
                forward_listens.push(forward.listen.as_str());
            }
        }

        check_acl(&self.acl)?;
        self.socks_service_namespace.validate()?;
        self.http_inbound.validate()?;
        self.browser_exit.validate()?;
        self.transport.validate()?;
        if let Some(by_hub) = &self.transport.hub_ca_files {
            for hub in by_hub.keys() {
                let entry = self.servers.iter().find(|server| &server.hub_id == hub);
                if !entry.is_some_and(|server| server.url.starts_with("https://")) {
                    return Err(ConfigError::InvalidValue {
                        field: format!("transport.hub_ca_files.{hub}"),
                        message: "expected a configured Hub with an https:// URL".into(),
                    });
                }
            }
        }
        self.decoy.validate()?;
        self.client_admin.validate()
    }

    /// Compiles `[[acl]]` into the default-deny table of USAGE.md section 11.
    pub fn acl_table(&self) -> Result<AclTable, AclError> {
        AclTable::new(self.acl.clone())
    }

    /// Compiles `[router]` into a routing table (DESIGN.md section 7.1).
    pub fn router_table(&self) -> Result<RouterTable, RouteError> {
        RouterTable::new(&self.router)
    }
}

/// The carrier family a node uses to reach a Hub (DESIGN.md section 6.1).
///
/// Section 6.1 allows client-to-server data over a WebSocket or over HTTPS
/// `POST`, and section 6.2 allows server-to-client data over a WebSocket, SSE, or
/// a bounded `POST` response. The choice is the deployment's, because a network
/// that disables one of the two server endpoints leaves only the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCarrier {
    /// Keep the shipped `POST /m` uplink plus `GET /api/stream` downlink pair.
    Auto,
    /// The same pair, named explicitly.
    Post,
    /// One `GET /w` WebSocket, carrying both directions on one socket.
    Ws,
}

impl Default for ClientCarrier {
    /// `Auto` is the shipped behaviour, so an existing document keeps working
    /// unchanged when this field appears.
    fn default() -> Self {
        ClientCarrier::Auto
    }
}

/// The `[client]` table (DESIGN.md section 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSection {
    /// Identity this node authenticates as.
    #[serde(default = "default_node_id")]
    pub node_id: String,
    /// Address the local SOCKS5 listener binds.
    #[serde(default = "default_socks_listen")]
    pub socks_listen: String,
    /// Carrier family used to reach every Hub.
    ///
    /// Defaults to the shipped `POST /m` plus `GET /api/stream` pair; a deployment whose
    /// network disables `POST /m` sets `carrier = "ws"` to move both directions
    /// onto `GET /w`.
    #[serde(default)]
    pub carrier: ClientCarrier,
    /// Source CIDRs permitted to use the SOCKS listener.
    ///
    /// Required whenever `socks_listen` is not loopback; see USAGE.md section 12
    /// and DESIGN.md section 9.3.
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// Whether datagram flows are permitted at all.
    ///
    /// Off unless a deployment asks for it, in keeping with the design's
    /// default-deny posture; DESIGN.md section 10's sample sets it explicitly.
    #[serde(default)]
    pub udp_enabled: bool,
    /// CIDRs this node will dial for an inbound `NodeAddressTarget`.
    ///
    /// DESIGN.md section 9.3 requires an explicit allowlist before another node
    /// may reach a raw address in this node's view; the list is empty by default,
    /// so publishing a service never grants access to anything else on this host.
    #[serde(default)]
    pub allow_node_address: Vec<String>,
    /// Whether this node will carry another caller's multi-hop chain onward.
    ///
    /// DESIGN.md section 7.1 makes a chain a star-shaped return path, so an
    /// intermediate node relays traffic for destinations it never published. That
    /// is a distinct capability from being an exit, and it is off by default: the
    /// Hub's `relay` ACL is the per-edge permit, and section 9.3's "出口节点独立
    /// 校验本地策略" makes the node's own consent a second, separate decision.
    #[serde(default)]
    pub relay_forward: bool,
    /// Largest payload accepted from SOCKS5, leaving room for headers.
    #[serde(default = "default_udp_max_payload")]
    pub udp_max_payload_bytes: usize,
    /// Remaining TTL for a queued datagram.
    #[serde(default = "default_udp_queue_ttl")]
    pub udp_queue_ttl_ms: u64,
    /// Address the UDP relay reports as `BND.ADDR` in a `UDP ASSOCIATE` reply.
    ///
    /// DESIGN.md section 7.4 returns the address the client must actually send
    /// datagrams to. The default (absent) keeps the shipped behaviour: the TCP
    /// `accept`ed local address with the real bound UDP port, so a client never
    /// has to interpret `0.0.0.0`/`::`. A multi-homed or NAT deployment whose
    /// reachable address is none of those sets this field; only the address is
    /// replaced, the port is always the real bound port, and the family must
    /// match the listener.
    #[serde(default)]
    pub socks_udp_advertise: Option<String>,
}

impl Default for ClientSection {
    fn default() -> Self {
        ClientSection {
            node_id: default_node_id(),
            socks_listen: default_socks_listen(),
            carrier: ClientCarrier::default(),
            allow_from: Vec::new(),
            udp_enabled: false,
            allow_node_address: Vec::new(),
            relay_forward: false,
            udp_max_payload_bytes: default_udp_max_payload(),
            udp_queue_ttl_ms: default_udp_queue_ttl(),
            socks_udp_advertise: None,
        }
    }
}

impl ClientSection {
    /// The configured `BND.ADDR` override for UDP associations, if any.
    ///
    /// The value is parsed here so a load-time typo is reported as a
    /// configuration error rather than failing an association later, and so the
    /// node and the schema agree on exactly one parse. A bare port is not
    /// accepted: the field replaces the address half, and its port is ignored
    /// because §7.4 always advertises the real bound port.
    pub fn socks_udp_advertise_addr(&self) -> Result<Option<SocketAddr>, ConfigError> {
        match &self.socks_udp_advertise {
            None => Ok(None),
            Some(text) => {
                text.parse::<SocketAddr>()
                    .map(Some)
                    .map_err(|_| ConfigError::InvalidSocketAddr {
                        field: "client.socks_udp_advertise".to_string(),
                        value: text.clone(),
                    })
            }
        }
    }

    /// Validates the node's identity, local listener, and datagram budgets.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_slug("client.node_id", &self.node_id)?;
        check_listener(
            "client.socks_listen",
            &self.socks_listen,
            &self.allow_from,
            false,
        )?;
        // Section 9.3: an entry that is not a CIDR could never match, so it is a
        // load-time error rather than a silently inert rule.
        for (index, cidr) in self.allow_node_address.iter().enumerate() {
            if cidr.parse::<IpNet>().is_err() {
                return Err(ConfigError::InvalidCidr {
                    field: format!("client.allow_node_address[{index}]"),
                    value: cidr.clone(),
                });
            }
        }
        if self.udp_max_payload_bytes == 0 || self.udp_max_payload_bytes > MAX_UDP_PAYLOAD {
            return Err(ConfigError::UdpPayloadOutOfRange {
                field: "client.udp_max_payload_bytes".to_string(),
                value: self.udp_max_payload_bytes,
                max: MAX_UDP_PAYLOAD,
            });
        }
        check_range(
            "client.udp_queue_ttl_ms",
            self.udp_queue_ttl_ms,
            UDP_QUEUE_TTL_MIN_MS,
            UDP_QUEUE_TTL_MAX_MS,
        )?;
        // A `BND.ADDR` override that cannot be parsed is a load-time error, not a
        // surprise at the first `UDP ASSOCIATE`: the operator asked for a
        // reachable address, and silently ignoring the field would hand the
        // client an address they cannot use.
        self.socks_udp_advertise_addr().map(|_| ())
    }
}

/// One `[[servers]]` entry: a Hub this node may connect to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntry {
    /// Hub identity, matched against the Hub's own `hub_id`.
    #[serde(default = "default_hub_id")]
    pub hub_id: String,
    /// Absolute `http`/`https` base URL of the Hub.
    #[serde(default)]
    pub url: String,
    /// Key identifier presented during authentication.
    #[serde(default)]
    pub key_id: String,
    /// File holding the pre-shared key for this hub.
    #[serde(default)]
    pub secret_file: PathBuf,
    /// Failover order; lower is tried first (DESIGN.md section 8).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// The gate key this Hub wants, inline.
    ///
    /// Per entry rather than per client because two Hubs in one `client.toml` are
    /// two deployments and need not share a front door. This is *not* the PSK: it
    /// says "I was told about this Hub", travels in a header, and is the only
    /// credential the Hub will look at before it reads a protocol byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    /// File holding this Hub's gate key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_file: Option<PathBuf>,
}

impl ServerEntry {
    fn validate(&self, index: usize) -> Result<(), ConfigError> {
        check_slug(&format!("servers[{index}].hub_id"), &self.hub_id)?;
        check_url(&format!("servers[{index}].url"), &self.url)?;
        check_non_empty(&format!("servers[{index}].key_id"), &self.key_id)?;
        check_secret_file(&format!("servers[{index}].secret_file"), &self.secret_file)?;
        // A client does not get to judge how long the Hub's key should be — the Hub
        // does that, and an older Hub may have a shorter one — so only the shape is
        // checked here: one source, and not empty.
        if self.gate.is_some() && self.gate_file.is_some() {
            return Err(ConfigError::ConflictingFields {
                fields: vec![
                    format!("servers[{index}].gate"),
                    format!("servers[{index}].gate_file"),
                ],
            });
        }
        if let Some(key) = &self.gate {
            check_non_empty(&format!("servers[{index}].gate"), key)?;
            // A key carrying a control character cannot be put in a header. The
            // client would drop it and every request would come back as the 404 the
            // gate uses for "no key" — the one failure this design makes
            // indistinguishable from a wrong URL, so it must not be reachable by
            // accident from a pasted secret with a stray newline.
            if key.chars().any(char::is_control) {
                return Err(ConfigError::InvalidValue {
                    field: format!("servers[{index}].gate"),
                    message: "the gate key contains a control character and cannot be sent in a \
                              header; remove the line break"
                        .to_string(),
                });
            }
        }
        if let Some(path) = &self.gate_file {
            check_secret_file(&format!("servers[{index}].gate_file"), path)?;
        }
        Ok(())
    }

    /// The gate key to present to this Hub, or `None` when the Hub is ungated.
    ///
    /// Reading the file here rather than at parse time keeps `Config::validate`
    /// free of I/O, and keeps a rotation — rewrite the file, restart the client —
    /// from needing a config change too.
    pub fn resolve_gate(&self) -> Result<Option<String>, ConfigError> {
        if let Some(key) = &self.gate {
            let key = key.trim();
            reject_control_chars("servers.gate", key)?;
            return Ok((!key.is_empty()).then(|| key.to_string()));
        }
        let Some(path) = &self.gate_file else {
            return Ok(None);
        };
        let text = fs::read_to_string(path).map_err(|error| ConfigError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        let text = text.trim();
        if text.is_empty() {
            return Err(ConfigError::EmptyField {
                field: format!("servers.gate_file ({})", path.display()),
            });
        }
        // The file is the common case, and a stray line break inside it survives
        // `trim` when it is not at either end: the header would then be dropped and
        // the Hub would answer 404, which reads as a wrong URL.
        reject_control_chars(&format!("servers.gate_file ({})", path.display()), text)?;
        Ok(Some(text.to_string()))
    }
}

/// Refuses a header value that cannot be sent.
///
/// The gate key travels in a request header; a control character makes the value
/// invalid, and an invalid value is silently dropped by the client — leaving a
/// request that looks exactly like one that never had a key.
fn reject_control_chars(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.chars().any(char::is_control) {
        return Err(ConfigError::InvalidValue {
            field: field.to_string(),
            message: "the gate key contains a control character and cannot be sent in a header; \
                      remove the line break"
                .to_string(),
        });
    }
    Ok(())
}

/// One `[[services]]` entry: a local target published to authorised callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Service name callers use; a normalised ASCII slug.
    #[serde(default)]
    pub name: String,
    /// Protocol of the published service.
    #[serde(default = "default_proto")]
    pub proto: Proto,
    /// Fixed local `host:port` the service maps to. Publishing grants no caller
    /// permission by itself (DESIGN.md section 10).
    #[serde(default)]
    pub target: String,
}

impl ServiceConfig {
    fn validate(&self, index: usize) -> Result<(), ConfigError> {
        check_slug(&format!("services[{index}].name"), &self.name)?;
        let field = format!("services[{index}].target");
        let Some((_, port)) = parse_host_port(&self.target) else {
            return Err(ConfigError::InvalidTarget {
                field,
                value: self.target.clone(),
            });
        };
        if port == 0 {
            return Err(ConfigError::ZeroPort {
                field,
                value: self.target.clone(),
            });
        }
        Ok(())
    }
}

/// One `[[forwards]]` entry: a local listener bound to a destination
/// (USAGE.md section 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardConfig {
    /// Forward name, unique within the document.
    #[serde(default)]
    pub name: String,
    /// Local listener address. Port 0 asks the operating system to choose.
    #[serde(default)]
    pub listen: String,
    /// Protocol of the forwarded flow.
    #[serde(default = "default_proto")]
    pub proto: Proto,
    /// `auto`, or a `hub_id` declared in `[[servers]]`.
    #[serde(default = "default_hub")]
    pub hub: String,
    /// Intermediate nodes; the destination's own node is the final leg and must
    /// not be listed here (USAGE.md section 5.3).
    #[serde(default)]
    pub via: Vec<String>,
    /// Source CIDRs permitted to use this listener; required when it is not
    /// loopback (USAGE.md section 12).
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// What the listener reaches.
    ///
    /// Optional in the type only so an omitted key becomes a typed
    /// [`ConfigError::MissingDestination`] instead of a raw TOML error; a forward
    /// without a destination is not usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<Destination>,
}

impl ForwardConfig {
    fn validate(
        &self,
        index: usize,
        node_id: &str,
        hub_ids: &[&str],
        udp_enabled: bool,
    ) -> Result<(), ConfigError> {
        let field = format!("forwards[{index}]");
        check_slug(&format!("{field}.name"), &self.name)?;
        // A forward may ask the operating system for its port (USAGE.md section
        // 5.1), unlike the always-known server and SOCKS listeners.
        check_listener(
            &format!("{field}.listen"),
            &self.listen,
            &self.allow_from,
            true,
        )?;
        if self.hub != "auto" && !hub_ids.contains(&self.hub.as_str()) {
            return Err(ConfigError::UnknownHub {
                field: format!("{field}.hub"),
                value: self.hub.clone(),
            });
        }
        let Some(destination) = &self.destination else {
            return Err(ConfigError::MissingDestination {
                field: format!("{field}.destination"),
            });
        };
        destination
            .validate()
            .map_err(|source| ConfigError::Destination {
                name: format!("{field}.destination"),
                source,
            })?;
        if self.proto == Proto::Udp && !udp_enabled {
            return Err(ConfigError::UdpDisabled { field });
        }
        // The calling node is the start of the chain, which is what makes a
        // self-loop and a repeated hop detectable (USAGE.md section 5.3).
        validate_chain(node_id, &self.via, destination).map_err(|source| ConfigError::Chain {
            name: format!("forwards[{index}].via"),
            source,
        })
    }
}

/// The `[socks_service_namespace]` table (USAGE.md section 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocksNamespace {
    /// Whether `svc.<node>.<service>.<suffix>` is interpreted as a service
    /// destination. Off by default; it is a convenience layer, not a permission.
    #[serde(default)]
    pub enabled: bool,
    /// Suffix that marks the namespace.
    #[serde(default = "default_namespace_suffix")]
    pub suffix: String,
}

impl Default for SocksNamespace {
    fn default() -> Self {
        SocksNamespace {
            enabled: false,
            suffix: default_namespace_suffix(),
        }
    }
}

impl SocksNamespace {
    /// Validates the suffix when the namespace is enabled.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        if !is_valid_dns_suffix(&self.suffix) {
            return Err(ConfigError::InvalidSuffix {
                field: "socks_service_namespace.suffix".to_string(),
                value: self.suffix.clone(),
            });
        }
        Ok(())
    }
}

/// The optional `[http_inbound]` table: a transparent HTTP/HTTPS entry proxy.
///
/// Off by default — the section is absent or every listener is absent, and then
/// this feature binds nothing. When configured, the node serves plain HTTP and
/// TLS (MITM) entry points that read the request's target domain (the `Host`
/// header, or the TLS SNI) and route the flow through the same `[router]`
/// rules the SOCKS5 listener uses.
///
/// Two rules are structural rather than tunable:
///
/// * a non-loopback listener requires `allow_from` (the same USAGE.md §12 rule
///   the SOCKS listener has), and
/// * the direct-fallback path never reads the operating system's hosts file: it
///   resolves through `dns_servers` with plain DNS queries and refuses to dial
///   this node's own listeners, so a caller whose hosts file points a domain at
///   this proxy cannot turn the proxy into a loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpInboundSection {
    /// Plain HTTP listener (`host:port`, an IP literal); `None` disables it.
    ///
    /// The standard deployment is port 80, but any port is accepted so tests
    /// and unprivileged deployments can bind something else; the *upstream*
    /// port stays governed by `http_upstream_port`.
    #[serde(default)]
    pub listen: Option<String>,
    /// TLS (MITM) listener; `None` disables it. Same shape as `listen`.
    #[serde(default)]
    pub listen_tls: Option<String>,
    /// Source CIDRs permitted to use either listener.
    ///
    /// Required whenever either listener is not loopback, exactly like
    /// `[client] allow_from` for the SOCKS listener.
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// Where the local CA certificate lives (PEM). Created on first start.
    #[serde(default = "default_http_ca_cert")]
    pub ca_cert: String,
    /// Where the local CA private key lives (PKCS#8 PEM). Created on first start.
    #[serde(default = "default_http_ca_key")]
    pub ca_key: String,
    /// DNS servers the direct-fallback path queries, as `ip` (port 53) or
    /// `ip:port` literals.
    ///
    /// These are queried directly — never through the system resolver — so the
    /// hosts file cannot redirect a proxied domain back to this proxy.
    #[serde(default = "default_http_dns_servers")]
    pub dns_servers: Vec<String>,
    /// Extra PEM CA roots the upstream TLS client trusts on top of the public
    /// roots. Empty by default; a deployment that MITMs only real sites never
    /// needs it.
    #[serde(default)]
    pub upstream_extra_ca_files: Vec<String>,
    /// The port the plain-HTTP path dials upstream (the standard is 80).
    #[serde(default = "default_http_upstream_port")]
    pub http_upstream_port: u16,
    /// The port the TLS path dials upstream (the standard is 443).
    #[serde(default = "default_https_upstream_port")]
    pub https_upstream_port: u16,
}

fn default_http_ca_cert() -> String {
    "http-inbound-ca.pem".to_string()
}

fn default_http_ca_key() -> String {
    "http-inbound-ca-key.pem".to_string()
}

fn default_http_dns_servers() -> Vec<String> {
    // Public resolvers as safe defaults: the point is "not the system
    // resolver", and an operator with an intranet resolver lists it here.
    vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
}

fn default_http_upstream_port() -> u16 {
    80
}

fn default_https_upstream_port() -> u16 {
    443
}

impl Default for HttpInboundSection {
    fn default() -> Self {
        HttpInboundSection {
            listen: None,
            listen_tls: None,
            allow_from: Vec::new(),
            ca_cert: default_http_ca_cert(),
            ca_key: default_http_ca_key(),
            dns_servers: default_http_dns_servers(),
            upstream_extra_ca_files: Vec::new(),
            http_upstream_port: default_http_upstream_port(),
            https_upstream_port: default_https_upstream_port(),
        }
    }
}

impl HttpInboundSection {
    /// Whether at least one listener is configured.
    pub fn enabled(&self) -> bool {
        self.listen.is_some() || self.listen_tls.is_some()
    }

    /// Validates the listeners, the DNS list, and the upstream ports.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled() {
            // Nothing will bind, so nothing else can be wrong in a way that
            // matters at load time.
            return Ok(());
        }
        if let Some(listen) = &self.listen {
            check_listener("http_inbound.listen", listen, &self.allow_from, false)?;
        }
        if let Some(listen) = &self.listen_tls {
            check_listener("http_inbound.listen_tls", listen, &self.allow_from, false)?;
        }
        for (index, server) in self.dns_servers.iter().enumerate() {
            // `ip` (DNS port 53) or `ip:port`.
            let usable = server.parse::<std::net::SocketAddr>().is_ok()
                || server.parse::<std::net::IpAddr>().is_ok();
            if !usable {
                return Err(ConfigError::InvalidListen {
                    field: format!("http_inbound.dns_servers[{index}]"),
                    value: server.clone(),
                });
            }
        }
        for (field, port) in [
            ("http_inbound.http_upstream_port", self.http_upstream_port),
            ("http_inbound.https_upstream_port", self.https_upstream_port),
        ] {
            if port == 0 {
                return Err(ConfigError::ZeroPort {
                    field: field.to_string(),
                    value: port.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// The `[browser_exit]` table (E batch, reshaped by the F batch): tuning for
/// browser exits, *not* the choice of one.
///
/// A browser exit is a portal tab that publishes a service and serves it with
/// CORS-exempt fetches. It cannot carry raw TCP, so only traffic that can be
/// expressed as one HTTP request (or one WebSocket) may be handed to it.
///
/// **Which** traffic and **which** exit is a `[[router.rules]]` question —
/// `exit = "<node>/<service>"` on the rule that matches. This section only
/// holds the limits that apply to every exit: which ports can be HTTP at all,
/// how large a buffered body may be, and whether WebSocket upgrades are
/// carried. That split is deliberate: one precedence order (`match`, first
/// wins) decides both the ordinary route and the exit, so two exits serving
/// two domain sets need no second list of patterns to keep in sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserExitSection {
    /// Ports the SOCKS5 entry treats as HTTP(S)/WS candidates.
    #[serde(default = "default_browser_http_ports")]
    pub http_ports: Vec<u16>,
    /// Largest request body buffered before the exit call, in bytes.
    #[serde(default = "default_browser_max_body")]
    pub max_body_bytes: usize,
    /// Whether WebSocket upgrades are carried through the exit.
    #[serde(default = "default_true")]
    pub ws: bool,
}

fn default_browser_http_ports() -> Vec<u16> {
    vec![80, 443, 8080, 8443]
}

fn default_browser_max_body() -> usize {
    8 * 1024 * 1024
}

/// The absent section and the section-with-defaults must agree, or a config
/// without `[browser_exit]` would silently carry an empty port list and a
/// zero-byte body budget. Deriving `Default` would do exactly that, so it is
/// written out by hand.
impl Default for BrowserExitSection {
    fn default() -> Self {
        Self {
            http_ports: default_browser_http_ports(),
            max_body_bytes: default_browser_max_body(),
            ws: true,
        }
    }
}

impl BrowserExitSection {
    /// Validates the limits.
    ///
    /// The limits are checked whether or not any rule names an exit today: a
    /// zero port is a mistake either way, and the section is inert tuning when
    /// no rule refers to it.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "browser_exit.max_body_bytes".to_string(),
                message: "must be greater than zero".to_string(),
            });
        }
        for (index, port) in self.http_ports.iter().enumerate() {
            if *port == 0 {
                return Err(ConfigError::ZeroPort {
                    field: format!("browser_exit.http_ports[{index}]"),
                    value: port.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// The `[transport]` table (DESIGN.md section 6.4, section 6.7, section 7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportSection {
    /// Whether a fallback carrier may be used when the primary stalls.
    #[serde(default = "default_data_fallback")]
    pub data_fallback: bool,
    /// How many authentication candidates may run concurrently.
    #[serde(default = "default_max_candidates")]
    pub max_candidates: usize,
    /// Grace period for recovering a degraded carrier, in seconds.
    #[serde(default = "default_resume_grace")]
    pub resume_grace_secs: u64,
    /// Per-stream flow-control window, in bytes.
    #[serde(default = "default_flow_window")]
    pub flow_window_bytes: u64,
    /// Session-wide cap on unconsumed business bytes.
    #[serde(default = "default_session_window")]
    pub session_window_bytes: u64,
    /// Bytes a saturated data queue must leave free for control messages.
    #[serde(default = "default_control_reserve")]
    pub control_reserve_bytes: usize,
    /// Carrier profiles this deployment serves. Each enabled profile needs a
    /// matching front-end location (DESIGN.md section 6.4).
    ///
    /// Defaults to the four HTTP-shaped profiles — `json`, `html`, `js`, `css` —
    /// so persona simulation is on unless a deployment turns it off. Naming
    /// `binary` explicitly is how a deployment keeps the bare POST carrier.
    ///
    /// R15 makes these live configuration on the node side: the node selects
    /// exactly ONE of them per session and keeps that choice for the session's
    /// whole lifetime, so the profile path and the body codec cannot drift apart
    /// per request. With several entries the choice is a deterministic function
    /// of the Hub endpoint, so a reconnect cannot silently move a session onto
    /// another profile.
    #[serde(default = "default_profiles")]
    pub profiles: Vec<String>,
    /// Additional PEM CA roots trusted by **both** the HTTPS and the WSS carrier,
    /// on top of the stack's default public roots (R15).
    ///
    /// A deployment behind its own CA — the common shape with a private nginx —
    /// is unreachable while the node trusts only public roots. This widens the
    /// set of trusted *roots* and nothing else: hostname, expiry and chain
    /// verification stay on for both carriers, and no key here disables them.
    #[serde(default)]
    pub extra_ca_files: Vec<String>,
    /// Explicit, exclusive CA files for named HTTPS Hubs. Unlisted Hubs keep
    /// the existing trust policy. Kept outside the overlay's server list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_ca_files: Option<BTreeMap<String, Vec<String>>>,
    /// The User-Agent the node sends (R15).
    ///
    /// `None` uses this build's own stable application identifier. When set, one
    /// value is used for the session's whole lifetime: DESIGN.md section 6.6
    /// forbids per-request browser-header churn, and nothing here fabricates a
    /// browser fingerprint.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Upper bound of the per-record padding sample, in bytes (R15, DESIGN.md
    /// section 6.8). Defaults to 512; `0` disables padding.
    ///
    /// A length is drawn for each newly sealed record (the seal path only), is
    /// bounded by [`MAX_PADDING`] and by the record's plaintext headroom, and is
    /// charged against the shared extra-byte budget of section 6.8 rather than
    /// against the recovery or credit budgets. Enabling padding adds real uplink
    /// bytes (about 0.5 KiB/s at the observed ~2 carrier records/s), a
    /// product-visible bandwidth cost on metered links.
    #[serde(default = "default_padding_max_bytes")]
    pub padding_max_bytes: u64,
    /// How the padding producer chooses a length (R15, DESIGN.md section 6.8).
    ///
    /// `"uniform"` samples `0..=padding_max_bytes` without looking at the record;
    /// `"web"` aims at the two peaks of real web traffic — about one MSS and one
    /// full TLS record — and leaves the sparse middle alone. Optional `"grouped"`
    /// gives nearby input sizes the same output interval within each group.
    /// `padding_max_bytes` bounds all three, and `0` disables padding.
    #[serde(default)]
    pub padding_shape: PaddingShapeName,
    /// Fetch the decoy site's shell before the session's first carrier request
    /// (TRAFFIC.md section 5, second layer).
    ///
    /// A browser that opens a site fetches the document, its stylesheet, its
    /// script and the icon, in that order, and only then does the page start
    /// talking to an API. Without this prefix the very first thing a capture
    /// shows is an authenticated write — a client that materialised out of
    /// nowhere already knowing the endpoint.
    ///
    /// The four paths are the ones every shipped site template serves, they are
    /// requested **without** credentials (they are the public face of the site,
    /// see DESIGN.md section 9.3), and a template that lacks one answers `404` —
    /// which is what a browser sees on a site with a broken link, not a
    /// fingerprint.
    ///
    /// Off by default, like the other second-layer item: it is four extra
    /// requests of pure overhead on a link that may be metered, and it only
    /// matters where TLS is terminated upstream.
    #[serde(default)]
    pub page_load_prefix: bool,
}

/// The wire-visible choice of padding shape, as a configuration value.
///
/// Deliberately a separate type from `wsnet_session::PaddingShape`: this one is a
/// schema detail (it must deserialize, and its spelling is part of the
/// configuration file's contract), while that one is a decision the session crate
/// owns. Mapping between them lives in the node, which is the only place that sees
/// both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PaddingShapeName {
    /// A flat sample over `0..=padding_max_bytes`.
    #[default]
    Uniform,
    /// Aim at one MSS for small records and a full record for large ones.
    Web,
    /// Group nearby encoded record sizes. Requires the length-privacy build.
    Grouped,
}

impl Default for TransportSection {
    fn default() -> Self {
        TransportSection {
            data_fallback: default_data_fallback(),
            max_candidates: default_max_candidates(),
            resume_grace_secs: default_resume_grace(),
            flow_window_bytes: default_flow_window(),
            session_window_bytes: default_session_window(),
            control_reserve_bytes: default_control_reserve(),
            profiles: default_profiles(),
            extra_ca_files: Vec::new(),
            hub_ca_files: None,
            user_agent: None,
            padding_max_bytes: default_padding_max_bytes(),
            padding_shape: PaddingShapeName::Uniform,
            page_load_prefix: false,
        }
    }
}

impl TransportSection {
    /// Validates carrier counts, windows, and profile names.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_range(
            "transport.max_candidates",
            self.max_candidates as u64,
            1,
            MAX_AUTH_CANDIDATES as u64,
        )?;
        check_range(
            "transport.resume_grace_secs",
            self.resume_grace_secs,
            1,
            CARRIER_GRACE_SECS,
        )?;
        if self.session_window_bytes == 0 {
            return Err(ConfigError::NotPositive {
                field: "transport.session_window_bytes".to_string(),
                value: 0,
            });
        }
        check_window(
            "transport.flow_window_bytes",
            self.flow_window_bytes,
            self.session_window_bytes,
        )?;
        check_window(
            "transport.control_reserve_bytes",
            self.control_reserve_bytes as u64,
            self.session_window_bytes,
        )?;

        if self.profiles.is_empty() {
            return Err(ConfigError::EmptyProfiles {
                field: "transport.profiles".to_string(),
            });
        }
        let mut seen: Vec<&str> = Vec::with_capacity(self.profiles.len());
        for (index, profile) in self.profiles.iter().enumerate() {
            let field = format!("transport.profiles[{index}]");
            if !SUPPORTED_PROFILES.contains(&profile.as_str()) {
                return Err(ConfigError::UnknownProfile {
                    field,
                    value: profile.clone(),
                });
            }
            if seen.contains(&profile.as_str()) {
                return Err(ConfigError::Duplicate {
                    field,
                    value: profile.clone(),
                });
            }
            seen.push(profile.as_str());
        }

        // R15: the one trust set both carriers apply. The list is bounded so a
        // document cannot ask the loader to open an unbounded number of files, and
        // an empty path is refused rather than skipped: a root the operator named
        // and the loader silently ignored would be a trust downgrade.
        if let Some(by_hub) = &self.hub_ca_files {
            let field = "transport.hub_ca_files";
            check_range(field, by_hub.len() as u64, 1, MAX_EXTRA_CA_FILES as u64)?;
            for (hub, paths) in by_hub {
                let name = format!("{field}.{hub}");
                check_slug(&name, hub)?;
                check_range(&name, paths.len() as u64, 1, MAX_EXTRA_CA_FILES as u64)?;
                for (index, path) in paths.iter().enumerate() {
                    let key = format!("{name}[{index}]");
                    check_non_empty(&key, path)?;
                    check_range(&key, path.len() as u64, 1, MAX_TRUST_PATH_BYTES as u64)?;
                    if paths[..index].contains(path) {
                        return Err(ConfigError::Duplicate {
                            field: key,
                            value: path.clone(),
                        });
                    }
                }
            }
        }
        if self.extra_ca_files.len() > MAX_EXTRA_CA_FILES {
            return Err(ConfigError::OutOfRange {
                field: "transport.extra_ca_files".to_string(),
                value: self.extra_ca_files.len() as u64,
                min: 0,
                max: MAX_EXTRA_CA_FILES as u64,
            });
        }
        let mut seen_roots: Vec<&str> = Vec::with_capacity(self.extra_ca_files.len());
        for (index, path) in self.extra_ca_files.iter().enumerate() {
            let field = format!("transport.extra_ca_files[{index}]");
            if path.trim().is_empty() {
                return Err(ConfigError::EmptyField { field });
            }
            if path.len() > MAX_TRUST_PATH_BYTES {
                return Err(ConfigError::OutOfRange {
                    field,
                    value: path.len() as u64,
                    min: 1,
                    max: MAX_TRUST_PATH_BYTES as u64,
                });
            }
            if seen_roots.contains(&path.as_str()) {
                return Err(ConfigError::Duplicate {
                    field,
                    value: path.clone(),
                });
            }
            seen_roots.push(path.as_str());
        }

        if let Some(agent) = self.user_agent.as_deref() {
            validate_user_agent(agent)?;
        }

        check_range(
            "transport.padding_max_bytes",
            self.padding_max_bytes,
            0,
            MAX_PADDING as u64,
        )?;
        if self.padding_shape == PaddingShapeName::Grouped && self.padding_max_bytes != 0 {
            check_range(
                "transport.padding_max_bytes",
                self.padding_max_bytes,
                8,
                1024,
            )?;
        }
        Ok(())
    }
}

/// The `[decoy]` table: bounds on background requests (DESIGN.md section 6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoySection {
    /// Whether background requests run at all. Off by default.
    #[serde(default)]
    pub enabled: bool,
    /// Lower bound of the request interval, in seconds.
    #[serde(default = "default_decoy_interval_min")]
    pub interval_min_secs: u64,
    /// Upper bound of the request interval, in seconds.
    #[serde(default = "default_decoy_interval_max")]
    pub interval_max_secs: u64,
    /// Bandwidth budget for background requests, in bytes per second.
    #[serde(default = "default_decoy_budget")]
    pub max_bytes_per_sec: u64,
    /// Origins the background requests may be sent to.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

impl Default for DecoySection {
    fn default() -> Self {
        DecoySection {
            enabled: false,
            interval_min_secs: default_decoy_interval_min(),
            interval_max_secs: default_decoy_interval_max(),
            max_bytes_per_sec: default_decoy_budget(),
            allowed_origins: Vec::new(),
        }
    }
}

impl DecoySection {
    /// Validates the jitter range, the bandwidth budget, and the origins.
    ///
    /// Runs even when the section is disabled: a document that only looks wrong
    /// while switched off is a trap for the operator who later enables it.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_range(
            "decoy.interval_min_secs",
            self.interval_min_secs,
            BACKGROUND_JITTER_MIN_SECS,
            BACKGROUND_JITTER_MAX_SECS,
        )?;
        check_range(
            "decoy.interval_max_secs",
            self.interval_max_secs,
            BACKGROUND_JITTER_MIN_SECS,
            BACKGROUND_JITTER_MAX_SECS,
        )?;
        if self.interval_min_secs > self.interval_max_secs {
            return Err(ConfigError::InvertedDecoyInterval {
                min: self.interval_min_secs,
                max: self.interval_max_secs,
            });
        }
        check_range(
            "decoy.max_bytes_per_sec",
            self.max_bytes_per_sec,
            1,
            BACKGROUND_BUDGET_BYTES_PER_SEC as u64,
        )?;
        for (index, origin) in self.allowed_origins.iter().enumerate() {
            check_url(&format!("decoy.allowed_origins[{index}]"), origin)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Admin overlay (runtime configuration overrides)
// ---------------------------------------------------------------------------

/// The `[client_admin]` table: the node's management listener.
///
/// Mirrors the Hub's `[server.admin]` section. It is a **separate port** with a
/// **separate credential**, so the page an operator uses to manage the client
/// configuration can never be reached through the SOCKS5 or HTTP-inbound
/// listener.
///
/// Off unless `key` (or `key_file`) and `listen` are both configured. The
/// listener is loopback-only unless `allow_from` names broader sources, exactly
/// like `[server.admin]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAdminSection {
    /// Address the management page listens on. Must be explicit — there is no
    /// useful default for a second listener on a client that may already bind
    /// several ports.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen: String,
    /// The administrator key, inline.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// File holding the administrator key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Source CIDRs permitted to reach the management listener.
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// How long an admin session cookie stays valid, in seconds.
    #[serde(default = "default_admin_cookie_ttl")]
    pub cookie_ttl_secs: u64,
}

impl Default for ClientAdminSection {
    fn default() -> Self {
        Self {
            listen: String::new(),
            key: String::new(),
            key_file: None,
            allow_from: Vec::new(),
            cookie_ttl_secs: default_admin_cookie_ttl(),
        }
    }
}

impl ClientAdminSection {
    /// Whether the management listener should be started.
    pub fn is_enabled(&self) -> bool {
        (!self.key.trim().is_empty() || self.key_file.is_some()) && !self.listen.trim().is_empty()
    }

    /// The key to compare presented credentials against.
    pub fn resolve_key(&self) -> Result<Option<String>, ConfigError> {
        if let Some(path) = &self.key_file {
            let text = fs::read_to_string(path).map_err(|error| ConfigError::Io {
                path: path.display().to_string(),
                message: error.to_string(),
            })?;
            let text = text.trim();
            if text.is_empty() {
                return Err(ConfigError::EmptyField {
                    field: format!("client_admin.key_file ({})", path.display()),
                });
            }
            return Ok(Some(text.to_string()));
        }
        let key = self.key.trim();
        Ok((!key.is_empty()).then(|| key.to_string()))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.key.trim().is_empty() && self.key_file.is_some() {
            return Err(ConfigError::InvalidValue {
                field: "client_admin".to_string(),
                message: "set `key` or `key_file`, not both".to_string(),
            });
        }
        if !self.is_enabled() {
            // An empty section is off; that is fine. But a half-configured one
            // — a key without a listen, or a listen without a key — is a trap.
            let has_key = !self.key.trim().is_empty() || self.key_file.is_some();
            let has_listen = !self.listen.trim().is_empty();
            if has_key && !has_listen {
                return Err(ConfigError::InvalidValue {
                    field: "client_admin".to_string(),
                    message: "`key` is set but `listen` is not: the management listener has no \
                              address to bind"
                        .to_string(),
                });
            }
            if has_listen && !has_key {
                return Err(ConfigError::InvalidValue {
                    field: "client_admin".to_string(),
                    message: "`listen` is set but no key is: the management listener would have \
                              no credential, so it is refused rather than started open"
                        .to_string(),
                });
            }
            return Ok(());
        }
        check_listener("client_admin.listen", &self.listen, &self.allow_from, false)?;
        check_range(
            "client_admin.cookie_ttl_secs",
            self.cookie_ttl_secs,
            COOKIE_MIN_SECS,
            COOKIE_MAX_SECS,
        )?;
        Ok(())
    }
}

/// The Hub overlay: runtime configuration the admin page can change.
///
/// Stored as a JSON file beside `server.toml`. Every field is `Option<_>`:
/// `None` means "use the TOML bootstrap value", `Some` means "override it".
/// Sensitive bootstrap fields (`hub_id`, `listen`, `auth_nonce_*`,
/// `admin.listen`, `admin.key`) are deliberately absent — they can only be
/// changed by editing the TOML and restarting.
///
/// `deny_unknown_fields` is load-bearing rather than tidiness: this document is
/// written by a web page, and a page that posts a key this build does not know
/// (an older page against a newer Hub, or a client-shaped key against the Hub)
/// would otherwise have it silently discarded — the operator would see "saved"
/// and get nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubOverlay {
    /// Overrides `server.relay_allow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_allow: Option<Vec<String>>,
    /// Overrides `server.decoy_site`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_site: Option<String>,
    /// Overrides `server.portal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal: Option<bool>,
    /// Overrides `server.flow_window_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_window_bytes: Option<u64>,
    /// Overrides `server.session_window_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_window_bytes: Option<u64>,
    /// Overrides `server.gate.key` (inline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_key: Option<String>,
    /// Overrides `server.gate.protect_portal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_protect_portal: Option<bool>,
    /// Overrides `server.gate.enter`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_enter: Option<bool>,
    /// Overrides `server.gate.expose_peers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_expose_peers: Option<bool>,
    /// Overrides `server.enroll.enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll_enabled: Option<bool>,
    /// Overrides `server.enroll.auto_approve`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll_auto_approve: Option<bool>,
    /// Overrides `server.enroll.ttl_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll_ttl_secs: Option<u64>,
    /// Overrides `server.admin.allow_from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_allow_from: Option<Vec<String>>,
    /// Overrides `server.admin.cookie_ttl_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_cookie_ttl_secs: Option<u64>,
    /// Overrides `server.downloads`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloads: Option<Vec<DownloadEntry>>,
}

impl HubOverlay {
    /// Loads an overlay from a JSON file, returning `Default` (all-`None`) when
    /// the file does not exist — a deployment that never opened the admin page
    /// is a deployment with no overrides.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let overlay: Self = serde_json::from_str(&text)
                    .map_err(|error| ConfigError::OverlayJson(error.to_string()))?;
                Ok(overlay)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(ConfigError::Io {
                path: path.display().to_string(),
                message: error.to_string(),
            }),
        }
    }

    /// Saves the overlay to a JSON file.
    ///
    /// The write is atomic: the new document goes to a sibling temporary file
    /// that is then renamed over `path`. A save that fails part-way therefore
    /// leaves the previous overlay intact, instead of a truncated document the
    /// next start would refuse to parse and strand the operator with.
    pub fn save_to_path(&self, path: &Path) -> Result<(), ConfigError> {
        let text =
            serde_json::to_string_pretty(self).map_err(|error| ConfigError::InvalidValue {
                field: "overlay".to_string(),
                message: format!("serialising overlay: {error}"),
            })?;
        write_atomically(path, &text)
    }

    /// Applies the overlay onto a `ServerConfig`, returning the effective
    /// configuration. Fields that are `None` in the overlay keep their TOML
    /// value; fields that are `Some` replace it.
    pub fn apply(&self, config: &mut ServerConfig) {
        if let Some(ref relay_allow) = self.relay_allow {
            config.server.relay_allow = relay_allow.clone();
        }
        if let Some(ref decoy_site) = self.decoy_site {
            config.server.decoy_site = decoy_site.clone();
        }
        if let Some(portal) = self.portal {
            config.server.portal = portal;
        }
        if let Some(flow_window) = self.flow_window_bytes {
            config.server.flow_window_bytes = flow_window;
        }
        if let Some(session_window) = self.session_window_bytes {
            config.server.session_window_bytes = session_window;
        }
        if let Some(ref gate_key) = self.gate_key {
            config.server.gate.key = gate_key.clone();
        }
        if let Some(protect_portal) = self.gate_protect_portal {
            config.server.gate.protect_portal = protect_portal;
        }
        if let Some(enter) = self.gate_enter {
            config.server.gate.enter = enter;
        }
        if let Some(expose_peers) = self.gate_expose_peers {
            config.server.gate.expose_peers = expose_peers;
        }
        if let Some(enabled) = self.enroll_enabled {
            config.server.enroll.enabled = enabled;
        }
        if let Some(auto_approve) = self.enroll_auto_approve {
            config.server.enroll.auto_approve = auto_approve;
        }
        if let Some(ttl) = self.enroll_ttl_secs {
            config.server.enroll.ttl_secs = ttl;
        }
        if let Some(ref allow_from) = self.admin_allow_from {
            config.server.admin.allow_from = allow_from.clone();
        }
        if let Some(ttl) = self.admin_cookie_ttl_secs {
            config.server.admin.cookie_ttl_secs = ttl;
        }
        if let Some(ref downloads) = self.downloads {
            config.server.downloads = downloads.clone();
        }
    }

    /// Returns `true` when every field is `None` — i.e. the overlay is empty
    /// and the effective config equals the TOML bootstrap.
    pub fn is_empty(&self) -> bool {
        self.relay_allow.is_none()
            && self.decoy_site.is_none()
            && self.portal.is_none()
            && self.flow_window_bytes.is_none()
            && self.session_window_bytes.is_none()
            && self.gate_key.is_none()
            && self.gate_protect_portal.is_none()
            && self.gate_enter.is_none()
            && self.gate_expose_peers.is_none()
            && self.enroll_enabled.is_none()
            && self.enroll_auto_approve.is_none()
            && self.enroll_ttl_secs.is_none()
            && self.admin_allow_from.is_none()
            && self.admin_cookie_ttl_secs.is_none()
            && self.downloads.is_none()
    }
}

/// The Client overlay: runtime configuration the admin page can change.
///
/// Stored as a JSON file beside `client.toml`. Every field is `Option<_>`:
/// `None` means "use the TOML bootstrap value", `Some` means "override it".
/// Sensitive bootstrap fields (`node_id`, `client_admin.listen`,
/// `client_admin.key`) are deliberately absent.
///
/// See [`HubOverlay`] for why unknown keys are refused rather than ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientOverlay {
    /// Overrides `client.socks_listen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_listen: Option<String>,
    /// Overrides `client.allow_from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_from: Option<Vec<String>>,
    /// Overrides `client.udp_enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_enabled: Option<bool>,
    /// Overrides `client.allow_node_address`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_node_address: Option<Vec<String>>,
    /// Overrides `client.relay_forward`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_forward: Option<bool>,
    /// Overrides `client.udp_max_payload_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_max_payload_bytes: Option<usize>,
    /// Overrides `client.udp_queue_ttl_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_queue_ttl_ms: Option<u64>,
    /// Overrides `client.carrier`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<ClientCarrier>,
    /// Overrides `[[servers]]` entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Vec<ServerEntry>>,
    /// Overrides `[[services]]` entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceConfig>>,
    /// Overrides `[[forwards]]` entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwards: Option<Vec<ForwardConfig>>,
    /// Overrides `[[acl]]` entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<Vec<AclRule>>,
    /// Overrides `[router]` entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<Router>,
    /// Overrides `[http_inbound]` listen/allow/dns fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_inbound_listen: Option<Option<String>>,
    /// Overrides `[http_inbound] listen_tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_inbound_listen_tls: Option<Option<String>>,
    /// Overrides `[http_inbound] allow_from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_inbound_allow_from: Option<Vec<String>>,
    /// Overrides `[browser_exit] http_ports`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_exit_http_ports: Option<Vec<u16>>,
    /// Overrides `[browser_exit] max_body_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_exit_max_body_bytes: Option<usize>,
    /// Overrides `[browser_exit] ws`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_exit_ws: Option<bool>,
    /// Overrides `[transport] data_fallback`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_data_fallback: Option<bool>,
    /// Overrides `[transport] max_candidates`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_max_candidates: Option<usize>,
    /// Overrides `[transport] resume_grace_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_resume_grace_secs: Option<u64>,
    /// Overrides `[transport] flow_window_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_flow_window_bytes: Option<u64>,
    /// Overrides `[transport] session_window_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_session_window_bytes: Option<u64>,
    /// Overrides `[transport] user_agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_user_agent: Option<Option<String>>,
    /// Overrides `[transport] padding_max_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_padding_max_bytes: Option<u64>,
    /// Overrides `[transport] page_load_prefix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_page_load_prefix: Option<bool>,
    /// Overrides `[decoy]` entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<DecoySection>,
}

impl ClientOverlay {
    /// Loads an overlay from a JSON file, returning `Default` when the file
    /// does not exist.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let overlay: Self = serde_json::from_str(&text)
                    .map_err(|error| ConfigError::OverlayJson(error.to_string()))?;
                Ok(overlay)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(ConfigError::Io {
                path: path.display().to_string(),
                message: error.to_string(),
            }),
        }
    }

    /// Saves the overlay to a JSON file.
    ///
    /// The write is atomic: the new document goes to a sibling temporary file
    /// that is then renamed over `path`. A save that fails part-way therefore
    /// leaves the previous overlay intact, instead of a truncated document the
    /// next start would refuse to parse and strand the operator with.
    pub fn save_to_path(&self, path: &Path) -> Result<(), ConfigError> {
        let text =
            serde_json::to_string_pretty(self).map_err(|error| ConfigError::InvalidValue {
                field: "overlay".to_string(),
                message: format!("serialising overlay: {error}"),
            })?;
        write_atomically(path, &text)
    }

    /// Applies the overlay onto a `ClientConfig`, returning the effective
    /// configuration.
    pub fn apply(&self, config: &mut ClientConfig) {
        if let Some(ref socks_listen) = self.socks_listen {
            config.client.socks_listen = socks_listen.clone();
        }
        if let Some(ref allow_from) = self.allow_from {
            config.client.allow_from = allow_from.clone();
        }
        if let Some(udp_enabled) = self.udp_enabled {
            config.client.udp_enabled = udp_enabled;
        }
        if let Some(ref allow_node_address) = self.allow_node_address {
            config.client.allow_node_address = allow_node_address.clone();
        }
        if let Some(relay_forward) = self.relay_forward {
            config.client.relay_forward = relay_forward;
        }
        if let Some(udp_max_payload) = self.udp_max_payload_bytes {
            config.client.udp_max_payload_bytes = udp_max_payload;
        }
        if let Some(udp_queue_ttl) = self.udp_queue_ttl_ms {
            config.client.udp_queue_ttl_ms = udp_queue_ttl;
        }
        if let Some(carrier) = self.carrier {
            config.client.carrier = carrier;
        }
        if let Some(ref servers) = self.servers {
            config.servers = servers.clone();
        }
        if let Some(ref services) = self.services {
            config.services = services.clone();
        }
        if let Some(ref forwards) = self.forwards {
            config.forwards = forwards.clone();
        }
        if let Some(ref acl) = self.acl {
            config.acl = acl.clone();
        }
        if let Some(ref router) = self.router {
            config.router = router.clone();
        }
        if let Some(ref listen) = self.http_inbound_listen {
            config.http_inbound.listen = listen.clone();
        }
        if let Some(ref listen_tls) = self.http_inbound_listen_tls {
            config.http_inbound.listen_tls = listen_tls.clone();
        }
        if let Some(ref allow_from) = self.http_inbound_allow_from {
            config.http_inbound.allow_from = allow_from.clone();
        }
        if let Some(ref http_ports) = self.browser_exit_http_ports {
            config.browser_exit.http_ports = http_ports.clone();
        }
        if let Some(max_body) = self.browser_exit_max_body_bytes {
            config.browser_exit.max_body_bytes = max_body;
        }
        if let Some(ws) = self.browser_exit_ws {
            config.browser_exit.ws = ws;
        }
        if let Some(data_fallback) = self.transport_data_fallback {
            config.transport.data_fallback = data_fallback;
        }
        if let Some(max_candidates) = self.transport_max_candidates {
            config.transport.max_candidates = max_candidates;
        }
        if let Some(resume_grace) = self.transport_resume_grace_secs {
            config.transport.resume_grace_secs = resume_grace;
        }
        if let Some(flow_window) = self.transport_flow_window_bytes {
            config.transport.flow_window_bytes = flow_window;
        }
        if let Some(session_window) = self.transport_session_window_bytes {
            config.transport.session_window_bytes = session_window;
        }
        if let Some(ref user_agent) = self.transport_user_agent {
            config.transport.user_agent = user_agent.clone();
        }
        if let Some(padding_max) = self.transport_padding_max_bytes {
            config.transport.padding_max_bytes = padding_max;
        }
        if let Some(page_load_prefix) = self.transport_page_load_prefix {
            config.transport.page_load_prefix = page_load_prefix;
        }
        if let Some(ref decoy) = self.decoy {
            config.decoy = decoy.clone();
        }
    }

    /// Returns `true` when the overlay is empty.
    pub fn is_empty(&self) -> bool {
        self.socks_listen.is_none()
            && self.allow_from.is_none()
            && self.udp_enabled.is_none()
            && self.allow_node_address.is_none()
            && self.relay_forward.is_none()
            && self.udp_max_payload_bytes.is_none()
            && self.udp_queue_ttl_ms.is_none()
            && self.carrier.is_none()
            && self.servers.is_none()
            && self.services.is_none()
            && self.forwards.is_none()
            && self.acl.is_none()
            && self.router.is_none()
            && self.http_inbound_listen.is_none()
            && self.http_inbound_listen_tls.is_none()
            && self.http_inbound_allow_from.is_none()
            && self.browser_exit_http_ports.is_none()
            && self.browser_exit_max_body_bytes.is_none()
            && self.browser_exit_ws.is_none()
            && self.transport_data_fallback.is_none()
            && self.transport_max_candidates.is_none()
            && self.transport_resume_grace_secs.is_none()
            && self.transport_flow_window_bytes.is_none()
            && self.transport_session_window_bytes.is_none()
            && self.transport_user_agent.is_none()
            && self.transport_padding_max_bytes.is_none()
            && self.transport_page_load_prefix.is_none()
            && self.decoy.is_none()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wsnet_limits::MAX_CHAIN_HOPS;

    /// The exact `server.toml` sample of DESIGN.md section 10.
    const DESIGN_SERVER: &str = r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:8443"
relay_allow = []
auth_window_secs = 120
auth_nonce_max_per_node = 65536
auth_nonce_store = "state/auth-nonces.sqlite"
decoy_site = "builtin"

[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "secrets/client-a.key"
"#;

    /// The exact `client.toml` sample of DESIGN.md section 10.
    const DESIGN_CLIENT: &str = r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:1080"
udp_enabled = true
udp_max_payload_bytes = 61440
udp_queue_ttl_ms = 1000

[[servers]]
hub_id = "hub-a"
url = "https://a.example.com"
key_id = "a-1"
secret_file = "secrets/client-a-hub-a.key"
priority = 1

[[servers]]
hub_id = "hub-b"
url = "https://b.example.com"
key_id = "a-2"
secret_file = "secrets/client-a-hub-b.key"
priority = 2

[router]
final = "server" # direct/server；节点链用显式数组

[[router.rules]]
match = ["domain:*.internal.example"]
via = ["client-b", "client-c"]

[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:8080" # 发布并不自动授权调用者

[[forwards]]
name = "a-web"
listen = "127.0.0.1:18080"
proto = "tcp"
hub = "auto"
via = []
destination = { type = "service", node = "client-a", name = "web" }

[socks_service_namespace]
enabled = false
suffix = "wsnet.invalid"

[transport]
data_fallback = true
max_candidates = 2
resume_grace_secs = 10
flow_window_bytes = 262144
session_window_bytes = 8388608
control_reserve_bytes = 65536
profiles = ["binary", "json", "html", "js", "css"]

[decoy]
enabled = false
interval_min_secs = 2
interval_max_secs = 15
max_bytes_per_sec = 4096
allowed_origins = ["https://a.example.com", "https://b.example.com"]
"#;

    /// Builds a client document with one forward, parameterised by `via` and
    /// `destination`, so the chain rules can be exercised in isolation.
    fn forward_doc(listen: &str, via: &str, destination: &str) -> String {
        format!(
            "[client]\nnode_id = \"caller\"\n\n[[forwards]]\nname = \"a-web\"\nlisten = \"{listen}\"\nproto = \"tcp\"\nhub = \"auto\"\nvia = [{via}]\ndestination = {destination}\n"
        )
    }

    fn server_err(text: &str) -> ConfigError {
        ServerConfig::from_toml(text).expect_err("document should be rejected")
    }

    fn client_err(text: &str) -> ConfigError {
        ClientConfig::from_toml(text).expect_err("document should be rejected")
    }

    // ------------------------------------------------------------ the site

    /// `server.decoy_site` selects the deployment's face, and a name this build
    /// does not carry is refused instead of falling back to `builtin`.
    #[test]
    fn the_decoy_site_must_be_a_personality_this_build_carries() {
        let doc = "[server]\nhub_id = \"hub-a\"\ndecoy_site = \"forum\"\n";
        assert_eq!(
            ServerConfig::from_toml(doc).unwrap().server.decoy_site,
            "forum"
        );

        // The default is the built-in page, and it is in the list.
        let bare = "[server]\nhub_id = \"hub-a\"\n";
        assert_eq!(
            ServerConfig::from_toml(bare).unwrap().server.decoy_site,
            "builtin"
        );
        assert!(SITE_TEMPLATES.contains(&"builtin"));

        // A name nobody embedded fails with the list of names that would work.
        let bad = "[server]\nhub_id = \"hub-a\"\ndecoy_site = \"forum2\"\n";
        match server_err(bad) {
            ConfigError::UnknownSite {
                field,
                value,
                known,
            } => {
                assert_eq!(field, "server.decoy_site");
                assert_eq!(value, "forum2");
                assert!(known.contains("forum"), "{known}");
            }
            other => panic!("expected UnknownSite, got {other:?}"),
        }
    }

    /// Every personality in the list is a name a deployment can actually select,
    /// which means the list is not a wish: it is the same set the Hub embeds.
    #[test]
    fn every_listed_personality_is_selectable() {
        for name in SITE_TEMPLATES {
            let doc = format!("[server]\nhub_id = \"hub-a\"\ndecoy_site = \"{name}\"\n");
            assert_eq!(
                ServerConfig::from_toml(&doc).unwrap().server.decoy_site,
                name
            );
        }
    }

    /// The failure appearance is not a configuration knob.
    ///
    /// §9.1 permits a JSON refusal and `wsnet_site::FailureAppearance` can express
    /// one, but `{"error":"not_found"}` is a far stronger fingerprint than a
    /// generic HTML 404: every web server in the world returns some "not found"
    /// document, while a fixed-shape JSON refusal narrows the deployment to the
    /// handful of APIs that spell it that way. The schema therefore refuses the
    /// field outright, rather than documenting a preference nobody enforces.
    #[test]
    fn the_failure_appearance_is_not_configurable() {
        for document in [
            "[server]\nhub_id = \"hub-a\"\nfailure_appearance = \"json\"\n",
            "[server]\nhub_id = \"hub-a\"\n[server.site]\nfailure_appearance = \"json\"\n",
        ] {
            assert!(
                ServerConfig::from_toml(document).is_err(),
                "a failure appearance must not be selectable: {document}"
            );
        }
    }

    // ------------------------------------------------------------ samples

    /// `server.portal = false` is the documented opt-out: it turns the Hub back
    /// into a plain decoy site with no `/portal/` and no `/download/`.
    #[test]
    fn the_portal_can_be_turned_off() {
        let config =
            ServerConfig::from_toml("[server]\nportal = false\n").expect("the opt-out must parse");
        assert!(!config.server.portal);
        // The default is the opposite, so this is a real switch and not a field
        // that happens to be false everywhere.
        assert!(ServerSection::default().portal);
    }

    /// `server.downloads` publishes a build for another platform, by name.
    ///
    /// The name is the whole boundary: it is both the URL segment and the saved
    /// filename, so everything that is not one plain filename must be refused at
    /// load time rather than become a 404 somebody has to guess about.
    #[test]
    fn published_downloads_must_be_plain_unique_names() {
        let good = r#"
[server]

[[server.downloads]]
name = "wsnet-x86_64-pc-windows-gnu.exe"
path = "/opt/wsnet/downloads/wsnet.exe"
summary = "Windows 10/11 (x86_64)"
"#;
        let config = ServerConfig::from_toml(good).expect("a plain name must parse");
        assert_eq!(config.server.downloads.len(), 1);
        assert_eq!(
            config.server.downloads[0].name,
            "wsnet-x86_64-pc-windows-gnu.exe"
        );
        // The default is "publish nothing extra": a document that never heard of
        // this key must keep behaving exactly as before.
        assert!(ServerSection::default().downloads.is_empty());

        for (name, why) in [
            ("../wsnet.exe", "traversal"),
            ("sub/wsnet.exe", "a path separator"),
            ("C:wsnet.exe", "a drive-relative name"),
            ("wsnet", "the Hub's own image"),
            ("extension.zip", "the extension archive"),
            ("", "empty"),
            ("with space.exe", "whitespace"),
        ] {
            let document = format!(
                "[server]\n\n[[server.downloads]]\nname = \"{name}\"\npath = \"/opt/wsnet/w\"\n"
            );
            match server_err(&document) {
                ConfigError::InvalidDownloadName { field, .. } => {
                    assert_eq!(field, "server.downloads[0].name", "{why}");
                }
                other => panic!("{name} ({why}) was accepted as {other:?}"),
            }
        }

        let duplicate = r#"
[server]

[[server.downloads]]
name = "wsnet-a"
path = "/opt/wsnet/a"

[[server.downloads]]
name = "wsnet-a"
path = "/opt/wsnet/b"
"#;
        assert_eq!(
            server_err(duplicate),
            ConfigError::Duplicate {
                field: "server.downloads[1].name".into(),
                value: "wsnet-a".into(),
            }
        );

        let no_path = "[server]\n\n[[server.downloads]]\nname = \"wsnet-a\"\n";
        assert_eq!(
            server_err(no_path),
            ConfigError::EmptySecretFile {
                field: "server.downloads[0].path".into(),
            }
        );
    }

    #[test]
    fn design_server_sample_parses() {
        let config = ServerConfig::from_toml(DESIGN_SERVER).expect("design sample must load");
        assert_eq!(config.server.hub_id, "hub-a");
        assert_eq!(config.server.listen, "127.0.0.1:8443");
        assert!(config.server.relay_allow.is_empty());
        assert_eq!(config.server.auth_window_secs, 120);
        assert_eq!(config.server.auth_nonce_max_per_node, 65_536);
        assert_eq!(
            config.server.auth_nonce_store.as_deref(),
            Some(Path::new("state/auth-nonces.sqlite"))
        );
        assert_eq!(config.server.decoy_site, "builtin");
        // The Hub serves its own browser client and downloads unless the document
        // says otherwise: an unchanged `server.toml` is a self-contained
        // deployment, and `portal = false` is the opt-out back to a pure decoy.
        assert!(config.server.portal);
        assert_eq!(config.nodes.len(), 1);
        assert_eq!(config.nodes[0].id, "client-a");
        assert_eq!(config.nodes[0].key_id, "a-1");
        assert_eq!(
            config.nodes[0].secret_file,
            PathBuf::from("secrets/client-a.key")
        );
        assert!(!config.relay_allow().is_enabled());
        assert!(config.acl_table().unwrap().is_empty());
    }

    #[test]
    fn design_client_sample_parses() {
        let config = ClientConfig::from_toml(DESIGN_CLIENT).expect("design sample must load");
        assert_eq!(config.client.node_id, "client-a");
        assert_eq!(config.client.socks_listen, "127.0.0.1:1080");
        assert!(config.client.udp_enabled);
        assert_eq!(config.client.udp_max_payload_bytes, 61_440);
        assert_eq!(config.client.udp_queue_ttl_ms, 1_000);

        assert_eq!(config.servers.len(), 2);
        assert_eq!(config.servers[0].hub_id, "hub-a");
        assert_eq!(config.servers[0].url, "https://a.example.com");
        assert_eq!(config.servers[0].priority, 1);
        assert_eq!(config.servers[1].priority, 2);

        assert_eq!(config.router.rules.len(), 1);
        assert_eq!(
            config.router.rules[0].matchers,
            ["domain:*.internal.example"]
        );
        assert_eq!(config.router.rules[0].via, ["client-b", "client-c"]);
        assert!(config.router_table().is_ok());

        assert_eq!(config.services.len(), 1);
        assert_eq!(config.services[0].proto, Proto::Tcp);
        assert_eq!(config.services[0].target, "127.0.0.1:8080");

        assert_eq!(config.forwards.len(), 1);
        assert_eq!(config.forwards[0].hub, "auto");
        assert_eq!(
            config.forwards[0].destination,
            Some(Destination::service("client-a", "web"))
        );

        assert!(!config.socks_service_namespace.enabled);
        assert_eq!(config.socks_service_namespace.suffix, "wsnet.invalid");
        assert_eq!(config.transport.profiles.len(), 5);
        assert_eq!(config.transport.flow_window_bytes, 262_144);
        assert_eq!(config.transport.session_window_bytes, 8_388_608);
        assert_eq!(config.transport.control_reserve_bytes, 65_536);
        assert!(!config.decoy.enabled);
        assert_eq!(config.decoy.allowed_origins.len(), 2);
    }

    /// The `[[forwards]]` samples of USAGE.md section 5.
    #[test]
    fn usage_forward_samples_parse() {
        // The caller is `client-x`: the section 5.3 chain relays *through*
        // `client-b`, so a document that called itself `client-b` would be a
        // self-loop and is correct to reject.
        let text = r#"
[client]
node_id = "client-x"
socks_listen = "127.0.0.1:1080"

[[servers]]
hub_id = "hub-a"
url = "https://a.example.com"
key_id = "x-1"
secret_file = "secrets/client-x-hub-a.key"

[[forwards]]
name = "a-web"
listen = "127.0.0.1:18080"
proto = "tcp"
hub = "auto"
via = []
destination = { type = "service", node = "client-a", name = "web" }

[[forwards]]
name = "a-ssh"
listen = "127.0.0.1:10022"
proto = "tcp"
hub = "hub-a"
destination = { type = "node_address", node = "client-a", host = "127.0.0.1", port = 22 }

[[forwards]]
name = "a-web-via-b-c"
listen = "127.0.0.1:18081"
proto = "tcp"
hub = "hub-a"
via = ["client-b", "client-c"]
destination = { type = "service", node = "client-a", name = "web" }
"#;
        let config = ClientConfig::from_toml(text).expect("USAGE forwards must load");
        assert_eq!(config.forwards.len(), 3);
        assert_eq!(
            config.forwards[1].destination,
            Some(Destination::NodeAddress {
                node: "client-a".into(),
                host: "127.0.0.1".into(),
                port: 22,
            })
        );
        assert_eq!(config.forwards[2].via, ["client-b", "client-c"]);
    }

    /// The `[[acl]]` samples of USAGE.md section 11.
    #[test]
    fn usage_acl_sample_parses() {
        let text = r#"
[client]
node_id = "client-b"

[[acl]]
caller = "client-b"
action = "connect_service"
node = "client-a"
service = "web"
proto = "tcp"
allow = true

[[acl]]
caller = "client-b"
action = "connect_node_address"
node = "client-a"
host_cidr = "127.0.0.1/32"
ports = [22]
proto = "tcp"
allow = true
"#;
        let config = ClientConfig::from_toml(text).expect("USAGE acl sample must load");
        assert_eq!(config.acl.len(), 2);
        assert_eq!(config.acl_table().unwrap().len(), 2);

        let server_text = r#"
[server]
hub_id = "hub-a"

[[acl]]
caller = "client-b"
action = "relay"
allow = true
"#;
        assert!(ServerConfig::from_toml(server_text).is_ok());
    }

    // ------------------------------------------------------------ defaults

    #[test]
    fn minimal_documents_use_defaults() {
        let server = ServerConfig::from_toml("").expect("an empty document must parse");
        assert_eq!(server.server, ServerSection::default());
        assert_eq!(server.server.hub_id, "hub");
        assert_eq!(server.server.listen, "127.0.0.1:8443");
        assert_eq!(server.server.auth_window_secs, AUTH_WINDOW_DEFAULT_SECS);
        assert!(server.server.portal);
        assert_eq!(
            server.server.auth_nonce_max_per_node,
            AUTH_NONCE_PER_NODE_MAX
        );
        assert!(server.server.auth_nonce_store.is_none());
        assert!(server.nodes.is_empty());
        assert!(server.acl.is_empty());

        let client = ClientConfig::from_toml("").expect("an empty document must parse");
        assert_eq!(client.client, ClientSection::default());
        assert_eq!(client.transport, TransportSection::default());
        assert_eq!(client.decoy, DecoySection::default());
        assert_eq!(client.socks_service_namespace, SocksNamespace::default());
        assert_eq!(client.router, Router::default());
        assert!(!client.client.udp_enabled);
        assert_eq!(client.client.udp_max_payload_bytes, UDP_MAX_PAYLOAD_DEFAULT);
        assert_eq!(client.client.udp_queue_ttl_ms, UDP_QUEUE_TTL_DEFAULT_MS);
        assert_eq!(client.transport.profiles, ["json", "html", "js", "css"]);
        assert_eq!(client.transport.max_candidates, MAX_AUTH_CANDIDATES);
        assert_eq!(client.transport.flow_window_bytes, FLOW_WINDOW_BYTES);
        assert_eq!(client.transport.session_window_bytes, SESSION_WINDOW_BYTES);
        assert_eq!(client.transport.control_reserve_bytes, CONTROL_QUEUE_BYTES);
        assert_eq!(client.decoy.interval_min_secs, BACKGROUND_JITTER_MIN_SECS);
        assert_eq!(client.decoy.interval_max_secs, BACKGROUND_JITTER_MAX_SECS);
        assert_eq!(
            client.decoy.max_bytes_per_sec,
            BACKGROUND_BUDGET_BYTES_PER_SEC as u64
        );
        assert!(client.decoy.allowed_origins.is_empty());

        // The per-field serde defaults and the manual `Default` impls must agree,
        // otherwise a whole omitted table would differ from an empty one.
        let section: ServerSection = toml::from_str("").unwrap();
        assert_eq!(section, ServerSection::default());
        let section: ClientSection = toml::from_str("").unwrap();
        assert_eq!(section, ClientSection::default());
        let section: TransportSection = toml::from_str("").unwrap();
        assert_eq!(section, TransportSection::default());
        let section: DecoySection = toml::from_str("").unwrap();
        assert_eq!(section, DecoySection::default());
    }

    /// DESIGN.md section 6.1: the carrier family is a deployment choice, and
    /// omitting it must keep the shipped `POST /m` plus `GET /api/stream` pair.
    #[test]
    fn the_client_carrier_defaults_to_auto_and_parses_ws() {
        let default = ClientConfig::from_toml("").expect("an empty document must parse");
        assert_eq!(default.client.carrier, ClientCarrier::Auto);

        let ws = ClientConfig::from_toml("[client]\ncarrier = \"ws\"\n").expect("carrier = \"ws\"");
        assert_eq!(ws.client.carrier, ClientCarrier::Ws);

        let post =
            ClientConfig::from_toml("[client]\ncarrier = \"post\"\n").expect("carrier = \"post\"");
        assert_eq!(post.client.carrier, ClientCarrier::Post);

        // The field's serde default and the manual `Default` impl must agree, so
        // an omitted field and an omitted table cannot differ.
        let section: ClientSection = toml::from_str("").unwrap();
        assert_eq!(section.carrier, ClientCarrier::Auto);
    }

    // ------------------------------------------------------------ auth window

    #[test]
    fn auth_window_bounds_are_enforced() {
        let doc = |secs: u64| format!("[server]\nhub_id = \"hub-a\"\nauth_window_secs = {secs}\n");

        assert_eq!(
            server_err(&doc(AUTH_WINDOW_MIN_SECS - 1)),
            ConfigError::AuthWindowOutOfRange {
                value: AUTH_WINDOW_MIN_SECS - 1,
                min: AUTH_WINDOW_MIN_SECS,
                max: AUTH_WINDOW_MAX_SECS,
            }
        );
        assert_eq!(
            server_err(&doc(AUTH_WINDOW_MAX_SECS + 1)),
            ConfigError::AuthWindowOutOfRange {
                value: AUTH_WINDOW_MAX_SECS + 1,
                min: AUTH_WINDOW_MIN_SECS,
                max: AUTH_WINDOW_MAX_SECS,
            }
        );
        assert!(ServerConfig::from_toml(&doc(AUTH_WINDOW_MIN_SECS)).is_ok());
        assert!(ServerConfig::from_toml(&doc(AUTH_WINDOW_MAX_SECS)).is_ok());
        // A value that parses but is unusable must be caught by validation.
        assert!(ServerConfig::parse_toml(&doc(1)).is_ok());
    }

    #[test]
    fn nonce_cap_must_fit_the_design_bound() {
        let doc =
            |cap: u64| format!("[server]\nhub_id = \"hub-a\"\nauth_nonce_max_per_node = {cap}\n");
        assert_eq!(
            server_err(&doc(0)),
            ConfigError::OutOfRange {
                field: "server.auth_nonce_max_per_node".into(),
                value: 0,
                min: 1,
                max: AUTH_NONCE_PER_NODE_MAX as u64,
            }
        );
        assert_eq!(
            server_err(&doc(AUTH_NONCE_PER_NODE_MAX as u64 + 1)),
            ConfigError::OutOfRange {
                field: "server.auth_nonce_max_per_node".into(),
                value: AUTH_NONCE_PER_NODE_MAX as u64 + 1,
                min: 1,
                max: AUTH_NONCE_PER_NODE_MAX as u64,
            }
        );
        assert!(ServerConfig::from_toml(&doc(AUTH_NONCE_PER_NODE_MAX as u64)).is_ok());
    }

    // ------------------------------------------------------------ listeners

    #[test]
    fn listeners_must_be_host_port_with_a_fixed_port() {
        for bad in [
            "127.0.0.1",
            "127.0.0.1:not-a-port",
            ":8443",
            "127.0.0.1:",
            "a b:1",
        ] {
            let doc = format!("[server]\nhub_id = \"hub-a\"\nlisten = \"{bad}\"\n");
            assert!(
                matches!(server_err(&doc), ConfigError::InvalidListen { .. }),
                "`{bad}` should not parse as a listener"
            );
        }

        let zero = "[server]\nhub_id = \"hub-a\"\nlisten = \"127.0.0.1:0\"\n";
        assert_eq!(
            server_err(zero),
            ConfigError::ZeroPort {
                field: "server.listen".into(),
                value: "127.0.0.1:0".into(),
            }
        );

        let socks = "[client]\nnode_id = \"client-a\"\nsocks_listen = \"127.0.0.1:0\"\n";
        assert_eq!(
            client_err(socks),
            ConfigError::ZeroPort {
                field: "client.socks_listen".into(),
                value: "127.0.0.1:0".into(),
            }
        );

        let socks = "[client]\nnode_id = \"client-a\"\nsocks_listen = \"::1:1080\"\n";
        assert!(matches!(
            client_err(socks),
            ConfigError::InvalidListen { .. }
        ));
    }

    /// USAGE.md section 5.1 allows `127.0.0.1:0` so the operating system picks
    /// the port; two such forwards do not collide.
    #[test]
    fn a_forward_listener_may_ask_the_os_for_its_port() {
        let doc = r#"
[client]
node_id = "client-a"

[[forwards]]
name = "one"
listen = "127.0.0.1:0"
destination = { type = "service", node = "client-a", name = "web" }

[[forwards]]
name = "two"
listen = "127.0.0.1:0"
destination = { type = "service", node = "client-a", name = "web" }
"#;
        let config = ClientConfig::from_toml(doc).expect("port 0 is a legal forward listener");
        assert_eq!(config.forwards.len(), 2);
    }

    #[test]
    fn loopback_forms_are_recognised() {
        for good in [
            "127.0.0.1:1080",
            "127.0.0.2:1080",
            "localhost:1080",
            "[::1]:1080",
        ] {
            let doc = format!("[client]\nnode_id = \"client-a\"\nsocks_listen = \"{good}\"\n");
            assert!(
                ClientConfig::from_toml(&doc).is_ok(),
                "{good} should count as loopback"
            );
        }
        for bad in [
            "0.0.0.0:1080",
            "[::]:1080",
            "10.0.0.1:1080",
            "example.com:1080",
        ] {
            let doc = format!("[client]\nnode_id = \"client-a\"\nsocks_listen = \"{bad}\"\n");
            assert_eq!(
                client_err(&doc),
                ConfigError::NonLoopbackWithoutAllowlist {
                    field: "client.socks_listen".into(),
                    value: bad.into(),
                },
                "{bad} should need an allowlist"
            );
        }
    }

    #[test]
    fn non_loopback_listeners_need_an_allowlist() {
        let server = "[server]\nhub_id = \"hub-a\"\nlisten = \"0.0.0.0:8443\"\n";
        assert_eq!(
            server_err(server),
            ConfigError::NonLoopbackWithoutAllowlist {
                field: "server.listen".into(),
                value: "0.0.0.0:8443".into(),
            }
        );
        let with_allowlist = format!("{server}allow_from = [\"10.0.0.0/8\", \"fd00::/8\"]\n");
        let config =
            ServerConfig::from_toml(&with_allowlist).expect("allowlisted listener is fine");
        assert_eq!(config.server.allow_from.len(), 2);

        let socks = "[client]\nnode_id = \"client-a\"\nsocks_listen = \"0.0.0.0:1080\"\n";
        assert_eq!(
            client_err(socks),
            ConfigError::NonLoopbackWithoutAllowlist {
                field: "client.socks_listen".into(),
                value: "0.0.0.0:1080".into(),
            }
        );
        let socks_ok = format!("{socks}allow_from = [\"192.168.0.0/16\"]\n");
        assert!(ClientConfig::from_toml(&socks_ok).is_ok());

        let forward = forward_doc(
            "0.0.0.0:18080",
            "",
            "{ type = \"service\", node = \"client-a\", name = \"web\" }",
        );
        assert_eq!(
            client_err(&forward),
            ConfigError::NonLoopbackWithoutAllowlist {
                field: "forwards[0].listen".into(),
                value: "0.0.0.0:18080".into(),
            }
        );
        let forward_ok = format!("{forward}allow_from = [\"10.1.0.0/16\"]\n");
        assert!(ClientConfig::from_toml(&forward_ok).is_ok());
    }

    #[test]
    fn allow_from_entries_must_be_cidrs() {
        let doc =
            "[server]\nhub_id = \"hub-a\"\nlisten = \"0.0.0.0:8443\"\nallow_from = [\"nonsense\"]\n";
        assert_eq!(
            server_err(doc),
            ConfigError::InvalidCidr {
                field: "server.listen.allow_from[0]".into(),
                value: "nonsense".into(),
            }
        );
        // A bad CIDR is reported even when the listener itself is loopback.
        let doc = "[server]\nhub_id = \"hub-a\"\nallow_from = [\"10.0.0.0/33\"]\n";
        assert!(matches!(server_err(doc), ConfigError::InvalidCidr { .. }));
    }

    // ------------------------------------------------------------ slugs

    #[test]
    fn slug_validity_is_enforced() {
        let node = "[server]\nhub_id = \"hub-a\"\n\n[[nodes]]\nid = \"client/a\"\nkey_id = \"a-1\"\nsecret_file = \"s\"\n";
        assert_eq!(
            server_err(node),
            ConfigError::NotASlug {
                field: "nodes[0].id".into(),
                value: "client/a".into(),
            }
        );

        let hub = "[server]\nhub_id = \"hub a\"\n";
        assert_eq!(
            server_err(hub),
            ConfigError::NotASlug {
                field: "server.hub_id".into(),
                value: "hub a".into(),
            }
        );

        let empty_hub = "[server]\nhub_id = \"\"\n";
        assert_eq!(
            server_err(empty_hub),
            ConfigError::EmptyField {
                field: "server.hub_id".into(),
            }
        );

        let service = "[client]\nnode_id = \"client-a\"\n\n[[services]]\nname = \"a b\"\nproto = \"tcp\"\ntarget = \"127.0.0.1:80\"\n";
        assert_eq!(
            client_err(service),
            ConfigError::NotASlug {
                field: "services[0].name".into(),
                value: "a b".into(),
            }
        );

        let forward = forward_doc(
            "127.0.0.1:18080",
            "",
            "{ type = \"service\", node = \"client-a\", name = \"web\" }",
        )
        .replace("name = \"a-web\"", "name = \"-bad\"");
        assert_eq!(
            client_err(&forward),
            ConfigError::NotASlug {
                field: "forwards[0].name".into(),
                value: "-bad".into(),
            }
        );

        let relay = "[server]\nhub_id = \"hub-a\"\nrelay_allow = [\"client a\"]\n";
        assert_eq!(
            server_err(relay),
            ConfigError::NotASlug {
                field: "server.relay_allow[0]".into(),
                value: "client a".into(),
            }
        );

        // A slug longer than the routing crate's bound is rejected too.
        let long = "a".repeat(wsnet_routing::MAX_SLUG_LEN + 1);
        let node = format!(
            "[server]\nhub_id = \"hub-a\"\n\n[[nodes]]\nid = \"{long}\"\nkey_id = \"a-1\"\nsecret_file = \"s\"\n"
        );
        assert!(matches!(server_err(&node), ConfigError::NotASlug { .. }));
    }

    #[test]
    fn service_targets_must_be_usable() {
        let service = |target: &str| {
            format!("[client]\nnode_id = \"client-a\"\n\n[[services]]\nname = \"web\"\nproto = \"tcp\"\ntarget = \"{target}\"\n")
        };
        assert!(matches!(
            client_err(&service("127.0.0.1")),
            ConfigError::InvalidTarget { .. }
        ));
        assert!(matches!(
            client_err(&service("tcp://127.0.0.1:80")),
            ConfigError::InvalidTarget { .. }
        ));
        assert_eq!(
            client_err(&service("127.0.0.1:0")),
            ConfigError::ZeroPort {
                field: "services[0].target".into(),
                value: "127.0.0.1:0".into(),
            }
        );
        assert!(ClientConfig::from_toml(&service("127.0.0.1:8080")).is_ok());
        assert!(ClientConfig::from_toml(&service("example.internal:443")).is_ok());
    }

    // ------------------------------------------------------------ duplicates

    #[test]
    fn duplicate_names_and_listeners_are_rejected() {
        let services = r#"
[client]
node_id = "client-a"

[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:8080"

[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:8081"
"#;
        assert_eq!(
            client_err(services),
            ConfigError::Duplicate {
                field: "services[1].name".into(),
                value: "web".into(),
            }
        );

        let forwards = r#"
[client]
node_id = "client-a"

[[forwards]]
name = "a-web"
listen = "127.0.0.1:18080"
destination = { type = "service", node = "client-a", name = "web" }

[[forwards]]
name = "web"
listen = "127.0.0.1:18080"
destination = { type = "service", node = "client-a", name = "web" }
"#;
        assert_eq!(
            client_err(forwards),
            ConfigError::Duplicate {
                field: "forwards[1].listen".into(),
                value: "127.0.0.1:18080".into(),
            }
        );

        let same_name = forwards.replace("name = \"web\"", "name = \"a-web\"");
        assert_eq!(
            client_err(&same_name),
            ConfigError::Duplicate {
                field: "forwards[1].name".into(),
                value: "a-web".into(),
            }
        );

        let servers = r#"
[client]
node_id = "client-a"

[[servers]]
hub_id = "hub-a"
url = "https://a.example.com"
key_id = "a-1"
secret_file = "s1"

[[servers]]
hub_id = "hub-a"
url = "https://b.example.com"
key_id = "a-2"
secret_file = "s2"
"#;
        assert_eq!(
            client_err(servers),
            ConfigError::DuplicateHubId {
                value: "hub-a".into(),
            }
        );

        let nodes = r#"
[server]
hub_id = "hub-a"

[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "s1"

[[nodes]]
id = "client-a"
key_id = "a-2"
secret_file = "s2"
"#;
        assert_eq!(
            server_err(nodes),
            ConfigError::Duplicate {
                field: "nodes[1].id".into(),
                value: "client-a".into(),
            }
        );
    }

    // ------------------------------------------------------------ chains

    #[test]
    fn forward_chains_are_validated() {
        let service = "{ type = \"service\", node = \"client-a\", name = \"web\" }";

        let loop_back = forward_doc("127.0.0.1:18080", "\"caller\"", service);
        assert_eq!(
            client_err(&loop_back),
            ConfigError::Chain {
                name: "forwards[0].via".into(),
                source: RouteError::SelfLoop("caller".into()),
            }
        );

        let repeated = forward_doc("127.0.0.1:18080", "\"client-b\", \"client-b\"", service);
        assert_eq!(
            client_err(&repeated),
            ConfigError::Chain {
                name: "forwards[0].via".into(),
                source: RouteError::DuplicateHop("client-b".into()),
            }
        );

        let too_long = forward_doc(
            "127.0.0.1:18080",
            "\"b1\", \"b2\", \"b3\", \"b4\", \"b5\"",
            service,
        );
        assert_eq!(
            client_err(&too_long),
            ConfigError::Chain {
                name: "forwards[0].via".into(),
                source: RouteError::TooManyHops {
                    actual: 5,
                    limit: MAX_CHAIN_HOPS,
                },
            }
        );

        let bad_slug = forward_doc("127.0.0.1:18080", "\"bad hop\"", service);
        assert_eq!(
            client_err(&bad_slug),
            ConfigError::Chain {
                name: "forwards[0].via".into(),
                source: RouteError::NotASlug("bad hop".into()),
            }
        );

        // USAGE.md section 5.3: the publisher is the final leg, not a hop.
        let publisher_as_hop = forward_doc("127.0.0.1:18080", "\"client-a\"", service);
        assert_eq!(
            client_err(&publisher_as_hop),
            ConfigError::Chain {
                name: "forwards[0].via".into(),
                source: RouteError::DestinationInPath("client-a".into()),
            }
        );

        let good = forward_doc("127.0.0.1:18080", "\"client-b\", \"client-c\"", service);
        assert!(ClientConfig::from_toml(&good).is_ok());
    }

    #[test]
    fn router_rule_chains_are_validated() {
        let doc = r#"
[client]
node_id = "caller"

[router]
final = "server"

[[router.rules]]
match = ["domain:*.internal.example"]
via = ["caller"]
"#;
        assert_eq!(
            client_err(doc),
            ConfigError::Chain {
                name: "router.rules[0].via".into(),
                source: RouteError::SelfLoop("caller".into()),
            }
        );

        let bad_pattern = r#"
[client]
node_id = "caller"

[router]
final = "server"

[[router.rules]]
match = ["nocolon"]
via = []
"#;
        assert_eq!(
            client_err(bad_pattern),
            ConfigError::Router(RouteError::InvalidPattern("nocolon".into()))
        );
    }

    #[test]
    fn destinations_are_validated() {
        let bad_node = forward_doc(
            "127.0.0.1:18080",
            "",
            "{ type = \"service\", node = \"client/a\", name = \"web\" }",
        );
        assert_eq!(
            client_err(&bad_node),
            ConfigError::Destination {
                name: "forwards[0].destination".into(),
                source: DestinationError::NotASlug("client/a".into()),
            }
        );

        let zero_port = forward_doc(
            "127.0.0.1:18080",
            "",
            "{ type = \"address\", host = \"127.0.0.1\", port = 0 }",
        );
        assert_eq!(
            client_err(&zero_port),
            ConfigError::Destination {
                name: "forwards[0].destination".into(),
                source: DestinationError::ZeroPort,
            }
        );

        let empty_host = forward_doc(
            "127.0.0.1:18080",
            "",
            "{ type = \"address\", host = \"\", port = 80 }",
        );
        assert_eq!(
            client_err(&empty_host),
            ConfigError::Destination {
                name: "forwards[0].destination".into(),
                source: DestinationError::EmptyHost,
            }
        );

        let missing = r#"
[client]
node_id = "client-a"

[[forwards]]
name = "a-web"
listen = "127.0.0.1:18080"
"#;
        assert_eq!(
            client_err(missing),
            ConfigError::MissingDestination {
                field: "forwards[0].destination".into(),
            }
        );
    }

    #[test]
    fn forward_hubs_must_be_declared() {
        let undeclared = forward_doc(
            "127.0.0.1:18080",
            "",
            "{ type = \"service\", node = \"client-a\", name = \"web\" }",
        )
        .replace("hub = \"auto\"", "hub = \"hub-z\"");
        assert_eq!(
            client_err(&undeclared),
            ConfigError::UnknownHub {
                field: "forwards[0].hub".into(),
                value: "hub-z".into(),
            }
        );

        let declared = "[client]\nnode_id = \"caller\"\n\n[[servers]]\nhub_id = \"hub-z\"\nurl = \"https://z.example.com\"\nkey_id = \"k\"\nsecret_file = \"s\"\n\n[[forwards]]\nname = \"a-web\"\nlisten = \"127.0.0.1:18080\"\nhub = \"hub-z\"\ndestination = { type = \"service\", node = \"client-a\", name = \"web\" }\n";
        assert!(ClientConfig::from_toml(declared).is_ok());
    }

    // ------------------------------------------------------------ credentials

    #[test]
    fn secret_files_must_be_named() {
        let node = "[server]\nhub_id = \"hub-a\"\n\n[[nodes]]\nid = \"client-a\"\nkey_id = \"a-1\"\nsecret_file = \"\"\n";
        assert_eq!(
            server_err(node),
            ConfigError::EmptySecretFile {
                field: "nodes[0].secret_file".into(),
            }
        );

        let node =
            "[server]\nhub_id = \"hub-a\"\n\n[[nodes]]\nid = \"client-a\"\nsecret_file = \"s\"\n";
        assert_eq!(
            server_err(node),
            ConfigError::EmptyField {
                field: "nodes[0].key_id".into(),
            }
        );

        let server = "[client]\nnode_id = \"client-a\"\n\n[[servers]]\nhub_id = \"hub-a\"\nurl = \"https://a.example.com\"\nkey_id = \"a-1\"\n";
        assert_eq!(
            client_err(server),
            ConfigError::EmptySecretFile {
                field: "servers[0].secret_file".into(),
            }
        );
    }

    /// DESIGN.md section 9.3 keeps PSKs in permission-controlled files; an inline
    /// key must not be silently dropped.
    #[test]
    fn inline_secrets_are_rejected() {
        let node = "[server]\nhub_id = \"hub-a\"\n\n[[nodes]]\nid = \"client-a\"\nkey_id = \"a-1\"\nsecret_file = \"s\"\nsecret = \"inline\"\n";
        let error = server_err(node);
        assert!(matches!(error, ConfigError::Toml(_)), "{error:?}");
        assert!(error.to_string().contains("secret"), "{error}");

        let server = "[client]\n\n[[servers]]\nhub_id = \"hub-a\"\nurl = \"https://a.example.com\"\nkey_id = \"a-1\"\nsecret_file = \"s\"\nsecret = \"inline\"\n";
        assert!(matches!(client_err(server), ConfigError::Toml(_)));

        // Typos elsewhere are rejected just as loudly.
        let typo = "[server]\nlisten_addr = \"127.0.0.1:8443\"\n";
        assert!(matches!(server_err(typo), ConfigError::Toml(_)));
    }

    #[test]
    fn server_urls_must_be_absolute_http() {
        let doc = |url: &str| {
            format!("[client]\nnode_id = \"client-a\"\n\n[[servers]]\nhub_id = \"hub-a\"\nurl = \"{url}\"\nkey_id = \"a-1\"\nsecret_file = \"s\"\n")
        };
        for bad in ["", "a.example.com", "ftp://a.example.com", "https://"] {
            assert!(
                matches!(client_err(&doc(bad)), ConfigError::InvalidUrl { .. }),
                "`{bad}` should not be a Hub URL"
            );
        }
        assert!(ClientConfig::from_toml(&doc("https://a.example.com")).is_ok());
        assert!(ClientConfig::from_toml(&doc("http://127.0.0.1:8443/base")).is_ok());
    }

    // ------------------------------------------------------------ udp

    #[test]
    fn udp_bounds_and_opt_in_are_enforced() {
        let payload = format!(
            "[client]\nnode_id = \"client-a\"\nudp_enabled = true\nudp_max_payload_bytes = {}\n",
            MAX_UDP_PAYLOAD + 1
        );
        assert_eq!(
            client_err(&payload),
            ConfigError::UdpPayloadOutOfRange {
                field: "client.udp_max_payload_bytes".into(),
                value: MAX_UDP_PAYLOAD + 1,
                max: MAX_UDP_PAYLOAD,
            }
        );
        let zero_payload = "[client]\nnode_id = \"client-a\"\nudp_max_payload_bytes = 0\n";
        assert!(matches!(
            client_err(zero_payload),
            ConfigError::UdpPayloadOutOfRange { value: 0, .. }
        ));

        let short_ttl = "[client]\nnode_id = \"client-a\"\nudp_queue_ttl_ms = 99\n";
        assert_eq!(
            client_err(short_ttl),
            ConfigError::OutOfRange {
                field: "client.udp_queue_ttl_ms".into(),
                value: 99,
                min: UDP_QUEUE_TTL_MIN_MS,
                max: UDP_QUEUE_TTL_MAX_MS,
            }
        );
        let long_ttl = format!(
            "[client]\nnode_id = \"client-a\"\nudp_queue_ttl_ms = {}\n",
            UDP_QUEUE_TTL_MAX_MS + 1
        );
        assert!(matches!(
            client_err(&long_ttl),
            ConfigError::OutOfRange { .. }
        ));

        let udp_service = "[client]\nnode_id = \"client-a\"\n\n[[services]]\nname = \"dns\"\nproto = \"udp\"\ntarget = \"127.0.0.1:53\"\n";
        assert_eq!(
            client_err(udp_service),
            ConfigError::UdpDisabled {
                field: "services[0]".into(),
            }
        );

        let udp_forward = "[client]\nnode_id = \"caller\"\n\n[[forwards]]\nname = \"a-dns\"\nlisten = \"127.0.0.1:15353\"\nproto = \"udp\"\nhub = \"auto\"\ndestination = { type = \"service\", node = \"client-a\", name = \"dns\" }\n";
        assert_eq!(
            client_err(udp_forward),
            ConfigError::UdpDisabled {
                field: "forwards[0]".into(),
            }
        );

        // With UDP enabled the same entry is accepted. It used to be refused here,
        // because a datagram could not be sent without an address in its metadata and
        // a `ServiceTarget` has none — so accepting it would have bound a listener
        // that reports `BOUND` and drops every datagram. §7.4's route-bound shape is
        // what removes that: the datagram omits the address and the route's `Open`
        // destination decides, and the Hub refuses the shape to a peer that did not
        // negotiate `datagram.route`.
        let enabled = "[client]\nnode_id = \"caller\"\nudp_enabled = true\n\n[[forwards]]\nname = \"a-dns\"\nlisten = \"127.0.0.1:15353\"\nproto = \"udp\"\nhub = \"auto\"\ndestination = { type = \"service\", node = \"client-a\", name = \"dns\" }\n";
        ClientConfig::from_toml(enabled)
            .expect("a udp forward to a service is carryable now that the shape exists");
        // The key itself is still required: UDP off is about the protocol, not the
        // destination form, so the refusal above must not have been what enforced it.
        let service_but_disabled = "[client]\nnode_id = \"caller\"\n\n[[forwards]]\nname = \"a-dns\"\nlisten = \"127.0.0.1:15353\"\nproto = \"udp\"\nhub = \"auto\"\ndestination = { type = \"service\", node = \"client-a\", name = \"dns\" }\n";
        assert_eq!(
            client_err(service_but_disabled),
            ConfigError::UdpDisabled {
                field: "forwards[0]".into(),
            }
        );

        // An address target keeps working too, and is unchanged by the above.
        let udp_address = "[client]\nnode_id = \"caller\"\nudp_enabled = true\n\n[[forwards]]\nname = \"a-dns\"\nlisten = \"127.0.0.1:15353\"\nproto = \"udp\"\nhub = \"auto\"\ndestination = { type = \"address\", host = \"127.0.0.1\", port = 53 }\n";
        assert!(
            ClientConfig::from_toml(udp_address).is_ok(),
            "a udp forward to an address must stay usable"
        );
    }

    /// R09 D4: the one optional `BND.ADDR` field, its downward compatibility, and
    /// the family/typo refusals.
    #[test]
    fn socks_udp_advertise_is_optional_and_validated() {
        // Absent is the shipped behaviour, and the accessor says so explicitly
        // rather than inventing a default address.
        let default = ClientConfig::from_toml("[client]\nnode_id = \"client-a\"\n")
            .expect("a minimal client document");
        assert_eq!(default.client.socks_udp_advertise, None);
        assert_eq!(
            default
                .client
                .socks_udp_advertise_addr()
                .expect("no override parses"),
            None
        );

        let configured =
            "[client]\nnode_id = \"client-a\"\nsocks_udp_advertise = \"127.0.0.5:0\"\n";
        let config = ClientConfig::from_toml(configured).expect("a configured advertise address");
        assert_eq!(
            config
                .client
                .socks_udp_advertise_addr()
                .expect("a valid address parses"),
            Some(
                "127.0.0.5:0"
                    .parse::<SocketAddr>()
                    .expect("a socket address")
            )
        );
        // IPv6 is spelled the same way the listener is.
        let v6 = "[client]\nnode_id = \"client-a\"\nsocks_udp_advertise = \"[::1]:0\"\n";
        assert_eq!(
            ClientConfig::from_toml(v6)
                .expect("an IPv6 advertise address")
                .client
                .socks_udp_advertise_addr()
                .expect("a valid IPv6 address parses"),
            Some("[::1]:0".parse::<SocketAddr>().expect("a socket address"))
        );

        // A bare port is not an address: the field replaces the address half and
        // the port always comes from the real bound socket.
        assert_eq!(
            client_err("[client]\nnode_id = \"client-a\"\nsocks_udp_advertise = \"1080\"\n"),
            ConfigError::InvalidSocketAddr {
                field: "client.socks_udp_advertise".into(),
                value: "1080".into(),
            }
        );
        assert_eq!(
            client_err(
                "[client]\nnode_id = \"client-a\"\nsocks_udp_advertise = \"not-an-address\"\n"
            ),
            ConfigError::InvalidSocketAddr {
                field: "client.socks_udp_advertise".into(),
                value: "not-an-address".into(),
            }
        );
        // A hostname would need DNS at load time and is not a `BND.ADDR`.
        assert!(matches!(
            client_err(
                "[client]\nnode_id = \"client-a\"\nsocks_udp_advertise = \"example.com:0\"\n"
            ),
            ConfigError::InvalidSocketAddr { .. }
        ));
    }

    // ------------------------------------------------------------ transport

    #[test]
    fn transport_bounds_are_enforced() {
        let candidates = |value: usize| {
            format!("[client]\nnode_id = \"client-a\"\n\n[transport]\nmax_candidates = {value}\n")
        };
        for bad in [0usize, MAX_AUTH_CANDIDATES + 1] {
            assert_eq!(
                client_err(&candidates(bad)),
                ConfigError::OutOfRange {
                    field: "transport.max_candidates".into(),
                    value: bad as u64,
                    min: 1,
                    max: MAX_AUTH_CANDIDATES as u64,
                }
            );
        }

        let grace = format!(
            "[client]\nnode_id = \"client-a\"\n\n[transport]\nresume_grace_secs = {}\n",
            CARRIER_GRACE_SECS + 1
        );
        assert_eq!(
            client_err(&grace),
            ConfigError::OutOfRange {
                field: "transport.resume_grace_secs".into(),
                value: CARRIER_GRACE_SECS + 1,
                min: 1,
                max: CARRIER_GRACE_SECS,
            }
        );

        let flow = "[client]\nnode_id = \"client-a\"\n\n[transport]\nflow_window_bytes = 8388609\nsession_window_bytes = 8388608\n";
        assert_eq!(
            client_err(flow),
            ConfigError::WindowExceedsSession {
                field: "transport.flow_window_bytes".into(),
                value: 8_388_609,
                session: 8_388_608,
            }
        );

        let zero_flow = "[client]\nnode_id = \"client-a\"\n\n[transport]\nflow_window_bytes = 0\n";
        assert_eq!(
            client_err(zero_flow),
            ConfigError::NotPositive {
                field: "transport.flow_window_bytes".into(),
                value: 0,
            }
        );

        let reserve =
            "[client]\nnode_id = \"client-a\"\n\n[transport]\ncontrol_reserve_bytes = 16777216\n";
        assert_eq!(
            client_err(reserve),
            ConfigError::WindowExceedsSession {
                field: "transport.control_reserve_bytes".into(),
                value: 16_777_216,
                session: SESSION_WINDOW_BYTES,
            }
        );

        let empty = "[client]\nnode_id = \"client-a\"\n\n[transport]\nprofiles = []\n";
        assert_eq!(
            client_err(empty),
            ConfigError::EmptyProfiles {
                field: "transport.profiles".into(),
            }
        );

        let unknown =
            "[client]\nnode_id = \"client-a\"\n\n[transport]\nprofiles = [\"binary\", \"xml\"]\n";
        assert_eq!(
            client_err(unknown),
            ConfigError::UnknownProfile {
                field: "transport.profiles[1]".into(),
                value: "xml".into(),
            }
        );

        let duplicated =
            "[client]\nnode_id = \"client-a\"\n\n[transport]\nprofiles = [\"binary\", \"binary\"]\n";
        assert_eq!(
            client_err(duplicated),
            ConfigError::Duplicate {
                field: "transport.profiles[1]".into(),
                value: "binary".into(),
            }
        );
    }

    /// The shipped default is the four HTTP-shaped carriers, and `binary` stays
    /// one explicit `profiles = ["binary"]` away.
    ///
    /// Persona simulation is the default (DESIGN.md section 6.4), so a document
    /// that says nothing must not land on the bare POST carrier; a deployment
    /// that wants the old shape must still be able to name it.
    #[test]
    fn the_default_profiles_are_the_four_http_shaped_carriers() {
        let client = ClientConfig::from_toml("").expect("an empty document must parse");
        assert_eq!(
            client.transport.profiles,
            ["json", "html", "js", "css"],
            "an omitted `profiles` key must default to the four HTTP-shaped profiles"
        );

        let binary = "[client]\nnode_id = \"client-a\"\n\n[transport]\nprofiles = [\"binary\"]\n";
        let client = ClientConfig::from_toml(binary).expect("an explicit binary profile parses");
        assert_eq!(client.transport.profiles, ["binary"]);
    }

    /// The 2026-11-05 real-binary capture showed a fixed-size uplink, so a
    /// bounded padding producer ships on by default. A `[transport]` table that
    /// omits the key must parse to 512, while an explicit `0` stays the off
    /// switch. This also pins the field's serde default and the manual `Default`
    /// impl to the same helper so an omitted table and an omitted field agree.
    #[test]
    fn padding_max_bytes_defaults_to_bounded_and_zero_disables() {
        let omitted = "[client]\nnode_id = \"client-a\"\n\n[transport]\n";
        let client = ClientConfig::from_toml(omitted).expect("an omitted padding key must parse");
        assert_eq!(client.transport.padding_max_bytes, 512);

        assert_eq!(default_padding_max_bytes(), 512);
        assert_eq!(TransportSection::default().padding_max_bytes, 512);

        let disabled = "[client]\nnode_id = \"client-a\"\n\n[transport]\npadding_max_bytes = 0\n";
        let client = ClientConfig::from_toml(disabled).expect("an explicit zero must parse");
        assert_eq!(client.transport.padding_max_bytes, 0);
    }

    /// §5.1 has exactly one authority per `hub_id`, and all three spellings of it are
    /// alternatives.
    ///
    /// The rule is written as "at most one of the set" rather than as a pair per
    /// combination, so every pair is checked here — including the two that pair the new
    /// networked spelling — and the error names the keys the operator actually set
    /// rather than a fixed list.
    #[test]
    fn the_three_nonce_authorities_are_alternatives() {
        fn server(toml: &str) -> Result<ServerSection, ConfigError> {
            let document: ServerConfig = toml::from_str(toml).expect("the document parses");
            document.server.validate().map(|()| document.server)
        }

        // Each one alone is fine, which is what makes the conflict meaningful.
        assert!(
            server("[server]\nhub_id = \"hub-a\"\nauth_nonce_store = \"/tmp/n.log\"\n").is_ok()
        );
        assert!(server("[server]\nhub_id = \"hub-a\"\nauth_nonce_db = \"/tmp/n.db\"\n").is_ok());
        assert!(server(
            "[server]\nhub_id = \"hub-a\"\nauth_nonce_dsn = \"postgresql://db/nonces\"\n\
             auth_nonce_witness = \"/var/lib/wsnet/auth-nonce.state\"\n"
        )
        .is_ok());
        assert_eq!(
            server("[server]\nhub_id = \"hub-a\"\nauth_nonce_dsn = \"postgresql://db/nonces\"\n"),
            Err(ConfigError::RequiredField {
                field: "server.auth_nonce_witness".into(),
            })
        );
        assert_eq!(
            server("[server]\nhub_id = \"hub-a\"\nauth_nonce_witness = \"/var/lib/wsnet/witness.state\"\n"),
            Err(ConfigError::ConflictingFields {
                fields: vec![
                    "server.auth_nonce_witness".into(),
                    "server.auth_nonce_dsn".into(),
                ],
            })
        );
        assert!(server("[server]\nhub_id = \"hub-a\"\n").is_ok());

        // Every pair is refused, and the message names both keys.
        for (first, second) in [
            (
                "auth_nonce_store = \"/tmp/n.log\"",
                "auth_nonce_db = \"/tmp/n.db\"",
            ),
            (
                "auth_nonce_store = \"/tmp/n.log\"",
                "auth_nonce_dsn = \"postgresql://db/n\"",
            ),
            (
                "auth_nonce_db = \"/tmp/n.db\"",
                "auth_nonce_dsn = \"postgresql://db/n\"",
            ),
        ] {
            let toml = format!("[server]\nhub_id = \"hub-a\"\n{first}\n{second}\n");
            match server(&toml) {
                Err(ConfigError::ConflictingFields { fields }) => {
                    assert_eq!(fields.len(), 2, "both keys must be named: {fields:?}");
                    assert!(fields
                        .iter()
                        .any(|field| toml_key(first).contains(field.as_str())));
                    assert!(fields
                        .iter()
                        .any(|field| toml_key(second).contains(field.as_str())));
                }
                other => panic!("expected a conflict for {first} + {second}, got {other:?}"),
            }
        }

        // All three at once names all three rather than stopping at the first pair.
        let all = "[server]\nhub_id = \"hub-a\"\nauth_nonce_store = \"/tmp/n.log\"\n\
                   auth_nonce_db = \"/tmp/n.db\"\nauth_nonce_dsn = \"postgresql://db/n\"\n";
        match server(all) {
            Err(ConfigError::ConflictingFields { fields }) => {
                assert_eq!(fields.len(), 3, "all three keys must be named: {fields:?}");
            }
            other => panic!("expected a conflict for all three, got {other:?}"),
        }

        // An empty value is its own error, not an authority: a whitespace-only DSN is
        // something an operator can produce by accident from a template.
        assert_eq!(
            server("[server]\nhub_id = \"hub-a\"\nauth_nonce_dsn = \"   \"\n"),
            Err(ConfigError::EmptyField {
                field: "server.auth_nonce_dsn".into(),
            })
        );
    }

    /// The field path a TOML snippet sets, so the pair test can name its keys.
    fn toml_key(snippet: &str) -> &'static str {
        if snippet.starts_with("auth_nonce_store") {
            "server.auth_nonce_store"
        } else if snippet.starts_with("auth_nonce_db") {
            "server.auth_nonce_db"
        } else {
            "server.auth_nonce_dsn"
        }
    }

    #[test]
    fn decoy_bounds_are_enforced() {
        let min = "[client]\nnode_id = \"client-a\"\n\n[decoy]\ninterval_min_secs = 1\n";
        assert_eq!(
            client_err(min),
            ConfigError::OutOfRange {
                field: "decoy.interval_min_secs".into(),
                value: 1,
                min: BACKGROUND_JITTER_MIN_SECS,
                max: BACKGROUND_JITTER_MAX_SECS,
            }
        );

        let max = "[client]\nnode_id = \"client-a\"\n\n[decoy]\ninterval_max_secs = 16\n";
        assert_eq!(
            client_err(max),
            ConfigError::OutOfRange {
                field: "decoy.interval_max_secs".into(),
                value: 16,
                min: BACKGROUND_JITTER_MIN_SECS,
                max: BACKGROUND_JITTER_MAX_SECS,
            }
        );

        let inverted = "[client]\nnode_id = \"client-a\"\n\n[decoy]\ninterval_min_secs = 10\ninterval_max_secs = 5\n";
        assert_eq!(
            client_err(inverted),
            ConfigError::InvertedDecoyInterval { min: 10, max: 5 }
        );

        let budget = format!(
            "[client]\nnode_id = \"client-a\"\n\n[decoy]\nmax_bytes_per_sec = {}\n",
            BACKGROUND_BUDGET_BYTES_PER_SEC as u64 * 2
        );
        assert_eq!(
            client_err(&budget),
            ConfigError::OutOfRange {
                field: "decoy.max_bytes_per_sec".into(),
                value: BACKGROUND_BUDGET_BYTES_PER_SEC as u64 * 2,
                min: 1,
                max: BACKGROUND_BUDGET_BYTES_PER_SEC as u64,
            }
        );

        let origin = "[client]\nnode_id = \"client-a\"\n\n[decoy]\nallowed_origins = [\"ftp://a.example.com\"]\n";
        assert_eq!(
            client_err(origin),
            ConfigError::InvalidUrl {
                field: "decoy.allowed_origins[0]".into(),
                value: "ftp://a.example.com".into(),
            }
        );
    }

    // ------------------------------------------------------------ namespace

    #[test]
    fn namespace_suffix_is_validated() {
        let ok = "[client]\nnode_id = \"client-a\"\n\n[socks_service_namespace]\nenabled = true\nsuffix = \"wsnet.invalid\"\n";
        assert!(ClientConfig::from_toml(ok).is_ok());

        // A disabled namespace is inert, so a suffix no one can reach is fine.
        let disabled = "[client]\nnode_id = \"client-a\"\n\n[socks_service_namespace]\nenabled = false\nsuffix = \"not a suffix\"\n";
        assert!(ClientConfig::from_toml(disabled).is_ok());

        let bad = "[client]\nnode_id = \"client-a\"\n\n[socks_service_namespace]\nenabled = true\nsuffix = \"not a suffix\"\n";
        assert_eq!(
            client_err(bad),
            ConfigError::InvalidSuffix {
                field: "socks_service_namespace.suffix".into(),
                value: "not a suffix".into(),
            }
        );

        let leading_dash = "[client]\nnode_id = \"client-a\"\n\n[socks_service_namespace]\nenabled = true\nsuffix = \"-bad.invalid\"\n";
        assert!(matches!(
            client_err(leading_dash),
            ConfigError::InvalidSuffix { .. }
        ));
    }

    // ------------------------------------------------------------ acl

    #[test]
    fn acl_rules_are_compiled_at_load() {
        let bad_cidr = r#"
[client]
node_id = "client-b"

[[acl]]
caller = "client-b"
action = "connect_node_address"
node = "client-a"
host_cidr = "not-a-cidr"
allow = true
"#;
        assert_eq!(
            client_err(bad_cidr),
            ConfigError::Acl {
                index: 0,
                source: AclError::InvalidCidr("not-a-cidr".into()),
            }
        );

        let bad_caller = r#"
[server]
hub_id = "hub-a"

[[acl]]
caller = "client/b"
action = "relay"
allow = true
"#;
        assert_eq!(
            server_err(bad_caller),
            ConfigError::NotASlug {
                field: "acl[0].caller".into(),
                value: "client/b".into(),
            }
        );
    }

    // ------------------------------------------------------------ io

    #[test]
    fn load_from_path_reads_and_validates() {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "wsnet-config-test-{}-{unique}.toml",
            std::process::id()
        ));

        fs::write(&path, DESIGN_CLIENT).unwrap();
        let config = ClientConfig::load_from_path(&path).expect("file must load");
        assert_eq!(config.client.node_id, "client-a");
        fs::remove_file(&path).unwrap();

        let missing = path.join("does-not-exist.toml");
        let error = ClientConfig::load_from_path(&missing).expect_err("missing file must fail");
        assert!(matches!(error, ConfigError::Io { .. }), "{error:?}");

        // A file that parses but fails validation must report the typed error,
        // not an I/O error.
        let bad = std::env::temp_dir().join(format!(
            "wsnet-config-test-{}-{unique}-bad.toml",
            std::process::id()
        ));
        fs::write(&bad, "[server]\nhub_id = \"hub-a\"\nauth_window_secs = 1\n").unwrap();
        assert!(matches!(
            ServerConfig::load_from_path(&bad),
            Err(ConfigError::AuthWindowOutOfRange { .. })
        ));
        fs::remove_file(&bad).unwrap();
    }

    // ------------------------------------------------------------ round trip

    #[test]
    fn documents_round_trip_through_toml() {
        let server = ServerConfig::from_toml(DESIGN_SERVER).unwrap();
        let text = toml::to_string(&server).expect("server config must serialise");
        let reparsed = ServerConfig::from_toml(&text).expect("serialised server config must load");
        assert_eq!(server, reparsed);

        let client = ClientConfig::from_toml(DESIGN_CLIENT).unwrap();
        let text = toml::to_string(&client).expect("client config must serialise");
        let reparsed = ClientConfig::from_toml(&text).expect("serialised client config must load");
        assert_eq!(client, reparsed);

        // A default-filled document must survive the same trip.
        let minimal = ClientConfig::from_toml("").unwrap();
        let text = toml::to_string(&minimal).unwrap();
        assert_eq!(ClientConfig::from_toml(&text).unwrap(), minimal);
    }

    // ----------------------------------------------------------- gate / admin

    /// The whole point of the gate is that a deployment which never asked for one
    /// behaves exactly as it did before, so an empty document must be ungated.
    #[test]
    fn an_empty_server_document_has_no_gate() {
        let config = ServerConfig::from_toml("[server]\nhub_id = \"hub-a\"\n").unwrap();
        assert!(!config.server.gate.is_enabled());
        assert!(config.server.gate.protect_portal);
        assert!(config.server.gate.enter);
        assert!(!config.server.enroll.enabled);
        assert!(!config.server.admin.is_enabled());
        assert_eq!(config.server.admin.bind_address(), "127.0.0.1:18444");
    }

    #[test]
    fn the_gate_takes_one_key_source() {
        let both = "[server]\nhub_id = \"hub-a\"\n\n[server.gate]\nkey = \"0123456789abcdef\"\nkey_file = \"g.key\"\n";
        assert!(matches!(
            ServerConfig::from_toml(both),
            Err(ConfigError::InvalidValue { .. })
        ));

        let short = "[server]\nhub_id = \"hub-a\"\n\n[server.gate]\nkey = \"short\"\n";
        match ServerConfig::from_toml(short) {
            Err(ConfigError::InvalidValue { field, .. }) => assert_eq!(field, "server.gate.key"),
            other => panic!("a 5-character gate key must be refused, got {other:?}"),
        }

        let fine = "[server]\nhub_id = \"hub-a\"\n\n[server.gate]\nkey = \"0123456789abcdef\"\n";
        let config = ServerConfig::from_toml(fine).unwrap();
        assert!(config.server.gate.is_enabled());
        assert_eq!(
            config.server.gate.resolve_key().unwrap().as_deref(),
            Some("0123456789abcdef")
        );
    }

    /// The old `carrier_token_ttl_secs` knob is gone with the token itself. A
    /// deployment that still has it configured must not silently keep a setting
    /// that no longer does anything: the schema rejects the unknown field, which
    /// is how the operator learns the behaviour changed.
    #[test]
    fn the_retired_carrier_token_knob_is_refused_loudly() {
        let stale = "[server]\nhub_id = \"hub-a\"\n\n[server.gate]\nkey = \"0123456789abcdef\"\ncarrier_token_ttl_secs = 60\n";
        assert!(
            ServerConfig::from_toml(stale).is_err(),
            "a retired knob must not be ignored"
        );
        let current = "[server]\nhub_id = \"hub-a\"\n\n[server.gate]\nkey = \"0123456789abcdef\"\n";
        let config = ServerConfig::from_toml(current).unwrap();
        assert!(config.server.gate.is_enabled());
        assert!(config.server.gate.protect_portal);
        assert!(config.server.gate.enter);
    }
    /// Enrollment is an approval queue. Without the gate it is a queue of
    /// strangers, so the schema refuses to build one.
    #[test]
    fn enrollment_requires_the_gate() {
        let ungated = "[server]\nhub_id = \"hub-a\"\n\n[server.enroll]\nenabled = true\n";
        match ServerConfig::from_toml(ungated) {
            Err(ConfigError::InvalidValue { field, .. }) => assert_eq!(field, "server.enroll"),
            other => panic!("enrollment without a gate must be refused, got {other:?}"),
        }

        let gated = "[server]\nhub_id = \"hub-a\"\n\n[server.gate]\nkey = \"0123456789abcdef\"\n\n[server.enroll]\nstate_file = \"enroll.json\"\n";
        let config = ServerConfig::from_toml(gated).unwrap();
        // Present section means on: the operator wrote it down.
        assert!(config.server.enroll.enabled);
        assert_eq!(
            config.server.enroll.state_file.as_deref(),
            Some(Path::new("enroll.json"))
        );
    }

    /// The page that mints PSKs must not be reachable by default, and must not be
    /// started without a credential even by accident.
    #[test]
    fn the_admin_listener_needs_a_key_and_an_allowlist() {
        let no_key = "[server]\nhub_id = \"hub-a\"\n\n[server.admin]\nlisten = \"0.0.0.0:18444\"\n";
        match ServerConfig::from_toml(no_key) {
            Err(ConfigError::InvalidValue { field, .. }) => assert_eq!(field, "server.admin"),
            other => panic!("an admin listener with no key must be refused, got {other:?}"),
        }

        let exposed = "[server]\nhub_id = \"hub-a\"\n\n[server.admin]\nlisten = \"0.0.0.0:18444\"\nkey = \"0123456789abcdef\"\n";
        assert!(
            ServerConfig::from_toml(exposed).is_err(),
            "a non-loopback admin listener must name its allowlist"
        );

        let ok = "[server]\nhub_id = \"hub-a\"\n\n[server.admin]\nlisten = \"0.0.0.0:18444\"\nkey = \"0123456789abcdef\"\nallow_from = [\"10.0.0.0/8\"]\n";
        let config = ServerConfig::from_toml(ok).unwrap();
        assert!(config.server.admin.is_enabled());
        assert_eq!(config.server.admin.bind_address(), "0.0.0.0:18444");
    }

    /// The gate key rides in a header, so the client carries it per Hub and may
    /// read it from a file that can be rotated without touching the document.
    #[test]
    fn a_client_entry_carries_its_hubs_gate_key() {
        let text = "[client]\nnode_id = \"client-a\"\n\n[[servers]]\nhub_id = \"hub-a\"\nurl = \"https://a.example.com\"\nkey_id = \"a-1\"\nsecret_file = \"a.key\"\ngate = \" 0123456789abcdef \"\n";
        let config = ClientConfig::from_toml(text).unwrap();
        assert_eq!(
            config.servers[0].resolve_gate().unwrap().as_deref(),
            Some("0123456789abcdef"),
            "a pasted key keeps its surrounding whitespace out of the comparison"
        );

        let both = "[client]\n\n[[servers]]\nhub_id = \"hub-a\"\nurl = \"https://a.example.com\"\nkey_id = \"a-1\"\nsecret_file = \"a.key\"\ngate = \"x\"\ngate_file = \"g\"\n";
        assert!(matches!(
            ClientConfig::from_toml(both),
            Err(ConfigError::ConflictingFields { .. })
        ));

        let ungated = "[client]\n\n[[servers]]\nhub_id = \"hub-a\"\nurl = \"https://a.example.com\"\nkey_id = \"a-1\"\nsecret_file = \"a.key\"\n";
        let config = ClientConfig::from_toml(ungated).unwrap();
        assert_eq!(config.servers[0].resolve_gate().unwrap(), None);
    }

    /// D batch: the `[http_inbound]` section is off unless a listener is named,
    /// and its load-time refusals are the §12 listener rule, the DNS list
    /// format, and the upstream ports.
    #[test]
    fn http_inbound_is_off_by_default_and_rejects_bad_shapes() {
        // Absent and empty: nothing binds, everything else may be broken
        // without this section's validation caring.
        let absent = "[client]\nnode_id = \"client-a\"\n";
        let config = ClientConfig::from_toml(absent).unwrap();
        assert!(!config.http_inbound.enabled());
        let empty = "[client]\nnode_id = \"client-a\"\n\n[http_inbound]\n";
        let config = ClientConfig::from_toml(empty).unwrap();
        assert!(!config.http_inbound.enabled());

        // A loopback listener alone is fine.
        let plain = "[http_inbound]\nlisten = \"127.0.0.1:80\"\n";
        let config =
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{plain}")).unwrap();
        assert!(config.http_inbound.enabled());

        // A non-loopback listener without allow_from is the §12 refusal.
        let wide = "[http_inbound]\nlisten = \"0.0.0.0:80\"\n";
        assert!(matches!(
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{wide}")),
            Err(ConfigError::NonLoopbackWithoutAllowlist { .. })
        ));
        // And the same rule guards the TLS listener.
        let wide_tls = "[http_inbound]\nlisten_tls = \"0.0.0.0:443\"\n";
        assert!(matches!(
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{wide_tls}")),
            Err(ConfigError::NonLoopbackWithoutAllowlist { .. })
        ));
        let wide_ok =
            "[http_inbound]\nlisten = \"0.0.0.0:80\"\nallow_from = [\"192.168.1.0/24\"]\n";
        ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{wide_ok}"))
            .expect("an allowlisted non-loopback listener is accepted");

        // Port 0 is not a usable listener choice here.
        let zero = "[http_inbound]\nlisten = \"127.0.0.1:0\"\n";
        assert!(matches!(
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{zero}")),
            Err(ConfigError::ZeroPort { .. })
        ));

        // dns_servers entries are `ip` or `ip:port` literals, nothing else.
        let bad_dns =
            "[http_inbound]\nlisten = \"127.0.0.1:80\"\ndns_servers = [\"dns.example.com\"]\n";
        assert!(matches!(
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{bad_dns}")),
            Err(ConfigError::InvalidListen { .. })
        ));
        let ok_dns = "[http_inbound]\nlisten = \"127.0.0.1:80\"\ndns_servers = [\"223.5.5.5\", \"[2001:db8::1]:5353\"]\n";
        ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{ok_dns}"))
            .expect("ip and ip:port entries are accepted");

        // An upstream port of 0 has no meaning.
        let zero_upstream = "[http_inbound]\nlisten = \"127.0.0.1:80\"\nhttp_upstream_port = 0\n";
        assert!(matches!(
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{zero_upstream}")),
            Err(ConfigError::ZeroPort { .. })
        ));

        // Unknown keys are refused, as everywhere else in this schema.
        let unknown = "[http_inbound]\nlisten = \"127.0.0.1:80\"\nmagic = true\n";
        assert!(
            ClientConfig::from_toml(&format!("[client]\nnode_id = \"c\"\n\n{unknown}")).is_err()
        );
    }
}

#[cfg(test)]
mod browser_exit_tests {
    use super::*;

    /// Off unless a rule says otherwise: `[browser_exit]` is tuning, and with no
    /// rule naming an exit the whole feature stays out of the way.
    #[test]
    fn browser_exit_is_tuning_only_by_default() {
        let config = ClientConfig::from_toml("[client]\nnode_id = \"c\"\n").unwrap();
        assert!(!config.router.uses_browser_exit());
        assert_eq!(config.browser_exit.http_ports, vec![80, 443, 8080, 8443]);
        assert_eq!(config.browser_exit.max_body_bytes, 8 * 1024 * 1024);
        assert!(config.browser_exit.ws);
        assert_eq!(config.browser_exit, BrowserExitSection::default());
    }

    /// The exit is chosen by the same rule that chooses the route, so two exits
    /// are two rules — no second pattern list to keep in sync.
    #[test]
    fn a_router_rule_can_name_a_browser_exit() {
        let config = ClientConfig::from_toml(
            "[client]\nnode_id = \"c\"\n\n[router]\nfinal = \"server\"\n\n\
             [[router.rules]]\nmatch = [\"domain:*.example.com\"]\n\
             exit = \"netease-mac/service-netease-mac\"\n\n\
             [[router.rules]]\nmatch = [\"*\"]\nexit = \"other-mac/service-other-mac\"\n",
        )
        .unwrap();
        assert!(config.router.uses_browser_exit());
        let first = config.router.rules[0].exit.as_ref().unwrap();
        assert_eq!(first.node(), "netease-mac");
        assert_eq!(first.service(), "service-netease-mac");
        // `via` stays empty unless written; the exit is the only difference.
        assert!(config.router.rules[0].via.is_empty());
    }

    /// A reference is `node/service`. Half of one is a typo that would fail at
    /// the first request instead of at load, so it fails at load.
    #[test]
    fn a_browser_exit_reference_needs_both_halves() {
        for exit in ["netease-mac", "netease-mac/", "netease-mac/Not A Slug"] {
            let text = format!(
                "[client]\nnode_id = \"c\"\n\n[router]\nfinal = \"server\"\n\n\
                 [[router.rules]]\nmatch = [\"*\"]\nexit = \"{exit}\"\n"
            );
            assert!(
                ClientConfig::from_toml(&text).is_err(),
                "`{exit}` should have been rejected"
            );
        }
    }

    /// The old E-batch shape is gone on purpose: a config that still writes
    /// `node`/`service` under `[browser_exit]` must fail loudly rather than
    /// silently route nothing.
    #[test]
    fn the_old_section_shape_is_refused() {
        let old = "[client]\nnode_id = \"c\"\n\n[browser_exit]\nnode = \"a\"\nservice = \"s\"\n";
        assert!(ClientConfig::from_toml(old).is_err());
        let old_match = "[client]\nnode_id = \"c\"\n\n[browser_exit]\nmatch = [\"*\"]\n";
        assert!(ClientConfig::from_toml(old_match).is_err());
    }

    #[test]
    fn browser_exit_rejects_a_zero_port() {
        let bad = "[client]\nnode_id = \"c\"\n\n[browser_exit]\nhttp_ports = [0]\n";
        assert!(ClientConfig::from_toml(bad).is_err());
    }

    /// The limits are checked even while no rule uses an exit: a typo today
    /// becomes an outage the day someone adds the rule.
    #[test]
    fn browser_exit_checks_limits_even_when_off() {
        let zero_port = "[client]\nnode_id = \"c\"\n\n[browser_exit]\nhttp_ports = [80, 0]\n";
        assert!(matches!(
            ClientConfig::from_toml(zero_port),
            Err(ConfigError::ZeroPort { .. })
        ));
        let zero_body = "[client]\nnode_id = \"c\"\n\n[browser_exit]\nmax_body_bytes = 0\n";
        assert!(matches!(
            ClientConfig::from_toml(zero_body),
            Err(ConfigError::InvalidValue { .. })
        ));
    }

    /// The chain reaches the exit service too, so naming the publisher in `via`
    /// is the same misconfiguration §7.6 rejects for a service destination.
    #[test]
    fn a_chain_may_not_name_the_exit_publisher() {
        let self_hop = "[client]\nnode_id = \"c\"\n\n[router]\nfinal = \"server\"\n\n\
                        [[router.rules]]\nmatch = [\"*\"]\n\
                        via = [\"mac\"]\nexit = \"mac/exit\"\n";
        assert!(matches!(
            ClientConfig::from_toml(self_hop),
            Err(ConfigError::Chain { .. })
        ));
        // A hop that is not the publisher is fine: it reaches the exit node.
        let hop = "[client]\nnode_id = \"c\"\n\n[router]\nfinal = \"server\"\n\n\
                   [[router.rules]]\nmatch = [\"*\"]\n\
                   via = [\"hop1\"]\nexit = \"mac/exit\"\n";
        assert!(ClientConfig::from_toml(hop).is_ok());
    }
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    /// A temporary path for the round-trip test. The name carries the process id
    /// and a counter so two test binaries running at once cannot collide.
    fn scratch(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("wsnet-overlay-{}-{name}.json", std::process::id()));
        path
    }

    /// The merge rule the whole feature rests on: an overlay changes exactly the
    /// fields it names and leaves every other bootstrap value alone. A merge that
    /// replaced the document would erase the node list on the first save.
    #[test]
    fn an_overlay_changes_only_the_fields_it_names() {
        let mut effective = ServerConfig::from_toml("[server]\nportal = true\n")
            .expect("a bare server document must parse");
        let overlay = HubOverlay {
            decoy_site: Some("ai-relay".to_string()),
            relay_allow: Some(vec!["local-1".to_string()]),
            ..HubOverlay::default()
        };
        overlay.apply(&mut effective);
        assert_eq!(effective.server.decoy_site, "ai-relay");
        assert_eq!(effective.server.relay_allow, vec!["local-1".to_string()]);
        assert!(
            effective.server.portal,
            "portal was not named and must survive"
        );
        assert_eq!(effective.server.hub_id, ServerSection::default().hub_id);
    }

    /// The client overlay is a different struct over a different document; the
    /// same merge rule has to hold, and the identity it is not allowed to touch
    /// (`node_id`) must still be the bootstrap one.
    #[test]
    fn a_client_overlay_leaves_the_identity_alone() {
        let mut effective = ClientConfig::from_toml("[client]\nnode_id = \"local-1\"\n")
            .expect("a bare client document must parse");
        let overlay = ClientOverlay {
            socks_listen: Some("127.0.0.1:18080".to_string()),
            udp_enabled: Some(true),
            ..ClientOverlay::default()
        };
        overlay.apply(&mut effective);
        assert_eq!(effective.client.socks_listen, "127.0.0.1:18080");
        assert!(effective.client.udp_enabled);
        assert_eq!(effective.client.node_id, "local-1");
    }

    /// A key this build does not know is an error, not a comment.
    ///
    /// The document is written by a web page, and the two overlays have different
    /// field sets: a client-shaped key posted to the Hub used to be silently
    /// dropped, so the page reported success while nothing changed. `acl` is the
    /// concrete case — it exists on the client overlay and not on the Hub's.
    #[test]
    fn a_key_from_the_other_overlay_is_refused() {
        let hub: Result<HubOverlay, _> = serde_json::from_str(r#"{"acl":[]}"#);
        assert!(
            hub.is_err(),
            "HubOverlay must not accept the client's `acl`"
        );
        let client: Result<ClientOverlay, _> = serde_json::from_str(r#"{"relay_allow":[]}"#);
        assert!(
            client.is_err(),
            "ClientOverlay must not accept the Hub's `relay_allow`"
        );
    }

    /// What the page writes is what the daemon reads on the next start.
    #[test]
    fn a_saved_overlay_reads_back_identical() {
        let path = scratch("round-trip");
        let overlay = HubOverlay {
            decoy_site: Some("netdisk".to_string()),
            gate_enter: Some(false),
            enroll_ttl_secs: Some(120),
            ..HubOverlay::default()
        };
        overlay.save_to_path(&path).expect("saving must succeed");
        let read_back = HubOverlay::load_from_path(&path).expect("loading must succeed");
        assert_eq!(read_back, overlay);
        let _ = fs::remove_file(&path);
    }

    /// A file that is not there is not an error: a deployment that never opened
    /// the page has no overrides, which is exactly `Default`.
    #[test]
    fn a_missing_overlay_is_empty_rather_than_an_error() {
        let path = scratch("absent");
        let _ = fs::remove_file(&path);
        let overlay = ClientOverlay::load_from_path(&path).expect("a missing file is `Default`");
        assert_eq!(overlay, ClientOverlay::default());
    }

    /// The same guard the admin API runs before saving: an overlay that would make
    /// the effective document invalid is refused here rather than discovered on
    /// the next restart. Enrollment without a gate is the case that matters —
    /// `POST /enroll` needs the gate key as its proof of having been told about
    /// the Hub.
    #[test]
    fn an_overlay_that_breaks_the_document_fails_validation() {
        let mut effective = ServerConfig::from_toml("").expect("an empty document must parse");
        let overlay = HubOverlay {
            enroll_enabled: Some(true),
            ..HubOverlay::default()
        };
        overlay.apply(&mut effective);
        assert!(
            effective.validate().is_err(),
            "enrollment without a gate must not validate"
        );
    }

    /// A save that cannot complete must say so on the write side.
    ///
    /// This is the message the admin page hands back when the overlay cannot be
    /// persisted. It used to come out of the shared `Io` variant as "cannot
    /// read", which sent whoever read the log looking at read permissions on a
    /// path the daemon was trying to *write*.
    #[test]
    fn a_failed_save_is_reported_as_a_write_error() {
        // The parent is a regular file, so nothing can be created beneath it.
        let blocker = scratch("blocker");
        fs::write(&blocker, b"not a directory").expect("the blocker must be writable");
        let path = blocker.join("overlay.json");
        let error = HubOverlay::default()
            .save_to_path(&path)
            .expect_err("saving under a regular file must fail");
        assert!(
            matches!(error, ConfigError::IoWrite { .. }),
            "a failed save must be `IoWrite`, got {error:?}"
        );
        let message = error.to_string();
        assert!(message.starts_with("cannot write"), "{message}");
        assert!(
            !message.contains("cannot read"),
            "a write failure must not be reported as a read failure: {message}"
        );
        let _ = fs::remove_file(&blocker);
    }

    /// The save publishes through a scratch file, so it must not leave that
    /// scratch file behind when it succeeds.
    #[test]
    fn a_successful_save_leaves_no_scratch_behind() {
        let path = scratch("no-scratch");
        let _ = fs::remove_file(&path);
        ClientOverlay {
            socks_listen: Some("127.0.0.1:19080".to_string()),
            ..ClientOverlay::default()
        }
        .save_to_path(&path)
        .expect("saving must succeed");
        let target = path
            .file_name()
            .expect("the scratch path names a file")
            .to_string_lossy()
            .into_owned();
        let prefix = format!(".{target}.");
        let leftovers: Vec<String> =
            fs::read_dir(path.parent().expect("the temp dir has a parent"))
                .expect("the temp dir must be readable")
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(&prefix))
                .collect();
        assert!(
            leftovers.is_empty(),
            "the save left scratch files behind: {leftovers:?}"
        );
        let _ = fs::remove_file(&path);
    }

    /// Saving twice replaces the document instead of merging with what is on
    /// disk: the page posts the whole overlay on every save, so a key it no
    /// longer carries has to disappear rather than linger.
    #[test]
    fn a_second_save_replaces_the_first_document() {
        let path = scratch("replace");
        let _ = fs::remove_file(&path);
        HubOverlay {
            decoy_site: Some("forum".to_string()),
            ..HubOverlay::default()
        }
        .save_to_path(&path)
        .expect("the first save must succeed");
        HubOverlay {
            gate_enter: Some(false),
            ..HubOverlay::default()
        }
        .save_to_path(&path)
        .expect("the second save must succeed");
        let read_back = HubOverlay::load_from_path(&path).expect("loading must succeed");
        assert_eq!(
            read_back.decoy_site, None,
            "the first document's key must be gone, not merged forward"
        );
        assert_eq!(read_back.gate_enter, Some(false));
        let _ = fs::remove_file(&path);
    }
}

#[cfg(test)]
mod hub_trust_tests {
    use super::*;

    const CLIENT: &str = r#"
[[servers]]
hub_id = "alpha"
url = "https://localhost:8443"
key_id = "one"
secret_file = "node.key"
"#;

    #[test]
    fn hub_trust_is_optional_and_survives_serialization() {
        let legacy = ClientConfig::from_toml(CLIENT).unwrap();
        assert!(!toml::to_string(&legacy).unwrap().contains("hub_ca_files"));
        let text =
            format!("{CLIENT}\n[transport.hub_ca_files]\nalpha = [\"now.pem\", \"next.pem\"]");
        let config = ClientConfig::from_toml(&text).unwrap();
        assert_eq!(
            ClientConfig::from_toml(&toml::to_string(&config).unwrap()).unwrap(),
            config
        );
        let mut changed = config;
        changed.servers[0].url = "http://localhost:8443".to_string();
        assert!(changed.validate().is_err());
    }

    #[test]
    fn hub_trust_rejects_missing_unknown_empty_and_oversized_policies() {
        for policy in [
            "",
            "typo = ['a.pem']",
            "alpha = []",
            "alpha = [' ']",
            "alpha = ['a', 'a']",
            "alpha = ['a','b','c','d','e','f','g','h','i']",
            &format!("alpha = ['{}']", "a".repeat(MAX_TRUST_PATH_BYTES + 1)),
        ] {
            let text = format!("{CLIENT}\n[transport.hub_ca_files]\n{policy}");
            assert!(ClientConfig::from_toml(&text)
                .unwrap_err()
                .to_string()
                .contains("hub_ca_files"));
        }
    }
}

#[cfg(test)]
mod length_privacy_tests {
    use super::*;

    #[test]
    fn grouped_is_explicit_and_bounded_on_both_sides() {
        let client = ClientConfig::from_toml("").unwrap();
        assert_eq!(client.transport.padding_shape, PaddingShapeName::Uniform);
        let hub = ServerConfig::from_toml("").unwrap();
        assert!(hub.server.length_privacy.is_none());
        assert!(!toml::to_string(&hub).unwrap().contains("length_privacy"));
        for cap in [0, 1, 7, 8, 512, 1024, 1025, 16384] {
            let text = format!("[transport]\npadding_shape='grouped'\npadding_max_bytes={cap}");
            assert_eq!(
                ClientConfig::from_toml(&text).is_ok(),
                cap == 0 || (8..=1024).contains(&cap)
            );
            let text =
                format!("[server.length_privacy]\nmax_padding_bytes={cap}\nmax_bytes_per_sec=4096");
            assert_eq!(
                ServerConfig::from_toml(&text).is_ok(),
                (8..=1024).contains(&cap)
            );
        }
        for bad in [
            "",
            "max_bytes_per_sec=0",
            "max_bytes_per_sec=4097",
            "typo=1",
        ] {
            let text = format!("[server.length_privacy]\nmax_padding_bytes=512\n{bad}");
            assert!(ServerConfig::from_toml(&text).is_err());
        }
    }
}
