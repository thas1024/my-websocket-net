//! The deployment's gate key, as the client presents it (§9.3).
//!
//! The gate is a *second* credential, distinct from the node PSK: one key per
//! deployment, carried in a header, and worth nothing beyond "this request may
//! reach the Hub at all". The PSK still authenticates the session afterwards, so a
//! leaked gate key does not grant access to anything — which is exactly why it is
//! cheap to put on every request and cheap to rotate.
//!
//! Why a header rather than part of the protocol: the Hub has to answer a request
//! that does not carry it with the same bytes an unknown path gets, so the decision
//! must happen before a single protocol byte is parsed. A record inside the
//! envelope would be too late — by then the Hub has already said it speaks wsnet.
//!
//! # Why the keys are kept per Hub
//!
//! One `client.toml` may list several Hubs, and they need not be the same
//! deployment. The key therefore travels with the `[[servers]]` entry it belongs
//! to, and the transport looks it up by `hub_id` when it opens — the same shape
//! [`crate::transport_policy::ProfilePlan`] already uses for carrier profiles.

use std::collections::BTreeMap;

use reqwest::header::HeaderValue;
use wsnet_config::{ConfigError, ServerEntry};

/// The presented credential's shape lives in `wsnet_crypto::gate_token`, shared
/// with the Hub — one home for the format, so the two ends cannot drift apart.
///
/// The gate key of every Hub this node may talk to.
///
/// Empty for an ungated deployment, which is the case that must stay byte-identical
/// to what this client sent before the gate existed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateKeys {
    keys: BTreeMap<String, String>,
}

impl GateKeys {
    /// No keys: every Hub is ungated.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one Hub's key, returning the set for chaining.
    pub fn with(mut self, hub_id: impl Into<String>, key: impl Into<String>) -> Self {
        self.keys.insert(hub_id.into(), key.into());
        self
    }

    /// Reads the keys out of a `client.toml`'s `[[servers]]` list.
    ///
    /// Reads `gate_file` for any entry that uses one, so an unreadable key file is
    /// an error the operator sees at start-up rather than a session that silently
    /// cannot connect.
    pub fn from_servers(servers: &[ServerEntry]) -> Result<Self, ConfigError> {
        let mut keys = BTreeMap::new();
        for entry in servers {
            if let Some(key) = entry.resolve_gate()? {
                keys.insert(entry.hub_id.clone(), key);
            }
        }
        Ok(Self { keys })
    }

    /// The key for one Hub, if that Hub is gated.
    pub fn for_hub(&self, hub_id: &str) -> Option<&str> {
        self.keys.get(hub_id).map(String::as_str)
    }

    /// Whether no Hub is gated.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// How many Hubs are gated.
    pub fn len(&self) -> usize {
        self.keys.len()
    }
}

/// The presented credential for one Hub's gate: a `Bearer` token derived from
/// that Hub's deployment key (see [`wsnet_crypto::gate_token`]).
///
/// The key itself never rides a header. The old `x-wsnet-gate` header put the raw
/// deployment key on every request as one constant 64-hex value that survived Hub
/// restarts — a deployment-wide correlation tag any observer could collect
/// forever (the 2026-11-03 capture). A fresh `sid` per transport — and a
/// transport is one session establishment — means every session presents a
/// different value, and a captured token dies with its expiry instead of living
/// as long as the deployment.
///
/// `None` when that Hub is ungated.
pub(crate) fn gate_bearer(key: &str) -> Option<HeaderValue> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let token = wsnet_crypto::gate_token_mint(
        key,
        now,
        wsnet_crypto::gate_token::GATE_TOKEN_TTL_SECS,
        wsnet_crypto::fresh_sid(),
    );
    // The `Bearer` scheme is the client's half of the presentation: the Hub's
    // `bearer_token` refuses an `Authorization` value that does not name its
    // scheme, so the raw `expiry.sid.tag` alone would read as no credential.
    HeaderValue::from_str(&format!("Bearer {token}")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_presented_header_names_the_bearer_scheme() {
        const KEY: &str = "0123456789abcdef";
        let value = gate_bearer(KEY).expect("a minted header");
        let presented = value.to_str().expect("an ASCII header value");
        let token = presented
            .strip_prefix("Bearer ")
            .expect("the scheme must be named, the Hub refuses a bare token");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(
            wsnet_crypto::gate_token_verify(KEY, token, now),
            "what follows the scheme must verify as this key's token"
        );
    }

    fn entry(hub_id: &str, gate: Option<&str>) -> ServerEntry {
        ServerEntry {
            hub_id: hub_id.to_string(),
            url: format!("https://{hub_id}.example.com"),
            key_id: "k-1".to_string(),
            secret_file: PathBuf::from("s.key"),
            priority: 10,
            gate: gate.map(|value| value.to_string()),
            gate_file: None,
        }
    }

    #[test]
    fn only_the_gated_hubs_get_a_header() {
        let keys = GateKeys::from_servers(&[
            entry("hub-a", Some("0123456789abcdef")),
            entry("hub-b", None),
        ])
        .unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys.for_hub("hub-a"), Some("0123456789abcdef"));
        assert_eq!(keys.for_hub("hub-b"), None, "an ungated Hub gets no header");
        assert_eq!(keys.for_hub("hub-z"), None, "an unknown Hub gets no header");
    }

    #[test]
    fn an_ungated_client_carries_nothing() {
        let keys = GateKeys::from_servers(&[entry("hub-a", None)]).unwrap();
        assert!(keys.is_empty());
        assert_eq!(keys.for_hub("hub-a"), None);
    }
}
