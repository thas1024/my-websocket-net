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

/// The header the Hub reads the key from.
///
/// A wire contract shared with the Hub, spelled here rather than imported so that
/// the client crate does not depend on the server crate. It must stay equal to
/// `wsnet_hub::GATE_HEADER`; `BIND_PROOF_HEADER` is duplicated the same way.
pub const GATE_HEADER: &str = "x-wsnet-gate";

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

/// The header value to send for one Hub's key, or `None` when that Hub is ungated.
///
/// A key that is not a legal header value is dropped rather than sent mangled: the
/// Hub would answer such a request exactly as it answers an unknown path, so there
/// is nothing to gain from trying, and `wsnet hub check` is where the operator
/// finds out the key has a newline in it.
pub(crate) fn gate_header(key: Option<&str>) -> Option<HeaderValue> {
    HeaderValue::from_str(key?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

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
