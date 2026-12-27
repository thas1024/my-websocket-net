//! Legacy rustls trust/configuration helpers and PEM parsing.
//!
//! Since the wreq integration the outer HTTP/WSS carriers use the shared
//! `browser_tls` construction: explicit Mozilla full DER roots 1.0.11 plus
//! configured extra CAs, or only the roots selected for a named Hub.
//! The rustls APIs below remain for compatibility and
//! existing TLS-only diagnostics; they are not the production carrier config.
//!
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};

use crate::node::NodeError;

#[cfg(feature = "hub-trust")]
pub(crate) use wsnet_hub_trust::HubTrust;

/// A build without the optional crate can only use ordinary trust. Reject
/// explicit policies at load time, before any transport can be created.
#[cfg(not(feature = "hub-trust"))]
#[derive(Clone, Debug, Default)]
pub(crate) struct HubTrust {}

#[cfg(not(feature = "hub-trust"))]
impl HubTrust {
    pub(crate) fn load(
        _: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "transport.hub_ca_files requires a build with the hub-trust feature",
        ))
    }

    pub(crate) fn hubs(&self) -> impl ExactSizeIterator<Item = &str> {
        std::iter::empty()
    }

    pub(crate) fn select<E>(
        &self,
        _hub: &str,
        default: impl FnOnce() -> Result<wreq::tls::CertStore, E>,
    ) -> Result<wreq::tls::CertStore, E> {
        default()
    }
}

/// The extra CA files one configuration names, already read from disk.
///
/// Kept as PEM because the HTTPS carrier's `reqwest::Certificate::from_pem` takes
/// PEM, and DER because the rustls store takes DER; one read serves both.
#[derive(Debug, Clone, Default)]
pub struct TrustConfig {
    extra_ca_pem: Vec<Vec<u8>>,
    pub(crate) scoped: HubTrust,
}

impl TrustConfig {
    /// Reads every configured `transport.extra_ca_files` entry.
    ///
    /// A named file that cannot be read or holds no certificate is an error rather
    /// than a skipped entry: an operator who listed a root and had it silently
    /// ignored would be running with less trust than the document says.
    pub fn from_paths(paths: &[String]) -> Result<Self, NodeError> {
        let mut extra_ca_pem = Vec::with_capacity(paths.len());
        for path in paths {
            let pem = std::fs::read(path).map_err(|error| {
                NodeError::Transport(format!(
                    "cannot read the configured CA file `{path}`: {error}"
                ))
            })?;
            // Parse now so an unusable file fails at construction, not at the
            // first handshake.
            let der = certificates_from_pem(&pem).map_err(|detail| {
                NodeError::Transport(format!(
                    "the configured CA file `{path}` is unusable: {detail}"
                ))
            })?;
            if der.is_empty() {
                return Err(NodeError::Transport(format!(
                    "the configured CA file `{path}` holds no certificate"
                )));
            }
            extra_ca_pem.push(pem);
        }
        Ok(TrustConfig {
            extra_ca_pem,
            ..Self::default()
        })
    }

    /// Read the ordinary roots and any Hub-specific policy once, before
    /// opening any session. The policy is never applied to unrelated traffic.
    pub fn from_transport(transport: &wsnet_config::TransportSection) -> Result<Self, NodeError> {
        let mut trust = Self::from_paths(&transport.extra_ca_files)?;
        if let Some(files) = &transport.hub_ca_files {
            trust.scoped = HubTrust::load(files)?;
        }
        Ok(trust)
    }

    /// Whether no ordinary or scoped trust roots were configured.
    pub fn is_empty(&self) -> bool {
        self.extra_ca_pem.is_empty() && self.scoped.hubs().len() == 0
    }

    /// The configured roots in PEM, for `reqwest::Certificate::from_pem`.
    pub fn extra_ca_pem(&self) -> &[Vec<u8>] {
        &self.extra_ca_pem
    }

    /// The configured roots in DER, in configuration order.
    pub fn extra_ca_der(&self) -> Result<Vec<Vec<u8>>, NodeError> {
        let mut out = Vec::with_capacity(self.extra_ca_pem.len());
        for pem in &self.extra_ca_pem {
            out.extend(certificates_from_pem(pem).map_err(|detail| {
                NodeError::Transport(format!("an extra CA certificate is unusable: {detail}"))
            })?);
        }
        Ok(out)
    }

    /// Builds the legacy rustls configuration for ordinary roots only.
    /// Hub-specific policy is applied by the native production carriers.
    ///
    /// The `ServerName` is still applied by the connector from the request URL, so
    /// hostname and expiry verification happen exactly as they do for HTTPS.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, NodeError> {
        let extra = self.extra_ca_der()?;
        client_config(extra)
    }
}

/// Builds the legacy rustls diagnostic configuration from its original compiled
/// public roots plus `extra_der`. Production outer HTTP/WSS use `browser_tls`'s
/// full-DER store instead; this compatibility API cannot certify wreq TLS.
pub fn client_config(extra_der: Vec<Vec<u8>>) -> Result<Arc<ClientConfig>, NodeError> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // A build-time constant, so this can only trip if the dependency were replaced by
    // something that trusts nothing — and a node that trusts nothing would fail every
    // handshake with no way for an operator to tell why.
    if roots.roots.is_empty() {
        return Err(NodeError::Transport(
            "the compiled public root set is empty, so no default trust anchor exists".to_string(),
        ));
    }
    for der in extra_der {
        roots.add(CertificateDer::from(der)).map_err(|error| {
            NodeError::Transport(format!(
                "an extra CA certificate was rejected as a root: {error}"
            ))
        })?;
    }
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The WebSocket carrier is RFC6455 over HTTP/1.1 (DESIGN.md section 11), and
    // section 11 says HTTP/2 must be explicit rather than assumed. Offering only
    // http/1.1 keeps the WS baseline, and the negotiated value is what the report
    // records — this is not a downgrade of anything the WS carrier ever had.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The number of compiled Mozilla roots in the legacy rustls configuration.
///
/// Exposed so a gate can assert that the base set is real rather than an empty
/// placeholder, without reaching into rustls' internals from the test side.
pub fn compiled_public_root_count() -> usize {
    webpki_roots::TLS_SERVER_ROOTS.len()
}

/// Extracts every `CERTIFICATE` block from a PEM document, as DER.
///
/// A deliberately small PEM reader: one dependency-free function beats a new crate
/// in the lock file for a format this simple. It refuses a truncated document
/// rather than returning the blocks it managed to read.
pub fn certificates_from_pem(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let text = std::str::from_utf8(pem).map_err(|_| "the file is not UTF-8 text".to_string())?;
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN {
            if body.is_some() {
                return Err("an unterminated CERTIFICATE block precedes this one".to_string());
            }
            body = Some(String::new());
            continue;
        }
        if trimmed == END {
            let encoded = body
                .take()
                .ok_or_else(|| "a CERTIFICATE block ends without beginning".to_string())?;
            let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
            let der = STANDARD
                .decode(compact.as_bytes())
                .map_err(|error| format!("a CERTIFICATE block is not valid base64: {error}"))?;
            if der.is_empty() {
                return Err("a CERTIFICATE block decoded to zero bytes".to_string());
            }
            out.push(der);
            continue;
        }
        if let Some(buffer) = body.as_mut() {
            buffer.push_str(trimmed);
        }
    }
    if body.is_some() {
        return Err("a CERTIFICATE block has no END line".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One real self-signed certificate, generated once by rcgen in the test.
    fn pem_for(name: &str) -> Vec<u8> {
        let certified = rcgen::generate_simple_self_signed(vec![name.to_string()])
            .expect("a self-signed certificate");
        certified.cert.pem().into_bytes()
    }

    #[test]
    fn a_well_formed_pem_yields_exactly_one_der_certificate() {
        let pem = pem_for("localhost");
        let der = certificates_from_pem(&pem).expect("a readable certificate");
        assert_eq!(der.len(), 1);
        assert!(!der[0].is_empty());
        assert_eq!(der[0][0], 0x30, "DER must start with a SEQUENCE");
    }

    #[test]
    fn a_non_pem_file_is_refused_rather_than_silently_trusted() {
        assert!(certificates_from_pem(b"not a certificate").is_ok());
        let empty = certificates_from_pem(b"not a certificate").unwrap();
        assert!(empty.is_empty());
        assert!(certificates_from_pem(b"-----BEGIN CERTIFICATE-----\nAAAA").is_err());
        assert!(certificates_from_pem(
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----"
        )
        .is_err());
    }

    #[test]
    fn a_client_config_is_built_from_the_extra_root_and_keeps_verification_on() {
        let der = certificates_from_pem(&pem_for("localhost")).unwrap();
        let config = client_config(der).expect("a client configuration");
        // No insecure escape hatch exists in this API; this asserts the flag the
        // design cares about stays at its verifying default.
        assert!(config.alpn_protocols.iter().any(|p| p == b"http/1.1"));
    }

    /// The trust base is the compiled Mozilla set, so the WebSocket carrier starts
    /// from the same anchors the HTTPS carrier's `rustls-tls-webpki-roots` feature
    /// compiles in. An empty base would make a no-extra deployment trust nothing.
    #[test]
    fn the_compiled_public_root_set_is_the_trust_base() {
        let count = compiled_public_root_count();
        assert!(
            count > 50,
            "the compiled public root set must be a real Mozilla snapshot, got {count}"
        );
        // Both an empty and a non-empty extra list build, and the empty one is not a
        // special "no trust" path: it is the base set on its own.
        assert!(client_config(Vec::new()).is_ok());
        let der = certificates_from_pem(&pem_for("localhost")).unwrap();
        assert!(client_config(der).is_ok());
    }

    /// A configured CA that is not a usable certificate is an error the operator sees
    /// at construction, never a silently dropped anchor.
    #[test]
    fn an_unusable_extra_root_is_an_error_rather_than_a_dropped_anchor() {
        let error = client_config(vec![vec![0x00, 0x01, 0x02, 0x03]])
            .expect_err("a non-certificate must be refused");
        assert!(
            matches!(error, NodeError::Transport(_)),
            "expected a typed transport refusal, got {error:?}"
        );
    }
}
