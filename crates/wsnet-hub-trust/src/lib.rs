#![forbid(unsafe_code)]
//! Optional, immutable TLS root sets. This crate has no dependency on the
//! proxy, its session state, or its wire protocol. A named Hub uses ONLY its
//! own roots. Callers supply the ordinary trust store for all other Hubs.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;

use wreq::tls::CertStore;

const MAX_PEM_BYTES: u64 = 64 * 1024;

/// One validated snapshot, shared by primary and fallback connections.
#[derive(Clone, Debug, Default)]
pub struct HubTrust(Arc<BTreeMap<String, CertStore>>);

impl HubTrust {
    /// Load all roots before making any connection. One certificate per file
    /// keeps an accidental bundle from widening the trust set.
    pub fn load(files: &BTreeMap<String, Vec<String>>) -> io::Result<Self> {
        if files.is_empty() {
            return Err(invalid("empty Hub trust policy"));
        }
        let mut stores = BTreeMap::new();
        for (hub, paths) in files {
            if paths.is_empty() {
                return Err(invalid("empty Hub root list"));
            }
            let mut store = CertStore::builder();
            for (i, path) in paths.iter().enumerate() {
                let pem = read_root(path).map_err(|e| {
                    io::Error::new(e.kind(), format!("transport.hub_ca_files.{hub}[{i}]: {e}"))
                })?;
                // The single-certificate API fails on parse errors. Batch
                // insertion can ignore an invalid entry in a mixed list.
                store = store.add_pem_cert(pem.as_slice());
            }
            let store = store.build().map_err(|_| {
                invalid(format!(
                    "transport.hub_ca_files.{hub}: invalid TLS certificate"
                ))
            })?;
            stores.insert(hub.clone(), store);
        }
        Ok(Self(Arc::new(stores)))
    }

    /// Hub IDs that require their own TLS and application state.
    pub fn hubs(&self) -> impl ExactSizeIterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Only an unconfigured Hub can invoke the default root provider.
    pub fn select<E>(
        &self,
        hub: &str,
        default: impl FnOnce() -> Result<CertStore, E>,
    ) -> Result<CertStore, E> {
        match self.0.get(hub) {
            Some(store) => Ok(store.clone()),
            None => default(),
        }
    }
}

fn invalid(detail: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail.into())
}

fn read_root(path: &str) -> io::Result<Vec<u8>> {
    let mut pem = Vec::new();
    File::open(path)?
        .take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut pem)?;
    if pem.len() as u64 > MAX_PEM_BYTES {
        return Err(invalid("root certificate exceeds 64 KiB"));
    }
    let text = std::str::from_utf8(&pem).map_err(|_| invalid("expected a PEM certificate"))?;
    let body = text
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"));
    if !body.is_some_and(|s| !s.contains("-----")) {
        return Err(invalid("expected exactly one PEM certificate"));
    }
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unlisted_hubs_use_default_trust() {
        let temp = std::env::temp_dir().join(format!("wsnet-trust-{}", std::process::id()));
        std::fs::create_dir(&temp).unwrap();
        let file = temp.join("ca.pem");
        let path = file.to_str().unwrap().to_owned();
        let files = BTreeMap::from([("one".into(), vec![path.clone()])]);
        assert!(HubTrust::load(&files).is_err());
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .unwrap()
            .cert
            .pem();
        std::fs::write(&file, &ca).unwrap();
        let policy = HubTrust::load(&files).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(policy.select("one", || Err(())).is_ok());
        assert!(policy.select("two", || Err(())).is_err());
        assert!(HubTrust::default().select("one", || Err(())).is_err());
        for invalid in [
            String::new(),
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into(),
            ca.repeat(2),
            format!("{ca}{}", " ".repeat(MAX_PEM_BYTES as usize)),
        ] {
            std::fs::write(&file, invalid).unwrap();
            assert!(HubTrust::load(&files).is_err());
        }
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(temp).unwrap();
    }

    #[test]
    fn no_implicit_defaults_for_empty_policies() {
        assert!(HubTrust::load(&BTreeMap::new()).is_err());
        assert!(HubTrust::load(&BTreeMap::from([("one".into(), vec![])])).is_err());
    }
}
