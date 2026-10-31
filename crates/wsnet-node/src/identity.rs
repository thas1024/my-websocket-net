//! This machine's identity, derived from its hardware.
//!
//! Enrollment asks the operator to admit *this machine*, so the name it asks under
//! has to be something that survives a reinstall of the client and cannot be
//! casually reused by another machine. The Hub's node ids are normalised slugs
//! (§7.6), so the identity is `node-` followed by 32 hex characters of a digest:
//!
//! | platform | source |
//! | --- | --- |
//! | Windows | `HKLM\SOFTWARE\Microsoft\Cryptography` → `MachineGuid` |
//! | Linux | `/etc/machine-id`, then `/var/lib/dbus/machine-id` |
//! | macOS | `IOPlatformUUID` from `ioreg` |
//!
//! The digest is `sha256("<source>:<value>")` truncated to 16 bytes. The source name
//! is part of the input so that the same string on two platforms cannot collide, and
//! truncation keeps the id inside the 64-character slug limit with room to spare.
//!
//! # Why the result is persisted anyway
//!
//! Derivation is stable in practice but not guaranteed: a cloned VM image, a
//! re-provisioned container, or a platform whose source this build cannot read would
//! silently produce a different name — and a different name means a new admission
//! request and an operator wondering why the same laptop keeps asking. So the first
//! answer is written to a small file next to the client's configuration and reused
//! from then on. The file records *where the id came from*, which is what lets
//! `wsnet enroll` say "this id was generated, not derived" instead of pretending.

use std::fmt;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Length of the hex digest kept in a node id.
const ID_HEX_CHARS: usize = 32;

/// Where an identity came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdSource {
    /// Derived from this machine's hardware identifier.
    Hardware,
    /// Read back from the identity file, which recorded it earlier.
    Persisted,
    /// This build could not read a hardware identifier, so one was generated and
    /// persisted. Still stable, but not derived from anything.
    Generated,
}

impl IdSource {
    /// The spelling written to the identity file.
    fn as_str(self) -> &'static str {
        match self {
            IdSource::Hardware => "hardware",
            IdSource::Persisted => "persisted",
            IdSource::Generated => "generated",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "hardware" => Some(IdSource::Hardware),
            "persisted" => Some(IdSource::Persisted),
            "generated" => Some(IdSource::Generated),
            _ => None,
        }
    }
}

impl fmt::Display for IdSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A node id and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The id to enroll under: `node-<32 hex>`.
    pub node_id: String,
    /// Where it came from.
    pub source: IdSource,
}

impl Identity {
    /// The identity for this machine, created and persisted if it is not there yet.
    ///
    /// `path` is the identity file. An existing file wins: a machine that has already
    /// been admitted must keep asking under the same name even if its hardware
    /// identifier changed underneath it.
    pub fn load_or_create(path: &Path) -> Result<Self, IdentityError> {
        if let Some(identity) = Self::load(path)? {
            return Ok(identity);
        }
        let identity = match hardware_fingerprint() {
            Some((source, value)) => Identity {
                node_id: node_id_from(source, &value),
                source: IdSource::Hardware,
            },
            None => Identity {
                node_id: generated_node_id(),
                source: IdSource::Generated,
            },
        };
        identity.save(path)?;
        Ok(identity)
    }

    /// Reads the identity file, if it exists and is readable.
    ///
    /// A malformed file is *not* an error: it is treated as absent and rewritten, so
    /// a truncated write cannot wedge a machine out of ever enrolling again.
    pub fn load(path: &Path) -> Result<Option<Self>, IdentityError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(IdentityError::Io {
                    path: path.display().to_string(),
                    message: error.to_string(),
                })
            }
        };
        let mut node_id = None;
        let mut source = None;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "node_id" => node_id = Some(value.trim().to_string()),
                "source" => source = IdSource::parse(value),
                _ => {}
            }
        }
        match (node_id, source) {
            (Some(node_id), Some(source)) if is_node_id(&node_id) => Ok(Some(Identity {
                node_id,
                // A file that says "hardware" is still a *persisted* answer: this
                // process did not derive it, it read it.
                source: match source {
                    IdSource::Hardware => IdSource::Persisted,
                    other => other,
                },
            })),
            _ => Ok(None),
        }
    }

    /// Writes the identity file, creating its directory if needed.
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|error| IdentityError::Io {
                    path: parent.display().to_string(),
                    message: error.to_string(),
                })?;
            }
        }
        let text = format!(
            "node_id={}\nsource={}\n",
            self.node_id,
            self.source.as_str()
        );
        std::fs::write(path, text.as_bytes()).map_err(|error| IdentityError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        })
    }
}

/// Whether `value` is the shape this module produces.
///
/// Deliberately the same rule the Hub's enrollment applies (`wsnet_routing::is_slug`),
/// so a persisted id can never be one the Hub will refuse.
pub fn is_node_id(value: &str) -> bool {
    wsnet_routing::is_slug(value)
        && value.starts_with("node-")
        && value.len() == "node-".len() + ID_HEX_CHARS
}

/// `node-<16-byte sha256 prefix in hex>`, keyed by the source name as well as the
/// value.
pub fn node_id_from(source: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.update(b":");
    hasher.update(value.trim().as_bytes());
    let digest = hasher.finalize();
    format!("node-{}", hex::encode(&digest[..ID_HEX_CHARS / 2]))
}

/// A fresh random id, for a machine whose hardware identifier this build cannot read.
fn generated_node_id() -> String {
    let mut bytes = [0u8; ID_HEX_CHARS / 2];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    format!("node-{}", hex::encode(bytes))
}

/// This machine's hardware identifier, with the name of the source it came from.
///
/// Returns `None` rather than guessing: a caller that gets `None` generates and
/// persists an id, which is honest, instead of deriving one from something that is
/// not hardware (a hostname changes, a username is shared).
pub fn hardware_fingerprint() -> Option<(&'static str, String)> {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(text) = std::fs::read_to_string(path) {
                let text = text.trim();
                if !text.is_empty() {
                    return Some(("machine-id", text.to_string()));
                }
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        // Read through `reg` rather than a registry crate: this is one value, read
        // once per enrollment, and a new dependency for it would be the largest
        // thing in this module.
        let output = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        // `    MachineGuid    REG_SZ    d0e5…`
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("MachineGuid") {
                // Skip the type token.
                let _type = fields.next();
                let value = fields.next()?.trim();
                if !value.is_empty() {
                    return Some(("machine-guid", value.to_string()));
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let Some((name, rest)) = line.split_once('=') else {
                continue;
            };
            if name.trim().trim_matches('"') != "IOPlatformUUID" {
                continue;
            }
            let value = rest.trim().trim_matches('"');
            if !value.is_empty() {
                return Some(("io-platform-uuid", value.to_string()));
            }
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        None
    }
}

/// Why an identity could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// The identity file could not be read or written.
    #[error("`{path}`: {message}")]
    Io {
        /// The path that failed.
        path: String,
        /// The operating-system message.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_derived_id_is_a_slug_the_hub_will_accept() {
        let id = node_id_from("machine-id", "0123456789abcdef0123456789abcdef");
        assert!(is_node_id(&id), "{id} must be a node id");
        assert_eq!(id.len(), "node-".len() + 32);
        assert!(id.starts_with("node-"));
        // The Hub's own rule, applied to the id this module produces.
        assert!(wsnet_routing::is_slug(&id));
    }

    #[test]
    fn the_same_hardware_gives_the_same_id() {
        let value = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            node_id_from("machine-id", value),
            node_id_from("machine-id", &format!("  {value}\n")),
            "surrounding whitespace from a file must not change the id"
        );
        assert_ne!(
            node_id_from("machine-id", value),
            node_id_from("machine-guid", value),
            "the same value on two platforms must not collide"
        );
        assert_ne!(
            node_id_from("machine-id", value),
            node_id_from("machine-id", "0123456789abcdef0123456789abcdee")
        );
    }

    #[test]
    fn an_identity_file_is_reused_and_its_source_is_honest() {
        let directory = std::env::temp_dir().join(format!(
            "wsnet-identity-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        let path = directory.join("identity.txt");

        let first = Identity::load_or_create(&path).expect("an identity");
        assert!(is_node_id(&first.node_id));
        let again = Identity::load_or_create(&path).expect("the same identity");
        assert_eq!(first.node_id, again.node_id, "the id must be stable");
        assert_eq!(
            again.source,
            IdSource::Persisted,
            "a read-back id is persisted, not derived, whatever produced it"
        );

        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_malformed_file_is_treated_as_absent() {
        let directory = std::env::temp_dir().join(format!(
            "wsnet-identity-bad-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("identity.txt");
        // A truncated write, and an id that is not a slug.
        for bad in [
            "node_id=node-zz\nsource=hardware\n",
            "node_id=\nsource=hardware\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(
                Identity::load(&path).unwrap(),
                None,
                "`{bad}` must be ignored"
            );
            let created = Identity::load_or_create(&path).expect("an identity");
            assert!(is_node_id(&created.node_id));
        }
        let _ = std::fs::remove_dir_all(&directory);
    }
}
