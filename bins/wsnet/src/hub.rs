//! `wsnet hub` — the Hub role of the single `wsnet` binary (USAGE.md §3.1).
//!
//! There is one executable, and this module is the half of it that listens. The
//! Hub is the loopback backend that nginx terminates TLS in front of, so it
//! refuses any non-loopback `listen` address and says so at startup rather than
//! binding an interface it should not own (DESIGN.md §9.3).
//!
//! ```text
//! wsnet hub check   --config /etc/wsnet/server.toml
//! wsnet hub serve   --config /etc/wsnet/server.toml
//! wsnet hub node add --config /etc/wsnet/server.toml --id laptop-1 --write
//! ```
//!
//! The Hub is also the deployment's only distribution point: the same binary
//! serves the browser portal, its own executable, and the browser extension, so a
//! machine that can reach the Hub needs nothing else to become a client. See
//! [`wsnet_hub::assets`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use clap::Subcommand;
use tokio::net::TcpListener;

use wsnet_config::ServerConfig;
use wsnet_hub::{Hub, NodeSecrets};

/// The `hub` subcommand tree.
#[derive(Debug, Subcommand)]
pub enum HubCommand {
    /// Parse and validate the configuration, then exit without binding anything.
    Check {
        /// Path to `server.toml`.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Run the Hub until interrupted.
    Serve {
        /// Path to `server.toml`.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Manage the identities this Hub accepts.
    Node {
        #[command(subcommand)]
        command: HubNodeCommand,
    },
}

/// `wsnet hub node ...`
#[derive(Debug, Subcommand)]
pub enum HubNodeCommand {
    /// Generate a node key and print (or append) the configuration it needs.
    ///
    /// This is the Hub half of onboarding: it creates the `0600` key file, shows
    /// the `[[nodes]]`/`[[acl]]` blocks the Hub needs, and prints the exact
    /// `wsnet init` command for the peer. `--write` appends the blocks and
    /// re-validates the whole document, restoring it if the result would not
    /// load.
    Add {
        /// Path to `server.toml`.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Node identity to add.
        #[arg(long, value_name = "NODE")]
        id: String,
        /// Key identifier presented by this node (defaults to the node id).
        #[arg(long, value_name = "KEY-ID")]
        key_id: Option<String>,
        /// Node key file. Defaults to `<node>.key`, using `.psk` for gate, admin and client-admin.
        #[arg(long, value_name = "FILE")]
        secret_file: Option<PathBuf>,
        /// Let this node reach any public address through the Hub.
        #[arg(long)]
        allow_connect_address: bool,
        /// Let this node reach a published service, as `NODE:SERVICE`.
        #[arg(long, value_name = "NODE:SERVICE")]
        allow_service: Vec<String>,
        /// Append the blocks to the configuration instead of only printing them.
        #[arg(long)]
        write: bool,
    },
}

/// Dispatches one `hub` invocation.
///
/// Async, because the binary already runs one runtime: `serve` must borrow it
/// rather than build a second one, which would panic on entry.
pub async fn run(command: HubCommand) -> anyhow::Result<()> {
    match command {
        HubCommand::Check { config } => check(&config),
        HubCommand::Serve { config } => serve(&config).await,
        HubCommand::Node {
            command:
                HubNodeCommand::Add {
                    config,
                    id,
                    key_id,
                    secret_file,
                    allow_connect_address,
                    allow_service,
                    write,
                },
        } => node_add(NodeAdd {
            config,
            id,
            key_id,
            secret_file,
            allow_connect_address,
            allow_service,
            write,
        }),
    }
}

/// Everything `wsnet hub node add` takes.
struct NodeAdd {
    config: PathBuf,
    id: String,
    key_id: Option<String>,
    secret_file: Option<PathBuf>,
    allow_connect_address: bool,
    allow_service: Vec<String>,
    write: bool,
}

/// Onboards one node: key file, configuration blocks, peer command.
fn node_add(options: NodeAdd) -> anyhow::Result<()> {
    let config = ServerConfig::load_from_path(&options.config)
        .with_context(|| format!("loading {}", options.config.display()))?;
    if config.nodes.iter().any(|node| node.id == options.id) {
        anyhow::bail!(
            "node `{}` is already registered in {}",
            options.id,
            options.config.display()
        );
    }
    let key_id = options.key_id.clone().unwrap_or_else(|| options.id.clone());
    let directory = options.config.parent().unwrap_or_else(|| Path::new("."));
    let default_key = crate::init::node_key_path(directory, &options.id)?;
    let requested = options.secret_file.unwrap_or(default_key);
    // Protect the bootstrap credentials even if the overlay replaces the gate.
    // Resolve files before creating a PSK: a missing administrator key must
    // never be populated by onboarding a node.
    let overlay_path = options.config.with_extension("overlay.json");
    let overlay = wsnet_config::HubOverlay::load_from_path(&overlay_path)
        .with_context(|| crate::overlay_context(&overlay_path))?;
    let protected = [
        config.server.gate.resolve_key()?,
        config.server.admin.resolve_key()?,
        overlay.gate_key,
    ];
    // Use the same file resolution and key parser as the running Hub. A
    // missing credential could alias even a seemingly unrelated new path.
    let registered =
        NodeSecrets::from_server_config(&config).context("loading registered node keys")?;

    // Reuse an existing key rather than rotating it: re-running onboarding must
    // never invalidate a peer that already has the old one.
    let key = match std::fs::read_to_string(&requested) {
        Ok(existing) => {
            let candidate = existing.trim();
            if protected
                .iter()
                .flatten()
                .any(|key| key.trim().eq_ignore_ascii_case(candidate))
            {
                anyhow::bail!("the deployment, administrator and node must use different keys");
            }
            crate::init::validate_key(candidate)?;
            // Compare material, not just filenames: copies and filesystem
            // aliases must not turn one node's key into another's.
            let raw = hex::decode(candidate)?;
            for node in &config.nodes {
                let key = registered
                    .get(&node.key_id, &node.id)
                    .context("missing registered node key")?;
                if key.as_bytes().as_slice() == raw {
                    anyhow::bail!("the selected key already belongs to node {}", node.id);
                }
            }
            candidate.to_owned()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let psk = wsnet_crypto::Psk::generate();
            let hex: String = psk
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            crate::init::write_key(&requested, &hex, false)?;
            hex
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", requested.display()))
        }
    };
    // Absolute, because the Hub's working directory at `serve` time is not this
    // one: a relative `secret_file` would resolve differently under systemd.
    let secret_file = std::fs::canonicalize(&requested)
        .map(strip_verbatim)
        .unwrap_or(requested);
    println!("key file     : {}", secret_file.display());

    let mut blocks = format!(
        "\n# `{}` — added by `wsnet hub node add`.\n[[nodes]]\nid = \"{}\"\nkey_id = \"{}\"\n\
         secret_file = {}\n",
        options.id,
        options.id,
        key_id,
        toml_path(&secret_file)
    );
    if options.allow_connect_address {
        blocks.push_str(&format!(
            "\n[[acl]]\ncaller = \"{}\"\naction = \"connect_address\"\nallow = true\n",
            options.id
        ));
    }
    for entry in &options.allow_service {
        let (node, service) = entry
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("`--allow-service {entry}` must be NODE:SERVICE"))?;
        blocks.push_str(&format!(
            "\n[[acl]]\ncaller = \"{}\"\naction = \"connect_service\"\nnode = \"{node}\"\n\
             service = \"{service}\"\nallow = true\n",
            options.id
        ));
    }

    if options.write {
        let original = std::fs::read_to_string(&options.config)
            .with_context(|| format!("reading {}", options.config.display()))?;
        let mut updated = original.clone();
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&blocks);
        // Write, then prove the whole document still loads; a bad append is
        // rolled back rather than left for `serve` to discover at restart.
        std::fs::write(&options.config, &updated)
            .with_context(|| format!("writing {}", options.config.display()))?;
        match ServerConfig::load_from_path(&options.config) {
            Ok(_) => println!("configuration: {} (updated)", options.config.display()),
            Err(error) => {
                std::fs::write(&options.config, original).ok();
                return Err(error).context("the appended configuration would not load; reverted");
            }
        }
        println!("restart the Hub to apply: wsnet hub serve --config <file>");
    } else {
        println!(
            "\nAdd these blocks to {}:\n{blocks}",
            options.config.display()
        );
        println!("(or re-run with --write to append them automatically)");
    }

    println!("key (hex)    : {key}");
    println!();
    println!("On the node, run:");
    println!(
        "  wsnet init --hub <https://your-hub:8443> --node {} --key-id {key_id} \\\n     \
         --secret {} --out ./wsnet-client",
        options.id,
        secret_file.display()
    );
    println!();
    println!("Or open the Hub's own portal — nothing to install, the Hub serves it:");
    println!(
        "  <https://your-hub:8443>/portal/#node={}&key={key_id}&psk={key}",
        options.id
    );
    println!("(the fragment never reaches the server; the page connects on load)");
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

/// A TOML basic-string literal for a filesystem path (Windows needs `\\`).
fn toml_path(path: &Path) -> String {
    let text = path.display().to_string();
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

/// Validates the configuration and reports what would be served.
///
/// `check` deliberately binds nothing: an operator runs it before a restart, and
/// a successful check must not collide with the instance that is still running.
fn check(path: &Path) -> anyhow::Result<()> {
    let config = ServerConfig::load_from_path(path)
        .with_context(|| format!("loading {}", path.display()))?;
    // Apply the overlay the same way `serve` does, so `check` validates the
    // effective configuration rather than only the TOML file.
    let overlay_path = path.with_extension("overlay.json");
    let overlay = wsnet_config::HubOverlay::load_from_path(&overlay_path)
        .with_context(|| crate::overlay_context(&overlay_path))?;
    let mut effective = config.clone();
    overlay.apply(&mut effective);
    let config = effective;

    // Resolving the secrets here means a missing or malformed key file is
    // reported by `check` rather than only at the first authentication.
    let secrets = NodeSecrets::from_server_config(&config).context("loading node secrets")?;

    // Building the Hub is the only way to know whether the ACL, the nonce store,
    // and the listen address are all acceptable, so `check` builds one too.
    let hub = Hub::new(config, secrets).context("the Hub would refuse to start")?;

    println!("configuration is valid");
    println!("  hub id        : {}", hub.hub_id());
    println!("  listen        : {}", hub.listen());
    println!("  nodes         : {}", hub.config().nodes.len());
    println!("  acl rules     : {}", hub.config().acl.len());
    println!("  profile paths : {}", hub.profiles().entries().len());
    // The site is reported with its size, because "I set a personality" and "the
    // personality has files" are two different facts and only the second one
    // means the deployment stops looking like the built-in page.
    println!(
        "  site          : {} ({} resources)",
        hub.site().template(),
        hub.site().file_count(),
    );
    println!(
        "  portal        : {}",
        if hub.portal_enabled() {
            "served at /portal/"
        } else {
            "disabled (server.portal = false)"
        }
    );
    // §9.3's three newer surfaces, reported here because all three are things an
    // operator can *mean* to have enabled and not notice they did not.
    println!(
        "  gate          : {}",
        if hub.gate_enabled() {
            "on — the site is public; every other path is a 404 without the key"
        } else {
            "off — this Hub answers anyone who finds the port"
        }
    );
    println!(
        "  enrollment    : {}",
        if hub.enrollment_enabled() {
            "POST /enroll accepts requests (approve them on the management page)"
        } else {
            "off — add nodes with `wsnet hub node add`"
        }
    );
    match hub.admin_bind_address() {
        Some(address) => {
            println!("  management    : http://{address}/ (separate port, separate key)")
        }
        None => println!("  management    : off ([server.admin] has no key)"),
    }
    // Published builds live outside the binary, so they are the one part of the
    // download surface a config file can get wrong without the Hub noticing.
    for entry in &hub.config().server.downloads {
        let state = match std::fs::metadata(&entry.path) {
            Ok(metadata) if metadata.is_file() => format!("{} bytes", metadata.len()),
            Ok(_) => "not a regular file".to_string(),
            Err(error) => format!("MISSING ({error})"),
        };
        println!(
            "  download      : /download/{} <- {} [{state}]",
            entry.name,
            entry.path.display()
        );
    }
    Ok(())
}

/// Runs the Hub.
async fn serve(path: &Path) -> anyhow::Result<()> {
    let config = ServerConfig::load_from_path(path)
        .with_context(|| format!("loading {}", path.display()))?;

    // The admin overlay sits beside the TOML file: `<config>.overlay.json`.
    // It is loaded here, before the Hub is built, so the effective
    // configuration — bootstrap plus overlay — is what the Hub starts with.
    //
    // A corrupt overlay is moved aside rather than fatal (see
    // `load_overlay_or_quarantine`); `hub check` still reports it, so an
    // operator who asks first gets the honest answer.
    let overlay_path = path.with_extension("overlay.json");
    let overlay =
        crate::load_overlay_or_quarantine(&overlay_path, wsnet_config::HubOverlay::load_from_path)?;
    let mut effective = config.clone();
    overlay.apply(&mut effective);

    let secrets = NodeSecrets::from_server_config(&effective).context("loading node secrets")?;
    let mut hub = Hub::new(effective, secrets).context("the Hub refused to start")?;
    hub.set_overlay_path(overlay_path);
    let hub = Arc::new(hub);

    let listen = hub.listen();
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;

    tracing::info!(
        hub = hub.hub_id(),
        %listen,
        "wsnet Hub listening; nginx is expected to terminate TLS in front of this address"
    );
    if hub.portal_enabled() {
        tracing::info!(
            "the built-in browser client and downloads are served under /portal/ and /download/"
        );
        // A published build is a file on disk, not bytes in this image, so it can
        // be missing while the Hub starts perfectly well. Say so once, here,
        // rather than only in the log of the first person who tries to download it.
        for entry in &hub.config().server.downloads {
            match std::fs::metadata(&entry.path) {
                Ok(metadata) if metadata.is_file() => tracing::info!(
                    name = %entry.name,
                    path = %entry.path.display(),
                    bytes = metadata.len(),
                    "publishing a download from disk"
                ),
                Ok(_) => tracing::warn!(
                    name = %entry.name,
                    path = %entry.path.display(),
                    "a published download is not a regular file; /download/ will refuse it"
                ),
                Err(error) => tracing::warn!(
                    name = %entry.name,
                    path = %entry.path.display(),
                    %error,
                    "a published download is missing; /download/ will refuse it"
                ),
            }
        }
    }

    // The management page, on its own port with its own credential (§9.3). Bound
    // before the client listener starts accepting so an operator sees the failure
    // immediately rather than after the first approval attempt.
    let admin = match hub.admin_bind_address() {
        Some(address) => {
            let bound = TcpListener::bind(&address)
                .await
                .with_context(|| format!("binding the management listener {address}"))?;
            Some((address, bound))
        }
        None => None,
    };

    tokio::select! {
        result = Arc::clone(&hub).serve(listener) => {
            result.context("the Hub server stopped")?;
        }
        result = async {
            match admin {
                Some((address, bound)) => {
                    tracing::info!(%address, "the management page is served here; it is not reachable from the client port");
                    Arc::clone(&hub).serve_admin(bound).await
                }
                // No management page: park forever so `select!` still has two arms.
                None => std::future::pending::<std::io::Result<()>>().await,
            }
        } => {
            result.context("the management listener stopped")?;
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("interrupted; stopping");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_a_node_never_populates_a_missing_registered_key_through_an_alias() {
        let dir = std::env::temp_dir().join(format!("wsnet-hub-alias-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let config = dir.join("server.toml");
        let missing = dir.join("new.key");
        let alias = sub.join("..").join("new.key");
        let original = format!(
            "[server]\nhub_id=\"hub-a\"\nlisten=\"127.0.0.1:18443\"\n[[nodes]]\nid=\"old\"\nkey_id=\"old\"\nsecret_file={}\n",
            toml_path(&alias)
        );
        std::fs::write(&config, &original).unwrap();
        let result = node_add(NodeAdd {
            config: config.clone(),
            id: "new".into(),
            key_id: None,
            secret_file: None,
            allow_connect_address: false,
            allow_service: vec![],
            write: true,
        });
        assert!(result.is_err());
        assert!(!missing.exists());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), original);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn adding_admin_rejects_management_overlay_and_registered_keys() {
        let directory =
            std::env::temp_dir().join(format!("wsnet-hub-admin-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let config = directory.join("server.toml");
        let admin = directory.join("admin.key");
        let other = directory.join("other.key");
        let chosen = directory.join("chosen.key");
        let original = format!(
            "[server]\nhub_id=\"hub-a\"\nlisten=\"127.0.0.1:18443\"\n[server.admin]\nkey_file={}\n[[nodes]]\nid=\"other\"\nkey_id=\"other\"\nsecret_file={}\n",
            toml_path(&admin), toml_path(&other)
        );
        std::fs::write(&config, &original).unwrap();
        std::fs::write(&other, [0xabu8; 32]).unwrap();
        let overlay = serde_json::json!({"gate_key": "cc".repeat(32)});
        std::fs::write(config.with_extension("overlay.json"), overlay.to_string()).unwrap();
        let add = |secret_file| {
            node_add(NodeAdd {
                config: config.clone(),
                id: "admin".into(),
                key_id: None,
                secret_file,
                allow_connect_address: false,
                allow_service: vec![],
                write: true,
            })
        };
        assert!(add(Some(admin.clone())).is_err());
        assert!(!admin.exists());
        std::fs::write(&admin, "dd".repeat(32)).unwrap();
        for value in [
            "DD".repeat(32),
            "cc".repeat(32),
            "ab".repeat(32),
            "invalid".into(),
        ] {
            std::fs::write(&chosen, &value).unwrap();
            assert!(add(Some(chosen.clone())).is_err());
            assert_eq!(std::fs::read_to_string(&chosen).unwrap(), value);
            assert_eq!(std::fs::read_to_string(&config).unwrap(), original);
        }
        add(None).unwrap();
        assert_eq!(std::fs::read_to_string(admin).unwrap(), "dd".repeat(32));
        assert!(directory.join("admin.psk").is_file());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn adding_gate_node_keeps_deployment_key_private() {
        let directory = std::env::temp_dir().join(format!("wsnet-hub-add-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let gate = directory.join("gate.key");
        let config = directory.join("server.toml");
        let original = format!(
            "[server]\nhub_id=\"hub-a\"\nlisten=\"127.0.0.1:18443\"\n[server.gate]\nkey_file={}\n",
            toml_path(&gate)
        );
        std::fs::write(&config, &original).unwrap();
        let deployment_key = "ce".repeat(32);
        std::fs::write(&gate, &deployment_key).unwrap();
        let add = |secret_file| {
            node_add(NodeAdd {
                config: config.clone(),
                id: "gate".into(),
                key_id: None,
                secret_file,
                allow_connect_address: false,
                allow_service: vec![],
                write: true,
            })
        };
        assert!(add(Some(gate.clone())).is_err());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), original);
        add(None).unwrap();
        let hub = ServerConfig::load_from_path(&config).unwrap();
        assert!(hub.nodes[0].secret_file.ends_with("gate.psk"));
        assert_ne!(
            std::fs::read_to_string(&hub.nodes[0].secret_file)
                .unwrap()
                .trim(),
            deployment_key
        );
        assert_eq!(std::fs::read_to_string(gate).unwrap(), deployment_key);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
