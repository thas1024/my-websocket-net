//! `wsnet` - the wsnet client, the Hub, and the management CLI (USAGE.md §2).
//!
//! One binary, two roles. It is the node client, and `wsnet hub` is the Hub
//! daemon; the Hub serves this very executable at `/download/`, so a deployment
//! ships one file and hands out the same file it is running.
//!
//! ```text
//! wsnet init    --hub https://host:8443 --node laptop-1   # config + key
//! wsnet check   --config ~/.config/wsnet/client.toml
//! wsnet run     --config ~/.config/wsnet/client.toml
//! wsnet status
//! wsnet services list [--hub HUB] [--node NODE]
//! wsnet forward list
//! wsnet forward remove NAME
//! wsnet keygen --node NODE
//! wsnet portal  [--config FILE]                           # browser portal
//! wsnet hub check|serve|node add --config server.toml     # the Hub role
//! ```
//!
//! `status`, `services`, and `forward` talk to the *running* daemon over the
//! per-user local control endpoint; they never open a network listener. The
//! endpoint is a named pipe on Windows and a `0600` Unix socket elsewhere, which
//! is what keeps the control surface off any public interface (USAGE.md section 2).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use wsnet_config::ClientConfig;
use wsnet_control::{
    default_endpoint, ControlClient, ControlHandler, ControlServer, Counters, DaemonState,
    Endpoint, ErrorCode, ErrorResponse, ForwardInfo, ForwardListReport, ForwardState,
    HubSession as ControlHubSession, Request, Response, ServiceDescriptor, ServiceState,
    ServicesReport, SessionState as ControlSessionState, StatusReport,
};
use wsnet_forward::ForwardError;
use wsnet_node::{Node, NodeOptions};
use wsnet_routing::Proto;

mod client_admin;
mod enroll;
mod hub;
mod init;
mod portal;

/// The context attached when the overlay beside a configuration cannot be loaded.
///
/// The file is written by the management page, so whoever meets this message
/// usually did not type it. Naming the two ways out — delete it, or repair the
/// JSON — is the difference between a five-second fix and a hunt through the
/// source for what `<config>.overlay.json` even is. Both roles start from this
/// file and neither can serve its management page without a configuration, so
/// the message has to carry the instruction itself.
fn overlay_context(path: &Path) -> String {
    format!(
        "loading overlay {} — the management page writes this file; delete it to fall back \
         to the TOML values, or repair the JSON",
        path.display()
    )
}

/// Moves a corrupt overlay aside so the daemon can start on the TOML values.
///
/// The file is kept rather than deleted: it is the only record of what was last
/// saved, and a document that will not parse today may still say what someone
/// meant.
fn quarantine_overlay(path: &Path) -> std::io::Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    let name = match path.file_name().and_then(|name| name.to_str()) {
        Some(name) => format!("{name}.broken-{stamp}"),
        None => format!("overlay.broken-{stamp}"),
    };
    let aside = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    };
    std::fs::rename(path, &aside)?;
    Ok(aside)
}

/// Loads an overlay, moving a corrupt one aside instead of refusing to start.
///
/// The management page is the only in-band way to repair this file, and it
/// cannot come up without a configuration — so failing here takes the repair
/// path down with the fault it exists to fix. A document that will not parse is
/// moved to `<path>.broken-<unix>`, logged at `ERROR`, and the daemon starts on
/// the TOML values. A failure to *read* the file is still fatal: that is an
/// environment problem, and quarantining would only hide it.
fn load_overlay_or_quarantine<T: Default>(
    path: &Path,
    load: fn(&Path) -> Result<T, wsnet_config::ConfigError>,
) -> anyhow::Result<T> {
    match load(path) {
        Ok(overlay) => Ok(overlay),
        Err(wsnet_config::ConfigError::OverlayJson(message)) => {
            let aside = quarantine_overlay(path)
                .with_context(|| format!("moving the corrupt overlay {}", path.display()))?;
            tracing::error!(
                overlay = %path.display(),
                moved_to = %aside.display(),
                %message,
                "the overlay would not parse; it was moved aside and the daemon starts from the TOML values"
            );
            Ok(T::default())
        }
        Err(error) => Err(error).with_context(|| overlay_context(path)),
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "wsnet",
    version,
    about = "wsnet client, Hub daemon, and management CLI (one binary, two roles)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and validate the configuration, then exit.
    Check {
        /// Path to `client.toml`.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Run the node, its SOCKS5 listener, and its local forwards.
    ///
    /// Names are resolved by the exit node, not here (remote DNS). A client that
    /// resolves a name to an address itself cannot have that name recovered by
    /// wsnet afterwards.
    ///
    /// `[socks_service_namespace]` adds exactly one virtual shape —
    /// `svc.<node>.<service>.<suffix>` — and only for a SOCKS5 request that
    /// carries it as a domain name (`ATYP=DOMAIN`, remote DNS). It is not a DNS
    /// server and no certificate contains those names: a forwarded HTTPS flow is
    /// opaque TCP whose certificate is only ever observed by the local
    /// application, and TLS verification still runs and is never bypassed
    /// (USAGE.md section 10).
    Run {
        /// Path to `client.toml`.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Override the local control endpoint.
        ///
        /// The default is per-user, so a second daemon for the same user needs
        /// its own name; this is what makes two identities on one host possible.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,
    },
    /// Ask the running node for its status.
    Status {
        /// Override the local control endpoint.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,
        /// Print one machine-readable JSON object on stdout instead of the
        /// human report. Diagnostics still go to stderr, and a failure exits
        /// non-zero with nothing on stdout, so a script never parses half an
        /// object.
        #[arg(long)]
        json: bool,
    },
    /// Ask the running node about services.
    Services {
        #[command(subcommand)]
        command: ServicesCommand,
    },
    /// Ask the running node about local forwards.
    Forward {
        #[command(subcommand)]
        command: ForwardCommand,
    },
    /// Generate a pre-shared key for one node.
    Keygen {
        /// Node the key is for, used only in the printed hint.
        #[arg(long, value_name = "NODE")]
        node: String,
    },
    /// Install the HTTP-inbound CA into this machine's trust store.
    ///
    /// The TLS entry point (`[http_inbound].listen_tls`) intercepts HTTPS with
    /// certificates this CA signs; clients only accept them once the CA is
    /// trusted. Windows installs it into the *current user's* root store (no
    /// administrator rights); other platforms print the file to import by hand.
    /// The same file is what other machines on the LAN import.
    InstallCa {
        /// Path to the CA certificate PEM (`http_inbound.ca_cert`).
        #[arg(value_name = "FILE")]
        ca: PathBuf,
    },
    /// Write a `client.toml` and its key file, then print the next step.
    ///
    /// The configuration is validated by the same parser the daemon uses before
    /// anything is written, so a bad node id or URL fails here rather than at the
    /// first connection.
    Init {
        /// Directory to write `client.toml` and `<node>.key` into.
        #[arg(long, value_name = "DIR", default_value = "wsnet-client")]
        out: PathBuf,
        /// Hub URL — `https://host:port`, or the portal's `wss://host:port/ws`.
        #[arg(long, value_name = "URL")]
        hub: String,
        /// Hub identity, which must match the Hub's own `hub_id`.
        #[arg(long, value_name = "HUB", default_value = "hub-a")]
        hub_id: String,
        /// This node's identity, as registered on the Hub.
        #[arg(long = "node", value_name = "NODE")]
        node_id: String,
        /// Key identifier registered for this node (defaults to the node id).
        #[arg(long, value_name = "KEY-ID")]
        key_id: Option<String>,
        /// Local SOCKS5 address.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:1080")]
        socks: String,
        /// Adopt an existing key file (e.g. the one `wsnet hub node add` created).
        #[arg(long, value_name = "FILE")]
        secret: Option<PathBuf>,
        /// Use this key (hex) instead of generating one.
        #[arg(long, value_name = "HEX")]
        psk_hex: Option<String>,
        /// The deployment's gate key, or `@FILE` naming a file that holds it.
        ///
        /// Required for any Hub that runs with `[server.gate]`: without it every
        /// request is answered as a 404, which looks like a wrong URL.
        #[arg(long, value_name = "KEY|@FILE")]
        gate: Option<String>,
        /// Replace existing client configuration and key files.
        #[arg(long)]
        force: bool,
    },
    /// Ask a Hub to admit this machine, and collect the key it mints.
    ///
    /// This is the alternative to `wsnet hub node add` plus carrying a key across
    /// the network: the id comes from this machine's hardware, the request carries
    /// the deployment's gate key, and an operator approves it on the Hub's
    /// management page. The key is handed over exactly once, and `client.toml` is
    /// generated around it.
    Enroll {
        /// Hub URL — `https://host:port`, or the portal's `wss://host:port/ws`.
        #[arg(long, value_name = "URL")]
        hub: String,
        /// The deployment's gate key, or `@FILE` naming a file that holds it.
        #[arg(long, value_name = "KEY|@FILE")]
        gate: String,
        /// Directory to write the identity, key and `client.toml` into.
        #[arg(long, value_name = "DIR", default_value = "wsnet-client")]
        out: PathBuf,
        /// Enroll under this id instead of the hardware-derived one.
        #[arg(long = "node", value_name = "NODE")]
        node_id: Option<String>,
        /// Hub identity, which must match the Hub's own `hub_id`.
        #[arg(long, value_name = "HUB", default_value = "hub-a")]
        hub_id: String,
        /// Local SOCKS5 address for the generated `client.toml`.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:1080")]
        socks: String,
        /// Free text the operator sees on the management page.
        #[arg(long, value_name = "TEXT", default_value = "")]
        note: String,
        /// Seconds to wait for an operator; 0 submits and returns.
        #[arg(long, value_name = "SECS", default_value_t = 300)]
        wait: u64,
        /// Allow replacing existing client configuration and key files on approval.
        #[arg(long)]
        force: bool,
    },
    /// Serve the browser portal (wasm client + exit arm).
    ///
    /// The portal is compiled into this binary, so a release needs nothing on
    /// disk. With `--config`, the page opens already connected: the connection
    /// parameters are served from `/bootstrap.json`, which is loopback-only and
    /// never cached, so nobody has to paste a 64-character key by hand.
    Portal {
        /// Serve from this directory instead (development only).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Loopback address to bind; the portal refuses anything else.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8080")]
        listen: String,
        /// `client.toml` whose first Hub prefills the page. Hubs with
        /// dedicated TLS roots require the native client instead.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Publish this service name from the page (browser as an exit node).
        #[arg(long, value_name = "NAME")]
        exit_service: Option<String>,
        /// Publish a mapped local service: `NAME=URL` (repeatable).
        ///
        /// The page answers ordinary HTTP requests by fetching `URL + path`
        /// through the extension arm, so a peer reaches this machine's own
        /// `http://127.0.0.1:8080` as a normal wsnet service. HTTP and WebSocket
        /// only: a browser has no raw sockets, so `tcp`/`udp` are not
        /// expressible here.
        #[arg(long, value_name = "NAME=URL")]
        map: Vec<String>,
        /// Do not open a browser window.
        #[arg(long)]
        no_open: bool,
    },
    /// Run the Hub — the same binary, the other role.
    ///
    /// The Hub is the deployment's only distribution point: this executable
    /// serves the browser portal, its own binary, and the browser extension.
    Hub {
        #[command(subcommand)]
        command: hub::HubCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ServicesCommand {
    /// List the services this node publishes.
    List {
        /// Override the local control endpoint.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,
        /// Restrict to one Hub.
        #[arg(long, value_name = "HUB")]
        hub: Option<String>,
        /// Restrict to one node.
        #[arg(long, value_name = "NODE")]
        node: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ForwardCommand {
    /// List active local forwards.
    List {
        /// Override the local control endpoint.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,
    },
    /// Add a local forward to the running node.
    ///
    /// The same target forms the configuration accepts, so a CLI forward and a
    /// `[[forwards]]` entry describe the same `Open` (USAGE.md section 5).
    Add {
        /// Name of the forward; unique among the active ones.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Local listen address; port 0 asks the operating system to choose.
        #[arg(long, value_name = "ADDR")]
        listen: String,
        /// Protocol of the forwarded flow.
        #[arg(long, value_name = "PROTO", default_value = "tcp")]
        proto: String,
        /// Node whose service or address is meant.
        #[arg(long, value_name = "NODE")]
        node: Option<String>,
        /// Published service name on that node.
        #[arg(long, value_name = "SERVICE")]
        service: Option<String>,
        /// Target address as `host:port`, read from `--node`'s point of view.
        #[arg(long, value_name = "HOST:PORT")]
        target: Option<String>,
        /// Hub to use: `auto` or a `hub_id` from `[[servers]]`.
        #[arg(long, value_name = "HUB", default_value = "auto")]
        hub: String,
        /// Intermediate nodes, comma separated.
        #[arg(long, value_name = "A,B", value_delimiter = ',')]
        via: Vec<String>,
        /// Source CIDRs allowed to use the listener; required when it is not
        /// loopback (USAGE.md section 12).
        #[arg(long, value_name = "CIDR", value_delimiter = ',')]
        allow_from: Vec<String>,
        /// Override the local control endpoint.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,
    },
    /// Remove a local forward.
    Remove {
        /// Name of the forward to remove.
        name: String,
        /// Override the local control endpoint.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        // Colour only when a person is watching. A node is normally run under a
        // supervisor with its output in a file, and an escape sequence in the middle
        // of `carrier=...` turns a log line into something grep cannot find.
        .with_ansi(std::io::stderr().is_terminal())
        // stdout is a data channel (notably `status --json`).
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::Check { config } => check(&config),
        Command::InstallCa { ca } => install_ca(&ca),
        Command::Enroll {
            hub,
            gate,
            out,
            node_id,
            hub_id,
            socks,
            note,
            wait,
            force,
        } => {
            enroll::run(&enroll::Options {
                hub,
                gate,
                out,
                node_id,
                hub_id,
                socks,
                note,
                wait,
                force,
            })
            .await
        }
        Command::Run { config, endpoint } => run(&config, endpoint.as_deref()).await,
        Command::Status { endpoint, json } => status(endpoint.as_deref(), json).await,
        Command::Services {
            command:
                ServicesCommand::List {
                    endpoint,
                    hub,
                    node,
                },
        } => services(endpoint.as_deref(), hub, node).await,
        Command::Forward {
            command: ForwardCommand::List { endpoint },
        } => forward_list(endpoint.as_deref()).await,
        Command::Forward {
            command:
                ForwardCommand::Add {
                    name,
                    listen,
                    proto,
                    node,
                    service,
                    target,
                    hub,
                    via,
                    allow_from,
                    endpoint,
                },
        } => {
            let spec = wsnet::spec_from_cli(&wsnet::ForwardArgs {
                name,
                listen,
                proto,
                node,
                service,
                target,
                hub,
                via,
                allow_from,
            })?;
            forward_add(endpoint.as_deref(), spec).await
        }
        Command::Forward {
            command: ForwardCommand::Remove { name, endpoint },
        } => forward_remove(endpoint.as_deref(), &name).await,
        Command::Keygen { node } => keygen(&node),
        Command::Init {
            out,
            hub,
            hub_id,
            node_id,
            key_id,
            socks,
            secret,
            psk_hex,
            gate,
            force,
        } => {
            // The key id defaults to the node id: that is the convention
            // `wsnet hub node add` prints, so a copied command works as-is.
            let key_id = key_id.unwrap_or_else(|| node_id.clone());
            init_command(init::Options {
                out,
                hub,
                hub_id,
                node_id,
                key_id,
                socks,
                force,
                secret,
                psk_hex,
                // `--gate` takes the same `@FILE` shape `wsnet enroll` does, so an
                // operator who has the Hub's key file does not retype it.
                gate_key: gate.as_deref().map(enroll::resolve_gate).transpose()?,
            })
        }
        Command::Portal {
            dir,
            listen,
            config,
            exit_service,
            map,
            no_open,
        } => portal_command(dir, &listen, config.as_deref(), exit_service, map, no_open).await,
        Command::Hub { command } => hub::run(command).await,
    }
}

/// `wsnet init`: write the configuration, then say exactly what to run next.
fn init_command(options: init::Options) -> anyhow::Result<()> {
    let node_id = options.node_id.clone();
    let socks = options.socks.clone();
    let written = init::run(&options)?;
    println!("configuration: {}", written.config.display());
    println!("key file     : {} (0600)", written.key.display());
    println!("key (hex)    : {}", written.psk);
    println!();
    println!("Register this node on the Hub — the Hub needs the SAME key:");
    println!(
        "  wsnet hub node add --config <server.toml> --id {node_id} --secret-file {}",
        written.key.display()
    );
    println!();
    println!("Then run the node:");
    println!("  wsnet check --config {}", written.config.display());
    println!("  wsnet run   --config {}", written.config.display());
    println!();
    println!("Point a browser at it (SOCKS5, no extension needed):");
    println!("  socks5://{socks}");
    println!();
    println!("To use this machine as a BROWSER EXIT instead:");
    println!(
        "  wsnet portal --config {} --exit-service web-exit",
        written.config.display()
    );
    Ok(())
}

/// `wsnet portal`: resolve the directory and the prefill, then serve.
async fn portal_command(
    dir: Option<PathBuf>,
    listen: &str,
    config: Option<&Path>,
    exit_service: Option<String>,
    map: Vec<String>,
    no_open: bool,
) -> anyhow::Result<()> {
    let listen = portal::parse_listen(listen)?;
    let prefill = match config {
        Some(path) => portal_prefill(path, exit_service.unwrap_or_default(), &map)?,
        None => None,
    };
    portal::serve(portal::Options {
        dir,
        listen,
        prefill,
        open: !no_open,
    })
    .await
}

/// Keep ordinary prefill failures nonfatal. A browser cannot enforce the
/// native trust policy, so stop before reading that Hub's key or serving a
/// page that might reconnect from stored browser credentials.
fn portal_prefill(
    path: &Path,
    exit_service: String,
    map: &[String],
) -> anyhow::Result<Option<portal::Prefill>> {
    let config =
        ClientConfig::load_from_path(path).with_context(|| format!("loading {}", path.display()));
    if let Ok(doc) = &config {
        if let (Some(first), Some(roots)) = (doc.servers.first(), &doc.transport.hub_ca_files) {
            anyhow::ensure!(
                !roots.contains_key(&first.hub_id),
                "the browser portal cannot enforce transport.hub_ca_files for {}; use wsnet run",
                first.hub_id
            );
        }
    }
    match config.and_then(|doc| prefill_from(&doc, path, exit_service, map)) {
        Ok(prefill) => Ok(Some(prefill)),
        Err(error) => {
            eprintln!("warning: not prefilling the page: {error}");
            Ok(None)
        }
    }
}

/// Reads the first `[[servers]]` entry and its key into the page's bootstrap.
fn prefill_from(
    config: &ClientConfig,
    path: &Path,
    exit_service: String,
    map: &[String],
) -> anyhow::Result<portal::Prefill> {
    let Some(server) = config.servers.first() else {
        anyhow::bail!("{} has no [[servers]] entry", path.display());
    };
    let psk = std::fs::read_to_string(&server.secret_file)
        .with_context(|| format!("reading {}", server.secret_file.display()))?
        .trim()
        .to_string();
    if psk.is_empty() {
        anyhow::bail!("{} is empty", server.secret_file.display());
    }
    // `kind:name[:target]` — the same compact form the page's `#svc=` fragment
    // parses, so a CLI-started portal and a hand-written link describe a
    // catalogue the same way.
    let mut services = Vec::new();
    if !exit_service.trim().is_empty() {
        services.push(format!("exit:{}", exit_service.trim()));
    }
    for spec in map {
        let (name, url) = spec
            .split_once('=')
            .with_context(|| format!("--map expects NAME=URL, got {spec:?}"))?;
        let (name, url) = (name.trim(), url.trim());
        if name.is_empty() || url.is_empty() {
            anyhow::bail!("--map expects NAME=URL, got {spec:?}");
        }
        services.push(format!("map:{name}:{url}"));
    }
    Ok(portal::Prefill {
        hub: server.url.clone(),
        key_id: server.key_id.clone(),
        node_id: config.client.node_id.clone(),
        psk,
        exit_service,
        services,
    })
}

/// Installs the HTTP-inbound CA so clients trust the certificates the TLS
/// entry point issues.
///
/// Windows: the *current user's* root store via `certutil -user`, which needs
/// no administrator rights and does not touch machine-wide trust. Other
/// platforms: the file is printed for manual import, because trust stores and
/// their trust decisions differ too much to automate blind.
fn install_ca(path: &Path) -> anyhow::Result<()> {
    let pem =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let certs = wsnet_node::certificates_from_pem(pem.as_bytes())
        .map_err(|detail| anyhow::anyhow!("{} is unusable: {detail}", path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("{} holds no certificate", path.display());
    }

    #[cfg(target_os = "windows")]
    {
        let temp = std::env::temp_dir().join(format!("wsnet-ca-{}.cer", std::process::id()));
        std::fs::write(&temp, &pem).with_context(|| format!("writing {}", temp.display()))?;
        let outcome = std::process::Command::new("certutil")
            .args(["-user", "-addstore", "Root"])
            .arg(&temp)
            .status();
        let _ = std::fs::remove_file(&temp);
        let status = outcome.with_context(|| "running certutil")?;
        if !status.success() {
            anyhow::bail!("certutil exited with {status}");
        }
        println!("CA installed into the current user's trusted root store.");
        println!("Uninstall with: certutil -user -delstore Root \"wsnet HTTP inbound CA\"");
    }

    #[cfg(not(target_os = "windows"))]
    {
        println!("Import this certificate manually, then trust it as a root CA:");
        println!("  {}", path.display());
        println!("  macOS: sudo security add-trusted-cert -d -r trustRoot -k \\\n    /Library/Keychains/System.keychain {}", path.display());
        println!("  Linux: sudo cp {} /usr/local/share/ca-certificates/wsnet-ca.crt && \\\n    sudo update-ca-certificates", path.display());
    }

    println!();
    println!("For other machines (browser or OS trust store), distribute this same file:");
    println!("  {}", path.display());
    Ok(())
}

fn check(path: &Path) -> anyhow::Result<()> {
    let config = ClientConfig::load_from_path(path)
        .with_context(|| format!("loading {}", path.display()))?;

    // The management page writes overrides to a sibling JSON file, and the
    // daemon runs bootstrap-plus-overlay. `check` has to answer for the same
    // document the daemon would, or an operator validates one configuration and
    // starts another.
    let overlay_path = client_admin::overlay_path_for(path);
    let overlay = wsnet_config::ClientOverlay::load_from_path(&overlay_path)
        .with_context(|| overlay_context(&overlay_path))?;
    let overridden = overlay != wsnet_config::ClientOverlay::default();
    let mut effective = config.clone();
    overlay.apply(&mut effective);

    if effective.transport.hub_ca_files.is_some() {
        effective.validate()?;
        wsnet_node::TrustConfig::from_transport(&effective.transport)?;
    }
    if effective.transport.padding_shape == wsnet_config::PaddingShapeName::Grouped {
        effective.transport.validate()?;
        wsnet_node::node::padding_policy(&effective.transport)?;
    }
    println!("configuration is valid");
    println!("  node id   : {}", effective.client.node_id);
    println!("  socks     : {}", effective.client.socks_listen);
    println!("  hubs      : {}", effective.servers.len());
    println!("  services  : {}", effective.services.len());
    println!("  forwards  : {}", effective.forwards.len());
    if overridden {
        println!(
            "  overlay   : {} (applied on top of the TOML above)",
            overlay_path.display()
        );
    }

    // The gate key is resolved here as well as at start-up: `Node::build` reads it,
    // so a `gate_file` that has been moved or emptied should fail in `check` too,
    // rather than only when the daemon comes up. The key itself is never printed.
    let mut gated = Vec::new();
    for server in &effective.servers {
        if server
            .resolve_gate()
            .with_context(|| format!("resolving the gate key for `{}`", server.hub_id))?
            .is_some()
        {
            gated.push(server.hub_id.clone());
        }
    }
    if gated.is_empty() {
        println!("  gate      : none — every Hub is expected to be ungated");
    } else {
        println!(
            "  gate      : set for {} (a Hub without `[server.gate]` ignores it)",
            gated.join(", ")
        );
    }
    Ok(())
}

async fn run(path: &Path, endpoint_override: Option<&str>) -> anyhow::Result<()> {
    let config = ClientConfig::load_from_path(path)
        .with_context(|| format!("loading {}", path.display()))?;

    // The admin overlay sits beside the TOML file: `<config>.overlay.json`.
    // It is loaded here, before the node is built, so the effective
    // configuration — bootstrap plus overlay — is what the node starts with.
    //
    // A corrupt overlay is moved aside rather than fatal (see
    // `load_overlay_or_quarantine`); `check` above still reports it, so an
    // operator who asks first gets the honest answer.
    let overlay_path = client_admin::overlay_path_for(path);
    let overlay =
        load_overlay_or_quarantine(&overlay_path, wsnet_config::ClientOverlay::load_from_path)?;
    let mut effective = config.clone();
    overlay.apply(&mut effective);

    // The control handler needs the configured forward and service lists, so
    // keep a copy before the node takes ownership of the configuration.
    let forwards = effective.forwards.clone();
    let services = effective.services.clone();
    let node_id = effective.client.node_id.clone();

    // DESIGN.md section 6.1 leaves the carrier family to the deployment, so the
    // configured choice picks the transport before the node takes the document.
    let carrier = effective.client.carrier;
    let options = NodeOptions::default().with_carrier(carrier);
    let node = Node::build(effective, options).context("building the node")?;

    let endpoint = match endpoint_override {
        Some(value) => Endpoint::new(value)?,
        None => default_endpoint().context("resolving the control endpoint")?,
    };
    let server = ControlServer::bind(&endpoint)
        .await
        .with_context(|| format!("binding the control endpoint {}", endpoint.as_str()))?;

    // The client admin management listener, on its own port with its own
    // credential. Bound *before* the node starts: the page exists to repair a
    // configuration, and the failure that most needs repairing — a Hub that
    // will not accept this node, or a URL that no longer resolves — is exactly
    // the one that would otherwise take the page down with it.
    let admin = match client_admin::resolve(&config)? {
        Some((cred, listen_addr)) => {
            let addr: SocketAddr = listen_addr
                .parse()
                .with_context(|| format!("parsing client_admin listen {listen_addr}"))?;
            let bound = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding the client admin listener {addr}"))?;
            tracing::info!(%addr, "client admin management page listening");
            Some(client_admin::serve(
                config.clone(),
                overlay_path,
                cred,
                bound,
            ))
        }
        None => None,
    };

    if let Err(error) = node.start().await {
        // No page was configured, so there is nowhere for the operator to go:
        // this is the fail-fast path the daemon has always had.
        let Some(page) = admin else {
            return Err(error).context("starting the node");
        };
        tracing::error!(
            %error,
            "the node did not start; serving the management page only so the configuration can be repaired"
        );
        tokio::select! {
            result = page => {
                if let Err(error) = result {
                    tracing::error!(%error, "the client admin listener stopped");
                }
            }
            _ = tokio::signal::ctrl_c() => tracing::info!("interrupted; stopping"),
        }
        node.shutdown();
        return Ok(());
    }
    if let Some(addr) = node.socks_addr() {
        tracing::info!(%addr, "SOCKS5 listening");
    }
    for hub in node.hub_ids() {
        tracing::info!(hub = %hub, "hub session starting");
    }

    let handler = Handler {
        node: Arc::clone(&node),
        node_id,
        started: Instant::now(),
        forwards,
        services,
        requests: AtomicU64::new(0),
    };

    tracing::info!(endpoint = endpoint.as_str(), "control endpoint ready");
    tokio::select! {
        result = server.serve(handler) => result.context("the control server stopped")?,
        result = async {
            match admin {
                Some(future) => future.await,
                None => std::future::pending::<std::io::Result<()>>().await,
            }
        } => {
            if let Some(result) = result.as_ref().err() {
                tracing::error!(%result, "the client admin listener stopped");
            }
        }
        _ = tokio::signal::ctrl_c() => tracing::info!("interrupted; stopping"),
    }
    node.shutdown();
    Ok(())
}

fn keygen(node: &str) -> anyhow::Result<()> {
    let psk = wsnet_crypto::Psk::generate();
    let hex: String = psk
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("{hex}");
    eprintln!(
        "A fresh 32-byte key for `{node}`. Store it in a permission-controlled file and never in \
         the repository or a log; the Hub must be given the same key."
    );
    Ok(())
}

fn endpoint_from(override_value: Option<&str>) -> anyhow::Result<Endpoint> {
    match override_value {
        Some(value) => Endpoint::new(value).map_err(Into::into),
        None => default_endpoint().map_err(Into::into),
    }
}

async fn status(endpoint: Option<&str>, json: bool) -> anyhow::Result<()> {
    let endpoint = endpoint_from(endpoint)?;
    let mut client = ControlClient::connect(&endpoint)
        .await
        .with_context(|| format!("no running node on {}", endpoint.as_str()))?;
    match client.request(Request::Status).await? {
        Response::Status(report) => {
            if json {
                println!("{}", status_json(&report, endpoint.as_str())?);
                return Ok(());
            }
            println!("daemon   : {:?}", report.daemon);
            println!("node     : {}", report.node_id);
            println!("uptime   : {}s", report.uptime_secs);
            println!("hubs     :");
            for hub in &report.hubs {
                println!("  {:<20} {:?}", hub.hub_id, hub.state);
            }
            println!("counters :");
            println!("  streams open      : {}", report.counters.streams_open);
            println!("  forwards active   : {}", report.counters.forwards_active);
            println!(
                "  services published: {}",
                report.counters.services_published
            );
            // `control_requests` is a real count of the management requests this
            // daemon has answered, so it belongs next to the other three live
            // numbers rather than staying inside the wire format.
            println!("  control requests  : {}", report.counters.control_requests);
            // The control wire carries `bytes_sent` / `bytes_received`, but no
            // producer increments them: the daemon fills both from
            // `Counters::default()`, so they are a hard zero. Printing that zero
            // would report fabricated traffic. The fields are called out as
            // unavailable instead, and R12's traffic evidence is `forward list`
            // `flows=N` plus the bytes counted at the real TCP/UDP target
            // (USAGE.md sections 2 and 5).
            println!("  bytes counters    : not wired (no carrier byte accounting in this build)");
            Ok(())
        }
        Response::Error(error) => anyhow::bail!("{} ({:?})", error.message, error.code),
        other => anyhow::bail!("unexpected reply: {other:?}"),
    }
}

/// One JSON object describing the same facts the human report prints.
///
/// Built from the control wire's own `StatusReport`, so a script sees exactly
/// what this build's daemon knows and nothing invented. Two deliberate choices:
///
/// * `bytes_sent` / `bytes_received` are reported as `null` with an explicit
///   availability note, because no producer in this build increments them (see
///   the human path). Emitting the wire's hard zero would fabricate traffic.
/// * `endpoint` is the control endpoint actually used, which is how a caller
///   tells several local nodes apart.
fn status_json(report: &StatusReport, endpoint: &str) -> anyhow::Result<String> {
    // Availability is a capability of this build, never inferred from a value.
    // Zero can be real on a producer-backed counter; these have no producer.
    let value = serde_json::json!({
        "schema": "wsnet.status/v1",
        "endpoint": endpoint,
        "daemon": match report.daemon {
            wsnet_control::DaemonState::Starting => "starting",
            wsnet_control::DaemonState::Running => "running",
            wsnet_control::DaemonState::Stopping => "stopping",
        },
        "node_id": report.node_id,
        "uptime_secs": report.uptime_secs,
        "hubs": report
            .hubs
            .iter()
            .map(|hub| {
                serde_json::json!({
                    "hub_id": hub.hub_id,
                    "state": session_state_name(hub.state),
                })
            })
            .collect::<Vec<_>>(),
        "counters": {
            "streams_open": report.counters.streams_open,
            "forwards_active": report.counters.forwards_active,
            "services_published": report.counters.services_published,
            "control_requests": report.counters.control_requests,
            "bytes_sent": null,
            "bytes_received": null,
        },
        "unavailable": ["counters.bytes_sent", "counters.bytes_received"],
        "unavailable_reason": "no carrier byte accounting producer in this build",
    });
    // Serialize completely before printing; serialization failures must not
    // leave a partial JSON document on stdout.
    Ok(serde_json::to_string(&value)?)
}

#[cfg(test)]
mod status_json_tests {
    use super::*;

    #[test]
    fn json_flag_is_additive_and_does_not_change_default_endpoint_selection() {
        assert!(matches!(
            Cli::try_parse_from(["wsnet", "status"]).unwrap().command,
            Command::Status {
                endpoint: None,
                json: false
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["wsnet", "status", "--json"])
                .unwrap()
                .command,
            Command::Status {
                endpoint: None,
                json: true
            }
        ));
    }

    #[test]
    fn availability_is_not_inferred_from_a_zero_or_nonzero_sample() {
        for daemon in [
            DaemonState::Starting,
            DaemonState::Running,
            DaemonState::Stopping,
        ] {
            for bytes in [0, 123] {
                let report = StatusReport {
                    daemon,
                    node_id: "zero-live-counters".into(),
                    uptime_secs: 0,
                    hubs: Vec::new(),
                    counters: Counters {
                        bytes_sent: bytes,
                        bytes_received: bytes,
                        ..Counters::default()
                    },
                };
                let text = status_json(&report, "local-only").unwrap();
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(value["daemon"], serde_json::to_value(daemon).unwrap());
                assert_eq!(value["hubs"], serde_json::json!([]));
                assert_eq!(value["counters"]["streams_open"], 0);
                assert!(value["counters"]["bytes_sent"].is_null());
                assert!(value["counters"]["bytes_received"].is_null());
                assert_eq!(value["unavailable"].as_array().unwrap().len(), 2);
            }
        }
    }
}

/// The wire name of a session state, so the JSON matches the control protocol's
/// own `snake_case` spelling rather than Rust's debug formatting.
fn session_state_name(state: wsnet_control::SessionState) -> &'static str {
    match state {
        wsnet_control::SessionState::Offline => "offline",
        wsnet_control::SessionState::Authenticating => "authenticating",
        wsnet_control::SessionState::Binding => "binding",
        wsnet_control::SessionState::HelloPending => "hello_pending",
        wsnet_control::SessionState::Ready => "ready",
        wsnet_control::SessionState::Degraded => "degraded",
        wsnet_control::SessionState::Closed => "closed",
    }
}

async fn services(
    endpoint: Option<&str>,
    hub: Option<String>,
    node: Option<String>,
) -> anyhow::Result<()> {
    let endpoint = endpoint_from(endpoint)?;
    let mut client = ControlClient::connect(&endpoint)
        .await
        .with_context(|| format!("no running node on {}", endpoint.as_str()))?;
    match client.request(Request::ServicesList { hub, node }).await? {
        Response::Services(report) => {
            if report.services.is_empty() {
                println!("no services");
            }
            for service in &report.services {
                println!(
                    "{:<12} {:<16} {:<10} {:?} rev {} {:?}",
                    service.hub,
                    service.node,
                    service.name,
                    service.proto,
                    service.revision,
                    service.state
                );
            }
            Ok(())
        }
        Response::Error(error) => anyhow::bail!("{} ({:?})", error.message, error.code),
        other => anyhow::bail!("unexpected reply: {other:?}"),
    }
}

async fn forward_list(endpoint: Option<&str>) -> anyhow::Result<()> {
    let endpoint = endpoint_from(endpoint)?;
    let mut client = ControlClient::connect(&endpoint)
        .await
        .with_context(|| format!("no running node on {}", endpoint.as_str()))?;
    match client.request(Request::ForwardList).await? {
        Response::ForwardList(report) => {
            if report.forwards.is_empty() {
                println!("no forwards");
            }
            for forward in &report.forwards {
                // The live count is printed rather than labelled: §12's acceptance is
                // "the counters go back to zero", so the number an operator can watch
                // fall is the point of having it here at all.
                println!(
                    "{:<12} {:<24} {:?} flows={} -> {:?}",
                    forward.spec.name,
                    forward.resolved_listen.to_string(),
                    forward.state,
                    forward.active_flows,
                    forward.spec.destination
                );
            }
            Ok(())
        }
        Response::Error(error) => anyhow::bail!("{} ({:?})", error.message, error.code),
        other => anyhow::bail!("unexpected reply: {other:?}"),
    }
}

/// Sends one `forward add` to a running node.
///
/// The CLI-to-spec translation lives in the crate's library
/// (`wsnet::spec_from_cli`) so the CLI-versus-`[[forwards]]` equivalence can be
/// asserted in `tests/forward_cli.rs`.
async fn forward_add(
    endpoint: Option<&str>,
    spec: wsnet_control::ForwardSpec,
) -> anyhow::Result<()> {
    let endpoint = endpoint_from(endpoint)?;
    let mut client = ControlClient::connect(&endpoint)
        .await
        .with_context(|| format!("no running node on {}", endpoint.as_str()))?;
    match client.request(Request::ForwardAdd { spec }).await? {
        Response::ForwardAdded { name, listen } => {
            println!("added {name} on {listen}");
            Ok(())
        }
        Response::Error(error) => anyhow::bail!("{} ({:?})", error.message, error.code),
        other => anyhow::bail!("unexpected reply: {other:?}"),
    }
}

async fn forward_remove(endpoint: Option<&str>, name: &str) -> anyhow::Result<()> {
    let endpoint = endpoint_from(endpoint)?;
    let mut client = ControlClient::connect(&endpoint)
        .await
        .with_context(|| format!("no running node on {}", endpoint.as_str()))?;
    match client
        .request(Request::ForwardRemove {
            name: name.to_string(),
        })
        .await?
    {
        Response::ForwardRemoved { name } => {
            println!("removed {name}");
            Ok(())
        }
        Response::Error(error) => anyhow::bail!("{} ({:?})", error.message, error.code),
        other => anyhow::bail!("unexpected reply: {other:?}"),
    }
}

/// Answers management requests from the live node.
///
/// The answers come from what the running node can actually observe:
///
/// * `services list` enumerates each Hub's advertised directory
///   (`ServiceDirectory::advertisements`, the Hub's own ACL-filtered `PeerList`)
///   and merges this node's configured `[[services]]` for a Hub that has not
///   spoken yet, so the listing is the node's real view rather than a guess
///   (USAGE.md section 8).
struct Handler {
    node: Arc<Node>,
    node_id: String,
    started: Instant,
    forwards: Vec<wsnet_config::ForwardConfig>,
    services: Vec<wsnet_config::ServiceConfig>,
    requests: AtomicU64,
}

impl Handler {
    /// The node's live forward manager, if the node has started one.
    fn manager(&self) -> Option<Arc<wsnet_forward::ForwardManager>> {
        self.node.runtime().forwards()
    }

    /// Adds one forward to the running node (USAGE.md section 5).
    ///
    /// The listener is bound here and served by the manager's own loop, so the
    /// address returned is the one the operating system really assigned — which
    /// is what `listen = "...:0"` promises.
    fn add_forward(
        &self,
        spec: wsnet_control::ForwardSpec,
    ) -> Result<(String, SocketAddr), Response> {
        // A UDP forward to a service used to be refused here as well as in the
        // configuration and the CLI, because a datagram needed a concrete `host:port`
        // and a `ServiceTarget` has none — so the listener would bind, report
        // `BOUND`, and drop every datagram. §7.4's route-bound shape is what removes
        // that: the datagram omits its address and the route's `Open` destination
        // decides, and the Hub refuses the shape to a peer that did not negotiate
        // `datagram.route`, so an old peer fails at the `Open` rather than silently.
        let Some(manager) = self.manager() else {
            return Err(Response::Error(ErrorResponse::new(
                ErrorCode::Unavailable,
                "the node has not started its forwards yet",
            )));
        };
        let forward = wsnet::forward_spec(&spec);

        match manager.add(forward) {
            Ok(handle) => Ok((handle.name().to_string(), handle.listen_addr())),
            Err(ForwardError::DuplicateName { .. }) | Err(ForwardError::DuplicateListen { .. }) => {
                Err(Response::Error(ErrorResponse::new(
                    ErrorCode::Conflict,
                    format!("`{}` is already taken", spec.name),
                )))
            }
            Err(error) => Err(Response::Error(ErrorResponse::new(
                ErrorCode::BadRequest,
                error.to_string(),
            ))),
        }
    }

    fn status_report(&self) -> StatusReport {
        let hubs = self
            .node
            .hub_ids()
            .into_iter()
            .map(|hub_id| {
                let state = self
                    .node
                    .session(&hub_id)
                    .map(|session| map_session_state(session.state()))
                    .unwrap_or(ControlSessionState::Offline);
                ControlHubSession { hub_id, state }
            })
            .collect();

        // The live manager includes forwards added at runtime and excludes ones
        // removed at runtime. The config fallback is only reachable before the
        // manager is started.
        let active = self.manager().map_or_else(
            || {
                self.forwards
                    .iter()
                    .filter(|forward| self.node.forward_addr(&forward.name).is_some())
                    .count() as u64
            },
            |manager| manager.list().len() as u64,
        );
        // Session stream slots are the global source of truth, rather than the
        // subset of local forwards. Their owning session releases each slot on
        // Fin, Reset, carrier loss, or task drop.
        let streams_open: u64 = self
            .node
            .hub_ids()
            .iter()
            .filter_map(|hub_id| self.node.session(hub_id))
            .map(|session| session.stream_count() as u64)
            .sum();

        StatusReport {
            daemon: DaemonState::Running,
            node_id: self.node_id.clone(),
            uptime_secs: self.started.elapsed().as_secs(),
            hubs,
            counters: Counters {
                streams_open,
                forwards_active: active,
                services_published: self.services.len() as u64,
                control_requests: self.requests.load(Ordering::Relaxed),
                ..Counters::default()
            },
        }
    }

    fn forward_infos(&self) -> Vec<ForwardInfo> {
        // The live manager is the authority: it holds the forwards the node
        // actually bound, including any added at runtime, and it knows the
        // address each one resolved to and its real lifecycle state. Reading the
        // configuration instead would omit runtime forwards and report every
        // state as `Bound`, which is a number the CLI cannot back.
        if let Some(manager) = self.manager() {
            return manager
                .list()
                .into_iter()
                .map(|(spec, resolved_listen, state)| ForwardInfo {
                    // Read from the live entry, not from a total: the number has to
                    // fall back to zero when the flows end, or it cannot distinguish
                    // an idle forward from a leaking one.
                    active_flows: manager.active_flows(&spec.name).unwrap_or(0),
                    spec: wsnet_control::ForwardSpec {
                        name: spec.name.clone(),
                        listen: resolved_listen,
                        proto: spec.proto,
                        hub: spec.hub.clone(),
                        via: spec.via.clone(),
                        allow_from: spec.allow_from.clone(),
                        destination: spec.destination.clone(),
                    },
                    resolved_listen,
                    state: map_forward_state(state),
                })
                .collect();
        }
        // No manager means the node never started its forwards, which only
        // happens before `run`; the configured list is then the honest answer.
        self.forwards
            .iter()
            .filter_map(|forward| {
                let resolved = self.node.forward_addr(&forward.name)?;
                let requested: SocketAddr = forward.listen.parse().ok()?;
                // Validation rejects a missing destination, so this is present
                // for any configuration that loaded successfully.
                let destination = forward.destination.clone()?;
                Some(ForwardInfo {
                    spec: wsnet_control::ForwardSpec {
                        name: forward.name.clone(),
                        listen: requested,
                        proto: forward.proto,
                        hub: forward.hub.clone(),
                        via: forward.via.clone(),
                        allow_from: forward.allow_from.clone(),
                        destination,
                    },
                    resolved_listen: resolved,
                    // The node tracks readiness internally; a bound listener with
                    // no reported failure is what the CLI can honestly show.
                    state: ForwardState::Bound,
                    // No manager means no live entry to read a count from, so this
                    // is a claim about the absence of one.
                    active_flows: 0,
                })
            })
            .collect()
    }

    /// The service directory this node can honestly report.
    ///
    /// Two sources are merged, and they are not the same claim:
    ///
    /// * every Hub's `PeerList` (DESIGN.md section 8) — that Hub's own
    ///   ACL-filtered statement that these services exist and are published by a
    ///   node it holds a lease for, so they are `Ready`;
    /// * this node's configured `[[services]]`, for a Hub whose snapshot does not
    ///   mention them. A Hub that *has* spoken and omitted a local publication is
    ///   reporting that the publication is not registered there, which is what
    ///   `Offline` means; a Hub that has sent no snapshot at all cannot confirm or
    ///   deny anything, so the local view stands rather than being reported as a
    ///   failure the node cannot actually observe.
    fn services(&self) -> Vec<ServiceDescriptor> {
        let hub_ids = self.node.hub_ids();
        let mut out: Vec<ServiceDescriptor> = Vec::new();
        let mut advertised: BTreeSet<(String, String, String)> = BTreeSet::new();

        for hub_id in &hub_ids {
            let Some(directory) = self.node.directory(hub_id) else {
                continue;
            };
            if !directory.is_known() {
                continue;
            }
            for (node, name, entry) in directory.advertisements() {
                advertised.insert((hub_id.clone(), node.to_string(), name.to_string()));
                out.push(ServiceDescriptor {
                    hub: hub_id.clone(),
                    node: node.to_string(),
                    name: name.to_string(),
                    // The Hub reports these when it has them; otherwise the
                    // protocol is unknown and TCP is the schema's default answer
                    // rather than an invented UDP claim.
                    proto: entry.proto.unwrap_or(Proto::Tcp),
                    revision: entry.revision.unwrap_or(0),
                    state: ServiceState::Ready,
                });
            }
        }

        for hub_id in &hub_ids {
            let confirmed = self
                .node
                .directory(hub_id)
                .is_some_and(|directory| directory.is_known());
            for service in &self.services {
                if advertised.contains(&(
                    hub_id.clone(),
                    self.node_id.clone(),
                    service.name.clone(),
                )) {
                    continue;
                }
                out.push(ServiceDescriptor {
                    hub: hub_id.clone(),
                    node: self.node_id.clone(),
                    name: service.name.clone(),
                    proto: service.proto,
                    revision: 0,
                    state: if confirmed {
                        ServiceState::Offline
                    } else {
                        ServiceState::Ready
                    },
                });
            }
        }
        out
    }
}

/// Applies `services list --hub/--node` to a directory listing.
///
/// The filter was accepted by the CLI and then ignored, so `--hub hub-b` printed
/// every Hub's services. Both filters are exact matches on the identifiers the
/// directory already carries, and an absent filter means "no restriction".
fn filter_services(
    services: Vec<ServiceDescriptor>,
    hub: Option<&str>,
    node: Option<&str>,
) -> Vec<ServiceDescriptor> {
    services
        .into_iter()
        .filter(|service| match hub {
            Some(want) => service.hub == want,
            None => true,
        })
        .filter(|service| match node {
            Some(want) => service.node == want,
            None => true,
        })
        .collect()
}

/// `services list --hub/--node` must actually narrow the listing.
///
/// This is a free test function rather than a `mod tests` on purpose: clippy's
/// `items_after_test_module` lint rejects anything placed after a test module,
/// and this filter's neighbours cannot all move to the end of the file. A test
/// function has no such constraint, so the filter does not have to go untested.
#[test]
fn the_services_list_filter_is_applied() {
    fn descriptor(hub: &str, node: &str, name: &str) -> ServiceDescriptor {
        ServiceDescriptor {
            hub: hub.to_string(),
            node: node.to_string(),
            name: name.to_string(),
            proto: Proto::Tcp,
            revision: 1,
            state: ServiceState::Ready,
        }
    }

    let all = vec![
        descriptor("hub-a", "client-a", "web"),
        descriptor("hub-a", "client-b", "db"),
        descriptor("hub-b", "client-a", "web"),
    ];
    assert_eq!(filter_services(all.clone(), None, None).len(), 3);
    assert_eq!(filter_services(all.clone(), Some("hub-b"), None).len(), 1);
    assert_eq!(
        filter_services(all.clone(), None, Some("client-b")).len(),
        1
    );

    let both = filter_services(all.clone(), Some("hub-a"), Some("client-a"));
    assert_eq!(both.len(), 1);
    assert_eq!(both[0].name, "web");
    // A filter that matches nothing is an empty listing, not the full one.
    assert!(filter_services(all, Some("hub-z"), None).is_empty());
}

impl ControlHandler for Handler {
    fn handle(
        &self,
        request: Request,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send + 'static>> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let response = match request {
            Request::Status => Response::Status(self.status_report()),
            Request::ServicesList { hub, node } => Response::Services(ServicesReport {
                services: filter_services(self.services(), hub.as_deref(), node.as_deref()),
            }),
            Request::ForwardList => Response::ForwardList(ForwardListReport {
                forwards: self.forward_infos(),
            }),
            Request::ForwardAdd { spec } => match self.add_forward(spec) {
                Ok((name, listen)) => Response::ForwardAdded { name, listen },
                Err(error) => error,
            },
            Request::ForwardRemove { name } => {
                if self.forwards.iter().any(|forward| forward.name == name) {
                    // A configured forward is owned by the document: removing it
                    // here would be undone by the next restart, so the honest
                    // answer is to say where it comes from.
                    Response::Error(ErrorResponse::new(
                        ErrorCode::Unavailable,
                        "configured forwards cannot be removed at runtime; edit the configuration \
                         and restart the node",
                    ))
                } else {
                    match self.manager().as_ref().map(|manager| manager.remove(&name)) {
                        Some(Ok(_)) => Response::ForwardRemoved { name },
                        Some(Err(ForwardError::UnknownForward { .. })) | None => {
                            Response::Error(ErrorResponse::new(
                                ErrorCode::NotFound,
                                format!("no forward named `{name}`"),
                            ))
                        }
                        Some(Err(error)) => Response::Error(ErrorResponse::new(
                            ErrorCode::BadRequest,
                            error.to_string(),
                        )),
                    }
                }
            }
        };
        Box::pin(async move { response })
    }
}

/// Maps one forward's lifecycle onto the management view.
///
/// The two enums are separate on purpose: the control wire is a stable shape for
/// CLI clients, while the forward manager's state is an implementation detail that
/// can gain a variant without breaking them.
fn map_forward_state(state: wsnet_forward::ForwardState) -> ForwardState {
    match state {
        wsnet_forward::ForwardState::Bound => ForwardState::Bound,
        wsnet_forward::ForwardState::Ready => ForwardState::Ready,
        wsnet_forward::ForwardState::Degraded => ForwardState::Degraded,
        wsnet_forward::ForwardState::Offline => ForwardState::Offline,
        wsnet_forward::ForwardState::Denied => ForwardState::Denied,
        wsnet_forward::ForwardState::Error => ForwardState::Error,
    }
}

/// Maps the session engine's lifecycle onto the management view.
fn map_session_state(state: wsnet_session::SessionState) -> ControlSessionState {
    match state {
        wsnet_session::SessionState::Offline => ControlSessionState::Offline,
        wsnet_session::SessionState::Authenticating => ControlSessionState::Authenticating,
        wsnet_session::SessionState::Binding => ControlSessionState::Binding,
        wsnet_session::SessionState::HelloPending => ControlSessionState::HelloPending,
        wsnet_session::SessionState::Ready => ControlSessionState::Ready,
        wsnet_session::SessionState::Degraded => ControlSessionState::Degraded,
        wsnet_session::SessionState::Closed => ControlSessionState::Closed,
    }
}

#[cfg(test)]
mod overlay_quarantine_tests {
    use super::*;
    use std::fs;

    /// A path under the platform temp directory, named for this process so two
    /// test binaries running at once cannot collide.
    fn scratch(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "wsnet-quarantine-{}-{name}.json",
            std::process::id()
        ));
        path
    }

    /// The whole point of the quarantine: a document that will not parse must
    /// not stop the daemon, because the page that would repair it cannot come
    /// up without one. The original bytes are kept, not deleted.
    #[test]
    fn a_corrupt_overlay_is_moved_aside_and_the_default_is_used() {
        let path = scratch("corrupt");
        let broken = br#"{ "socks_listen": "#;
        fs::write(&path, broken).expect("the corrupt overlay must be writable");
        let overlay =
            load_overlay_or_quarantine(&path, wsnet_config::ClientOverlay::load_from_path)
                .expect("a corrupt overlay must not be fatal");
        assert_eq!(overlay, wsnet_config::ClientOverlay::default());
        assert!(!path.exists(), "the corrupt file must not stay in place");
        let aside = fs::read_dir(path.parent().expect("the temp dir has a parent"))
            .expect("the temp dir must be readable")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|candidate| {
                candidate
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| {
                        name.starts_with(&format!(
                            "{}.broken-",
                            path.file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or_default()
                        ))
                    })
                    .unwrap_or(false)
            })
            .expect("the corrupt overlay must have been moved aside");
        assert_eq!(
            fs::read(&aside).expect("the moved file must be readable"),
            broken,
            "the quarantine must preserve the original bytes"
        );
        let _ = fs::remove_file(&aside);
    }

    /// A file that parses is used as-is, and nothing is moved.
    #[test]
    fn a_readable_overlay_is_loaded_without_a_quarantine() {
        let path = scratch("readable");
        fs::write(&path, br#"{ "socks_listen": "127.0.0.1:19090" }"#)
            .expect("the overlay must be writable");
        let overlay =
            load_overlay_or_quarantine(&path, wsnet_config::ClientOverlay::load_from_path)
                .expect("a readable overlay must load");
        assert_eq!(overlay.socks_listen.as_deref(), Some("127.0.0.1:19090"));
        assert!(path.exists(), "a readable overlay must stay in place");
        let _ = fs::remove_file(&path);
    }

    /// No file is the ordinary case — a deployment that never opened the page.
    /// It must not be treated as a fault, and it must not create anything.
    #[test]
    fn a_missing_overlay_is_the_default_and_leaves_nothing_behind() {
        let path = scratch("absent");
        let _ = fs::remove_file(&path);
        let overlay =
            load_overlay_or_quarantine(&path, wsnet_config::ClientOverlay::load_from_path)
                .expect("a missing overlay must not be fatal");
        assert_eq!(overlay, wsnet_config::ClientOverlay::default());
        assert!(!path.exists(), "loading must not create the file");
    }

    /// The Hub overlay is a different document over the same rule.
    #[test]
    fn the_hub_overlay_is_quarantined_the_same_way() {
        let path = scratch("hub-corrupt");
        fs::write(&path, b"not json at all").expect("the corrupt overlay must be writable");
        let overlay = load_overlay_or_quarantine(&path, wsnet_config::HubOverlay::load_from_path)
            .expect("a corrupt Hub overlay must not be fatal");
        assert_eq!(overlay, wsnet_config::HubOverlay::default());
        assert!(!path.exists(), "the corrupt file must not stay in place");
        let _ = fs::remove_file(&path);
    }
}

#[cfg(test)]
mod hub_trust_tests {
    use super::*;

    #[test]
    fn portal_stops_before_loading_a_protected_key_and_check_rejects_a_missing_ca() {
        let dir = std::env::temp_dir().join(format!("wsnet-portal-trust-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("client.toml");
        let missing = dir.join("missing.pem");
        let server = r#"
[[servers]]
hub_id = "hub-a"
url = "https://localhost:8443"
key_id = "test"
secret_file = "unused"
"#;
        std::fs::write(
            &path,
            format!(
                "{server}\n[transport.hub_ca_files]\nhub-a = [{}]\n",
                serde_json::to_string(&missing).unwrap()
            ),
        )
        .unwrap();
        assert!(matches!(
            portal_prefill(&path, String::new(), &[]),
            Err(error) if error.to_string().contains("hub_ca_files")
        ));
        assert!(check(&path)
            .unwrap_err()
            .to_string()
            .contains("hub_ca_files"));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
