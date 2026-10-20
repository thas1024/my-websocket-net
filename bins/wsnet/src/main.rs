//! `wsnet` - the wsnet node client and its management CLI (USAGE.md section 2).
//!
//! ```text
//! wsnet check   --config ~/.config/wsnet/client.toml
//! wsnet run     --config ~/.config/wsnet/client.toml
//! wsnet status
//! wsnet services list [--hub HUB] [--node NODE]
//! wsnet forward list
//! wsnet forward remove NAME
//! wsnet keygen --node NODE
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

#[derive(Debug, Parser)]
#[command(
    name = "wsnet",
    version,
    about = "wsnet node client and management CLI"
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
        .init();

    match Cli::parse().command {
        Command::Check { config } => check(&config),
        Command::Run { config, endpoint } => run(&config, endpoint.as_deref()).await,
        Command::Status { endpoint } => status(endpoint.as_deref()).await,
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
    }
}

fn check(path: &Path) -> anyhow::Result<()> {
    let config = ClientConfig::load_from_path(path)
        .with_context(|| format!("loading {}", path.display()))?;
    println!("configuration is valid");
    println!("  node id   : {}", config.client.node_id);
    println!("  socks     : {}", config.client.socks_listen);
    println!("  hubs      : {}", config.servers.len());
    println!("  services  : {}", config.services.len());
    println!("  forwards  : {}", config.forwards.len());
    Ok(())
}

async fn run(path: &Path, endpoint_override: Option<&str>) -> anyhow::Result<()> {
    let config = ClientConfig::load_from_path(path)
        .with_context(|| format!("loading {}", path.display()))?;

    // The control handler needs the configured forward and service lists, so
    // keep a copy before the node takes ownership of the configuration.
    let forwards = config.forwards.clone();
    let services = config.services.clone();
    let node_id = config.client.node_id.clone();

    // DESIGN.md section 6.1 leaves the carrier family to the deployment, so the
    // configured choice picks the transport before the node takes the document.
    let carrier = config.client.carrier;
    let options = NodeOptions::default().with_carrier(carrier);
    let node = Node::build(config, options).context("building the node")?;

    let endpoint = match endpoint_override {
        Some(value) => Endpoint::new(value)?,
        None => default_endpoint().context("resolving the control endpoint")?,
    };
    let server = ControlServer::bind(&endpoint)
        .await
        .with_context(|| format!("binding the control endpoint {}", endpoint.as_str()))?;

    node.start().await.context("starting the node")?;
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

async fn status(endpoint: Option<&str>) -> anyhow::Result<()> {
    let endpoint = endpoint_from(endpoint)?;
    let mut client = ControlClient::connect(&endpoint)
        .await
        .with_context(|| format!("no running node on {}", endpoint.as_str()))?;
    match client.request(Request::Status).await? {
        Response::Status(report) => {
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
