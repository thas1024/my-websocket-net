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
use wsnet_node::{Node, NodeOptions};
use wsnet_routing::Proto;

#[derive(Debug, Parser)]
#[command(name = "wsnet", version, about = "wsnet node client and management CLI")]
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
            command: ServicesCommand::List {
                endpoint,
                hub,
                node,
            },
        } => services(endpoint.as_deref(), hub, node).await,
        Command::Forward {
            command: ForwardCommand::List { endpoint },
        } => forward_list(endpoint.as_deref()).await,
        Command::Forward {
            command: ForwardCommand::Remove { name, endpoint },
        } => forward_remove(endpoint.as_deref(), &name).await,
        Command::Keygen { node } => keygen(&node),
    }
}

fn check(path: &Path) -> anyhow::Result<()> {
    let config =
        ClientConfig::load_from_path(path).with_context(|| format!("loading {}", path.display()))?;
    println!("configuration is valid");
    println!("  node id   : {}", config.client.node_id);
    println!("  socks     : {}", config.client.socks_listen);
    println!("  hubs      : {}", config.servers.len());
    println!("  services  : {}", config.services.len());
    println!("  forwards  : {}", config.forwards.len());
    Ok(())
}

async fn run(path: &Path, endpoint_override: Option<&str>) -> anyhow::Result<()> {
    let config =
        ClientConfig::load_from_path(path).with_context(|| format!("loading {}", path.display()))?;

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
            println!("  services published: {}", report.counters.services_published);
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
    match client
        .request(Request::ServicesList { hub, node })
        .await?
    {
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
                println!(
                    "{:<12} {:<24} {:?} -> {:?}",
                    forward.spec.name,
                    forward.resolved_listen.to_string(),
                    forward.state,
                    forward.spec.destination
                );
            }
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
/// Two answers are deliberately narrower than the wire format allows:
///
/// * `services list` reports the services *this* node publishes. The node crate's
///   `ServiceDirectory` supports membership queries (`contains`) but not
///   enumeration, so a remote directory listing cannot be produced faithfully and
///   is not faked.
/// * `forward add` is refused. The node binds the forwards from its configuration
///   at startup and exposes no runtime add, so accepting the request would report
///   success for a listener that was never created.
struct Handler {
    node: Arc<Node>,
    node_id: String,
    started: Instant,
    forwards: Vec<wsnet_config::ForwardConfig>,
    services: Vec<wsnet_config::ServiceConfig>,
    requests: AtomicU64,
}

impl Handler {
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

        let active = self
            .forwards
            .iter()
            .filter(|forward| self.node.forward_addr(&forward.name).is_some())
            .count() as u64;

        StatusReport {
            daemon: DaemonState::Running,
            node_id: self.node_id.clone(),
            uptime_secs: self.started.elapsed().as_secs(),
            hubs,
            counters: Counters {
                streams_open: 0,
                forwards_active: active,
                services_published: self.services.len() as u64,
                control_requests: self.requests.load(Ordering::Relaxed),
                ..Counters::default()
            },
        }
    }

    fn forward_infos(&self) -> Vec<ForwardInfo> {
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
                        destination,
                    },
                    resolved_listen: resolved,
                    // The node tracks readiness internally; a bound listener with
                    // no reported failure is what the CLI can honestly show.
                    state: ForwardState::Bound,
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
    assert_eq!(filter_services(all.clone(), None, Some("client-b")).len(), 1);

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
            Request::ForwardAdd { .. } => Response::Error(ErrorResponse::new(
                ErrorCode::Unavailable,
                "dynamic forwards are not supported by this build; add a [[forwards]] entry to \
                 the configuration and restart the node",
            )),
            Request::ForwardRemove { name } => {
                if self.forwards.iter().any(|forward| forward.name == name) {
                    Response::Error(ErrorResponse::new(
                        ErrorCode::Unavailable,
                        "configured forwards cannot be removed at runtime; edit the configuration \
                         and restart the node",
                    ))
                } else {
                    Response::Error(ErrorResponse::new(
                        ErrorCode::NotFound,
                        format!("no forward named `{name}`"),
                    ))
                }
            }
        };
        Box::pin(async move { response })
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
