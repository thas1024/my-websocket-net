//! The parts of the `wsnet` CLI that are worth testing without a process.
//!
//! Only the `forward add` translation lives here: T21 asks that a forward named
//! on the command line reach the same internal target as a `[[forwards]]` entry,
//! and that equivalence is asserted in `tests/forward_cli.rs`. Everything else in
//! this binary is argument parsing and one-shot control calls, which the
//! end-to-end tests exercise against a live node.

use std::net::SocketAddr;

use wsnet_routing::{Destination, Proto};

/// The flags of one `forward add`, kept as a struct because the clap variant and
/// the tests that drive the equivalence both need to name them.
#[derive(Debug, Clone)]
pub struct ForwardArgs {
    /// Forward name, unique within the node.
    pub name: String,
    /// Local listener address.
    pub listen: String,
    /// `tcp` or `udp`.
    pub proto: String,
    /// Node whose view of the destination is meant, for `--service` and
    /// `--target` alike.
    pub node: Option<String>,
    /// Service published by `--node`.
    pub service: Option<String>,
    /// `host:port` reached directly, or through `--node`.
    pub target: Option<String>,
    /// `auto`, or a declared `hub_id`.
    pub hub: String,
    /// Intermediate nodes.
    pub via: Vec<String>,
    /// Source CIDRs permitted to use the listener.
    pub allow_from: Vec<String>,
}

/// Builds the control `ForwardSpec` a `forward add` names.
///
/// The CLI and a `[[forwards]]` entry have to produce the same target: T21 asks
/// for exactly that equivalence, so the destination is built here from the same
/// three shapes the configuration uses (`Destination::service`,
/// `Destination::node_address`, `Destination::address`), and a request that names
/// two of them is refused rather than silently preferring one (DESIGN.md
/// section 7.1 rejects a simultaneous `target` and `service`).
pub fn spec_from_cli(args: &ForwardArgs) -> anyhow::Result<wsnet_control::ForwardSpec> {
    let proto = match args.proto.as_str() {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        other => anyhow::bail!("`{other}` is not a protocol; use tcp or udp"),
    };
    let listen: SocketAddr = args
        .listen
        .parse()
        .map_err(|_| anyhow::anyhow!("`{}` is not an IP and port", args.listen))?;
    if args.service.is_some() && args.target.is_some() {
        anyhow::bail!("--service and --target cannot both be given; a destination is one of them");
    }
    // A UDP forward to a service used to be refused here and in the configuration,
    // because a datagram needed a concrete `host:port` in its metadata and a
    // `ServiceTarget` has none — so the listener would bind, report `BOUND`, and drop
    // every datagram. §7.4's route-bound shape carries the absence instead: the
    // datagram omits its address and the route's `Open` destination decides, resolved
    // at the exit against the publisher's own configuration (§7.6). The Hub refuses
    // that shape to a peer that did not negotiate `datagram.route`, so an old peer
    // still fails loudly rather than silently.
    let node = args.node.as_deref();
    let destination = match (node, args.service.as_deref(), args.target.as_deref()) {
        (Some(node), Some(service), None) => {
            Destination::service(node.to_string(), service.to_string())
        }
        (Some(node), None, Some(target)) => {
            let (host, port) = split_target(target)?;
            Destination::node_address(node.to_string(), host, port)
        }
        (None, None, Some(target)) => {
            let (host, port) = split_target(target)?;
            Destination::address(host, port)
        }
        (_, None, None) => anyhow::bail!("a forward needs --service or --target"),
        (None, Some(_), None) => anyhow::bail!("--service needs --node"),
        // The check above already refused two destinations at once, so this is
        // unreachable; it is here because the exhaustive match is clearer than a
        // wildcard that would also swallow the cases above.
        (_, Some(_), Some(_)) => anyhow::bail!("a forward names one destination, not two"),
    };
    Ok(wsnet_control::ForwardSpec {
        name: args.name.clone(),
        listen,
        proto,
        hub: args.hub.clone(),
        via: args.via.clone(),
        allow_from: args.allow_from.clone(),
        destination,
    })
}

/// Splits `host:port`, rejecting anything the `Open` union cannot carry.
pub fn split_target(target: &str) -> anyhow::Result<(String, u16)> {
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("`{target}` is not host:port"))?;
    if host.is_empty() {
        anyhow::bail!("`{target}` has no host");
    }
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("`{port}` in `{target}` is not a port"))?;
    Ok((host.to_string(), port))
}

/// Converts a control spec into the forwarder's own spec.
///
/// This is the one place the two `ForwardSpec` types meet, so a dynamic
/// `forward add` reaches the forwarder through exactly the fields a
/// `[[forwards]]` entry does (`wsnet_node::forward::spec_of`).
pub fn forward_spec(spec: &wsnet_control::ForwardSpec) -> wsnet_forward::ForwardSpec {
    wsnet_forward::ForwardSpec::new(
        spec.name.clone(),
        spec.listen.to_string(),
        spec.proto,
        spec.destination.clone(),
    )
    .with_hub(spec.hub.clone())
    .with_via(spec.via.clone())
    .with_allow_from(spec.allow_from.clone())
}
