//! T21: a forward named on the command line must reach the same target as a
//! `[[forwards]]` entry.
//!
//! The two paths are separate code: the CLI translates flags into a control
//! `ForwardSpec` and the node translates configuration into the forwarder's own
//! `ForwardSpec` (`wsnet_node::forward::spec_of`). This test drives both from the
//! same three destination shapes and compares the results at the type the
//! forwarder actually receives, so a divergence fails here instead of at runtime.

use wsnet_config::ForwardConfig;
use wsnet_routing::{Destination, Proto};

/// Flags shared by every case, so each test names only what it varies.
fn args() -> wsnet::ForwardArgs {
    wsnet::ForwardArgs {
        name: "edge-web".to_string(),
        listen: "127.0.0.1:18080".to_string(),
        proto: "tcp".to_string(),
        node: None,
        service: None,
        target: None,
        hub: "auto".to_string(),
        via: vec!["relay-a".to_string()],
        allow_from: vec!["127.0.0.1/32".to_string()],
    }
}

/// The `[[forwards]]` shape of the same forward.
fn config_with(destination: Destination) -> ForwardConfig {
    ForwardConfig {
        name: "edge-web".to_string(),
        listen: "127.0.0.1:18080".to_string(),
        proto: Proto::Tcp,
        hub: "auto".to_string(),
        via: vec!["relay-a".to_string()],
        allow_from: vec!["127.0.0.1/32".to_string()],
        destination: Some(destination),
    }
}

/// `--node N --service S` is `destination = { type = "service", ... }`.
#[test]
fn a_service_forward_matches_the_configuration_form() {
    let spec = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        node: Some("exit-1".to_string()),
        service: Some("web".to_string()),
        ..args()
    })
    .expect("the flags are complete");
    let from_config =
        wsnet_node::forward::spec_of(&config_with(Destination::service("exit-1", "web")))
            .expect("the config names a destination");
    assert_eq!(wsnet::forward_spec(&spec), from_config);
}

/// `--node N --target H:P` is `destination = { type = "node_address", ... }`.
#[test]
fn a_node_address_forward_matches_the_configuration_form() {
    let spec = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        node: Some("exit-1".to_string()),
        target: Some("10.0.0.5:8080".to_string()),
        ..args()
    })
    .expect("host:port parses");
    let from_config = wsnet_node::forward::spec_of(&config_with(Destination::node_address(
        "exit-1",
        "10.0.0.5",
        8080,
    )))
    .expect("the config names a destination");
    assert_eq!(wsnet::forward_spec(&spec), from_config);
}

/// `--target H:P` alone is `destination = { type = "address", ... }`.
#[test]
fn a_plain_address_forward_matches_the_configuration_form() {
    let spec = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        target: Some("example.test:443".to_string()),
        ..args()
    })
    .expect("host:port parses");
    let from_config =
        wsnet_node::forward::spec_of(&config_with(Destination::address("example.test", 443)))
            .expect("the config names a destination");
    assert_eq!(wsnet::forward_spec(&spec), from_config);
}

/// DESIGN.md section 7.1 refuses `target` and `service` at once rather than
/// silently preferring one, and the CLI has to refuse it too.
#[test]
fn two_destinations_at_once_are_refused() {
    let error = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        node: Some("exit-1".to_string()),
        service: Some("web".to_string()),
        target: Some("example.test:443".to_string()),
        ..args()
    })
    .expect_err("naming two destinations is refused");
    assert!(
        error.to_string().contains("cannot both be given"),
        "unexpected message: {error}"
    );
}

/// A service destination is routed through the node that publishes it, so
/// `--service` without `--node` has no meaning.
#[test]
fn a_service_without_a_node_is_refused() {
    let error = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        service: Some("web".to_string()),
        ..args()
    })
    .expect_err("a service needs a node");
    assert!(
        error.to_string().contains("needs --node"),
        "unexpected message: {error}"
    );
}

/// A forward with no destination reaches nothing, and the configuration form
/// rejects it too (`spec_of` returns `None`).
#[test]
fn no_destination_is_refused() {
    let error = wsnet::spec_from_cli(&args()).expect_err("a forward needs a destination");
    assert!(
        error.to_string().contains("needs --service or --target"),
        "unexpected message: {error}"
    );
    assert!(wsnet_node::forward::spec_of(&ForwardConfig {
        destination: None,
        ..config_with(Destination::address("example.test", 443))
    })
    .is_none());
}

/// A protocol, listener and target the CLI cannot express are refused instead of
/// being coerced into something else.
#[test]
fn malformed_flags_are_refused() {
    let bad_proto = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        proto: "sctp".to_string(),
        target: Some("example.test:443".to_string()),
        ..args()
    })
    .expect_err("sctp is not a protocol");
    assert!(
        bad_proto.to_string().contains("not a protocol"),
        "{bad_proto}"
    );

    let bad_listen = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        listen: "not-an-address".to_string(),
        target: Some("example.test:443".to_string()),
        ..args()
    })
    .expect_err("a listener is an IP and port");
    assert!(bad_listen.to_string().contains("not an IP"), "{bad_listen}");

    let no_port = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        target: Some("example.test".to_string()),
        ..args()
    })
    .expect_err("a target is host:port");
    assert!(no_port.to_string().contains("host:port"), "{no_port}");

    let bad_port = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        target: Some("example.test:99999".to_string()),
        ..args()
    })
    .expect_err("99999 is not a port");
    assert!(bad_port.to_string().contains("not a port"), "{bad_port}");
}

/// The UDP protocol is carried through, because the listener and the forwarded
/// flow have to agree on it.
#[test]
fn a_udp_forward_keeps_its_protocol() {
    let spec = wsnet::spec_from_cli(&wsnet::ForwardArgs {
        name: "edge-dns".to_string(),
        listen: "127.0.0.1:5353".to_string(),
        proto: "udp".to_string(),
        target: Some("10.0.0.53:53".to_string()),
        via: Vec::new(),
        allow_from: Vec::new(),
        ..args()
    })
    .expect("udp is a protocol");
    assert_eq!(spec.proto, Proto::Udp);
    assert_eq!(spec.listen, "127.0.0.1:5353".parse().unwrap());
}
