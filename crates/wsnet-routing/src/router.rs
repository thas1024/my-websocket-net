//! Route selection and chain validation (DESIGN.md §7.1, §7.6, §10).
//!
//! §7.1 fixes the rule shape: "规则按顺序首匹配，未匹配用 final". Routing and
//! authorisation are deliberately separate steps — §10 warns that "路由选中了
//! 节点，不代表访问一定被允许" — so a [`RouteDecision`] is an intent, never a
//! permission.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use wsnet_limits::MAX_CHAIN_HOPS;

use crate::dest::{is_slug, Destination};

/// Where a flow exits when no rule redirects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FinalRoute {
    /// Dial directly, without the proxy.
    Direct,
    /// Exit at the Hub.
    Server,
}

/// The browser exit a rule hands HTTP/WS traffic to.
///
/// A browser exit is a service published by a browser tab: it can carry HTTP
/// and WebSocket only, because the tab has `fetch` and `WebSocket` and nothing
/// else. Naming one here rather than in a section of its own is what keeps a
/// single `match` list authoritative — the rule says "these destinations, and
/// *this* is where their HTTP goes", so two exits can serve two domain sets
/// without a second precedence order to reason about.
///
/// Spelled `"<node>/<service>"` in `client.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitRef {
    node: String,
    service: String,
}

impl ExitRef {
    /// Validates both halves, so a constructed reference is always usable.
    pub fn new(node: impl Into<String>, service: impl Into<String>) -> Result<Self, RouteError> {
        let node = node.into();
        let service = service.into();
        if !is_slug(&node) {
            return Err(RouteError::NotASlug(node));
        }
        if !is_slug(&service) {
            return Err(RouteError::NotASlug(service));
        }
        Ok(ExitRef { node, service })
    }

    /// The node publishing the exit service.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The published service name.
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl FromStr for ExitRef {
    type Err = RouteError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (node, service) = text
            .split_once('/')
            .ok_or_else(|| RouteError::NotAnExitRef(text.to_string()))?;
        ExitRef::new(node, service)
    }
}

impl fmt::Display for ExitRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.node, self.service)
    }
}

impl Serialize for ExitRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ExitRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// One ordered routing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    /// Match patterns; any one matching selects this rule.
    #[serde(rename = "match")]
    pub matchers: Vec<String>,
    /// Intermediate nodes for the selected route.
    #[serde(default)]
    pub via: Vec<String>,
    /// Browser exit for this rule's HTTP/WS traffic.
    ///
    /// Absent means the rule never hands anything to a browser exit. Present
    /// means: the destination matched, and if the bytes turn out to be HTTP or
    /// WebSocket, they go to this exit instead of `via`. Everything else on the
    /// same rule keeps the ordinary route, byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitRef>,
}

/// The router configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Router {
    /// Fallback when no rule matches.
    #[serde(rename = "final")]
    pub final_route: FinalRoute,
    /// Ordered rules.
    #[serde(default, rename = "rules")]
    pub rules: Vec<RouteRule>,
}

impl Default for Router {
    fn default() -> Self {
        Router {
            final_route: FinalRoute::Server,
            rules: Vec::new(),
        }
    }
}

impl Router {
    /// Whether any rule names a browser exit.
    ///
    /// The exit machinery is built only when this is true: a `[browser_exit]`
    /// section that no rule refers to is inert tuning, not a feature switch.
    pub fn uses_browser_exit(&self) -> bool {
        self.rules.iter().any(|rule| rule.exit.is_some())
    }
}

/// Errors from routing and chain validation.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RouteError {
    /// A match pattern could not be parsed.
    #[error("`{0}` is not a valid match pattern")]
    InvalidPattern(String),
    /// The chain is longer than the design permits.
    #[error("chain has {actual} hops, limit is {limit}")]
    TooManyHops {
        /// Hop count.
        actual: usize,
        /// The limit.
        limit: usize,
    },
    /// The same node appears twice in one chain.
    #[error("node `{0}` appears more than once in the chain")]
    DuplicateHop(String),
    /// The chain loops back to the calling node.
    #[error("chain loops back to the calling node `{0}`")]
    SelfLoop(String),
    /// The chain names the service publisher, which §7.6 makes the final leg.
    #[error("chain must not contain the destination node `{0}`")]
    DestinationInPath(String),
    /// A hop id was not a normalised slug.
    #[error("`{0}` is not a normalised ASCII slug")]
    NotASlug(String),
    /// A browser exit reference was not spelled `node/service`.
    #[error("`{0}` is not a `node/service` browser exit")]
    NotAnExitRef(String),
}

/// A parsed match pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Any,
    Domain(String),
    DomainSuffix(String),
    Cidr(IpNet),
    Service { node: String, name: String },
    Node(String),
}

impl Pattern {
    fn parse(text: &str) -> Result<Pattern, RouteError> {
        let invalid = || RouteError::InvalidPattern(text.to_string());
        if text == "*" {
            return Ok(Pattern::Any);
        }
        let (prefix, value) = text.split_once(':').ok_or_else(invalid)?;
        match prefix {
            "domain" => {
                if let Some(suffix) = value.strip_prefix("*.") {
                    if suffix.is_empty() {
                        return Err(invalid());
                    }
                    Ok(Pattern::DomainSuffix(suffix.to_ascii_lowercase()))
                } else if value.is_empty() {
                    Err(invalid())
                } else {
                    Ok(Pattern::Domain(value.to_ascii_lowercase()))
                }
            }
            "cidr" => value
                .parse::<IpNet>()
                .map(Pattern::Cidr)
                .map_err(|_| invalid()),
            "node" => {
                if is_slug(value) {
                    Ok(Pattern::Node(value.to_string()))
                } else {
                    Err(invalid())
                }
            }
            "service" => {
                let (node, name) = value.split_once('/').ok_or_else(invalid)?;
                if !is_slug(node) || (name != "*" && !is_slug(name)) {
                    return Err(invalid());
                }
                Ok(Pattern::Service {
                    node: node.to_string(),
                    name: name.to_string(),
                })
            }
            _ => Err(invalid()),
        }
    }

    fn matches(&self, destination: &Destination) -> bool {
        match (self, destination) {
            (Pattern::Any, _) => true,
            (Pattern::Domain(expected), _) => destination
                .host_port()
                .is_some_and(|(host, _)| host.eq_ignore_ascii_case(expected)),
            (Pattern::DomainSuffix(suffix), _) => {
                destination.host_port().is_some_and(|(host, _)| {
                    let host = host.to_ascii_lowercase();
                    // The suffix must sit on a label boundary, so
                    // `notexample.com` cannot match `*.example.com`.
                    host == *suffix || host.ends_with(&format!(".{suffix}"))
                })
            }
            (Pattern::Cidr(net), _) => destination
                .host_port()
                .and_then(|(host, _)| host.parse::<IpAddr>().ok())
                .is_some_and(|ip| net.contains(&ip)),
            (
                Pattern::Service {
                    node: want_node,
                    name: want_name,
                },
                Destination::Service { node, name, .. },
            ) => node == want_node && (want_name == "*" || name == want_name),
            (Pattern::Node(want), _) => destination.named_node() == Some(want.as_str()),
            _ => false,
        }
    }
}

/// The route one destination resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    /// Intermediate nodes, in order. Empty means "exit at the current end".
    pub via: Vec<String>,
    /// Where the flow exits when the chain is empty.
    pub exit: FinalRoute,
    /// Browser exit for this destination's HTTP/WS traffic, if the matched rule
    /// named one. The transport still has to confirm the flow *is* HTTP/WS
    /// before it may be used — this is a permission to consider, not a verdict.
    pub browser_exit: Option<ExitRef>,
}

/// A compiled router.
#[derive(Debug, Clone)]
pub struct RouterTable {
    final_route: FinalRoute,
    rules: Vec<(Vec<Pattern>, RouteRule)>,
}

impl RouterTable {
    /// Compiles the router, rejecting bad patterns up front.
    pub fn new(router: &Router) -> Result<Self, RouteError> {
        let mut rules = Vec::with_capacity(router.rules.len());
        for rule in &router.rules {
            let mut patterns = Vec::with_capacity(rule.matchers.len());
            for matcher in &rule.matchers {
                patterns.push(Pattern::parse(matcher)?);
            }
            rules.push((patterns, rule.clone()));
        }
        Ok(RouterTable {
            final_route: router.final_route,
            rules,
        })
    }

    /// The fallback route.
    pub fn final_route(&self) -> FinalRoute {
        self.final_route
    }

    /// Whether any rule names a browser exit.
    pub fn carries_browser_exit(&self) -> bool {
        self.rules.iter().any(|(_, rule)| rule.exit.is_some())
    }

    /// Picks a route for `destination`, first match wins.
    ///
    /// §9.3 fixes the two cases exactly: "规则按顺序首匹配，**未匹配**用 final". A
    /// rule that matched therefore always exits at the Hub — `final` is the
    /// fallback, not an override — which is also the only reading under which
    /// `final = "direct"` plus a rule for `domain:*.internal.example` means
    /// anything: the listed domain is handled, everything else is dialled.
    ///
    /// A matched rule also carries its browser exit, if it named one. Two exits
    /// in one configuration are separated by these rules alone, so the order
    /// here is the whole precedence story: the first rule that matches decides
    /// both the ordinary route and which exit its HTTP goes to.
    pub fn decide(&self, destination: &Destination) -> RouteDecision {
        for (patterns, rule) in &self.rules {
            if patterns.iter().any(|pattern| pattern.matches(destination)) {
                return RouteDecision {
                    via: rule.via.clone(),
                    exit: FinalRoute::Server,
                    browser_exit: rule.exit.clone(),
                };
            }
        }
        RouteDecision {
            via: Vec::new(),
            exit: self.final_route,
            browser_exit: None,
        }
    }
}

/// Validates a chain before it is used (§7.1).
///
/// §7.1 lists exactly these rejections: "Hub 检查全部 hop 身份、重复节点、自环、
/// 最大 4 跳、每边 ACL". Note the last clause of §7.6: for a named service the
/// `via` list holds *intermediate* nodes only, because the publisher is the final
/// leg — so naming the publisher in `via` is a rejected misconfiguration rather
/// than a harmless redundancy.
pub fn validate_chain(
    caller: &str,
    via: &[String],
    destination: &Destination,
) -> Result<(), RouteError> {
    if via.len() > MAX_CHAIN_HOPS {
        return Err(RouteError::TooManyHops {
            actual: via.len(),
            limit: MAX_CHAIN_HOPS,
        });
    }
    for hop in via {
        if !is_slug(hop) {
            return Err(RouteError::NotASlug(hop.clone()));
        }
        if hop == caller {
            return Err(RouteError::SelfLoop(hop.clone()));
        }
    }
    // Duplicate detection across the whole chain, including the caller.
    let mut seen: Vec<&str> = vec![caller];
    for hop in via {
        if seen.contains(&hop.as_str()) {
            return Err(RouteError::DuplicateHop(hop.clone()));
        }
        seen.push(hop);
    }
    if let Some(publisher) = destination.named_node() {
        if via.iter().any(|hop| hop == publisher) {
            return Err(RouteError::DestinationInPath(publisher.to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router_with(rules: Vec<RouteRule>) -> RouterTable {
        router_with_final(FinalRoute::Server, rules)
    }

    fn router_with_final(final_route: FinalRoute, rules: Vec<RouteRule>) -> RouterTable {
        RouterTable::new(&Router { final_route, rules }).unwrap()
    }

    fn rule(matchers: &[&str], via: &[&str]) -> RouteRule {
        RouteRule {
            matchers: matchers.iter().map(|s| s.to_string()).collect(),
            via: via.iter().map(|s| s.to_string()).collect(),
            exit: None,
        }
    }

    fn exit_rule(matchers: &[&str], via: &[&str], exit: &str) -> RouteRule {
        RouteRule {
            matchers: matchers.iter().map(|s| s.to_string()).collect(),
            via: via.iter().map(|s| s.to_string()).collect(),
            exit: Some(exit.parse().expect("a valid exit reference")),
        }
    }

    #[test]
    fn a_rule_carries_its_browser_exit_into_the_decision() {
        let table = router_with(vec![
            exit_rule(&["domain:*.example.com"], &[], "mac/exit"),
            rule(&["*"], &["client-b"]),
        ]);
        let matched = table.decide(&Destination::address("a.example.com", 443));
        assert_eq!(
            matched.browser_exit.as_ref().map(ToString::to_string),
            Some("mac/exit".into())
        );
        assert!(matched.via.is_empty());

        let plain = table.decide(&Destination::address("other.example.net", 443));
        assert!(plain.browser_exit.is_none());
        assert_eq!(plain.via, vec!["client-b"]);
    }

    #[test]
    fn the_first_matching_rule_chooses_the_exit() {
        let table = router_with(vec![
            exit_rule(&["domain:*.corp.example"], &[], "office/exit"),
            exit_rule(&["*"], &[], "home/exit"),
        ]);
        let corp = table.decide(&Destination::address("wiki.corp.example", 80));
        assert_eq!(
            corp.browser_exit
                .as_ref()
                .map(|exit| exit.node().to_string()),
            Some("office".into())
        );
        let rest = table.decide(&Destination::address("example.org", 80));
        assert_eq!(
            rest.browser_exit
                .as_ref()
                .map(|exit| exit.node().to_string()),
            Some("home".into())
        );
    }

    #[test]
    fn the_final_fallback_never_carries_an_exit() {
        let table = router_with(vec![exit_rule(&["domain:*.example.com"], &[], "mac/exit")]);
        let unmatched = table.decide(&Destination::address("example.org", 443));
        assert!(unmatched.browser_exit.is_none());
    }

    #[test]
    fn a_browser_exit_reference_must_name_a_node_and_a_service() {
        assert!("mac/exit".parse::<ExitRef>().is_ok());
        // No separator at all, an empty half, and a non-slug half are all
        // rejected at load time rather than becoming an unusable rule.
        assert_eq!(
            "mac".parse::<ExitRef>(),
            Err(RouteError::NotAnExitRef("mac".into()))
        );
        assert_eq!(
            "mac/".parse::<ExitRef>(),
            Err(RouteError::NotASlug(String::new()))
        );
        assert_eq!(
            "mac/Not A Slug".parse::<ExitRef>(),
            Err(RouteError::NotASlug("Not A Slug".into()))
        );
        let rendered = "mac/exit".parse::<ExitRef>().unwrap().to_string();
        assert_eq!(rendered, "mac/exit");
    }

    #[test]
    fn a_router_knows_whether_any_rule_uses_an_exit() {
        assert!(!Router::default().uses_browser_exit());
        assert!(!Router {
            final_route: FinalRoute::Server,
            rules: vec![rule(&["*"], &[])],
        }
        .uses_browser_exit());
        assert!(Router {
            final_route: FinalRoute::Server,
            rules: vec![exit_rule(&["*"], &[], "mac/exit")],
        }
        .uses_browser_exit());
    }

    #[test]
    fn unmatched_destinations_use_final() {
        let table = router_with(vec![]);
        let decision = table.decide(&Destination::address("example.com", 443));
        assert!(decision.via.is_empty());
        assert_eq!(decision.exit, FinalRoute::Server);
    }

    #[test]
    fn first_matching_rule_wins() {
        let table = router_with(vec![
            rule(&["domain:*.internal.example"], &["client-b", "client-c"]),
            rule(&["domain:*.internal.example"], &["client-z"]),
        ]);
        let decision = table.decide(&Destination::address("db.internal.example", 5432));
        assert_eq!(decision.via, vec!["client-b", "client-c"]);
    }

    #[test]
    fn domain_and_suffix_patterns() {
        let table = router_with(vec![rule(&["domain:exact.example"], &["hop"])]);
        assert!(!table
            .decide(&Destination::address("exact.example", 80))
            .via
            .is_empty());
        assert!(table
            .decide(&Destination::address("sub.exact.example", 80))
            .via
            .is_empty());
        // Case-insensitive.
        assert!(!table
            .decide(&Destination::address("EXACT.EXAMPLE", 80))
            .via
            .is_empty());

        let table = router_with(vec![rule(&["domain:*.example.com"], &["hop"])]);
        // The bare suffix matches too, which is the useful reading of `*.x`.
        assert!(!table
            .decide(&Destination::address("example.com", 80))
            .via
            .is_empty());
        assert!(!table
            .decide(&Destination::address("a.b.example.com", 80))
            .via
            .is_empty());
        // A lookalike domain must not match.
        assert!(table
            .decide(&Destination::address("notexample.com", 80))
            .via
            .is_empty());
        assert!(table
            .decide(&Destination::address("example.com.evil.net", 80))
            .via
            .is_empty());
    }

    #[test]
    fn cidr_patterns_match_only_literal_ips() {
        let table = router_with(vec![rule(&["cidr:10.0.0.0/8"], &["internal"])]);
        assert!(!table
            .decide(&Destination::address("10.1.2.3", 80))
            .via
            .is_empty());
        assert!(table
            .decide(&Destination::address("11.1.2.3", 80))
            .via
            .is_empty());
        // A hostname is not an IP, so a CIDR rule cannot match it before DNS.
        assert!(table
            .decide(&Destination::address("db.internal.example", 80))
            .via
            .is_empty());
    }

    #[test]
    fn service_and_node_patterns() {
        let table = router_with(vec![rule(&["service:client-a/web"], &["relay"])]);
        assert!(!table
            .decide(&Destination::service("client-a", "web"))
            .via
            .is_empty());
        assert!(table
            .decide(&Destination::service("client-a", "db"))
            .via
            .is_empty());
        assert!(table
            .decide(&Destination::service("client-b", "web"))
            .via
            .is_empty());

        let table = router_with(vec![rule(&["service:client-a/*"], &["relay"])]);
        assert!(!table
            .decide(&Destination::service("client-a", "anything"))
            .via
            .is_empty());

        let table = router_with(vec![rule(&["node:client-a"], &["relay"])]);
        assert!(!table
            .decide(&Destination::node_address("client-a", "10.0.0.1", 22))
            .via
            .is_empty());
        assert!(table
            .decide(&Destination::address("10.0.0.1", 22))
            .via
            .is_empty());
    }

    #[test]
    fn any_pattern_matches_everything() {
        let table = router_with(vec![rule(&["*"], &["catch-all"])]);
        assert_eq!(
            table.decide(&Destination::service("a", "b")).via,
            vec!["catch-all"]
        );
        assert_eq!(
            table.decide(&Destination::address("h", 1)).via,
            vec!["catch-all"]
        );
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        for bad in [
            "domain:",
            "domain:*.",
            "cidr:not-a-net",
            "node:not a slug",
            "service:no-slash",
            "service:/web",
            "unknown:value",
            "nocolon",
        ] {
            let result = RouterTable::new(&Router {
                final_route: FinalRoute::Server,
                rules: vec![rule(&[bad], &[])],
            });
            assert!(result.is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn final_route_can_be_direct() {
        let table = RouterTable::new(&Router {
            final_route: FinalRoute::Direct,
            rules: vec![],
        })
        .unwrap();
        assert_eq!(
            table.decide(&Destination::address("h", 1)).exit,
            FinalRoute::Direct
        );
    }

    /// §9.3: `final` is the fallback for what no rule matched, not an override.
    ///
    /// This is the difference between "the listed domain is routed through `via`
    /// and everything else goes direct" and "every destination goes direct",
    /// and it is the reason a matched rule never reports `Direct`: the client
    /// applies the router by dialling locally exactly when the decision says so.
    #[test]
    fn a_matched_rule_wins_over_a_direct_final_route() {
        let table = router_with_final(
            FinalRoute::Direct,
            vec![rule(
                &["domain:internal.example", "domain:*.corp.example"],
                &[],
            )],
        );
        let matched = table.decide(&Destination::address("internal.example", 5432));
        assert_eq!(matched.exit, FinalRoute::Server);
        assert!(matched.via.is_empty());

        let chained = router_with_final(
            FinalRoute::Direct,
            vec![rule(&["domain:*.corp.example"], &["client-b"])],
        );
        let matched = chained.decide(&Destination::address("a.corp.example", 443));
        assert_eq!(matched.exit, FinalRoute::Server);
        assert_eq!(matched.via, vec!["client-b"]);

        // And the unmatched case is the one the fallback describes.
        assert_eq!(
            chained
                .decide(&Destination::address("elsewhere.example", 443))
                .exit,
            FinalRoute::Direct
        );
    }

    // ---------------------------------------------------------------- chains

    #[test]
    fn a_valid_chain_passes() {
        assert!(validate_chain(
            "caller",
            &["client-b".into(), "client-c".into()],
            &Destination::address("example.com", 443)
        )
        .is_ok());
    }

    /// T13: loops, duplicates, and over-long chains are rejected.
    #[test]
    fn invalid_chains_are_rejected() {
        assert_eq!(
            validate_chain("caller", &["caller".into()], &Destination::address("h", 1))
                .unwrap_err(),
            RouteError::SelfLoop("caller".into())
        );
        assert_eq!(
            validate_chain(
                "caller",
                &["a".into(), "a".into()],
                &Destination::address("h", 1)
            )
            .unwrap_err(),
            RouteError::DuplicateHop("a".into())
        );
        assert_eq!(
            validate_chain(
                "caller",
                &["a".into(), "b".into(), "c".into(), "d".into(), "e".into()],
                &Destination::address("h", 1)
            )
            .unwrap_err(),
            RouteError::TooManyHops {
                actual: 5,
                limit: MAX_CHAIN_HOPS
            }
        );
        assert_eq!(
            validate_chain("caller", &["bad hop".into()], &Destination::address("h", 1))
                .unwrap_err(),
            RouteError::NotASlug("bad hop".into())
        );
    }

    #[test]
    fn exactly_the_hop_limit_is_allowed() {
        let via: Vec<String> = (0..MAX_CHAIN_HOPS).map(|i| format!("hop{i}")).collect();
        assert!(validate_chain("caller", &via, &Destination::address("h", 1)).is_ok());
    }

    /// T13: for a named service the publisher is the final leg, so naming it as
    /// an intermediate hop is rejected.
    #[test]
    fn the_service_publisher_must_not_appear_as_a_hop() {
        assert_eq!(
            validate_chain(
                "caller",
                &["client-b".into(), "client-a".into()],
                &Destination::service("client-a", "web")
            )
            .unwrap_err(),
            RouteError::DestinationInPath("client-a".into())
        );
        // For a plain address there is no publisher, so the same id is fine.
        assert!(validate_chain(
            "caller",
            &["client-a".into()],
            &Destination::address("h", 1)
        )
        .is_ok());
    }

    #[test]
    fn router_parses_the_design_config_shape() {
        let parsed: Router = toml::from_str(
            r#"
final = "server"

[[rules]]
match = ["domain:*.internal.example"]
via = ["client-b", "client-c"]
"#,
        )
        .unwrap();
        assert_eq!(parsed.final_route, FinalRoute::Server);
        assert_eq!(parsed.rules.len(), 1);
        assert_eq!(parsed.rules[0].via, vec!["client-b", "client-c"]);
        assert!(RouterTable::new(&parsed).is_ok());
    }
}
