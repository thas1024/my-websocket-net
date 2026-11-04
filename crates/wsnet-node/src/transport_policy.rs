//! R15: per-session carrier profile selection, the stable application identifier,
//! and the bounded measurement handles (DESIGN.md sections 6.4, 6.6, 6.8).
//!
//! DESIGN.md section 6.4 makes the profile an application-layer encoding fixed by
//! deployment configuration: "profile 路径由部署固定配置、能力协商绑定 … 不得随机
//! 猜未配置路径". R15 therefore consumes `[transport] profiles`, which until now was
//! parsed, validated and then never read:
//!
//! * the node selects exactly ONE profile from the configured list, once per
//!   transport instance — and a transport instance belongs to exactly one Hub
//!   session (`HubTransport`), so the choice is stable for that session's lifetime;
//! * the profile decides both the request path and the body codec, so the two can
//!   never drift apart per request;
//! * the selection is a deterministic function of the Hub endpoint (a stable hash),
//!   not a random draw, so a re-connect or a second candidate cannot silently move a
//!   session onto another profile.
//!
//! Section 6.6 requires that any profile assessment keep the TLS extensions, ALPN,
//! HTTP version and User-Agent consistent, and forbids per-request browser-header
//! churn. The User-Agent here is one stable value per process — the pinned Chrome
//! default or the deployment's `[transport] user_agent`, never something this
//! module rotates or derives per request.
//!
//! The paths are the canonical ones of DESIGN.md section 6.4 and of the Hub's own
//! `ProfilePaths::default()`; `tests/r15_front.rs` asserts the two agree, so the
//! duplication is a checked equality rather than a silent drift risk.

use std::sync::Arc;

use reqwest::header::HeaderValue;
use wsnet_transport::Carrier;

use crate::node::NodeError;

/// The `binary` carrier's path: the section 4.4 bootstrap and data POST.
pub const BINARY_PATH: &str = "/m";
/// The JSON API profile path (DESIGN.md section 6.4, TRAFFIC.md section 2).
///
/// The four profile paths are named after the resources a real site serves, not
/// after this transport: a captured request line is one of the few things a
/// reverse proxy's access log records, and `/transport/page` is a sentence about
/// the deployment. `/static/…` and `/api/events` are sentences about a website.
pub const JSON_PATH: &str = "/api/events";
/// The HTML profile path (DESIGN.md section 6.4, TRAFFIC.md section 2).
pub const PAGE_PATH: &str = "/static/app.html";
/// The JavaScript profile path (DESIGN.md section 6.4, TRAFFIC.md section 2).
pub const SCRIPT_PATH: &str = "/static/app.js";
/// The CSS profile path (DESIGN.md section 6.4, TRAFFIC.md section 2).
pub const STYLE_PATH: &str = "/static/app.css";

/// The `User-Agent` every carrier request carries when the deployment does not
/// configure one (`[transport] user_agent` overrides it).
///
/// The shipped default is a **pinned desktop-Chrome string**, updated by hand
/// when Chrome moves on — never derived from this workspace's version, and never
/// rotated per request or per session. Section 6.6 still requires one stable
/// value for the session's whole lifetime; what changed is *which* stable value
/// the build ships: a product-named `wsnet/<version>` named the tool on the wire
/// (the 2026-11-03 MITM capture saw it on every one of 187 requests), so the
/// default now reads like the browser the surrounding traffic is shaped to
/// resemble. The pinned string must stay within the configuration layer's own
/// `user_agent` limit (128 bytes) so an unset key and a configured key can never
/// disagree about admissibility.
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";

/// The carrier family one configured profile name means.
pub fn carrier_for_profile(name: &str) -> Option<Carrier> {
    match name {
        "binary" => Some(Carrier::Post),
        "json" => Some(Carrier::JsonProfile),
        "html" => Some(Carrier::HtmlProfile),
        "js" => Some(Carrier::JsProfile),
        "css" => Some(Carrier::CssProfile),
        _ => None,
    }
}

/// The request path one carrier is served on.
///
/// `None` for the two carriers that are not POST profile shapes.
pub fn path_for_carrier(carrier: Carrier) -> Option<&'static str> {
    match carrier {
        Carrier::Post => Some(BINARY_PATH),
        Carrier::JsonProfile => Some(JSON_PATH),
        Carrier::HtmlProfile => Some(PAGE_PATH),
        Carrier::JsProfile => Some(SCRIPT_PATH),
        Carrier::CssProfile => Some(STYLE_PATH),
        Carrier::Ws | Carrier::Sse => None,
    }
}

/// The carrier a session uses for its **uplink** (client → Hub).
///
/// TRAFFIC.md section 6 item 7. A real page's `/static/*` requests are reads, and
/// its writes all land on one API endpoint — so a captured session that `POST`s
/// to `/static/app.css` is a sentence no website says. The three template
/// profiles therefore describe the **downlink** only; everything the client
/// writes goes to the JSON API path.
///
/// `binary` and `json` are already API-shaped and keep their own path, and the
/// non-POST carriers (`ws`/`sse`) never reach the HTTP transport at all.
pub fn uplink_carrier(carrier: Carrier) -> Carrier {
    match carrier {
        Carrier::HtmlProfile | Carrier::JsProfile | Carrier::CssProfile => Carrier::JsonProfile,
        other => other,
    }
}

/// The path a session's uplink lands on.
///
/// Only meaningful for the POST-shaped carriers; `ws`/`sse` have no HTTP uplink,
/// and `BINARY_PATH` is the fallback they would get if a caller ever asked.
pub fn uplink_path(carrier: Carrier) -> &'static str {
    path_for_carrier(uplink_carrier(carrier)).unwrap_or(BINARY_PATH)
}

/// The configured profile list, as carriers.
#[derive(Debug, Clone)]
pub struct ProfilePlan {
    carriers: Vec<Carrier>,
}

impl ProfilePlan {
    /// Builds a plan from `[transport] profiles`.
    ///
    /// An empty plan means "keep the shipped binary carrier", which is what a
    /// caller that built a node without a document gets.
    pub fn from_names(names: &[String]) -> Result<Self, NodeError> {
        let mut carriers = Vec::with_capacity(names.len());
        for name in names {
            let carrier = carrier_for_profile(name).ok_or_else(|| {
                NodeError::Transport(format!("`{name}` is not a supported carrier profile"))
            })?;
            if !carriers.contains(&carrier) {
                carriers.push(carrier);
            }
        }
        if carriers.is_empty() {
            carriers.push(Carrier::Post);
        }
        Ok(ProfilePlan { carriers })
    }

    /// The shipped plan: the binary carrier alone.
    pub fn binary() -> Self {
        ProfilePlan {
            carriers: vec![Carrier::Post],
        }
    }

    /// The configured carriers.
    pub fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    /// Selects the one carrier this session uses.
    ///
    /// The key is the Hub endpoint's identity (`hub_id` and base URL), and a
    /// single-entry plan always selects that entry, so a deployment that configures
    /// one profile is not subject to the hash at all.
    pub fn select(&self, hub_id: &str, url: &str) -> Carrier {
        if self.carriers.len() == 1 {
            return self.carriers[0];
        }
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in hub_id.as_bytes().iter().chain(url.as_bytes()) {
            hash ^= *byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.carriers[(hash % self.carriers.len() as u64) as usize]
    }
}

impl Default for ProfilePlan {
    fn default() -> Self {
        ProfilePlan::binary()
    }
}

/// Turns the configured User-Agent into a header value.
///
/// The configuration layer already refused control characters and an empty value;
/// this repeats the admission because a bypassed schema must not be able to inject
/// a second header line.
pub fn user_agent_value(configured: Option<&str>) -> Result<HeaderValue, NodeError> {
    let text = configured.unwrap_or(DEFAULT_USER_AGENT);
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(NodeError::Transport(
            "the configured User-Agent is not a legal header value".to_string(),
        ));
    }
    HeaderValue::from_str(text)
        .map_err(|error| NodeError::Transport(format!("unusable User-Agent: {error}")))
}

/// R15's bounded, read-only measurement handles.
///
/// Both are `None` — and therefore allocate nothing and count nothing — on every
/// path that does not ask for them, which is every production path. They exist so
/// the measurement gate can report the *producer's own* numbers (padding bytes the
/// seal path added, background rounds and bytes the producer really read) instead of
/// inferring an effect from configuration shape, and they grant nothing: neither
/// handle can change a decision, a budget, a deadline or a route.
#[derive(Clone, Default)]
pub struct R15Metering {
    /// Padding bytes and record counts this session's seal path produced.
    pub padding: Option<Arc<wsnet_session::PaddingObservation>>,
    /// Background rounds this node ran.
    pub background: Option<Arc<crate::background::BackgroundObservation>>,
}

impl std::fmt::Debug for R15Metering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R15Metering")
            .field("padding", &self.padding.is_some())
            .field("background", &self.background.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_configured_name_maps_to_a_distinct_path_and_carrier() {
        let names = ["binary", "json", "html", "js", "css"];
        let mut paths = Vec::new();
        for name in names {
            let carrier = carrier_for_profile(name).expect("a supported profile");
            let path = path_for_carrier(carrier).expect("a POST-shaped profile");
            assert!(!paths.contains(&path), "two profiles share the path {path}");
            paths.push(path);
        }
        assert_eq!(
            paths,
            [BINARY_PATH, JSON_PATH, PAGE_PATH, SCRIPT_PATH, STYLE_PATH]
        );
        assert!(carrier_for_profile("xml").is_none());
    }

    #[test]
    fn a_single_entry_plan_ignores_the_hash() {
        let plan = ProfilePlan::from_names(&["json".to_string()]).unwrap();
        for id in ["a", "b", "hub-1"] {
            assert_eq!(
                plan.select(id, "https://example.test"),
                Carrier::JsonProfile
            );
        }
    }

    #[test]
    fn selection_is_stable_for_one_endpoint_and_within_the_configured_list() {
        let plan =
            ProfilePlan::from_names(&["binary".into(), "json".into(), "css".into()]).unwrap();
        let first = plan.select("hub-a", "https://hub.test");
        for _ in 0..64 {
            assert_eq!(plan.select("hub-a", "https://hub.test"), first);
        }
        assert!(plan.carriers().contains(&first));
        assert_eq!(plan.carriers().len(), 3);
    }

    #[test]
    fn an_empty_plan_is_the_binary_carrier() {
        let plan = ProfilePlan::from_names(&[]).unwrap();
        assert_eq!(plan.carriers(), [Carrier::Post]);
        assert_eq!(
            path_for_carrier(plan.select("h", "https://x")),
            Some(BINARY_PATH)
        );
    }

    /// The configuration default is the four HTTP-shaped carriers, end to end.
    ///
    /// `default_profiles()` lives in the config crate and `carrier_for_profile`
    /// lives here; this pins the two together so a change on either side cannot
    /// silently put the shipped default back on the bare POST carrier.
    #[test]
    fn the_configuration_default_selects_an_http_shaped_carrier() {
        let names = wsnet_config::TransportSection::default().profiles;
        assert_eq!(names, ["json", "html", "js", "css"]);
        let plan = ProfilePlan::from_names(&names).expect("the default set is valid");
        assert_eq!(
            plan.carriers(),
            [
                Carrier::JsonProfile,
                Carrier::HtmlProfile,
                Carrier::JsProfile,
                Carrier::CssProfile,
            ]
        );
        for (hub, url) in [
            ("hub-a", "https://hub-a.test"),
            ("hub-b", "https://hub-b.test"),
            ("", ""),
        ] {
            let carrier = plan.select(hub, url);
            assert_ne!(
                carrier,
                Carrier::Post,
                "the shipped default must not select the binary carrier"
            );
            let path = path_for_carrier(carrier).expect("a POST-shaped profile");
            assert_ne!(path, BINARY_PATH);
        }
    }

    /// TRAFFIC.md section 6 item 7: the template profiles are downlink-only.
    ///
    /// A website reads `/static/*` and writes to one API endpoint. If the client
    /// POSTs to `/static/app.css`, the capture says something no site says — so
    /// the uplink of every template profile is the JSON API carrier, and only
    /// the two API-shaped carriers keep their own path.
    #[test]
    fn the_template_profiles_write_to_the_api_path_and_keep_their_own_for_reads() {
        for carrier in [
            Carrier::HtmlProfile,
            Carrier::JsProfile,
            Carrier::CssProfile,
        ] {
            assert_eq!(uplink_carrier(carrier), Carrier::JsonProfile);
            assert_eq!(uplink_path(carrier), JSON_PATH);
            // The downlink path is untouched: the profile still *serves* its own
            // resource on reads, which is what makes the pair plausible.
            assert_ne!(path_for_carrier(carrier), Some(JSON_PATH));
        }
        // The API-shaped carriers are already right and must not move.
        assert_eq!(uplink_carrier(Carrier::JsonProfile), Carrier::JsonProfile);
        assert_eq!(uplink_path(Carrier::JsonProfile), JSON_PATH);
        assert_eq!(uplink_carrier(Carrier::Post), Carrier::Post);
        assert_eq!(uplink_path(Carrier::Post), BINARY_PATH);
        // No configured profile may ever send a write to a `/static/` path.
        for name in ["binary", "json", "html", "js", "css"] {
            let carrier = carrier_for_profile(name).expect("a supported profile");
            assert!(
                !uplink_path(carrier).starts_with("/static/"),
                "{name} would write to {}",
                uplink_path(carrier)
            );
        }
    }

    /// The default is the pinned Chrome string, not a product-named identifier:
    /// a product UA named this tool on the wire (the 2026-11-03 capture saw
    /// `wsnet/<version>` on every request), so the default must never drift back
    /// to one. It must also fit the configuration layer's own `user_agent` limit
    /// (128 bytes), so an unset key and a configured key agree on admissibility.
    #[test]
    fn the_default_user_agent_is_the_pinned_chrome_string() {
        let default = user_agent_value(None).unwrap();
        let text = default.to_str().unwrap();
        assert!(text.starts_with("Mozilla/5.0 "), "{text}");
        assert!(text.contains("Chrome/"), "{text}");
        assert!(!text.contains("wsnet"), "{text}");
        assert!(
            text.len() <= 128,
            "the pinned default must fit the config limit, got {} bytes",
            text.len()
        );
        assert_eq!(
            user_agent_value(Some("wsnet-test/1"))
                .unwrap()
                .to_str()
                .unwrap(),
            "wsnet-test/1"
        );
        assert!(user_agent_value(Some("bad\r\nX: y")).is_err());
        assert!(user_agent_value(Some("")).is_err());
    }
}
