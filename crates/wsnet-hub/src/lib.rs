#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! The wsnet Hub server (DESIGN.md sections 4.3, 4.4, 5, 7.1, 8, 9, 11).
//!
//! The Hub is the HTTP(S) face of a wsnet deployment. nginx terminates TLS and
//! forwards a small, fixed set of paths to this backend, which must therefore
//! listen on loopback only (section 9.3). Everything the backend serves is one of:
//!
//! | path | carrier | who may use it |
//! | --- | --- | --- |
//! | `POST /m` | POST batch (section 4.3) | one `Auth` before authentication, then `BindProof`-bound records |
//! | `GET /api/stream` | SSE downlink (section 4.3) | an authenticated session with a `BindProof` |
//! | `GET /w` | WebSocket (section 4.4) | a Text `Auth` bootstrap, or a `BindProof`-bound session |
//! | configured profile paths | JSON/HTML/CSS/JS profiles (section 6.4) | the same rules as `POST /m` |
//! | anything else | the deployment site ([`wsnet_site`]) | unauthenticated, public content only |
//!
//! Three properties of this crate are worth stating explicitly, because they are
//! the reason the module split looks the way it does:
//!
//! * **Every failure looks the same.** Authentication, replay, unknown-node, and
//!   binding failures all resolve to [`wsnet_site::Site::failure`] for the current
//!   protocol stage. Section 9.1's table is enforced by the type: the failure API
//!   takes a [`wsnet_site::FailureStage`] and nothing else, so a call site cannot
//!   leak *which* check refused the request.
//! * **Carriers own no session state.** A session is a [`wsnet_session`] engine
//!   plus one downlink broadcast channel ([`session`]); every carrier feeds sealed
//!   envelopes into the same engine and reads replies from the same channel, so
//!   switching carriers never changes the session (section 6.3).
//! * **Nothing is dialled that was not authorised.** [`Hub::authorize_open`] is
//!   the single place that turns an `Open` into a decision, and it is default-deny
//!   in the sense of section 9.3: an empty `[[acl]]` permits nothing.
//!
//! # What this build implements, and what it deliberately does not
//!
//! The Hub-exit leg of the egress data plane is implemented: an
//! `Open` that authorises to [`ExitPlan::HubExit`] resolves its destination once,
//! checks every candidate address against [`EgressPolicy`] (section 9.3), dials
//! the address that passed, and then carries bytes in both directions under the
//! peer's credit and half-close rules (sections 7.2, 7.5). Each stream runs in
//! its own task, so one slow target cannot stall the session or another stream.
//!
//! The node-terminated legs are implemented too: an `Open` that authorises to
//! [`ExitPlan::ServiceExit`] or [`ExitPlan::NodeExit`] is bridged, in a task of
//! its own, onto a Hub-initiated stream of the publishing node's session, with
//! the caller's own destination passed through unchanged so that the publisher
//! re-resolves it (sections 7.1, 7.6; [`relay`]). Multi-hop `Relay` is still
//! refused with a distinct detail, because it needs the star-shaped chain of
//! section 7.1 rather than one cooperating node. See [`Hub::authorize_open`].

pub mod admin;
pub mod bind;
mod business;
mod dataplane;
pub mod egress;
mod enroll;
mod error;
mod gate;
mod guard;
mod hub;
mod relay;
mod server;
mod session;
mod zip;

pub mod assets;

pub use admin::{ADMIN_COOKIE, ADMIN_REALM};
pub use bind::{
    binding_mac, body_hash, proof_from_cookie, BindProof, BindProofError, BindProofRegistry,
    BindTarget, BIND_PROOF_COOKIE,
};
pub use egress::{classify, AddressClass, EgressPolicy, EgressRefusal};
pub use enroll::{EnrollError, EnrollRequest, EnrolledNode, Enrollment, PollReply, RequestStatus};
pub use error::HubStartError;
pub use gate::{ENTER_PATH, GATE_REALM};
// R13: the entry-resource policy and its read-only snapshot. `guard` itself stays
// private; only the two plain-data types the observability requirement needs are
// exported, and neither exposes a permit, ticket, secret, engine `Inner` or
// callback.
pub use guard::{EntryLimits, PreauthSnapshot};
pub use hub::{
    AuthOpenCounts, CarrierOwnerCounts, ExitPlan, Hub, HubResidency, HubTaskCounts, NodeSecrets,
    OpenRefusal, ProfilePaths, DEFAULT_SESSION_TTL_SECS, RECOVERY_SUPERVISOR_INTERVAL_MS,
};
pub use session::{
    SessionResidency, CONTROL_LIVENESS_PROBES, CONTROL_OWNER_GENERATIONS, CONTROL_SUBSCRIBER_SLOTS,
    DATA_POST_CARRIER_SETS, DATA_POST_LANES_PER_SET, DATA_POST_PROBES_PER_SET,
    DATA_POST_SUBSCRIBER_SLOTS, DATA_POST_SUPERVISOR_PROBES, DOWNLINK_SUBSCRIBER_CAPACITY,
};
