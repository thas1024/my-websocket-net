//! Self-service enrollment (`[server.enroll]`).
//!
//! `wsnet hub node add` is fine for three machines and miserable for thirty: it
//! needs a shell on the Hub, a key file, and a way to carry the PSK to a client that
//! may be on the other side of the country. This module replaces that with a
//! conversation:
//!
//! 1. the client generates its own `node_id` from its hardware, presents the gate
//!    key, and says "let me in" ([`Enrollment::request`]);
//! 2. an operator approves it on the management page ([`Enrollment::approve`]);
//! 3. the Hub mints that node's PSK, and the client collects it exactly once
//!    ([`Enrollment::poll`]).
//!
//! # Why the gate is a precondition
//!
//! Without it, this is an approval queue that anyone who found the port can join —
//! a security control in appearance only. The schema therefore refuses to enable
//! enrollment without `[server.gate]`, and this module never has to reason about an
//! anonymous request.
//!
//! # Why the state is a separate file
//!
//! This is *state*, not configuration: pending requests, approved nodes and the PSKs
//! minted for them. Rewriting `server.toml` on every approval would throw away the
//! operator's comments and ordering, and two writers to one document is how
//! configurations get corrupted. `server.toml` stays the static baseline; this file
//! is the mutable one, written atomically and (on unix) with mode 0600.
//!
//! # What is deliberately *not* here
//!
//! No session, no cookie, no token lifetime: a request id is a capability the
//! requester generated knowledge of by asking, and its only job is to let that
//! requester collect its own answer. Approving is the operator's decision, made
//! behind the admin listener's own credential, not a state machine this module
//! enforces.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use wsnet_config::EnrollSection;
use wsnet_crypto::Psk;
use wsnet_routing::is_slug;

use crate::error::HubStartError;

/// Longest enrollment request body the Hub will read.
///
/// The document is a node id, a platform string and a note; anything larger is not
/// a request, so the cap is enforced before the body is parsed.
pub const MAX_ENROLL_BODY: usize = 4 * 1024;
/// Longest free-text note an operator or client may attach.
pub const MAX_ENROLL_NOTE: usize = 512;
/// Longest platform string.
pub const MAX_ENROLL_PLATFORM: usize = 64;

/// Where one request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestStatus {
    /// Waiting for an operator.
    Pending,
    /// Approved; the PSK is waiting to be collected, once.
    Approved,
    /// Refused by an operator.
    Denied,
}

/// One admission request, as the Hub remembers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The requester's own proof of having asked. Opaque, 32 hex characters.
    pub request_id: String,
    /// The identity being requested.
    pub node_id: String,
    /// What the client says it is. Informational: it is not authenticated, and the
    /// management page shows it as a claim rather than a fact.
    #[serde(default)]
    pub platform: String,
    /// The client's own explanation of why it should be admitted.
    #[serde(default)]
    pub note: String,
    /// When the request was made, in seconds since the Unix epoch.
    pub created_at: i64,
    /// When it stops being answerable.
    pub expires_at: i64,
    /// Where it stands.
    pub status: RequestStatus,
    /// The key id minted on approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// The PSK minted on approval, in hex, until the client collects it.
    ///
    /// Cleared the moment it is handed over: the Hub keeps its own copy in the
    /// node table, so this field is only ever the *undelivered* key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
}

/// One admitted node, and the PSK the Hub minted for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledNode {
    /// The admitted identity.
    pub node_id: String,
    /// The key id that identity authenticates with.
    pub key_id: String,
    /// The PSK, in hex. The Hub needs it to verify `Auth`, so unlike the
    /// undelivered copy above this one is permanent.
    pub psk: String,
    /// When it was admitted.
    pub approved_at: i64,
    /// The note the request carried, kept for the operator's own records.
    #[serde(default)]
    pub note: String,
}

/// Why an enrollment operation was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnrollError {
    /// The node id was not a normalised ASCII slug.
    #[error("`{0}` is not a normalised ASCII slug (lowercase letters, digits, `.`, `_`, `-`)")]
    NotASlug(String),
    /// The request id is unknown, expired, or already collected.
    #[error("no such enrollment request")]
    UnknownRequest,
    /// An operator already decided this request.
    #[error("this request was already {0}")]
    AlreadyDecided(&'static str),
    /// The identity is already admitted.
    #[error("`{0}` is already an admitted node")]
    AlreadyAdmitted(String),
    /// The note or platform string was too long.
    #[error("`{0}` is longer than {1} bytes")]
    TooLong(&'static str, usize),
    /// The state file could not be written.
    #[error("cannot write `{path}`: {message}")]
    Storage {
        /// The path that failed.
        path: String,
        /// The operating-system message.
        message: String,
    },
}

/// What a client learns when it polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollReply {
    /// Still waiting.
    Pending,
    /// Refused by an operator.
    Denied,
    /// The request expired without an answer.
    Expired,
    /// Approved, and this is the one chance to read the key.
    Approved {
        /// The key id to authenticate with.
        key_id: String,
        /// The PSK, in hex.
        psk: String,
    },
}

/// The serialised state file.
///
/// Both maps are `BTreeMap`s so the file is stable across rewrites: an operator who
/// puts it under version control sees a diff of what changed, not a reshuffle.
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    requests: BTreeMap<String, EnrollRequest>,
    #[serde(default)]
    nodes: BTreeMap<String, EnrolledNode>,
    /// Rules an operator added on the management page.
    ///
    /// `server.toml`'s `[[acl]]` stays the static baseline; these are appended to it
    /// at startup. Editing the document instead would mean rewriting a file whose
    /// comments and ordering belong to the operator, and two writers to one document
    /// is how configurations get corrupted.
    #[serde(default)]
    acl: Vec<wsnet_routing::AclRule>,
}

/// The enrollment table, and the file it lives in.
#[derive(Debug)]
pub struct Enrollment {
    path: Option<PathBuf>,
    ttl_secs: u64,
    auto_approve: bool,
    state: Mutex<State>,
}

impl Enrollment {
    /// Opens the table named by `[server.enroll]`, creating it if it is absent.
    ///
    /// A state file that exists but cannot be parsed is a startup error, never a
    /// silently empty table: an operator whose approvals vanished without a word
    /// would have no way to tell that from a Hub that never had any.
    pub fn open(section: &EnrollSection) -> Result<Self, HubStartError> {
        let mut state = State::default();
        if let Some(path) = &section.state_file {
            if path.exists() {
                let text =
                    std::fs::read_to_string(path).map_err(|error| HubStartError::SecretFile {
                        path: path.display().to_string(),
                        message: error.to_string(),
                    })?;
                state =
                    serde_json::from_str(&text).map_err(|error| HubStartError::EnrollState {
                        path: path.display().to_string(),
                        message: error.to_string(),
                    })?;
            }
        }
        Ok(Enrollment {
            path: section.state_file.clone(),
            ttl_secs: section.ttl_secs,
            auto_approve: section.auto_approve,
            state: Mutex::new(state),
        })
    }

    /// Where the state lives, if it is durable at all.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The rules added on the management page, to be appended to `server.toml`'s.
    pub fn acl_rules(&self) -> Vec<wsnet_routing::AclRule> {
        self.lock().acl.clone()
    }

    /// Appends one rule, returning its index.
    ///
    /// The rule is compiled by the caller before it is stored: an unparseable
    /// `host_cidr` must be refused at the page, not discovered at the next restart
    /// when the Hub refuses to start.
    pub fn add_acl(&self, rule: wsnet_routing::AclRule) -> Result<usize, EnrollError> {
        let mut state = self.lock();
        state.acl.push(rule);
        let index = state.acl.len() - 1;
        self.persist(&state)?;
        Ok(index)
    }

    /// Removes the rule at `index`.
    pub fn remove_acl(&self, index: usize) -> Result<(), EnrollError> {
        let mut state = self.lock();
        if index >= state.acl.len() {
            return Err(EnrollError::UnknownRequest);
        }
        state.acl.remove(index);
        self.persist(&state)
    }

    /// The PSK one admitted node authenticates with, if this table knows it.
    ///
    /// Both halves must match, exactly as [`crate::NodeSecrets::get`] requires: a
    /// node that was revoked and re-enrolled is minted a **new** key id, so the old
    /// one stops authenticating on the next `Auth` rather than at the next restart.
    pub fn psk_for(&self, key_id: &str, node_id: &str) -> Option<Psk> {
        let state = self.lock();
        let node = state.nodes.get(node_id)?;
        if node.key_id != key_id {
            return None;
        }
        let bytes = hex::decode(&node.psk).ok()?;
        Some(Psk::from_bytes(
            <[u8; 32]>::try_from(bytes.as_slice()).ok()?,
        ))
    }

    /// Every admitted node's credential, for tests and for the operator's report.
    ///
    /// Not how authentication resolves a node: [`Self::psk_for`] is, called live
    /// during `Auth`. This exists so a test can assert what the table holds, and is
    /// kept out of non-test builds so that no future code can reintroduce the
    /// snapshot-into-`NodeSecrets` mistake by finding a convenient list of keys.
    #[cfg(test)]
    pub fn secrets(&self) -> Vec<(String, String, Psk)> {
        let state = self.lock();
        state
            .nodes
            .values()
            .filter_map(|node| {
                let bytes = hex::decode(&node.psk).ok()?;
                let psk = Psk::from_bytes(<[u8; 32]>::try_from(bytes.as_slice()).ok()?);
                Some((node.node_id.clone(), node.key_id.clone(), psk))
            })
            .collect()
    }

    /// Records a request, and returns what the client needs to poll with.
    ///
    /// A second request from the same `node_id` while the first is still pending
    /// returns the **existing** request rather than queueing another: a client that
    /// retried because its answer was lost must not fill the operator's queue.
    pub fn request(
        &self,
        node_id: &str,
        platform: &str,
        note: &str,
        now: i64,
    ) -> Result<EnrollRequest, EnrollError> {
        if !is_slug(node_id) {
            return Err(EnrollError::NotASlug(node_id.to_string()));
        }
        if platform.len() > MAX_ENROLL_PLATFORM {
            return Err(EnrollError::TooLong("platform", MAX_ENROLL_PLATFORM));
        }
        if note.len() > MAX_ENROLL_NOTE {
            return Err(EnrollError::TooLong("note", MAX_ENROLL_NOTE));
        }
        let mut state = self.lock();
        Self::prune(&mut state, now);
        if let Some(node) = state.nodes.get(node_id) {
            return Err(EnrollError::AlreadyAdmitted(node.node_id.clone()));
        }
        if let Some(existing) = state
            .requests
            .values()
            .find(|request| request.node_id == node_id && request.status == RequestStatus::Pending)
            .cloned()
        {
            return Ok(existing);
        }
        let request = EnrollRequest {
            request_id: fresh_id(),
            node_id: node_id.to_string(),
            platform: platform.to_string(),
            note: note.to_string(),
            created_at: now,
            expires_at: now + self.ttl_secs as i64,
            status: RequestStatus::Pending,
            key_id: None,
            psk: None,
        };
        state
            .requests
            .insert(request.request_id.clone(), request.clone());
        if self.auto_approve {
            // A lab convenience, and the schema's own warning is what keeps it out
            // of a real deployment: the gate key is shared, so auto-approval means
            // anyone holding it is admitted without a human.
            let _ = Self::approve_locked(&mut state, &request.request_id, now, self.ttl_secs);
        }
        self.persist(&state)?;
        Ok(state
            .requests
            .get(&request.request_id)
            .cloned()
            .unwrap_or(request))
    }

    /// The client's own view of its request.
    ///
    /// An approved request's key is handed over **once**: the fields are cleared in
    /// the same critical section that returned them, so a replayed poll — by the
    /// client, by a proxy that logged the body, by anyone who guessed the id — finds
    /// nothing to read.
    pub fn poll(&self, request_id: &str, now: i64) -> PollReply {
        let mut state = self.lock();
        let Some(request) = state.requests.get(request_id) else {
            return PollReply::Expired;
        };
        match request.status {
            RequestStatus::Pending => {
                if request.expires_at < now {
                    PollReply::Expired
                } else {
                    PollReply::Pending
                }
            }
            RequestStatus::Denied => PollReply::Denied,
            RequestStatus::Approved => {
                let (Some(key_id), Some(psk)) = (request.key_id.clone(), request.psk.clone())
                else {
                    // Already collected. The node is admitted; the answer is spent.
                    return PollReply::Expired;
                };
                if let Some(request) = state.requests.get_mut(request_id) {
                    request.psk = None;
                }
                let _ = self.persist(&state);
                PollReply::Approved { key_id, psk }
            }
        }
    }

    /// Every request, newest first, for the management page.
    pub fn list(&self, now: i64) -> Vec<EnrollRequest> {
        let mut state = self.lock();
        Self::prune(&mut state, now);
        let mut requests: Vec<EnrollRequest> = state.requests.values().cloned().collect();
        requests.sort_by_key(|request| std::cmp::Reverse(request.created_at));
        requests
    }

    /// Every admitted node, by id.
    pub fn nodes(&self) -> Vec<EnrolledNode> {
        let state = self.lock();
        state.nodes.values().cloned().collect()
    }

    /// Admits a pending request and mints its PSK.
    pub fn approve(&self, request_id: &str, now: i64) -> Result<EnrolledNode, EnrollError> {
        let mut state = self.lock();
        let node = Self::approve_locked(&mut state, request_id, now, self.ttl_secs)?;
        self.persist(&state)?;
        Ok(node)
    }

    /// Refuses a pending request.
    pub fn deny(&self, request_id: &str) -> Result<(), EnrollError> {
        let mut state = self.lock();
        let Some(request) = state.requests.get_mut(request_id) else {
            return Err(EnrollError::UnknownRequest);
        };
        match request.status {
            RequestStatus::Pending => {
                request.status = RequestStatus::Denied;
                request.psk = None;
                request.key_id = None;
            }
            RequestStatus::Approved => return Err(EnrollError::AlreadyDecided("approved")),
            RequestStatus::Denied => return Err(EnrollError::AlreadyDecided("denied")),
        }
        self.persist(&state)
    }

    /// Removes an admitted node. Its key stops verifying on the next request, because
    /// the credential table is rebuilt from this state at startup and checked live.
    pub fn revoke(&self, node_id: &str) -> Result<(), EnrollError> {
        let mut state = self.lock();
        if state.nodes.remove(node_id).is_none() {
            return Err(EnrollError::UnknownRequest);
        }
        // The requests that produced it are spent; keeping them would let a revoked
        // node's old request id look answerable again.
        state
            .requests
            .retain(|_, request| request.node_id != node_id);
        self.persist(&state)
    }

    fn approve_locked(
        state: &mut State,
        request_id: &str,
        now: i64,
        _ttl_secs: u64,
    ) -> Result<EnrolledNode, EnrollError> {
        let Some(request) = state.requests.get(request_id) else {
            return Err(EnrollError::UnknownRequest);
        };
        match request.status {
            RequestStatus::Approved => return Err(EnrollError::AlreadyDecided("approved")),
            RequestStatus::Denied => return Err(EnrollError::AlreadyDecided("denied")),
            RequestStatus::Pending => {}
        }
        let node_id = request.node_id.clone();
        if state.nodes.contains_key(&node_id) {
            return Err(EnrollError::AlreadyAdmitted(node_id));
        }
        let mut key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
        let psk = hex::encode(key);
        let key_id = format!("auto-{}", hex::encode(&key[..4]));
        let node = EnrolledNode {
            node_id: node_id.clone(),
            key_id: key_id.clone(),
            psk: psk.clone(),
            approved_at: now,
            note: request.note.clone(),
        };
        if let Some(request) = state.requests.get_mut(request_id) {
            request.status = RequestStatus::Approved;
            request.key_id = Some(key_id);
            request.psk = Some(psk);
        }
        state.nodes.insert(node_id, node.clone());
        Ok(node)
    }

    /// Drops requests that can no longer be answered, and answers that were never
    /// collected.
    ///
    /// An approved request whose key was never collected is *not* dropped: the
    /// operator's decision stands, and the node table already holds the key, so
    /// dropping it would leave an admitted node whose client never learned how to
    /// authenticate. It is collected or the operator revokes it.
    fn prune(state: &mut State, now: i64) {
        state.requests.retain(|_, request| match request.status {
            RequestStatus::Pending => request.expires_at >= now,
            RequestStatus::Denied => request.expires_at >= now,
            RequestStatus::Approved => true,
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the table would poison it; the state is a plain map
        // of already-decided facts, so recovering it is better than refusing every
        // later enrollment for the life of the process.
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Writes the state file, atomically, if there is one.
    ///
    /// Written to a sibling temporary and renamed, so a crash mid-write leaves the
    /// previous table intact rather than a truncated one. Synchronous on purpose:
    /// these are operator-paced events, and an async file layer would buy nothing
    /// but a second way for two writers to interleave.
    fn persist(&self, state: &State) -> Result<(), EnrollError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let text = serde_json::to_string_pretty(state).map_err(|error| EnrollError::Storage {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        let temporary = path.with_extension("json.tmp");
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&temporary, text.as_bytes()).map_err(|error| EnrollError::Storage {
            path: temporary.display().to_string(),
            message: error.to_string(),
        })?;
        // The file holds every admitted node's PSK, so it is readable by its owner
        // and nobody else. Windows inherits the directory's ACL, which is the
        // closest equivalent this crate can ask for portably.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&temporary, path).map_err(|error| EnrollError::Storage {
            path: path.display().to_string(),
            message: error.to_string(),
        })
    }
}

/// A 32-character opaque id.
///
/// 16 random bytes, so guessing one is not a way to collect somebody else's key.
fn fresh_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_config::EnrollSection;

    fn table() -> Enrollment {
        Enrollment::open(&EnrollSection {
            enabled: true,
            state_file: None,
            ttl_secs: 3600,
            auto_approve: false,
        })
        .expect("an in-memory table")
    }

    #[test]
    fn a_request_is_answerable_only_by_its_own_id() {
        let enrollment = table();
        let request = enrollment
            .request("node-abc", "linux", "please", 1_000)
            .expect("a request");
        assert_eq!(request.status, RequestStatus::Pending);
        assert_eq!(
            enrollment.poll(&request.request_id, 1_000),
            PollReply::Pending
        );
        assert_eq!(
            enrollment.poll("00000000000000000000000000000000", 1_000),
            PollReply::Expired,
            "an unknown id must not be distinguishable from an expired one"
        );
    }

    #[test]
    fn approval_hands_the_key_over_exactly_once() {
        let enrollment = table();
        let request = enrollment.request("node-abc", "", "", 1_000).unwrap();
        let node = enrollment.approve(&request.request_id, 1_010).unwrap();
        assert_eq!(node.node_id, "node-abc");

        match enrollment.poll(&request.request_id, 1_020) {
            PollReply::Approved { key_id, psk } => {
                assert_eq!(key_id, node.key_id);
                assert_eq!(psk, node.psk);
                assert_eq!(psk.len(), 64, "a 32-byte key in hex");
            }
            other => panic!("the first poll must deliver the key, got {other:?}"),
        }
        assert_eq!(
            enrollment.poll(&request.request_id, 1_030),
            PollReply::Expired,
            "the second poll must find nothing to read"
        );
        // The node is still admitted: only the *delivery* was once.
        assert_eq!(enrollment.secrets().len(), 1);
    }

    #[test]
    fn a_retry_does_not_queue_twice() {
        let enrollment = table();
        let first = enrollment.request("node-abc", "", "", 1_000).unwrap();
        let again = enrollment.request("node-abc", "", "", 1_100).unwrap();
        assert_eq!(
            first.request_id, again.request_id,
            "a client that retried must get its own request back"
        );
        assert_eq!(enrollment.list(1_100).len(), 1);
    }

    #[test]
    fn a_denied_request_stays_denied() {
        let enrollment = table();
        let request = enrollment.request("node-abc", "", "", 1_000).unwrap();
        enrollment.deny(&request.request_id).unwrap();
        assert_eq!(
            enrollment.poll(&request.request_id, 1_010),
            PollReply::Denied
        );
        assert_eq!(
            enrollment.approve(&request.request_id, 1_020),
            Err(EnrollError::AlreadyDecided("denied"))
        );
        assert!(enrollment.secrets().is_empty());
    }

    #[test]
    fn an_expired_request_is_gone() {
        let enrollment = table();
        let request = enrollment.request("node-abc", "", "", 1_000).unwrap();
        assert_eq!(
            enrollment.poll(&request.request_id, 4_601),
            PollReply::Expired
        );
        assert!(enrollment.list(4_601).is_empty());
    }

    #[test]
    fn a_node_is_admitted_once_and_can_be_revoked() {
        let enrollment = table();
        let request = enrollment.request("node-abc", "", "", 1_000).unwrap();
        enrollment.approve(&request.request_id, 1_000).unwrap();
        assert_eq!(
            enrollment.request("node-abc", "", "", 1_100),
            Err(EnrollError::AlreadyAdmitted("node-abc".to_string()))
        );
        assert_eq!(enrollment.revoke("node-abc"), Ok(()));
        assert!(enrollment.secrets().is_empty());
        assert_eq!(
            enrollment.revoke("node-abc"),
            Err(EnrollError::UnknownRequest)
        );
    }

    #[test]
    fn a_node_id_must_be_a_slug() {
        let enrollment = table();
        for bad in ["", "../etc", "Node ABC", "node/a", "node#1"] {
            assert!(
                matches!(
                    enrollment.request(bad, "", "", 1_000),
                    Err(EnrollError::NotASlug(_))
                ),
                "`{bad}` must be refused"
            );
        }
        assert!(enrollment.request("node-a.b_c-1", "", "", 1_000).is_ok());
    }

    #[test]
    fn the_state_survives_a_reopen() {
        let directory = std::env::temp_dir().join(format!(
            "wsnet-enroll-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("enroll.json");
        let section = EnrollSection {
            enabled: true,
            state_file: Some(path.clone()),
            ttl_secs: 3600,
            auto_approve: false,
        };

        let (request_id, node) = {
            let enrollment = Enrollment::open(&section).unwrap();
            let request = enrollment.request("node-abc", "", "", 1_000).unwrap();
            let node = enrollment.approve(&request.request_id, 1_000).unwrap();
            (request.request_id, node)
        };

        // A restart reads the same table back, and the approved node's key is still
        // there to seed the credential set.
        let reopened = Enrollment::open(&section).unwrap();
        let secrets = reopened.secrets();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].0, node.node_id);
        assert_eq!(secrets[0].1, node.key_id);
        // The undelivered key is still deliverable after a restart.
        match reopened.poll(&request_id, 1_100) {
            PollReply::Approved { key_id, .. } => assert_eq!(key_id, node.key_id),
            other => panic!("the pending answer must survive a restart, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn rules_added_on_the_page_are_kept_and_removable() {
        use wsnet_routing::{AclAction, AclRule};
        let enrollment = table();
        let rule = AclRule {
            caller: "node-abc".to_string(),
            action: AclAction::ConnectService,
            allow: true,
            node: Some("node-xyz".to_string()),
            service: Some("web".to_string()),
            host_cidr: None,
            ports: None,
            proto: None,
        };
        assert_eq!(enrollment.add_acl(rule.clone()), Ok(0));
        assert_eq!(enrollment.acl_rules(), vec![rule]);
        assert_eq!(enrollment.remove_acl(0), Ok(()));
        assert!(enrollment.acl_rules().is_empty());
        assert_eq!(enrollment.remove_acl(0), Err(EnrollError::UnknownRequest));
    }

    #[test]
    fn an_auto_approved_table_admits_on_arrival() {
        let enrollment = Enrollment::open(&EnrollSection {
            enabled: true,
            state_file: None,
            ttl_secs: 3600,
            auto_approve: true,
        })
        .unwrap();
        let request = enrollment.request("node-abc", "", "", 1_000).unwrap();
        assert!(matches!(
            enrollment.poll(&request.request_id, 1_000),
            PollReply::Approved { .. }
        ));
    }
}
