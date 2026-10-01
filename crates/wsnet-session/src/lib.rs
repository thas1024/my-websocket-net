//! The wsnet session: handshake, engine, and message schemas.
//!
//! Three layers, kept apart on purpose:
//!
//! * [`message`] knows the canonical-JSON schema of every message kind. It is
//!   pure data, so a schema mistake is a unit-test failure rather than an
//!   interoperability bug.
//! * [`handshake`] turns `Auth` and `AuthOk` into session keys. This is the only
//!   place that touches the pre-shared key.
//! * [`engine`] is the session itself: sealing, replay, stream ids, credit, and
//!   bounded reorder. It is transport-free, so it can be tested by moving
//!   envelopes between two engines in-process.
//!
//! The split matters for the design's threat model. The engine never sees the
//! PSK, and it never decides business idempotency: section 4.2 requires transport
//! replay and business replay to be handled separately, so the engine drops a
//! duplicated envelope and surfaces `Open` as an event for `wsnet-operation` to
//! arbitrate.

#![forbid(unsafe_code)]

pub mod bind;
pub mod datagram;
pub mod engine;
pub mod handshake;
pub mod message;

pub use bind::{
    binding_fields, binding_mac, body_hash, verify_binding_mac, BindProof, BindProofError,
    BindProofRegistry, BindTarget, BIND_NONCE_MAX, BIND_PROOF_HEADER, BIND_PROOF_VERSION,
    MAX_PROOF_LIFETIME_SECS,
};
pub use datagram::DatagramWindow;

pub use engine::{
    outbound_lanes, push_pending, Outbound, OutboundLane, OutboundQueue, OutboundSender,
    PushOutcome, QueueCapacity, Session, SessionConfig, SessionError, SessionEvent, SessionHandle,
    SessionState, Side,
};
pub use handshake::{
    auth_mac, auth_signing_fields, authok_mac, authok_signing_fields, fresh_attempt_id,
    fresh_epoch, fresh_nonce, fresh_session_id, session_keys, verify_auth, verify_authok,
    HandshakeError,
};
pub use message::{
    empty_metadata, negotiate_capabilities, AuthFields, AuthOkFields, ByeFields,
    CancelCandidateFields, DataFields, DatagramFields, FinFields, HelloFields, HelloOkFields,
    MessageError,
    open_operation_bytes,
    OpenFields, OpenResultFields, OpenStatus, ProgressFields, ReadyFields, ResetFields,
    ResetReason, ResumeFields, ServiceRegistration, CAPABILITY_DATAGRAM_ROUTE,
    SUPPORTED_CAPABILITIES,
};
