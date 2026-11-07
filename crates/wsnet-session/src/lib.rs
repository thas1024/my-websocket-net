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

// The `registry` feature pulls in `wsnet-auth-store` (SQLite/Postgres), which
// cannot compile for wasm32 — but only `bind` actually consumes it. The engine
// takes its replay window from the wasm-safe `wsnet-limits`, so `engine` and
// `recovery_budget` ship unconditionally and the wasm32 browser build (compiled
// with `default-features = false`) gets the full session engine
// (docs/RESEARCH-BROWSER-CLIENT.md §3, web/README.md).
#[cfg(feature = "registry")]
pub mod bind;
pub mod datagram;
pub mod engine;
pub mod extra_budget;
pub mod handshake;
// The engine's clock type: `std::time::Instant` on native, a `Date.now()`
// stand-in on wasm32 (where the std type panics). See instant.rs.
pub mod instant;
pub mod liability;
pub mod message;
pub mod padding;
pub mod recovery_budget;

pub use liability::{
    has_liability_capabilities, pack_page_bounds, recv_obligation_satisfied, snapshot_wire_len,
    try_retire_terminals, Challenge, CommitFields, CommitVerdict, ControlByteBudget, DebtBook,
    DebtClock, Init, IssueKind, LiabRow, LiabilityError, LiabilityGate, LiabilityPhase,
    LiabilityPhaseTracker, LiabilityRows, LiveRep,
    OpenErr, PageFields, PageVerdict, PeerAck, PingFields, PongFields, ProofClock,
    ReceiverTableSizes, RecvOb, ResEntry, ResState, ResponsibilityPool, RowKind, SenderProbe,
    SnapshotId, SnapshotReceiver, SnapshotSender, SnapshotStaging, StagedClass, StagedLease,
    TermRep, UnavailableFields, UnavailableVerdict, IDLE_ENTER_MS, IDLE_PING_MAX_SECS,
    IDLE_PING_MIN_SECS, LIABILITY_REQUIRED_CAPABILITIES,
};

pub use recovery_budget::{
    body::{AccountedPostBody, FrozenPostBatch, SubmissionBodyError},
    submission::{
        business_lane, traffic_class, AttemptId, AuditedSink, BusinessLane, PhysicalAttempt,
        PreparedInstance, RawStart, SenderGeneration, StartOutcome, StartReceipt, SubmissionCore,
        SubmissionError, SubmissionLimits, TrafficClass, MAX_CONTROL_STAGED_INSTANCES,
    },
    ws::{AuditedFrameTarget, OwnedAuditedWsSink},
    BudgetAdmissionError, BudgetInitError, BusinessRecord, RecoveryBudget, RecoveryBudgetSnapshot,
    RecoverySelection, RecoverySpend, SubmissionCharge, MAX_STAGED_INSTANCES,
    RECOVERY_LIFETIME_BYTES,
};

#[cfg(feature = "registry")]
pub use bind::{
    binding_fields, binding_mac, body_hash, proof_from_cookie, verify_binding_mac, BindProof,
    BindProofError, BindProofRegistry, BindTarget, BIND_NONCE_MAX, BIND_PROOF_COOKIE,
    MAX_PROOF_LIFETIME_SECS,
};
pub use datagram::DatagramWindow;

pub use extra_budget::{BackgroundPermit, ExtraBudget};
pub use padding::{PaddingObservation, PaddingPolicy, PaddingShape};

pub use engine::{
    outbound_lanes, push_pending, push_pending_business, LiabilityCounters, LiabilityDebtSnapshot,
    LiabilityOwnershipSnapshot, LiabilityPoolCounters, LiabilityTick, Outbound, OutboundLane,
    OutboundPayload, OutboundProvenance, OutboundQueue, OutboundSender, PreparedOutbound,
    PushOutcome, QueueCapacity, QueueResidency, Session, SessionConfig, SessionError, SessionEvent,
    SessionEvents, SessionHandle, SessionOwnerProbe, SessionState, Side, StreamLifecycleCounts,
    StreamNumbers, StreamPhase, StreamPhaseEvent, StreamPhaseTrace, StreamRetirement,
    DATA_LANE_QUANTUM_BYTES, EVENT_ORDINARY_FLOOR, EVENT_SIGNAL_SLOTS, EVENT_TERMINAL_SLOTS,
    PHASE_TRACE_SLOTS,
};
pub use handshake::{
    auth_mac, auth_signing_fields, authok_mac, authok_signing_fields, fresh_attempt_id,
    fresh_epoch, fresh_nonce, fresh_session_id, session_keys, verify_auth, verify_authok,
    HandshakeError,
};
pub use message::{
    empty_metadata, negotiate_capabilities, open_operation_bytes, AuthFields, AuthOkFields,
    ByeFields, CancelCandidateFields, DataFields, DatagramFields, FinFields, HelloFields,
    HelloOkFields, MessageError, OpenFields, OpenResultFields, OpenStatus, ProgressFields,
    ReadyFields, ResetFields, ResetReason, ResumeFields, ServiceRegistration,
    CAPABILITY_DATAGRAM_ROUTE, SUPPORTED_CAPABILITIES,
};
