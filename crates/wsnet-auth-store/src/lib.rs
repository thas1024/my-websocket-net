//! wsnet anti-replay state.
//!
//! Two distinct replay problems that `docs/DESIGN.md` deliberately keeps apart:
//!
//! * **Transport replay** ([`replay::ReplayWindow`]) — a sealed record delivered
//!   twice. Caught per direction by a 65,536-entry sliding window after AEAD
//!   verification. §4.2: "传输重放不是业务幂等".
//! * **Authentication replay** ([`nonce::NonceStore`]) — the same `Auth`
//!   bootstrap replayed, possibly on a different carrier. Caught by an exact,
//!   capacity-bounded nonce set with monotonic retention, optionally made
//!   durable across a restart by [`durable::DurableNonceStore`].
//!
//! Neither one is business idempotency; that lives in `wsnet-operation`.

// `deny` rather than `forbid`, so the one place that has to call an operating
// system locking primitive can say why. Every other crate in this workspace keeps
// `forbid`. See `lock.rs`: an exclusive file lock has no safe standard-library
// spelling on the toolchain this workspace targets, and the alternative — a
// sentinel file that must be cleaned up by hand after a crash — is worse than two
// audited calls.
#![deny(unsafe_code)]

pub mod durable;
pub mod lock;
pub mod networked;
pub mod nonce;
pub mod shared;
pub mod state;

// The transport replay window moved to `wsnet-limits` (its only dependencies are
// the two limits constants and `thiserror`), so a wasm32 build of the session
// engine no longer pulls this crate's SQLite/Postgres stack. The historical
// paths stay valid for every existing consumer: `wsnet_auth_store::ReplayWindow`
// and `wsnet_auth_store::replay::ReplayWindow` both resolve to the same types.
pub mod replay {
    //! Compatibility re-export: the implementation lives in `wsnet-limits`.
    pub use wsnet_limits::{ReplayError, ReplayWindow};
}

pub use durable::{DurableNonceStore, LOG_HEADER};
pub use lock::StoreLock;
pub use networked::NetworkedNonceStore;
pub use nonce::{
    AuthStoreError, CapacityScope, NonceKey, NonceStore, NonceStoreConfig, Now,
    STORAGE_RECOVERY_MARGIN_SECS,
};
pub use shared::{NonceAuthority, SharedNonceStore};
pub use state::{StoreState, STATE_HEADER};
pub use wsnet_limits::{ReplayError, ReplayWindow};
