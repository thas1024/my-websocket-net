//! wsnet browser client.
//!
//! Turns the browser into a wsnet client that speaks the same v1 protocol as a
//! native `wsnet` node — the only differences are the host (no `SystemTime`, no
//! raw TCP, browser `WebSocket`/`fetch` instead of tokio sockets). See
//! `docs/RESEARCH-BROWSER-CLIENT.md`.
//!
//! This crate ships the transport-free protocol core (handshake, crypto,
//! carrier framing). It builds and is unit-tested on the host:
//!
//! ```text
//! cargo test -p wsnet-web
//! ```
//!
//! The wasm build (the `wasm32-unknown-unknown` target plus the `wasm-bindgen`
//! stack and the `js-sys`/`web-sys` crates, which are not in the offline
//! registry cache) is a separate increment; see `web/README.md` for the exact
//! steps. The `#[cfg(target_arch = "wasm32")]` code in [`clock`] and
//! [`carrier`] is the forward-looking host boundary and is excluded from host
//! builds.

pub mod carrier;
pub mod client;
pub mod clock;
pub mod error;
pub mod session;

#[cfg(target_arch = "wasm32")]
mod wasm_bindings;
#[cfg(target_arch = "wasm32")]
pub use wasm_bindings::BrowserClient;

pub use client::{verify_wire_auth, wire_authok, ClientHandshake, SessionCrypto};
pub use clock::{Clock, StdClock};
pub use error::WebError;
