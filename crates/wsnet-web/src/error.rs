//! Error surface for the browser client.
//!
//! Every variant wraps a real wsnet error type so a browser caller sees the same
//! failure taxonomy a native `wsnet` node would (docs/RESEARCH-BROWSER-CLIENT.md
//! §5: the protocol surface is unchanged; only the host changed).

use wsnet_crypto::packet_no::PacketNoError;
use wsnet_crypto::EnvelopeError;
use wsnet_session::engine::SessionError;
use wsnet_session::handshake::HandshakeError;
use wsnet_session::message::MessageError;

#[derive(Debug, thiserror::Error)]
pub enum WebError {
    /// AEAD seal/open or context failure (DESIGN.md §4.2).
    #[error("envelope: {0}")]
    Envelope(#[from] EnvelopeError),

    /// The client→hub packet counter ran out (would repeat a nonce).
    #[error("packet number: {0}")]
    PacketNo(#[from] PacketNoError),

    /// Handshake MAC verification failed (bad PSK or tampered transcript).
    #[error("handshake: {0}")]
    Handshake(#[from] HandshakeError),

    /// A handshake message failed canonical-JSON decoding.
    #[error("message: {0}")]
    Message(#[from] MessageError),

    /// The session engine refused an operation (credit, window, state).
    #[error("session: {0}")]
    Session(#[from] SessionError),

    /// The carrier (browser WebSocket / fetch) reported an I/O failure.
    #[error("carrier: {0}")]
    Carrier(String),

    /// The host clock was unavailable (should never happen on wasm/native).
    #[error("clock unavailable")]
    Clock,
}
