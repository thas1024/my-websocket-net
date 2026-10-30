//! Carrier abstraction for the browser client.
//!
//! A "carrier" moves sealed envelopes between the browser client and the Hub.
//! The wasm build drives a browser `WebSocket` (the `carrier=ws` single-socket
//! binary-frame transport measured in the traffic probe); the host build uses an
//! in-memory loopback so the engine is testable without a socket.
//!
//! The envelope bytes handed here are already sealed and framed by
//! [`wsnet_transport`] — the carrier only moves them, exactly like the native
//! `wsnet` node's transport.

use crate::error::WebError;
use std::collections::VecDeque;

/// A bidirectional sealed-envelope transport.
pub trait BrowserCarrier {
    /// Queue one outbound envelope (client→Hub).
    fn send(&mut self, envelope: &[u8]) -> Result<(), WebError>;

    /// Take the next inbound envelope (Hub→client) if one has arrived.
    ///
    /// Blocking receive belongs to the async runtime (wasm-bindgen-futures);
    /// this polling entry point is what the host loopback and the test harness
    /// use. A real wasm carrier instead surfaces messages through the
    /// `web-sys` `MessageEvent` callback into the same channel.
    fn poll_recv(&mut self) -> Result<Option<Vec<u8>>, WebError>;
}

/// In-memory loopback carrier: whatever is `send`ed comes back from `poll_recv`.
/// Used to exercise the engine on the host; never shipped to a browser.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct LoopbackCarrier {
    inbox: VecDeque<Vec<u8>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl LoopbackCarrier {
    pub fn new() -> Self {
        LoopbackCarrier {
            inbox: VecDeque::new(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl BrowserCarrier for LoopbackCarrier {
    fn send(&mut self, envelope: &[u8]) -> Result<(), WebError> {
        self.inbox.push_back(envelope.to_vec());
        Ok(())
    }

    fn poll_recv(&mut self) -> Result<Option<Vec<u8>>, WebError> {
        Ok(self.inbox.pop_front())
    }
}

/// Browser WebSocket carrier. Compiled only for the wasm target; the `web-sys`
/// `WebSocket` fires inbound frames into an `inbox` drained by `poll_recv`.
///
/// NOTE (increment boundary): the async open/send/recv wiring lives in the
/// wasm bindings and is completed when the session-engine integration lands
/// (see `web/README.md`). This stub keeps the trait stable so the crypto layer
/// and the JS driver can be built and unit-tested first.
#[cfg(target_arch = "wasm32")]
pub struct WsCarrier {
    // Populated by the wasm binding once a WebSocket is opened.
    inbox: VecDeque<Vec<u8>>,
}

#[cfg(target_arch = "wasm32")]
impl WsCarrier {
    pub fn new() -> Self {
        WsCarrier {
            inbox: VecDeque::new(),
        }
    }

    /// Called from the `onmessage` callback with a decoded binary frame.
    pub fn push_incoming(&mut self, frame: Vec<u8>) {
        self.inbox.push_back(frame);
    }
}

#[cfg(target_arch = "wasm32")]
impl BrowserCarrier for WsCarrier {
    fn send(&mut self, _envelope: &[u8]) -> Result<(), WebError> {
        // TODO(engine-integration): forward over `WebSocket.send` once the
        // carrier owns a live socket. The bytes are already transport-framed.
        Err(WebError::Carrier(
            "WsCarrier::send not wired to a live socket yet".into(),
        ))
    }

    fn poll_recv(&mut self) -> Result<Option<Vec<u8>>, WebError> {
        Ok(self.inbox.pop_front())
    }
}
