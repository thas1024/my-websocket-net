//! The browser client's protocol core.
//!
//! This is the same handshake and envelope a native `wsnet` node runs
//! (docs/DESIGN.md §4.2/§5.1), factored to be transport-free so it compiles to
//! wasm and is unit-testable on the host. The browser-specific pieces are only
//! the [`Clock`](crate::clock::Clock) source and the [`BrowserCarrier`]; the
//! bytes on the wire are identical to the native client's.
//!
//! * [`ClientHandshake`] builds and signs `Auth`, then finalizes into a session
//!   after verifying `AuthOk`.
//! * [`SessionCrypto`] seals client→Hub records and opens Hub→client records
//!   with the direction-isolated ChaCha20-Poly1305 envelope, and frames them
//!   for the chosen carrier via [`wsnet_transport`].

use wsnet_crypto::packet_no::PacketNoAllocator;
use wsnet_crypto::{
    keys::{Direction, Psk},
    open, seal, EnvelopeContext, SessionKeys,
};
use wsnet_protocol::Canonical;
use wsnet_session::handshake::{
    auth_mac, authok_mac, fresh_attempt_id, fresh_epoch, fresh_nonce, session_keys, verify_auth,
    verify_authok, HandshakeError,
};
use wsnet_session::message::{AuthFields, AuthOkFields};
use wsnet_transport::ws;

use crate::clock::Clock;
use crate::error::WebError;

/// Builds the signed `Auth` half of the handshake and, once the Hub's `AuthOk`
/// is verified, yields a live [`SessionCrypto`].
pub struct ClientHandshake {
    psk: Psk,
    auth: AuthFields,
}

impl ClientHandshake {
    /// Starts a handshake against `hub_id` for `key_id`/`node_id`.
    ///
    /// `clock` supplies the `ts` field; on wasm this is the browser clock, on
    /// host a test clock. `capabilities` mirrors the native client's advertised
    /// set (e.g. `["carrier.ws", "flow.credit"]`); the browser additionally
    /// advertises `client.browser` (RESEARCH §5).
    pub fn new(
        psk: Psk,
        hub_id: &str,
        key_id: &str,
        node_id: &str,
        clock: &dyn Clock,
        capabilities: Vec<String>,
    ) -> Self {
        let auth = AuthFields {
            version: wsnet_limits::PROTOCOL_VERSION,
            hub_id: hub_id.to_string(),
            key_id: key_id.to_string(),
            node_id: node_id.to_string(),
            attempt_id: fresh_attempt_id(),
            candidate_group_id: fresh_epoch(),
            ts: clock.now_unix_secs(),
            nonce: fresh_nonce(),
            capabilities,
        };
        ClientHandshake { psk, auth }
    }

    pub fn auth(&self) -> &AuthFields {
        &self.auth
    }

    /// The HMAC over the signing fields, keyed by the PSK.
    pub fn auth_mac(&self) -> [u8; 32] {
        auth_mac(&self.psk, &self.auth)
    }

    /// The wire `Auth` message (canonical JSON value, with `mac` inserted) plus
    /// the MAC, so the caller can carry the MAC forward to verify `AuthOk`.
    pub fn wire_auth(&self) -> (Canonical, [u8; 32]) {
        let mac = self.auth_mac();
        (self.auth.to_canonical(&mac), mac)
    }

    /// Verify a received `AuthOk` and derive the session keys.
    ///
    /// `authok` is the canonical `AuthOk` value (with its `mac`). Fails if the
    /// PSK is wrong or the transcript was tampered with.
    pub fn finalize(self, authok: &Canonical) -> Result<SessionCrypto, WebError> {
        let mac = self.auth_mac();
        let authok = verify_authok(&self.psk, &self.auth.attempt_id, &mac, authok)?;
        SessionCrypto::from_handshake(&self.psk, &self.auth, &authok)
    }
}

/// A live client session: directional seal/open plus carrier framing.
pub struct SessionCrypto {
    keys: SessionKeys,
    ctx: EnvelopeContext,
    c2s_alloc: PacketNoAllocator,
}

impl SessionCrypto {
    /// Derive session keys from a verified handshake pair.
    pub fn from_handshake(
        psk: &Psk,
        auth: &AuthFields,
        authok: &AuthOkFields,
    ) -> Result<Self, WebError> {
        let keys = session_keys(psk, auth, authok);
        let ctx =
            EnvelopeContext::new(auth.hub_id.clone(), authok.session_id, authok.session_epoch);
        Ok(SessionCrypto {
            keys,
            ctx,
            c2s_alloc: PacketNoAllocator::new(),
        })
    }

    /// Seal a client→Hub record plaintext into a full envelope (DESIGN §4.2).
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WebError> {
        let pn = self.c2s_alloc.allocate()?;
        let env = seal(
            self.keys.message_key(Direction::ClientToServer),
            &self.ctx,
            Direction::ClientToServer,
            pn,
            plaintext,
        )?;
        Ok(env)
    }

    /// Open a Hub→client envelope back into its record plaintext.
    pub fn open_record(&self, envelope: &[u8]) -> Result<Vec<u8>, WebError> {
        let opened = open(
            self.keys.message_key(Direction::ServerToClient),
            &self.ctx,
            Direction::ServerToClient,
            envelope,
        )?;
        Ok(opened.plaintext)
    }

    /// Seal a record and wrap it in the WebSocket carrier frame (carrier=ws).
    pub fn seal_ws_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WebError> {
        let env = self.seal_record(plaintext)?;
        ws::encode(&env).map_err(|e| WebError::Carrier(format!("ws encode: {e}")))
    }

    /// Unwrap a WebSocket carrier frame and open the envelope inside.
    pub fn open_ws_frame(&self, frame: &[u8]) -> Result<Vec<u8>, WebError> {
        let env = ws::decode(frame).map_err(|e| WebError::Carrier(format!("ws decode: {e}")))?;
        self.open_record(&env)
    }

    pub fn hub_id(&self) -> &str {
        &self.ctx.hub_id
    }

    /// The derived session keys, for a caller that hands the session over to the
    /// full engine ([`crate::session::SessionDriver`]). The engine seals with its
    /// own packet-number allocator from here on; a caller must not keep sealing
    /// through [`SessionCrypto`] afterwards or the two allocators would race.
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    /// Takes the keys by value ([`SessionKeys`] is not `Clone` by design — the
    /// session keys have exactly one owner). This consumes the crypto object:
    /// after this, sealing goes through the engine only.
    pub fn into_keys(self) -> SessionKeys {
        self.keys
    }

    pub fn session_id(&self) -> [u8; 16] {
        self.ctx.session_id
    }

    /// The negotiated session epoch (needed to build the engine's config).
    pub fn session_epoch(&self) -> [u8; 16] {
        self.ctx.session_epoch
    }
}

/// Convenience: verify a wire `Auth` (canonical, with mac) against a PSK,
/// mirroring what the Hub does — used by tests and by a self-checking driver.
pub fn verify_wire_auth(psk: &Psk, auth: &Canonical) -> Result<AuthFields, WebError> {
    Ok(verify_auth(psk, auth)?)
}

/// Convenience: build a signed `AuthOk` canonical value (test/driver helper for
/// a Hub stub).
pub fn wire_authok(psk: &Psk, auth_mac: &[u8; 32], authok: &AuthOkFields) -> Canonical {
    let mac = authok_mac(psk, auth_mac, authok);
    authok.to_canonical(&mac)
}

// Re-exports so the wasm binding and tests reach the handshake primitives
// without importing `wsnet_session` directly.
pub use wsnet_session::message::MessageError as HandshakeMessageError;
pub type HandshakeResult<T> = Result<T, HandshakeError>;
