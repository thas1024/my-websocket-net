//! Private, test-fixture-only H2N sealed-record classifier. It observes a real
//! authenticated handshake, derives an independent read-only key context, and
//! classifies response envelopes without touching production session state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use wsnet_crypto::{Direction, EnvelopeContext, Psk, SessionKeys};
use wsnet_protocol::{MessageKind, Record};
use wsnet_session::{auth_mac, authok_mac, session_keys, AuthFields, AuthOkFields};

type SessionIdentity = ([u8; 16], [u8; 16]);
type DecryptionContexts = HashMap<SessionIdentity, (SessionKeys, String)>;

#[derive(Clone)]
pub(crate) struct A2Classifier {
    psk: Psk,
    sessions: Arc<Mutex<DecryptionContexts>>,
}

impl A2Classifier {
    pub(crate) fn new(psk: [u8; 32]) -> Self {
        Self {
            psk: Psk::from_bytes(psk),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Capture and authenticate the exact Auth metadata passing through the fixture.
    pub(crate) fn observe_auth(&self, record: &Record) -> Result<(), String> {
        if record.kind != MessageKind::Auth {
            return Err("expected Auth handshake record".into());
        }
        let (auth, presented) =
            AuthFields::from_canonical(&record.metadata).map_err(|_| "malformed Auth metadata")?;
        if auth_mac(&self.psk, &auth) != presented {
            return Err("Auth MAC rejected".into());
        }
        // An authenticated AuthOk completes this slot; pending Auth lives only in this test fixture.
        Ok(())
    }

    /// Authenticate AuthOk against the associated Auth transcript, then key by sid+epoch.
    pub(crate) fn observe_authok(
        &self,
        auth_record: &Record,
        authok_record: &Record,
    ) -> Result<(), String> {
        if auth_record.kind != MessageKind::Auth || authok_record.kind != MessageKind::AuthOk {
            return Err("unexpected handshake record kind".into());
        }
        let (auth, auth_presented) = AuthFields::from_canonical(&auth_record.metadata)
            .map_err(|_| "malformed Auth metadata")?;
        if auth_mac(&self.psk, &auth) != auth_presented {
            return Err("Auth MAC rejected".into());
        }
        let (authok, ok_presented) = AuthOkFields::from_canonical(&authok_record.metadata)
            .map_err(|_| "malformed AuthOk metadata")?;
        if authok.attempt_id != auth.attempt_id
            || authok_mac(&self.psk, &auth_presented, &authok) != ok_presented
        {
            return Err("AuthOk MAC/attempt rejected".into());
        }
        let keys = session_keys(&self.psk, &auth, &authok);
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| "classifier lock poisoned")?;
        let identity = (authok.session_id, authok.session_epoch);
        if sessions.len() >= 8 && !sessions.contains_key(&identity) {
            return Err("fixture session context bound exceeded".into());
        }
        sessions.insert(identity, (keys, auth.hub_id));
        Ok(())
    }

    /// Returns Some(true) only for successfully authenticated, decoded Data.
    /// Unknown sid/epoch and invalid AEAD/record framing are explicit errors.
    pub(crate) fn is_data(&self, envelope: &[u8]) -> Result<bool, String> {
        if envelope.len() < 41 {
            return Err("short H2N envelope".into());
        }
        let epoch: [u8; 16] = envelope[1..17]
            .try_into()
            .map_err(|_| "bad session epoch")?;
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| "classifier lock poisoned")?;
        // Session id is not present in the envelope header. Select only a unique
        // authenticated handshake context for its epoch; ambiguity is a hard error.
        let mut candidate = None;
        for ((sid, saved_epoch), keys) in sessions.iter() {
            if *saved_epoch == epoch {
                if candidate.is_some() {
                    return Err("ambiguous H2N epoch".into());
                }
                candidate = Some((*sid, keys));
            }
        }
        let (id, (keys, hub_id)) = candidate.ok_or("unknown H2N epoch/sid")?;
        let context = EnvelopeContext::new(hub_id, id, epoch);
        let opened = wsnet_crypto::open(
            keys.message_key(Direction::ServerToClient),
            &context,
            Direction::ServerToClient,
            envelope,
        )
        .map_err(|_| "H2N AEAD authentication failed")?;
        let record = Record::decode(&opened.plaintext).map_err(|_| "H2N record decode failed")?;
        Ok(record.kind == MessageKind::Data)
    }
}
