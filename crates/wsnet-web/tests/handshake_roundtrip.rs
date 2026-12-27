//! End-to-end handshake + envelope round-trip, run on the host.
//!
//! This is the decisive feasibility gate for the browser client: it proves the
//! transport-free crypto core computes the *identical* bytes a native `wsnet`
//! node would, because the "Hub" side here is driven through the very same
//! `wsnet_session`/`wsnet_crypto` primitives the Hub uses. If this passes, the
//! wasm build of the same core is byte-for-byte interoperable.

use wsnet_crypto::keys::Direction;
use wsnet_crypto::packet_no::PacketNoAllocator;
use wsnet_crypto::{open, seal, EnvelopeContext, Psk};
use wsnet_session::handshake::session_keys;
use wsnet_session::message::{AuthFields, AuthOkFields};
use wsnet_transport::ws;

use wsnet_web::{verify_wire_auth, wire_authok, ClientHandshake, StdClock};

fn psk() -> Psk {
    Psk::from_bytes([0x5A; 32])
}

fn sample_authok(auth: &AuthFields) -> AuthOkFields {
    AuthOkFields {
        session_id: [0x11; 16],
        session_epoch: [0x22; 16],
        attempt_id: auth.attempt_id,
        server_nonce: [0x33; 32],
        expires_at: auth.ts + 3600,
        capabilities: vec!["client.browser".into()],
    }
}

/// Full handshake, then a record each direction, opened by keys derived
/// independently on the "Hub" side. Proves key agreement across the browser
/// client and the native protocol implementation.
#[test]
fn handshake_and_bidirectional_records() {
    let psk = psk();
    let client = ClientHandshake::new(
        psk.clone(),
        "hub-a",
        "key-1",
        "browser-client",
        &StdClock,
        vec!["carrier.ws".into(), "client.browser".into()],
    );

    // --- Hub verifies the wire Auth and recovers identical fields. ---
    let (auth_canonical, auth_mac) = client.wire_auth();
    let recovered_auth = verify_wire_auth(&psk, &auth_canonical).expect("hub accepts auth");
    assert_eq!(recovered_auth.node_id, "browser-client");
    assert_eq!(recovered_auth.hub_id, "hub-a");
    assert_eq!(recovered_auth.attempt_id, client.auth().attempt_id);

    // --- Hub builds and signs AuthOk; client finalizes. ---
    let authok = sample_authok(client.auth());
    let authok_canonical = wire_authok(&psk, &auth_mac, &authok);
    let mut session = client
        .finalize(&authok_canonical)
        .expect("client finalizes");
    assert_eq!(session.hub_id(), "hub-a");
    assert_eq!(session.session_id(), authok.session_id);

    // --- Independently derived Hub keys (as the Hub computes them). ---
    let hub_keys = session_keys(&psk, &recovered_auth, &authok);
    let ctx = EnvelopeContext::new("hub-a", authok.session_id, authok.session_epoch);

    // Client -> Hub: seal on the browser client, open with the Hub's c2s key.
    let frame = session.seal_ws_frame(b"hello from the browser").unwrap();
    let env = ws::decode(&frame).expect("ws frame decodes to one envelope");
    let opened = open(
        hub_keys.message_key(Direction::ClientToServer),
        &ctx,
        Direction::ClientToServer,
        &env,
    )
    .expect("hub opens client record");
    assert_eq!(opened.plaintext, b"hello from the browser");

    // Hub -> client: seal with the Hub's s2c key, open on the browser client.
    let s2c_alloc = PacketNoAllocator::new();
    let pn = s2c_alloc.allocate().unwrap();
    let env = seal(
        hub_keys.message_key(Direction::ServerToClient),
        &ctx,
        Direction::ServerToClient,
        pn,
        b"reply from the hub",
    )
    .unwrap();
    let opened = session.open_record(&env).expect("client opens hub record");
    assert_eq!(opened, b"reply from the hub");
}

/// A wrong PSK must fail Auth verification (no silent acceptance).
#[test]
fn wrong_psk_is_rejected() {
    let psk = psk();
    let client = ClientHandshake::new(
        psk,
        "hub-a",
        "key-1",
        "browser-client",
        &StdClock,
        vec!["carrier.ws".into()],
    );
    let (auth_canonical, _mac) = client.wire_auth();
    let wrong = Psk::from_bytes([0x00; 32]);
    assert!(verify_wire_auth(&wrong, &auth_canonical).is_err());
}

/// An AuthOk signed under a different key must not finalize (tamper/PSK
/// mismatch is caught at the MAC, never at the crypto layer).
#[test]
fn mismatched_authok_is_rejected() {
    let psk = psk();
    let attacker = Psk::from_bytes([0x99; 32]);
    let client = ClientHandshake::new(
        psk,
        "hub-a",
        "key-1",
        "browser-client",
        &StdClock,
        vec!["carrier.ws".into()],
    );
    let (_auth_canonical, auth_mac) = client.wire_auth();
    // Attacker mints an AuthOk for the same attempt but signs with the wrong key.
    let authok = sample_authok(client.auth());
    let forged = wire_authok(&attacker, &auth_mac, &authok);
    assert!(client.finalize(&forged).is_err());
}

/// A Hub→client envelope opened in the wrong direction (with the c2s key the
/// client uses to *seal*) must fail authentication — directions never share a
/// key, so a reflected record cannot be accepted.
#[test]
fn wrong_direction_open_fails() {
    let psk = psk();
    let client = ClientHandshake::new(
        psk.clone(),
        "hub-a",
        "key-1",
        "browser-client",
        &StdClock,
        vec!["carrier.ws".into()],
    );
    let (_c, auth_mac) = client.wire_auth();
    let authok = sample_authok(client.auth());
    let mut session = client
        .finalize(&wire_authok(&psk, &auth_mac, &authok))
        .unwrap();

    // The client's own outbound (c2s) envelope must not open as an inbound one.
    let env = session.seal_record(b"outbound").unwrap();
    assert!(session.open_record(&env).is_err());
}
