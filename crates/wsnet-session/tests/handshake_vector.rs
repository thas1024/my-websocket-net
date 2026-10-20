//! A fixed handshake vector: T01's missing half (DESIGN.md sections 4.2 and 5.1).
//!
//! T01 asks that the handshake derivation be *pinned*, not merely self-consistent.
//! The existing coverage proves the two ends agree with each other — a Hub derives
//! the same keys as the node it just talked to — which is exactly what a pair of
//! matching bugs also does. This file adds the other half: every byte the derivation
//! depends on is written down here, and *two independent paths* have to produce it.
//!
//! The two paths are deliberately different in kind:
//!
//! * the crate's own `auth_mac` / `session_keys`;
//! * a transcription of §4.2/§5.1 straight from the prose in this file — the canonical
//!   JSON typed out as a literal, the HMAC input assembled byte by byte, and HKDF
//!   driven from `hkdf`/`sha2` directly.
//!
//! so a change to the canonical encoding, the length-prefix rule, the HKDF labels, or
//! the transcript has to be made in two places to pass. The frozen hex constants at
//! the end then pin the *result*, which is what catches a change in a shared
//! dependency (a `sha2`/`hkdf` version bump that altered an encoding) that neither
//! path would notice.
//!
//! A note on what this vector is not: it is not evidence that the design is sound.
//! It says only that this build computes exactly these bytes for exactly this input.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use wsnet_crypto::{mac, Psk};
use wsnet_session::{auth_mac, authok_mac, session_keys, AuthFields, AuthOkFields};

/// The node's pre-shared key: 32 bytes of one value, so the vector is readable.
const PSK: [u8; 32] = [0x6B; 32];

fn psk() -> Psk {
    Psk::from_bytes(PSK)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The `Auth` half of the vector, with every field fixed.
fn auth() -> AuthFields {
    AuthFields {
        version: 1,
        hub_id: "hub-a".to_string(),
        key_id: "k1".to_string(),
        node_id: "node-a".to_string(),
        attempt_id: [0x11; 16],
        candidate_group_id: [0x12; 16],
        ts: 1_700_000_000,
        nonce: [0x22; 32],
        capabilities: vec!["flow.credit".to_string()],
    }
}

/// The `AuthOk` half of the vector, with every field fixed.
fn authok() -> AuthOkFields {
    AuthOkFields {
        attempt_id: [0x11; 16],
        capabilities: vec!["flow.credit".to_string()],
        expires_at: 1_700_003_600,
        server_nonce: [0x33; 32],
        session_epoch: [0x44; 16],
        session_id: [0x55; 16],
    }
}

/// The canonical `Auth` metadata without `mac`, as §4.1 writes it.
///
/// §4.1 makes every signature-relevant unsigned integer travel as a decimal string,
/// so `ts` is `"1700000000"` and not `1700000000`; byte-array fields travel as hex.
/// Keys are in canonical (sorted) order, which is what makes the transcript
/// reproducible by a peer that stores its object fields in any order.
const AUTH_CANONICAL: &str = concat!(
    r#"{"attempt_id":"11111111111111111111111111111111","#,
    r#""candidate_group_id":"12121212121212121212121212121212","#,
    r#""capabilities":["flow.credit"],"#,
    r#""hub_id":"hub-a","#,
    r#""key_id":"k1","#,
    r#""node_id":"node-a","#,
    r#""nonce":"2222222222222222222222222222222222222222222222222222222222222222","#,
    r#""ts":"1700000000","#,
    r#""version":1}"#,
);

/// The canonical `AuthOk` metadata without `mac`.
const AUTHOK_CANONICAL: &str = concat!(
    r#"{"attempt_id":"11111111111111111111111111111111","#,
    r#""capabilities":["flow.credit"],"#,
    r#""expires_at":"1700003600","#,
    r#""server_nonce":"3333333333333333333333333333333333333333333333333333333333333333","#,
    r#""session_epoch":"44444444444444444444444444444444","#,
    r#""session_id":"55555555555555555555555555555555"}"#,
);

/// The transcript §4.2 defines: `SHA256(auth || authok)`, both canonical, no `mac`.
fn expected_transcript() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_CANONICAL.as_bytes());
    hasher.update(AUTHOK_CANONICAL.as_bytes());
    hasher.finalize().into()
}

/// §4.2's derivation, written out again here rather than called.
fn expected_keys() -> ([u8; 32], [u8; 32], [u8; 32]) {
    let transcript = expected_transcript();
    let hk = Hkdf::<Sha256>::new(Some(&transcript), &PSK);
    let expand = |label: &[u8]| {
        let mut info = label.to_vec();
        info.extend_from_slice(&transcript);
        let mut out = [0u8; 32];
        hk.expand(&info, &mut out)
            .expect("32 bytes is a valid length");
        out
    };
    (
        expand(b"wsnet/v1/msg/c2s"),
        expand(b"wsnet/v1/msg/s2c"),
        expand(b"wsnet/v1/bind"),
    )
}

/// §5.1's MAC input: `u32be(len) || bytes` per field, integers big-endian without a
/// length prefix, in the order the prose lists.
fn expected_auth_mac() -> [u8; 32] {
    let auth = auth();
    let mut input = Vec::new();
    fn push(input: &mut Vec<u8>, bytes: &[u8]) {
        input.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(bytes);
    }
    push(&mut input, b"attempt_id");
    push(&mut input, &auth.attempt_id);
    push(&mut input, b"candidate_group_id");
    push(&mut input, &auth.candidate_group_id);
    push(&mut input, b"capabilities");
    input.extend_from_slice(&(auth.capabilities.len() as u32).to_be_bytes());
    for capability in &auth.capabilities {
        push(&mut input, capability.as_bytes());
    }
    push(&mut input, b"hub_id");
    push(&mut input, auth.hub_id.as_bytes());
    push(&mut input, b"key_id");
    push(&mut input, auth.key_id.as_bytes());
    push(&mut input, b"node_id");
    push(&mut input, auth.node_id.as_bytes());
    push(&mut input, b"nonce");
    push(&mut input, &auth.nonce);
    push(&mut input, b"ts");
    input.extend_from_slice(&(auth.ts as u64).to_be_bytes());
    push(&mut input, b"version");
    input.push(auth.version);
    mac(&PSK, &input)
}

/// The canonical bytes both ends hash are exactly the ones written above.
///
/// This is the encoding half of the vector. It fails if a key is renamed, a number
/// stops being a decimal string, a byte array stops being hex, or the object stops
/// being emitted in sorted order.
#[test]
fn the_canonical_handshake_metadata_is_byte_for_byte_what_the_design_says() {
    assert_eq!(
        auth().signing_canonical().to_bytes(),
        AUTH_CANONICAL.as_bytes(),
        "the Auth metadata is the transcription of section 4.1"
    );
    assert_eq!(
        authok().signing_canonical().to_bytes(),
        AUTHOK_CANONICAL.as_bytes(),
        "the AuthOk metadata is the transcription of section 4.1"
    );
}

/// The `Auth` MAC is HMAC-SHA256 over the length-prefixed fields, keyed by the PSK.
#[test]
fn the_auth_mac_is_the_one_the_design_specifies() {
    let computed = auth_mac(&psk(), &auth());
    assert_eq!(
        computed,
        expected_auth_mac(),
        "the Auth MAC must be the independent transcription"
    );
    // The `AuthOk` MAC binds the `Auth` MAC, so it cannot be reproduced without it;
    // what is checked here is that the same value feeds both, and that the result is
    // not accidentally equal to the `Auth` MAC.
    let response = authok_mac(&psk(), &computed, &authok());
    assert_ne!(
        response, computed,
        "AuthOk must not reuse the Auth MAC as its own"
    );
}

/// The three session keys are HKDF over the transcript, with §4.2's labels.
#[test]
fn the_session_keys_are_the_hkdf_of_the_transcript_the_design_specifies() {
    let derived = session_keys(&psk(), &auth(), &authok());
    let (c2s, s2c, bind) = expected_keys();
    let transcript = expected_transcript();

    assert_eq!(
        derived.transcript(),
        &transcript,
        "the transcript is SHA256 of both canonical halves"
    );
    assert_eq!(
        *derived.message_key(wsnet_crypto::Direction::ClientToServer),
        c2s
    );
    assert_eq!(
        *derived.message_key(wsnet_crypto::Direction::ServerToClient),
        s2c
    );
    assert_eq!(*derived.bind_key(), bind);

    // Directions are separated (§4.2): a record reflected back at its sender uses the
    // other key and cannot be accepted. The three labels must not collide either.
    assert_ne!(c2s, s2c);
    assert_ne!(c2s, bind);
    assert_ne!(s2c, bind);
}

/// The frozen vector itself.
///
/// The two-path test above would survive a shared dependency changing how SHA-256 or
/// HKDF is computed, because both paths would change together. These constants are the
/// record of what this build produced, so such a change has to be acknowledged here —
/// and that acknowledgement is the point: a wire contract that can move without
/// anyone deciding to move it is not a contract.
#[test]
fn the_frozen_vector_matches() {
    let derived = session_keys(&psk(), &auth(), &authok());
    assert_eq!(
        hex(derived.transcript().as_slice()),
        "e5be0c6ca826c2843f3d9d477952d61b63c72cfa370303b422b18efdcb518fa0",
        "the transcript changed"
    );
    assert_eq!(
        hex(derived.message_key(wsnet_crypto::Direction::ClientToServer)),
        "1d77b158612906596b0c91ad482886d5d3273d22c358c6e5a144635e57cf3822",
        "K_c2s changed"
    );
    assert_eq!(
        hex(derived.message_key(wsnet_crypto::Direction::ServerToClient)),
        "298a4eec10ae1ad6f608901b3a03bcfe8b9ebde22457f624e49b576267a719fd",
        "K_s2c changed"
    );
    assert_eq!(
        hex(derived.bind_key()),
        "9476ac68d4430e41151e9ba646d0fafd66f085436912687ced7d67536dece9c0",
        "K_bind changed"
    );
    assert_eq!(
        hex(&auth_mac(&psk(), &auth())),
        "640708b7ab0523c0f4a5ce1f74391aed8f5397f07e30c4ad238c531931ebb394",
        "the Auth MAC changed"
    );
    let auth_mac = auth_mac(&psk(), &auth());
    assert_eq!(
        hex(&authok_mac(&psk(), &auth_mac, &authok())),
        "fc31f1c8b6c9b559e61250aa391b7483c6a76d478c8ad679688f23400aa50cf5",
        "the AuthOk MAC changed"
    );
}
