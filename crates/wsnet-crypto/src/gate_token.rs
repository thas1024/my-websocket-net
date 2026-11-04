//! The deployment gate's presented credential (DESIGN.md §9.3).
//!
//! The gate key itself never travels. A client presents a **derived token**:
//! `<expiry>.<sid-hex>.<tag-hex>`, where
//! `tag = hex(HMAC-SHA256(gate_key, "wsnet-gate-v1|<expiry>|<sid-hex>"))` and
//! `sid` is 16 fresh bytes per session establishment.
//!
//! Why a derived token rather than the key: the 2026-11-03 MITM capture showed
//! the gate carried on every request as one constant 64-hex value that survived
//! Hub restarts — a deployment-wide correlation tag any observer can collect
//! forever. A per-session sid breaks that linkage, and the HMAC means a captured
//! token is worth "may talk to this Hub" only until `expiry`, never the key
//! itself. The blast radius matches the design's own judgement about the gate
//! ("worth nothing beyond this request may reach the Hub"), now with a ceiling.
//!
//! The format lives here — next to [`crate::mac`] — rather than being duplicated
//! between the Hub and the node the way the old header *name* was, so the two
//! ends cannot drift apart.

use crate::mac::mac;

/// Domain string separating this tag from every other HMAC this deployment
/// computes with the same key material.
pub const GATE_TOKEN_DOMAIN: &str = "wsnet-gate-v1";

/// Default validity of one minted token.
pub const GATE_TOKEN_TTL_SECS: u64 = 86_400;

/// sid length in bytes.
const SID_LEN: usize = 16;

/// Mints one presented token for `key`, valid for `ttl_secs` from `now_secs`.
///
/// `sid` is the caller's per-session value — fresh bytes per session
/// establishment, reused for every request of that session.
pub fn mint(key: &str, now_secs: i64, ttl_secs: u64, sid: [u8; SID_LEN]) -> String {
    let expiry = now_secs + ttl_secs as i64;
    let sid_hex = hex::encode(sid);
    let tag = hex::encode(tag_of(key, expiry, &sid_hex));
    format!("{expiry}.{sid_hex}.{tag}")
}

/// Whether `presented` is a token this deployment's `key` issued and has not
/// expired.
///
/// Length-independent comparison (see [`crate::mac`] users' convention), and
/// every malformed shape is simply "not a token" — the caller answers that the
/// same way it answers a missing credential, so no error channel exists to
/// distinguish them.
pub fn verify(key: &str, presented: &str, now_secs: i64) -> bool {
    let Some((expiry, rest)) = presented.split_once('.') else {
        return false;
    };
    let Some((sid, tag)) = rest.split_once('.') else {
        return false;
    };
    // The expiry is authenticated by the tag, but reading it first lets an
    // already-expired token be refused without recomputing anything — and the
    // comparison below still runs on the authenticated value, so a forged
    // expiry cannot be smuggled past by making it parse.
    let Ok(expiry) = expiry.parse::<i64>() else {
        return false;
    };
    if expiry < now_secs {
        return false;
    }
    // The sid must be what the mint side produced: lowercase hex of 16 bytes.
    // Anything else never validates, because the tag covers it verbatim.
    if sid.len() != SID_LEN * 2 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let expected = hex::encode(tag_of(key, expiry, sid));
    let mut diff = (expected.len() ^ tag.len()) as u8;
    let n = expected.len().max(tag.len());
    for i in 0..n {
        let a = expected.as_bytes().get(i).copied().unwrap_or(0);
        let b = tag.as_bytes().get(i).copied().unwrap_or(0);
        diff |= a ^ b;
    }
    diff == 0
}

/// `HMAC-SHA256(gate_key, "<domain>|<expiry>|<sid>")`.
fn tag_of(key: &str, expiry: i64, sid_hex: &str) -> [u8; 32] {
    let message = format!("{GATE_TOKEN_DOMAIN}|{expiry}|{sid_hex}");
    mac(key.as_bytes(), message.as_bytes())
}

/// A fresh session identifier from the operating system CSPRNG.
pub fn fresh_sid() -> [u8; SID_LEN] {
    use rand::RngCore;
    let mut bytes = [0u8; SID_LEN];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef";
    const NOW: i64 = 1_000;

    #[test]
    fn a_minted_token_verifies_within_its_window() {
        let token = mint(KEY, NOW, GATE_TOKEN_TTL_SECS, [7u8; SID_LEN]);
        assert!(verify(KEY, &token, NOW));
        assert!(verify(KEY, &token, NOW + GATE_TOKEN_TTL_SECS as i64));
        assert!(
            !verify(KEY, &token, NOW + GATE_TOKEN_TTL_SECS as i64 + 1),
            "one second past the expiry is refused"
        );
    }

    #[test]
    fn a_token_is_bound_to_its_key_and_its_sid() {
        let token = mint(KEY, NOW, 60, [1u8; SID_LEN]);
        assert!(!verify("other-key", &token, NOW), "another key refuses it");
        // A token whose sid was altered is not a token, whatever the tag says.
        let (expiry, rest) = token.split_once('.').unwrap();
        let (sid, tag) = rest.split_once('.').unwrap();
        let forged_sid = format!("{expiry}.{sid}0.{tag}");
        assert!(!verify(KEY, &forged_sid, NOW));
        // Same sid, forged tag.
        let zeros = "0".repeat(64);
        let forged_tag = format!("{expiry}.{sid}.{zeros}");
        assert!(!verify(KEY, &forged_tag, NOW));
    }

    #[test]
    fn two_mints_differ_so_sessions_cannot_be_linked_by_the_value() {
        let first = mint(KEY, NOW, 60, fresh_sid());
        let second = mint(KEY, NOW, 60, fresh_sid());
        assert_ne!(first, second, "fresh sids mean fresh values");
        assert!(verify(KEY, &first, NOW) && verify(KEY, &second, NOW));
    }

    #[test]
    fn every_malformed_shape_is_refused() {
        for bad in [
            "",
            "1234",
            "abc.def",
            "notanumber.00.00",
            "999.00.00", // valid shape, but sid is not 32 hex
        ] {
            assert!(!verify(KEY, bad, NOW), "{bad} must not verify");
        }
    }
}
