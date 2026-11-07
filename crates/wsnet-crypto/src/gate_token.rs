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
    mint_for_domain(GATE_TOKEN_DOMAIN, key, now_secs, ttl_secs, sid)
}

/// Whether `presented` is a token this deployment's `key` issued and has not
/// expired.
///
/// Length-independent comparison (see [`crate::mac`] users' convention), and
/// every malformed shape is simply "not a token" — the caller answers that the
/// same way it answers a missing credential, so no error channel exists to
/// distinguish them.
pub fn verify(key: &str, presented: &str, now_secs: i64) -> bool {
    verify_for_domain(GATE_TOKEN_DOMAIN, key, presented, now_secs)
}

/// The one wire format. [`enter_ticket`] calls this with a different domain so
/// the two credentials cannot be substituted for one another while their shape,
/// expiry check and constant-time tag comparison cannot drift apart.
fn mint_for_domain(
    domain: &str,
    key: &str,
    now_secs: i64,
    ttl_secs: u64,
    sid: [u8; SID_LEN],
) -> String {
    let expiry = now_secs + ttl_secs as i64;
    let sid_hex = hex::encode(sid);
    let tag = hex::encode(tag_of_domain(domain, key, expiry, &sid_hex));
    format!("{expiry}.{sid_hex}.{tag}")
}

fn verify_for_domain(domain: &str, key: &str, presented: &str, now_secs: i64) -> bool {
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
    let expected = hex::encode(tag_of_domain(domain, key, expiry, sid));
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
fn tag_of_domain(domain: &str, key: &str, expiry: i64, sid_hex: &str) -> [u8; 32] {
    let message = format!("{domain}|{expiry}|{sid_hex}");
    mac(key.as_bytes(), message.as_bytes())
}

/// A fresh session identifier from the operating system CSPRNG.
pub fn fresh_sid() -> [u8; SID_LEN] {
    use rand::RngCore;
    let mut bytes = [0u8; SID_LEN];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// The browser's `/enter` handover credential (R1-d).
///
/// `/enter` used to put the **deployment gate key itself** into the 303's
/// fragment. That key is a deployment-wide constant: one value across every
/// visitor, every session and every Hub restart, so anything that ever saw the
/// redirect (browser history, a screenshot, an extension with history access)
/// collected a permanent correlation tag. The fix is not a different header —
/// it is a *different value*, minted on each entry and carrying a hard expiry.
///
/// The wire shape is deliberately identical to [`mint`]/[`verify`] above, with
/// a distinct [`ENTER_TICKET_DOMAIN`]. Domain separation is what stops a ticket
/// from being replayed as a native Bearer token (and vice versa) while keeping
/// one HMAC construction, one constant-time comparison and one expiry policy.
///
/// The portal's field is still named `gateKey` and its storage, fragment
/// scrubbing and `Basic`/`?gate=` presentations are unchanged: only the value
/// changes. That is what makes a reload safe — the ticket is written to
/// `localStorage` at the same moment the old key was, by the same code path.
///
/// **Adjudicated risk, not a claim of elimination:** a ticket is *not* single
/// use. Within its TTL it is one constant value that can be replayed. Making it
/// one-shot needs server-side nonce state, which conflicts with the gate being
/// frozen at startup. What this removes is the *deployment*-constant label and
/// the absence of any expiry ceiling.
pub mod enter_ticket {
    use super::*;

    /// Separate domain from [`GATE_TOKEN_DOMAIN`] so the two presentations
    /// cannot be substituted for one another.
    pub const ENTER_TICKET_DOMAIN: &str = "wsnet-enter-ticket-v1";

    /// 24 h. The relative term "short-lived" is against a deployment key that
    /// never changes, not against a request: the ticket lives in
    /// `localStorage` and must still work after an idle tab is reloaded. The
    /// portal has no silent renewal channel — `/enter` is a 401 challenge —
    /// so a minute-scale TTL would be a functional regression.
    pub const ENTER_TICKET_TTL_SECS: u64 = 86_400;

    /// Mints one ticket with a fresh sid. Call once per successful `/enter`.
    pub fn mint_ticket(key: &str, now_secs: i64) -> String {
        mint_with_ttl(key, now_secs, ENTER_TICKET_TTL_SECS)
    }

    /// Mints with an explicit lifetime. Production uses [`mint_ticket`]; this
    /// exists so expiry behaviour can be tested with a real numeric clock
    /// instead of a mock, and so a deployment can pick a different ceiling.
    pub fn mint_with_ttl(key: &str, now_secs: i64, ttl_secs: u64) -> String {
        mint_for_domain(
            ENTER_TICKET_DOMAIN,
            key,
            now_secs,
            ttl_secs,
            fresh_sid(),
        )
    }

    /// Whether `presented` is an unexpired ticket this deployment's key issued.
    pub fn verify_ticket(key: &str, presented: &str, now_secs: i64) -> bool {
        verify_for_domain(ENTER_TICKET_DOMAIN, key, presented, now_secs)
    }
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

    const ENTER: &str = enter_ticket::ENTER_TICKET_DOMAIN;
    const TTL: u64 = enter_ticket::ENTER_TICKET_TTL_SECS;

    #[test]
    fn an_enter_ticket_verifies_and_two_entries_never_share_a_value() {
        let first = enter_ticket::mint_ticket(KEY, NOW);
        let second = enter_ticket::mint_ticket(KEY, NOW);
        assert_ne!(first, second, "each /enter mints a fresh sid");
        assert!(enter_ticket::verify_ticket(KEY, &first, NOW));
        assert!(enter_ticket::verify_ticket(KEY, &second, NOW));
        assert!(!first.contains(KEY), "the deployment key is not in the value");
    }

    #[test]
    fn the_two_domains_cannot_be_substituted_for_one_another() {
        let token = mint(KEY, NOW, 3_600, [7u8; SID_LEN]);
        let ticket = enter_ticket::mint_ticket(KEY, NOW);
        assert!(verify(KEY, &token, NOW));
        assert!(enter_ticket::verify_ticket(KEY, &ticket, NOW));
        assert!(
            !verify(KEY, &ticket, NOW),
            "a ticket must not be a native Bearer token"
        );
        assert!(
            !enter_ticket::verify_ticket(KEY, &token, NOW),
            "a Bearer token must not be an /enter ticket"
        );
        assert_ne!(ENTER, GATE_TOKEN_DOMAIN);
        assert_eq!(TTL, GATE_TOKEN_TTL_SECS);
    }

    #[test]
    fn an_expired_ticket_is_refused_on_a_real_numeric_clock() {
        let ticket = enter_ticket::mint_with_ttl(KEY, NOW, 60);
        assert!(enter_ticket::verify_ticket(KEY, &ticket, NOW + 59));
        assert!(enter_ticket::verify_ticket(KEY, &ticket, NOW + 60), "exactly at expiry");
        assert!(
            !enter_ticket::verify_ticket(KEY, &ticket, NOW + 61),
            "one second past expiry is refused"
        );
        // A wrong key and a tampered tag are refused for the same reason.
        assert!(!enter_ticket::verify_ticket("other-key", &ticket, NOW));
        let (expiry, rest) = ticket.split_once('.').unwrap();
        let (sid, _tag) = rest.split_once('.').unwrap();
        let forged = format!("{expiry}.{sid}.{}", "0".repeat(64));
        assert!(!enter_ticket::verify_ticket(KEY, &forged, NOW));
    }
}
