//! R2 dual-clocks counterexamples (`tmp/mitm/r2-spec-20261106.md` §3, as
//! corrected by §8).
//!
//! These drive **two real `Session` engines** (one Node, one Hub) against each
//! other with the product `SessionHandle` API and a virtual millisecond clock.
//! No carrier, no socket, no wall-clock sleeps: the 250 ms driver step, the
//! 1 s `PROMPT_MIN_MS` gate and the 2 s / 12 s proof boundaries are all real
//! product code; only the driver's issuance *condition* is transcribed below
//! (`gate`, mirroring `wsnet-node/src/hub.rs` and `wsnet-hub/src/hub.rs`).
//!
//! Why C0 is a permanently-green counterexample rather than a "write it red
//! first" test: §8 proved the original premise wrong. An attestor answers a
//! `LiabilityPing` **unconditionally** (`liability_service_attestor`), so a
//! one-sided upgrade does NOT kill the session at 12 s — it leaves the 1 Hz
//! uplink intact, only reversing who asks and who answers. The live evidence
//! kept here is "a one-sided upgrade buys no camouflage", not "a one-sided
//! upgrade disconnects". Writing the old assertion would have produced a test
//! that can never go green, which is the same discipline violation as relaxing
//! a threshold to get green.
//!
//! `liability_force_phase` is the C0 injection seam. It is `#[doc(hidden)]` and
//! must never be called by production code; these tests are its only callers.

use wsnet_crypto::{Psk, SessionKeys};
use wsnet_session::liability::{IDLE_ENTER_MS, PROMPT_MIN_MS, PROOF_DUE_MS, PROOF_EXPIRY_MS};
use wsnet_session::{
    IssueKind, LiabilityPhase, LiabilityTick, Session, SessionConfig, SessionEvent, SessionHandle,
    SessionState, Side, LIABILITY_REQUIRED_CAPABILITIES,
};

const STEP_MS: u64 = 250;

fn keys() -> SessionKeys {
    SessionKeys::derive(&Psk::from_bytes([0x5a; 32]), br#"{"a":1}"#, br#"{"b":2}"#)
}

/// Two engines sharing one identity triple and one key set, both past the dual
/// capability gate and `Ready`, with startup records drained.
fn pair() -> (Session, Session) {
    let config = |side| SessionConfig::new("hub-r2", "node-r2", [0x11; 16], [0x22; 16], side);
    let mut node = Session::new(config(Side::Node), keys());
    let mut hub = Session::new(config(Side::Hub), keys());
    let caps: Vec<String> = LIABILITY_REQUIRED_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_string())
        .collect();
    for session in [&mut node, &mut hub] {
        assert!(
            session
                .handle
                .liability_activate(caps.clone(), caps.clone()),
            "dual capability gate must open on both engines"
        );
        session.handle.set_state(SessionState::Ready);
    }
    drain(&mut node);
    drain(&mut hub);
    (node, hub)
}

fn drain(session: &mut Session) {
    while session.outbound.try_recv().is_ok() {}
    while session.events.try_recv().is_ok() {}
}

/// Transcription of the two production issuance gates (Node `hub.rs` and Hub
/// `hub.rs`, R2 batch): `liability_active && !proof_expired && phase == Active`.
/// Returns whether a fresh round was issued and the tick the driver saw.
fn gate(handle: &SessionHandle, now_ms: u64) -> (bool, LiabilityTick) {
    let tick = handle.liability_tick(now_ms);
    if !handle.liability_active() || tick.proof_expired {
        return (false, tick);
    }
    if handle.liability_phase() != LiabilityPhase::Active {
        return (false, tick);
    }
    let issued = match tick.current_round {
        None => handle
            .liability_issue_round(now_ms, IssueKind::Prompt)
            .is_ok(), // Err here is the real 1 s PROMPT_MIN_MS gate.
        Some(_) => {
            let _ = handle.liability_retry_round(now_ms);
            false
        }
    };
    (issued, tick)
}

/// Moves `a`'s queued envelopes into `b`, lets `b` serve the attestor role
/// **unconditionally** (this is the exact production behaviour C0 pins), and
/// feeds `b`'s snapshot back into `a`. Returns (a->b envelopes, b->a envelopes).
fn exchange(a: &mut Session, b: &mut Session, now_ms: u64) -> (usize, usize) {
    let mut down = 0;
    let mut pings = Vec::new();
    while let Ok(envelope) = a.outbound.try_recv() {
        b.handle
            .feed(envelope.as_bytes())
            .expect("peer accepts an authenticated liability Ping");
        down += 1;
        while let Ok(event) = b.events.try_recv() {
            if let SessionEvent::LiabilityPing(fields) = event {
                pings.push(fields);
            }
        }
    }
    for fields in pings {
        // No phase / issuance / load condition: an attestor always answers.
        b.handle
            .liability_service_attestor(now_ms, &fields)
            .expect("attestor emits the frozen-cut snapshot");
    }
    let mut pongs = Vec::new();
    while let Ok(envelope) = b.outbound.try_recv() {
        pongs.push(envelope);
    }
    let mut up = 0;
    for envelope in pongs {
        a.handle
            .feed(envelope.as_bytes())
            .expect("challenger accepts the snapshot");
        up += 1;
        while a.events.try_recv().is_ok() {}
    }
    (down, up)
}

/// C0 — the primary counterexample from §13.1 of the round-2 review.
///
/// Only the client is upgraded (pinned Idle); the Hub keeps its old policy
/// (pinned Active). The Hub still issues a round every `PROMPT_MIN_MS`, the
/// client still answers every one as attestor, and the session stays alive:
/// **the 1 Hz uplink never goes quiet**. This is why both ends (in fact all
/// three challengers) must ship in the same batch.
#[test]
fn c0_single_sided_idle_leaves_the_one_hertz_uplink_and_the_session_alive() {
    let (mut node, mut hub) = pair();
    node.handle
        .liability_force_phase(Some(LiabilityPhase::Idle));
    hub.handle
        .liability_force_phase(Some(LiabilityPhase::Active));

    let mut rounds = Vec::new();
    let mut uplinks = Vec::new();
    let mut hub_expired = false;
    let mut node_expired = false;
    // 10 s of virtual time at the real 250 ms driver period.
    for step in 0..=40 {
        let now = 1_000 + step * STEP_MS;
        let (issued, tick) = gate(&hub.handle, now);
        if issued {
            rounds.push(now);
        }
        hub_expired |= tick.proof_expired;
        let (_down, up) = exchange(&mut hub, &mut node, now);
        if up > 0 {
            uplinks.push(now);
        }
        let (_, node_tick) = gate(&node.handle, now);
        node_expired |= node_tick.proof_expired;
    }

    assert!(
        rounds.len() >= 6,
        "the unchanged Hub must keep issuing rounds at ~1 Hz, got {} in 10 s",
        rounds.len()
    );
    assert!(
        uplinks.len() >= 6,
        "the client must still answer every round as attestor, got {} uplink steps",
        uplinks.len()
    );
    let gaps: Vec<u64> = uplinks.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        !gaps.is_empty() && gaps.iter().all(|gap| *gap <= PROMPT_MIN_MS + STEP_MS),
        "max_idle must stay at the 1 s scale, not reach an idle window: gaps={gaps:?}"
    );
    assert!(
        !hub_expired && !node_expired,
        "a one-sided upgrade does NOT close the session at 12 s (§8 correction)"
    );
    assert_eq!(
        hub.handle.liability_current_round(),
        None,
        "every Hub round was completed by the client's unconditional answer"
    );
}

/// C1 — both ends Idle: the issuance gate never fires, no liability Ping is
/// queued, no attestor answer is produced, and no 2 s / 12 s boundary exists
/// because `ProofClock::advance()` is a no-op while `current == None`.
/// Idle keepalive is the driver's legacy `Ping`, deliberately outside this
/// session-layer contract (§8.3: a liability Ping would restart the loop).
#[test]
fn c1_both_idle_stops_every_liability_round_for_a_full_idle_window() {
    let (mut node, mut hub) = pair();
    node.handle
        .liability_force_phase(Some(LiabilityPhase::Idle));
    hub.handle.liability_force_phase(Some(LiabilityPhase::Idle));

    let mut issued_rounds = 0usize;
    let mut uplink_envelopes = 0usize;
    let mut expired = false;
    // 90 s of virtual time — longer than the 45–75 s idle keepalive window.
    for step in 0..=360 {
        let now = 1_000 + step * STEP_MS;
        let (node_issued, node_tick) = gate(&node.handle, now);
        let (hub_issued, hub_tick) = gate(&hub.handle, now);
        issued_rounds += usize::from(node_issued) + usize::from(hub_issued);
        expired |= node_tick.proof_expired || hub_tick.proof_expired;
        let (down, up) = exchange(&mut node, &mut hub, now);
        uplink_envelopes += down + up;
    }

    assert_eq!(
        issued_rounds, 0,
        "no new proof round may be opened while Idle"
    );
    assert_eq!(
        uplink_envelopes, 0,
        "the session layer must stay completely quiet while Idle"
    );
    assert!(
        !expired,
        "with no outstanding round there is no expiry to hit"
    );
    const {
        assert!(
            IDLE_ENTER_MS >= PROOF_DUE_MS,
            "the idle entry window must be longer than one proof due period, or a \
             session could enter Idle with a round still outstanding"
        );
    }
}

/// C2 — Active phase keeps the frozen 2 s due / 12 s expiry, untouched by R2.
#[test]
fn c2_active_phase_keeps_the_two_second_due_and_twelve_second_expiry() {
    let (mut node, mut hub) = pair();
    node.handle
        .liability_force_phase(Some(LiabilityPhase::Active));
    hub.handle
        .liability_force_phase(Some(LiabilityPhase::Active));

    let now = 1_000;
    let (issued, _) = gate(&node.handle, now);
    assert!(issued, "Active must still open a real proof round");
    assert!(node.handle.liability_current_round().is_some());

    // Deliberately do NOT deliver the answer: this is the failing case the
    // frozen boundaries exist for.
    let due = node.handle.liability_tick(now + PROOF_DUE_MS + 1);
    assert!(due.degraded, "2 s due must still degrade the round");
    let expiry = node.handle.liability_tick(now + PROOF_EXPIRY_MS + 1);
    assert!(
        expiry.proof_expired,
        "12 s expiry must still close the session"
    );
    assert_eq!(now + PROOF_EXPIRY_MS + 1 - (now + PROOF_DUE_MS + 1), 10_000);
    // The Hub's independent supervisor must see the same boundary.
    let (hub_issued, _) = gate(&hub.handle, now);
    assert!(hub_issued, "the Hub is an independent challenger");
    let hub_expiry = hub.handle.liability_tick(now + PROOF_EXPIRY_MS + 1);
    assert!(hub_expiry.proof_expired);
    drain(&mut node);
    drain(&mut hub);
}

/// C3 — Active -> Idle -> Active leaves no residual round state; the first
/// round after the switch is issued and completed normally.
#[test]
fn c3_idle_to_active_resumes_rounds_without_residual_state() {
    let (mut node, mut hub) = pair();
    // Clone the handles so the pinning helper does not hold a borrow of the
    // sessions while `exchange` needs them mutably.
    let node_handle = node.handle.clone();
    let hub_handle = hub.handle.clone();
    let pin = |phase| {
        node_handle.liability_force_phase(Some(phase));
        hub_handle.liability_force_phase(Some(phase));
    };

    // The Hub is the challenger here, matching C0's verified direction: the
    // Node engine is the attestor that emits the frozen-cut PAGE/COMMIT.
    pin(LiabilityPhase::Active);
    let now = 1_000;
    assert!(gate(&hub.handle, now).0, "first Active round is issued");
    let (_down, up) = exchange(&mut hub, &mut node, now);
    assert!(
        up >= 1,
        "the attestor must answer with a sealed control envelope (up={up})"
    );
    assert_eq!(
        hub.handle.liability_current_round(),
        None,
        "the completed round leaves current = None"
    );

    pin(LiabilityPhase::Idle);
    for step in 1..=40 {
        let t = now + step * STEP_MS;
        assert!(!gate(&node.handle, t).0, "Idle must not issue a round");
        assert!(!gate(&hub.handle, t).0, "Idle must not issue a round (Hub)");
    }
    assert_eq!(hub.handle.liability_current_round(), None);

    pin(LiabilityPhase::Active);
    let later = now + 20_000;
    assert!(
        gate(&hub.handle, later).0,
        "the first round after switching back to Active is issued normally"
    );
    let (_down2, up2) = exchange(&mut hub, &mut node, later);
    assert!(up2 >= 1, "the resumed round also gets an answer (up={up2})");
    assert_eq!(
        hub.handle.liability_current_round(),
        None,
        "no stale round survives the Idle window"
    );
}
