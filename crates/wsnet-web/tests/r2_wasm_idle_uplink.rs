//! The actual browser driver, with its real monotonic clock and classifier.
//! No forced phase, transcribed issuance gate, or test clock.
use std::time::{Duration, Instant};

use wsnet_crypto::{Psk, SessionKeys};
use wsnet_session::{
    HelloOkFields, LiabilityPhase, Session, SessionConfig, SessionEvent, Side,
    LIABILITY_REQUIRED_CAPABILITIES,
};
use wsnet_transport::ws;
use wsnet_web::session::SessionDriver;

fn exchange(browser: &mut SessionDriver, hub: &mut Session) -> usize {
    let frames = browser.poll_outgoing_all().expect("drain browser frames");
    let count = frames.len();
    for frame in frames {
        hub.handle.feed(&ws::decode(&frame).unwrap()).unwrap();
    }
    while let Ok(event) = hub.events.try_recv() {
        if let SessionEvent::LiabilityPing(fields) = event {
            hub.handle
                .liability_service_attestor(hub.handle.liability_now_ms(), &fields)
                .expect("real peer attestor");
        }
    }
    while let Ok(outbound) = hub.outbound.try_recv() {
        browser
            .feed_frame(&ws::encode(outbound.as_bytes()).unwrap())
            .unwrap();
    }
    while browser.poll_event().is_some() {}
    count
}

#[test]
fn browser_driver_naturally_enters_idle_and_emits_no_proofs_for_ninety_seconds() {
    let keys = || SessionKeys::derive(&Psk::from_bytes([0x5a; 32]), b"auth", b"authok");
    let config = |side| SessionConfig::new("idle-hub", "browser-idle", [1; 16], [2; 16], side);
    let mut browser = SessionDriver::from_parts(config(Side::Node), keys());
    let mut hub = Session::new(config(Side::Hub), keys());
    let caps: Vec<String> = LIABILITY_REQUIRED_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_owned())
        .collect();
    for handle in [&browser.handle, &hub.handle] {
        assert!(handle.liability_activate(caps.clone(), caps.clone()));
    }
    browser.send_hello(Vec::new(), caps.clone()).unwrap();
    exchange(&mut browser, &mut hub);
    hub.handle
        .send_hello_ok(&HelloOkFields {
            request_id: [3; 16],
            capabilities: caps,
        })
        .unwrap();
    exchange(&mut browser, &mut hub);
    assert!(browser.is_ready());
    assert_eq!(browser.handle.liability_forced_phase(), None);

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut active_frames = 0;
    while browser.handle.liability_phase() != LiabilityPhase::Idle {
        assert!(
            Instant::now() < deadline,
            "real browser driver never became Idle"
        );
        browser.tick(0); // Product ignores the external epoch, as in wasm.
        active_frames += exchange(&mut browser, &mut hub);
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(
        active_frames > 0,
        "Active driver must really emit proof frames"
    );
    let before = browser.handle.liability_counters();
    assert!(
        before.completed_rounds > 0,
        "peer must complete real proofs"
    );
    assert!(browser.poll_outgoing_all().unwrap().is_empty());

    let started = Instant::now();
    let mut ticks = 0;
    while started.elapsed() < Duration::from_secs(90) {
        browser.tick(u64::MAX);
        let frames = exchange(&mut browser, &mut hub);
        assert_eq!(frames, 0, "Idle browser tick emitted uplink");
        assert_eq!(browser.handle.liability_phase(), LiabilityPhase::Idle);
        assert_eq!(browser.handle.liability_counters(), before);
        assert!(browser.is_ready());
        ticks += 1;
        std::thread::sleep(Duration::from_millis(250));
    }
    println!(
        "BROWSER_IDLE ticks={ticks} elapsed={:?} frames=0",
        started.elapsed()
    );

    // A real HelloOk business event must wake the same production classifier.
    hub.handle
        .send_hello_ok(&HelloOkFields {
            request_id: [4; 16],
            capabilities: LIABILITY_REQUIRED_CAPABILITIES
                .iter()
                .map(|cap| (*cap).to_owned())
                .collect(),
        })
        .unwrap();
    exchange(&mut browser, &mut hub);
    assert_eq!(browser.handle.liability_phase(), LiabilityPhase::Active);
    browser.tick(0);
    assert!(
        exchange(&mut browser, &mut hub) > 0,
        "business must restore issuance"
    );
}
