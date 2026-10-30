//! R06 / task17 E remaining proof (D2): a path-aware joint-carrier fault proxy.
//!
//! The accepted total-outage proxy refuses every carrier with `503`. D2 needs a
//! harder, more realistic lie: the POST half of the joint carrier answers
//! `200 OK` with a **bodyless** response that carries no authenticated record,
//! while the SSE and WebSocket halves of the same carrier set are unavailable.
//! A second mode accepts the request and never answers at all — a genuine
//! silent black hole. Neither mode ever injects a `503` on the POST path, and
//! neither reaches into the Node or the Hub: the fault is on the wire only.
//!
//! When the fault is raised the already-established SSE pipe is **closed** (not
//! left half-open), so the Hub's own carrier grace can run and its target socket
//! can be retired — that retirement is one of D2's required observations.
//!
//! The proxy is deliberately path-aware so `/m`, `/api/stream` and `/w` can be faulted
//! independently, and it records what it actually did so the fixture can prove
//! that the fault it meant to inject is the fault that happened.
#![allow(dead_code)]

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wsnet_transport::{post, Carrier, SseDecoder};

use super::a2_classifier::A2Classifier;
use wsnet_protocol::{MessageKind, Record};

/// What the proxy does with the joint carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierFault {
    /// Relay every carrier to the real Hub (the established baseline).
    Healthy,
    /// `/m` is answered `200 OK` with an empty body: success without any
    /// authenticated record. `/api/stream` and `/w` are refused before reaching the Hub,
    /// and the established SSE pipe is closed.
    Fake200,
    /// `/m` is accepted and never answered. `/api/stream` and `/w` are refused, and the
    /// established SSE pipe is closed.
    SilentStall,
    /// The replay discriminator: an authenticated record the proxy genuinely
    /// relayed while the carrier was healthy is answered as the body of every
    /// faulted `/m`. `/api/stream` and `/w` are refused and the established SSE pipe is
    /// closed, exactly as [`CarrierFault::Fake200`] does.
    ///
    /// The body is whatever [`ReplayCapture`] holds at request time; with nothing
    /// captured or seeded the answer falls back to the bodyless `200` of
    /// [`CarrierFault::Fake200`].
    ReplayCaptured,
    /// B-L1: the carriers stay **attached**. The established SSE pipe is not torn
    /// down — it is parked, still relaying whatever the Hub sends (its periodic
    /// keep-alive comments) and never a fresh sealed record — while every `/m`,
    /// including each rebind's authenticated empty health probe, is answered
    /// `200 OK` with the captured same-session record. Only *new* `/api/stream` and `/w`
    /// attempts are refused, exactly as in [`CarrierFault::Fake200`].
    ///
    /// This is the fault shape a middlebox makes when it keeps a carrier open,
    /// replays one captured record as the answer to everything, and never lets a
    /// fresh record through. It exists because killing the SSE would let transport
    /// death, rather than the Node's own outstanding-`Ping` black-hole clock,
    /// produce the `Degraded` state under test.
    ParkedDuplicate,
    /// R06/task17 E withheld-fresh residual: the established SSE stays attached
    /// (exactly as in [`CarrierFault::ParkedDuplicate`]) and the POST half keeps
    /// **forwarding** the Node's own `/m` traffic to the real Hub, so the Hub is
    /// healthy and keeps producing genuine same-session records — but not one of
    /// them is relayed to the Node. Every sealed SSE `data:` event and every
    /// non-empty forwarded `/m` response body is captured into the withheld
    /// queue instead (counted once per distinct body SHA-256).
    ///
    /// The Node therefore keeps sending its keepalive `Ping` into a carrier that
    /// answers the HTTP exchange and never delivers a record: it must reach its
    /// own natural `Degraded` on the black-hole clock. Unlike
    /// [`CarrierFault::ReplayCaptured`] the Node has **never seen** these bytes,
    /// so when the fixture releases one and the fault answers the next `/m` with
    /// it as the body of a `200` (the existing faked-200 framing,
    /// `u32be(len) + envelope`), the engine's disposition is `Fresh`, not
    /// `Duplicate`. With nothing released the answer is the bodyless `200` of
    /// [`CarrierFault::Fake200`].
    WithheldFresh,
    /// Test-only TCP fault with a fixture-owned authenticated kind oracle.
    /// Suppress only H2N Data, including records smaller than padded controls.
    /// Control envelopes and signed request bodies remain byte-for-byte intact;
    /// the oracle never feeds the production session or changes replay state.
    DataOnlySseFilter,
}

/// Maximum sealed-envelope size of a legal payload-free control record:
/// record framing is RECORD_OVERHEAD (kind + metadata_len + payload_len +
/// padding_len = 11 bytes), metadata is bounded to 4 KiB, padding to 16 KiB,
/// and the envelope adds the fixed header and AEAD tag. This is an inclusive
/// conservative control bound, not a guessed observed Data length.
const H2N_CONTROL_ENVELOPE_MAX: usize = wsnet_protocol::RECORD_OVERHEAD
    + wsnet_limits::MAX_METADATA
    + wsnet_limits::MAX_PADDING
    + wsnet_limits::ENVELOPE_HEADER_LEN
    + wsnet_limits::AEAD_TAG_LEN;

/// This is a privileged test-only oracle, not a middlebox capability claim.
/// Length alone cannot distinguish 16KiB Data from a legal padded control.
fn is_h2n_data_envelope(envelope: &[u8], requests: &FaultRequests) -> bool {
    match requests
        .classifier
        .as_ref()
        .expect("DataOnly fault needs a fixture oracle")
        .is_data(envelope)
    {
        Ok(data) => data,
        Err(_) => {
            requests.classifier_errors.fetch_add(1, Ordering::SeqCst);
            // Never discard an unclassified control as though it were Data.
            // The fixture asserts the error counter, so this cannot pass green.
            false
        }
    }
}

/// Maps every H2N downlink endpoint to the same codec used by the Node.
fn carrier_for_downlink_path(path: &str) -> Option<Carrier> {
    match path {
        "/m" => Some(Carrier::Post),
        "/api/events" => Some(Carrier::JsonProfile),
        "/static/app.html" => Some(Carrier::HtmlProfile),
        "/static/app.js" => Some(Carrier::JsProfile),
        "/static/app.css" => Some(Carrier::CssProfile),
        _ => None,
    }
}

/// Decodes exactly one complete, already-delimited SSE event. A framing or
/// decoder error is not safe to relay while the selector is armed.
fn decode_complete_sse_event(event: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut decoder = SseDecoder::new();
    let envelopes = decoder.feed(event).ok()?;
    decoder.finish().ok()?;
    Some(envelopes)
}

/// Applies the length-only H2N selector to one complete SSE event. A valid event
/// carries at most one envelope; ambiguous or malformed events are withheld.
fn data_only_sse_should_forward(event: &[u8], requests: &FaultRequests) -> bool {
    let Some(envelopes) = decode_complete_sse_event(event) else {
        requests
            .sse_data_invalid_events
            .fetch_add(1, Ordering::SeqCst);
        return false;
    };
    if envelopes.len() > 1 {
        requests
            .sse_data_invalid_events
            .fetch_add(1, Ordering::SeqCst);
        return false;
    }
    if envelopes
        .iter()
        .any(|envelope| is_h2n_data_envelope(envelope, requests))
    {
        requests
            .sse_data_filtered_events
            .fetch_add(1, Ordering::SeqCst);
        requests
            .sse_data_filtered_bytes
            .fetch_add(event.len(), Ordering::SeqCst);
        return false;
    }
    requests
        .sse_data_forwarded_events
        .fetch_add(1, Ordering::SeqCst);
    true
}

/// What the fault proxy actually did, for the evidence table.
#[derive(Default)]
pub struct FaultRequests {
    pub classifier: Option<A2Classifier>,
    /// Diagnostic fault variant: keep POST/profile Data while dropping SSE Data.
    /// False preserves every existing DataOnlySseFilter case.
    pub sse_data_only: AtomicBool,
    pub classifier_errors: AtomicUsize,
    pub post: AtomicUsize,
    pub post_data: AtomicUsize,
    pub post_empty: AtomicUsize,
    pub post_faked: AtomicUsize,
    pub post_forwarded: AtomicUsize,
    pub post_stalled: AtomicUsize,
    pub sse: AtomicUsize,
    pub sse_refused: AtomicUsize,
    pub sse_killed_at_fault: AtomicUsize,
    pub websocket: AtomicUsize,
    pub websocket_refused: AtomicUsize,
    /// `/m` answers of the replay fault that carried the captured record.
    pub post_replayed: AtomicUsize,
    /// Bytes of captured record answered as `/m` bodies by the replay fault.
    pub post_replay_bytes: AtomicUsize,
    /// Replay-fault `/m` answers with nothing captured to inject.
    pub post_replay_empty: AtomicUsize,
    /// Non-empty `/m` response bodies the healthy relay observed (POST capture).
    pub response_bodies: AtomicUsize,
    /// Sealed envelopes the capture tap decoded from the relayed SSE stream.
    pub sse_envelopes: AtomicUsize,
    /// `/m` requests answered by the parked-duplicate fault (B-L1).
    pub post_parked: AtomicUsize,
    /// Parked-duplicate `/m` answers that carried the captured record.
    pub post_parked_records: AtomicUsize,
    /// Parked-duplicate `/m` answers with nothing captured to inject.
    pub post_parked_empty: AtomicUsize,
    /// Bytes of captured record answered as `/m` bodies by the parked fault.
    pub post_parked_bytes: AtomicUsize,
    /// Times the established SSE pipe observed the parked fault and stayed
    /// attached instead of being torn down.
    pub sse_parked_at_fault: AtomicUsize,
    /// Downlink bytes the established SSE relayed while the fault was parked.
    pub sse_parked_bytes: AtomicUsize,
    /// Withheld-fresh (R06 residual): `/m` requests answered by the fault.
    pub post_withheld_fault: AtomicUsize,
    /// Withheld-fresh `/m` requests whose body was forwarded to the real Hub.
    pub post_withheld_forwarded: AtomicUsize,
    /// Withheld-fresh `/m` answers that carried a released withheld record.
    pub post_withheld_delivered: AtomicUsize,
    /// Withheld-fresh `/m` answers that carried nothing to release.
    pub post_withheld_empty: AtomicUsize,
    /// Bytes of withheld record answered as `/m` bodies.
    pub post_withheld_bytes: AtomicUsize,
    /// Sealed SSE `data:` events the withheld fault suppressed instead of relaying.
    pub sse_withheld_events: AtomicUsize,
    /// Raw SSE bytes suppressed with those events.
    pub sse_withheld_event_bytes: AtomicUsize,
    /// Downlink bytes the established SSE relayed while the withheld fault ran.
    pub sse_withheld_parked_bytes: AtomicUsize,
    /// Times the established SSE observed the withheld fault and stayed attached.
    pub sse_withheld_parked_at_fault: AtomicUsize,
    /// Sealed envelopes the withheld fault captured out of suppressed SSE events.
    pub withheld_envelopes: AtomicUsize,
    /// Non-empty forwarded `/m` response bodies the withheld fault discarded.
    pub withheld_post_bodies: AtomicUsize,
    /// Complete SSE events suppressed by the TCP-only large-envelope selector.
    pub sse_data_filtered_events: AtomicUsize,
    /// Raw bytes suppressed by the TCP-only large-envelope selector.
    pub sse_data_filtered_bytes: AtomicUsize,
    /// Complete SSE events forwarded unchanged by the selector.
    pub sse_data_forwarded_events: AtomicUsize,
    /// Complete SSE events rejected because the selector could not decode them.
    pub sse_data_invalid_events: AtomicUsize,
    /// Native POST response bodies parsed under the selector.
    pub post_data_filtered_bodies: AtomicUsize,
    /// Large envelopes filtered from native POST responses.
    pub post_data_filtered_envelopes: AtomicUsize,
    /// Native POST responses rejected because their record framing was invalid.
    pub post_data_invalid_responses: AtomicUsize,
    /// Payload-free control envelopes forwarded from native POST responses.
    pub post_data_forwarded_controls: AtomicUsize,
    /// POST responses with unsupported/non-fixed framing (invalid fixture).
    pub post_data_unframed_responses: AtomicUsize,
    /// Complete profile-coded downlink responses examined by the selector.
    pub profile_data_filtered_bodies: AtomicUsize,
    /// Large profile-coded H2N envelopes suppressed by the selector.
    pub profile_data_filtered_envelopes: AtomicUsize,
    /// Control envelopes retained byte-for-byte inside profile responses.
    pub profile_data_forwarded_controls: AtomicUsize,
    /// Profile-coded responses rejected because decoding/framing failed.
    pub profile_data_invalid_responses: AtomicUsize,
    /// Requests routed to a supported profile endpoint while DataOnly was armed.
    pub profile_data_selected_paths: AtomicUsize,
}

impl FaultRequests {
    pub fn snapshot(&self) -> String {
        format!(
            "{{\"post\":{},\"post_data\":{},\"post_empty\":{},\"post_faked\":{},\"post_forwarded\":{},\"post_stalled\":{},\"sse\":{},\"sse_refused\":{},\"sse_killed_at_fault\":{},\"websocket\":{},\"websocket_refused\":{}}}",
            self.post.load(Ordering::SeqCst),
            self.post_data.load(Ordering::SeqCst),
            self.post_empty.load(Ordering::SeqCst),
            self.post_faked.load(Ordering::SeqCst),
            self.post_forwarded.load(Ordering::SeqCst),
            self.post_stalled.load(Ordering::SeqCst),
            self.sse.load(Ordering::SeqCst),
            self.sse_refused.load(Ordering::SeqCst),
            self.sse_killed_at_fault.load(Ordering::SeqCst),
            self.websocket.load(Ordering::SeqCst),
            self.websocket_refused.load(Ordering::SeqCst),
        )
    }

    /// The replay-discriminator counters, kept out of [`Self::snapshot`] so the
    /// frozen Fake200/SilentStall evidence strings stay byte-identical.
    pub fn replay_snapshot(&self) -> String {
        format!(
            "{{\"post_replayed\":{},\"post_replay_bytes\":{},\"post_replay_empty\":{},\"response_bodies\":{},\"sse_envelopes\":{}}}",
            self.post_replayed.load(Ordering::SeqCst),
            self.post_replay_bytes.load(Ordering::SeqCst),
            self.post_replay_empty.load(Ordering::SeqCst),
            self.response_bodies.load(Ordering::SeqCst),
            self.sse_envelopes.load(Ordering::SeqCst),
        )
    }

    /// The attached-carrier (B-L1) counters, kept out of [`Self::snapshot`] for the
    /// same reason: the frozen Fake200/SilentStall evidence strings must not move.
    pub fn parked_snapshot(&self) -> String {
        format!(
            "{{\"post_parked\":{},\"post_parked_records\":{},\"post_parked_empty\":{},\"post_parked_bytes\":{},\"sse_parked_at_fault\":{},\"sse_parked_bytes\":{}}}",
            self.post_parked.load(Ordering::SeqCst),
            self.post_parked_records.load(Ordering::SeqCst),
            self.post_parked_empty.load(Ordering::SeqCst),
            self.post_parked_bytes.load(Ordering::SeqCst),
            self.sse_parked_at_fault.load(Ordering::SeqCst),
            self.sse_parked_bytes.load(Ordering::SeqCst),
        )
    }

    /// The withheld-fresh (R06 residual) counters, kept out of [`Self::snapshot`]
    /// so every frozen Fake200/SilentStall/Replay/parked evidence string stays
    /// byte-identical.
    pub fn withheld_snapshot(&self) -> String {
        format!(
            "{{\"post_withheld_fault\":{},\"post_withheld_forwarded\":{},\"post_withheld_delivered\":{},\"post_withheld_empty\":{},\"post_withheld_bytes\":{},\"sse_withheld_events\":{},\"sse_withheld_event_bytes\":{},\"sse_withheld_parked_bytes\":{},\"sse_withheld_parked_at_fault\":{},\"withheld_envelopes\":{},\"withheld_post_bodies\":{}}}",
            self.post_withheld_fault.load(Ordering::SeqCst),
            self.post_withheld_forwarded.load(Ordering::SeqCst),
            self.post_withheld_delivered.load(Ordering::SeqCst),
            self.post_withheld_empty.load(Ordering::SeqCst),
            self.post_withheld_bytes.load(Ordering::SeqCst),
            self.sse_withheld_events.load(Ordering::SeqCst),
            self.sse_withheld_event_bytes.load(Ordering::SeqCst),
            self.sse_withheld_parked_bytes.load(Ordering::SeqCst),
            self.sse_withheld_parked_at_fault.load(Ordering::SeqCst),
            self.withheld_envelopes.load(Ordering::SeqCst),
            self.withheld_post_bodies.load(Ordering::SeqCst),
        )
    }

    pub fn data_only_snapshot(&self) -> String {
        format!(
            "{{\"sse_data_filtered_events\":{},\"sse_data_filtered_bytes\":{},\"sse_data_forwarded_events\":{},\"sse_data_invalid_events\":{},\"post_data_filtered_bodies\":{},\"post_data_filtered_envelopes\":{},\"post_data_invalid_responses\":{},\"post_data_forwarded_controls\":{},\"post_data_unframed_responses\":{},\"profile_data_filtered_bodies\":{},\"profile_data_filtered_envelopes\":{},\"profile_data_forwarded_controls\":{},\"profile_data_invalid_responses\":{},\"profile_data_selected_paths\":{}}}",
            self.sse_data_filtered_events.load(Ordering::SeqCst),
            self.sse_data_filtered_bytes.load(Ordering::SeqCst),
            self.sse_data_forwarded_events.load(Ordering::SeqCst),
            self.sse_data_invalid_events.load(Ordering::SeqCst),
            self.post_data_filtered_bodies.load(Ordering::SeqCst),
            self.post_data_filtered_envelopes.load(Ordering::SeqCst),
            self.post_data_invalid_responses.load(Ordering::SeqCst),
            self.post_data_forwarded_controls.load(Ordering::SeqCst),
            self.post_data_unframed_responses.load(Ordering::SeqCst),
            self.profile_data_filtered_bodies.load(Ordering::SeqCst),
            self.profile_data_filtered_envelopes.load(Ordering::SeqCst),
            self.profile_data_forwarded_controls.load(Ordering::SeqCst),
            self.profile_data_invalid_responses.load(Ordering::SeqCst),
            self.profile_data_selected_paths.load(Ordering::SeqCst),
        )
    }
}

/// One genuine Hub→Node record the proxy relayed while the carrier was healthy.
///
/// Nothing here is synthesised: `body` is either the relayed `/m` response bytes
/// themselves or the production `post::encode` framing of one relayed SSE
/// envelope, and both hashes are computed over the relayed bytes.
#[derive(Clone, Debug)]
pub struct CapturedRecord {
    /// `sse_envelope` = a sealed session-epoch record relayed on the SSE
    /// downlink; `post_response` = a non-empty `/m` response body relayed to the
    /// client (the bootstrap `AuthOk` in this fixture).
    pub source: &'static str,
    /// Response-body bytes, ready to be answered as the body of a faked `200`.
    pub body: Vec<u8>,
    /// Length of the single envelope the body was framed from, when exactly one.
    pub envelope_len: Option<usize>,
    /// SHA-256 of that envelope, when exactly one.
    pub envelope_sha256: Option<String>,
    /// SHA-256 of `body`.
    pub body_sha256: String,
    /// When the proxy relayed it.
    pub captured_at: Instant,
}

impl CapturedRecord {
    fn from_sse_envelope(envelope: &[u8]) -> Self {
        let framed = post::encode(std::slice::from_ref(&envelope.to_vec()))
            .expect("one relayed envelope always fits the POST framing caps");
        CapturedRecord {
            source: "sse_envelope",
            envelope_len: Some(envelope.len()),
            envelope_sha256: Some(sha256_hex(envelope)),
            body_sha256: sha256_hex(&framed),
            body: framed,
            captured_at: Instant::now(),
        }
    }

    fn from_post_response(body: &[u8]) -> Self {
        let envelope = post::decode(body).ok().and_then(|mut records| {
            if records.len() == 1 {
                Some(records.remove(0))
            } else {
                None
            }
        });
        CapturedRecord {
            source: "post_response",
            envelope_len: envelope.as_ref().map(Vec::len),
            envelope_sha256: envelope.as_ref().map(|record| sha256_hex(record)),
            body_sha256: sha256_hex(body),
            body: body.to_vec(),
            captured_at: Instant::now(),
        }
    }
}

#[derive(Default)]
struct CaptureState {
    post_response: Option<CapturedRecord>,
    sse_envelope: Option<CapturedRecord>,
    /// The withheld-fresh drip supply: every distinct genuine Hub→Node record
    /// this adapter captured and did **not** relay, oldest first.
    withheld: VecDeque<CapturedRecord>,
    /// Body SHA-256 of every record already in `withheld`, so the same genuine
    /// record observed on two carriers (SSE event and forwarded `/m` response)
    /// counts once and can only be dripped once.
    withheld_sha256: BTreeSet<String>,
    /// Every genuine record offered to the withholding tap, distinct or not.
    withheld_seen: usize,
    /// How many drip releases the fixture has granted.
    released: usize,
    /// How many releases a fault `/m` has already answered with.
    delivered: usize,
    /// The most recent record a fault `/m` actually answered with.
    last_delivered: Option<CapturedRecord>,
}

/// The capture/injection slot shared by the fixture and the fault proxy.
///
/// While the fault is `Healthy` the proxy records what it genuinely relays. When
/// the fault becomes `ReplayCaptured` it answers `/m` with the recorded body
/// instead of an empty one. `seed_foreign` lets a test inject a record that is
/// authentic but belongs to another session/epoch.
///
/// `arm_withholding` switches the same tap into the withheld-fresh mode: the tap
/// then *suppresses* genuine records instead of relaying them and hands them to
/// the drip queue, so a fixture can capture a record the Node has never seen and
/// release it back one window at a time.
pub struct ReplayCapture {
    inner: Mutex<CaptureState>,
    capturing: AtomicBool,
    withholding: AtomicBool,
}

impl ReplayCapture {
    pub fn new() -> Arc<Self> {
        Arc::new(ReplayCapture {
            inner: Mutex::new(CaptureState::default()),
            capturing: AtomicBool::new(true),
            withholding: AtomicBool::new(false),
        })
    }

    /// Stops recording. Called before the fault so nothing after it is captured.
    pub fn stop_capturing(&self) {
        self.capturing.store(false, Ordering::SeqCst);
    }

    fn capturing(&self) -> bool {
        self.capturing.load(Ordering::SeqCst)
    }

    /// Arms the withheld-fresh tap: from now on genuine Hub→Node records are
    /// captured into the drip queue instead of being relayed to the Node.
    pub fn arm_withholding(&self) {
        self.withholding.store(true, Ordering::SeqCst);
    }

    /// Whether the withheld-fresh tap is armed.
    pub fn withholding(&self) -> bool {
        self.withholding.load(Ordering::SeqCst)
    }

    /// Grants one drip release: the next fault `/m` may answer with the oldest
    /// withheld record.
    pub fn release_one(&self) {
        let mut state = self.inner.lock().expect("capture lock");
        state.released += 1;
    }

    /// Takes the oldest withheld record for a `/m` answer, if a release is
    /// outstanding. Check and pop happen under one lock, so concurrent `/m`
    /// requests cannot double-spend a release.
    pub fn take_released(&self) -> Option<CapturedRecord> {
        let mut state = self.inner.lock().expect("capture lock");
        if state.delivered >= state.released {
            return None;
        }
        let record = state.withheld.pop_front()?;
        state.delivered += 1;
        state.last_delivered = Some(record.clone());
        Some(record)
    }

    /// Offers one genuine record to the withheld tap.
    ///
    /// Returns `true` when it was admitted to the drip queue (distinct bytes);
    /// the same record seen again on another carrier is counted as a repeat and
    /// not queued twice.
    fn offer_withheld(&self, record: CapturedRecord) -> bool {
        if !self.withholding() {
            return false;
        }
        let mut state = self.inner.lock().expect("capture lock");
        state.withheld_seen += 1;
        if state.withheld_sha256.insert(record.body_sha256.clone()) {
            state.withheld.push_back(record);
            true
        } else {
            false
        }
    }

    /// Every genuine record offered to the withheld tap, distinct or not.
    pub fn withheld_seen(&self) -> usize {
        self.inner.lock().expect("capture lock").withheld_seen
    }

    /// The drip supply: distinct genuine records captured and never relayed.
    pub fn withheld_distinct(&self) -> usize {
        self.inner.lock().expect("capture lock").withheld.len()
    }

    /// Distinct records admitted so far plus the ones already dripped: the total
    /// genuine supply the adapter has captured.
    pub fn withheld_total_distinct(&self) -> usize {
        let state = self.inner.lock().expect("capture lock");
        state.withheld_sha256.len()
    }

    /// Releases granted by the fixture.
    pub fn released(&self) -> usize {
        self.inner.lock().expect("capture lock").released
    }

    /// Releases a fault `/m` has already answered with.
    pub fn delivered(&self) -> usize {
        self.inner.lock().expect("capture lock").delivered
    }

    /// The record the most recent drip actually answered a fault `/m` with.
    pub fn last_delivered(&self) -> Option<CapturedRecord> {
        self.inner
            .lock()
            .expect("capture lock")
            .last_delivered
            .clone()
    }

    /// The oldest withheld record, i.e. the one the next release would drip.
    pub fn oldest_withheld(&self) -> Option<CapturedRecord> {
        self.inner
            .lock()
            .expect("capture lock")
            .withheld
            .front()
            .cloned()
    }

    pub fn sse_envelope(&self) -> Option<CapturedRecord> {
        self.inner
            .lock()
            .expect("capture lock")
            .sse_envelope
            .clone()
    }

    pub fn post_response(&self) -> Option<CapturedRecord> {
        self.inner
            .lock()
            .expect("capture lock")
            .post_response
            .clone()
    }

    /// The record the `ReplayCaptured` fault answers `/m` with: the sealed
    /// session-epoch SSE record when one was relayed, else the relayed `/m` body.
    fn injection(&self) -> Option<CapturedRecord> {
        let state = self.inner.lock().expect("capture lock");
        state
            .sse_envelope
            .clone()
            .or_else(|| state.post_response.clone())
    }

    /// Installs a record that is authentic but not fresh for the session that
    /// will receive it (a previous session/epoch), and stops recording so the
    /// healthy relay cannot overwrite it.
    pub fn seed_foreign(&self, record: CapturedRecord) {
        self.stop_capturing();
        let mut state = self.inner.lock().expect("capture lock");
        state.sse_envelope = Some(record);
    }

    fn store_post_response(&self, body: &[u8]) {
        if body.is_empty() || !self.capturing() {
            return;
        }
        let mut state = self.inner.lock().expect("capture lock");
        if state.post_response.is_none() {
            state.post_response = Some(CapturedRecord::from_post_response(body));
        }
    }

    fn store_sse_envelope(&self, envelope: &[u8]) {
        if envelope.is_empty() || !self.capturing() {
            return;
        }
        let mut state = self.inner.lock().expect("capture lock");
        // The FIRST sealed record is kept: it was relayed early enough that the
        // Node certainly received it and recorded its packet number before the
        // fault, which is what makes the later replay a duplicate rather than a
        // fresh admission.
        if state.sse_envelope.is_none() {
            state.sse_envelope = Some(CapturedRecord::from_sse_envelope(envelope));
        }
    }
}

/// SHA-256 (FIPS 180-4) of `bytes` as lowercase hex.
///
/// Test-only: `wsnet-node` exposes no digest to an integration test and the
/// captured bytes need a stable identity in the evidence, so the whole digest is
/// implemented here and pinned by [`tests::sha256_known_answers`].
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = bytes.to_vec();
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0.iter() {
        let mut schedule = [0u32; 64];
        for (index, word) in schedule.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[index * 4],
                chunk[index * 4 + 1],
                chunk[index * 4 + 2],
                chunk[index * 4 + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = schedule[index - 15].rotate_right(7)
                ^ schedule[index - 15].rotate_right(18)
                ^ (schedule[index - 15] >> 3);
            let s1 = schedule[index - 2].rotate_right(17)
                ^ schedule[index - 2].rotate_right(19)
                ^ (schedule[index - 2] >> 10);
            schedule[index] = schedule[index - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[index - 7])
                .wrapping_add(s1);
        }
        let mut working = state;
        for index in 0..64 {
            let s1 = working[4].rotate_right(6)
                ^ working[4].rotate_right(11)
                ^ working[4].rotate_right(25);
            let choice = (working[4] & working[5]) ^ ((!working[4]) & working[6]);
            let temp1 = working[7]
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(schedule[index]);
            let s0 = working[0].rotate_right(2)
                ^ working[0].rotate_right(13)
                ^ working[0].rotate_right(22);
            let majority =
                (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
            let temp2 = s0.wrapping_add(majority);
            working[7] = working[6];
            working[6] = working[5];
            working[5] = working[4];
            working[4] = working[3].wrapping_add(temp1);
            working[3] = working[2];
            working[2] = working[1];
            working[1] = working[0];
            working[0] = temp1.wrapping_add(temp2);
        }
        for (slot, value) in state.iter_mut().zip(working) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// Starts a loopback proxy in front of `hub` that follows `fault`.
pub async fn joint_carrier_fault_proxy(
    hub: SocketAddr,
    fault: watch::Receiver<CarrierFault>,
    requests: Arc<FaultRequests>,
) -> SocketAddr {
    spawn_joint_carrier_fault_proxy(hub, fault, requests, None).await
}

/// The same proxy with a capture tap: while the fault is `Healthy` it records the
/// genuine Hub→Node bytes it relays and can answer them back under
/// [`CarrierFault::ReplayCaptured`].
pub async fn joint_carrier_fault_proxy_with_capture(
    hub: SocketAddr,
    fault: watch::Receiver<CarrierFault>,
    requests: Arc<FaultRequests>,
    capture: Arc<ReplayCapture>,
) -> SocketAddr {
    spawn_joint_carrier_fault_proxy(hub, fault, requests, Some(capture)).await
}

async fn spawn_joint_carrier_fault_proxy(
    hub: SocketAddr,
    fault: watch::Receiver<CarrierFault>,
    requests: Arc<FaultRequests>,
    capture: Option<Arc<ReplayCapture>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the fault proxy");
    let addr = listener.local_addr().expect("fault proxy address");
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let requests = Arc::clone(&requests);
            let fault = fault.clone();
            let capture = capture.clone();
            tokio::spawn(async move {
                let Some(head) = read_head(&mut client).await else {
                    return;
                };
                let text = String::from_utf8_lossy(&head);
                let first = text.lines().next().unwrap_or_default();
                let path = first
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let mode = *fault.borrow();
                let length = content_length(&head);
                match path.as_str() {
                    "/ws" => {
                        requests.websocket.fetch_add(1, Ordering::SeqCst);
                        if mode != CarrierFault::Healthy {
                            requests.websocket_refused.fetch_add(1, Ordering::SeqCst);
                            refuse(&mut client).await;
                            return;
                        }
                        forward_once(
                            &mut client,
                            hub,
                            &head,
                            length,
                            fault.clone(),
                            false,
                            None,
                            requests.clone(),
                            capture.clone(),
                        )
                        .await;
                    }
                    "/api/stream" => {
                        requests.sse.fetch_add(1, Ordering::SeqCst);
                        if mode != CarrierFault::Healthy {
                            requests.sse_refused.fetch_add(1, Ordering::SeqCst);
                            refuse(&mut client).await;
                            return;
                        }
                        forward_once(
                            &mut client,
                            hub,
                            &head,
                            length,
                            fault.clone(),
                            true,
                            None,
                            requests.clone(),
                            capture.clone(),
                        )
                        .await;
                    }
                    "/m" => {
                        requests.post.fetch_add(1, Ordering::SeqCst);
                        if length.is_some_and(|length| length > 0) {
                            requests.post_data.fetch_add(1, Ordering::SeqCst);
                        } else {
                            requests.post_empty.fetch_add(1, Ordering::SeqCst);
                        }
                        match mode {
                            CarrierFault::Healthy => {
                                requests.post_forwarded.fetch_add(1, Ordering::SeqCst);
                                if capture
                                    .as_ref()
                                    .is_some_and(|capture| capture.withholding())
                                {
                                    // The withheld-fresh tap is armed while the
                                    // carrier is otherwise healthy: the request is
                                    // still forwarded so the Hub keeps producing
                                    // genuine records, but the Hub's own answer is
                                    // withheld too, so no genuine record reaches the
                                    // Node on any carrier and every captured packet
                                    // number stays unseen.
                                    let request_body = read_body(&mut client, length).await;
                                    let _ = forward_discard(
                                        hub,
                                        &head,
                                        &request_body,
                                        capture.as_deref(),
                                        &requests,
                                    )
                                    .await;
                                    let _ = client
                                        .write_all(
                                            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                                        )
                                        .await;
                                    let _ = client.flush().await;
                                } else {
                                    forward_once(
                                        &mut client,
                                        hub,
                                        &head,
                                        length,
                                        fault.clone(),
                                        false,
                                        Some(Carrier::Post),
                                        requests.clone(),
                                        capture.clone(),
                                    )
                                    .await;
                                }
                            }
                            CarrierFault::Fake200 => {
                                requests.post_faked.fetch_add(1, Ordering::SeqCst);
                                consume_body(&mut client, length).await;
                                let _ = client
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = client.flush().await;
                            }
                            CarrierFault::ReplayCaptured => {
                                // The discriminator: the same `200` shape as
                                // Fake200, but its body is a record the proxy
                                // genuinely relayed from the Hub while healthy.
                                requests.post_faked.fetch_add(1, Ordering::SeqCst);
                                consume_body(&mut client, length).await;
                                let body = capture
                                    .as_ref()
                                    .and_then(|capture| capture.injection())
                                    .map(|record| record.body)
                                    .unwrap_or_default();
                                if body.is_empty() {
                                    requests.post_replay_empty.fetch_add(1, Ordering::SeqCst);
                                } else {
                                    requests.post_replayed.fetch_add(1, Ordering::SeqCst);
                                    requests
                                        .post_replay_bytes
                                        .fetch_add(body.len(), Ordering::SeqCst);
                                }
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = client.write_all(head.as_bytes()).await;
                                let _ = client.write_all(&body).await;
                                let _ = client.flush().await;
                            }
                            CarrierFault::ParkedDuplicate => {
                                // B-L1: the same captured same-session record as the
                                // replay discriminator, answered while the carriers
                                // stay attached. The request is consumed and never
                                // forwarded, so the Hub never sees the Node's `Ping`
                                // and therefore never produces a fresh record either.
                                requests.post_parked.fetch_add(1, Ordering::SeqCst);
                                consume_body(&mut client, length).await;
                                let body = capture
                                    .as_ref()
                                    .and_then(|capture| capture.injection())
                                    .map(|record| record.body)
                                    .unwrap_or_default();
                                if body.is_empty() {
                                    requests.post_parked_empty.fetch_add(1, Ordering::SeqCst);
                                } else {
                                    requests.post_parked_records.fetch_add(1, Ordering::SeqCst);
                                    requests
                                        .post_parked_bytes
                                        .fetch_add(body.len(), Ordering::SeqCst);
                                }
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = client.write_all(head.as_bytes()).await;
                                let _ = client.write_all(&body).await;
                                let _ = client.flush().await;
                            }
                            CarrierFault::SilentStall => {
                                requests.post_stalled.fetch_add(1, Ordering::SeqCst);
                                consume_body(&mut client, length).await;
                                // Hold the socket and never answer: the peer's own
                                // deadline is the only thing that can end this.
                                tokio::time::sleep(Duration::from_secs(3600)).await;
                            }
                            CarrierFault::DataOnlySseFilter => {
                                requests.post_withheld_fault.fetch_add(1, Ordering::SeqCst);
                                requests
                                    .post_withheld_forwarded
                                    .fetch_add(1, Ordering::SeqCst);
                                forward_once(
                                    &mut client,
                                    hub,
                                    &head,
                                    length,
                                    fault.clone(),
                                    false,
                                    Some(Carrier::Post),
                                    requests.clone(),
                                    capture.clone(),
                                )
                                .await;
                            }
                            CarrierFault::WithheldFresh => {
                                // R06 residual: the exchange itself still succeeds and
                                // the request is still forwarded to the real Hub, so the
                                // Hub stays healthy and keeps emitting genuine records
                                // that the SSE half withholds. Nothing is relayed back
                                // to the Node until the fixture releases one withheld
                                // record; with nothing released this is the bodyless
                                // `200` of `Fake200`, which is what lets the Node's own
                                // black-hole clock declare the natural `Degraded`.
                                requests.post_withheld_fault.fetch_add(1, Ordering::SeqCst);
                                let request_body = read_body(&mut client, length).await;
                                if forward_discard(
                                    hub,
                                    &head,
                                    &request_body,
                                    capture.as_deref(),
                                    &requests,
                                )
                                .await
                                {
                                    requests
                                        .post_withheld_forwarded
                                        .fetch_add(1, Ordering::SeqCst);
                                }
                                let released =
                                    capture.as_ref().and_then(|capture| capture.take_released());
                                let body = released.map(|record| record.body).unwrap_or_default();
                                if body.is_empty() {
                                    requests.post_withheld_empty.fetch_add(1, Ordering::SeqCst);
                                } else {
                                    requests
                                        .post_withheld_delivered
                                        .fetch_add(1, Ordering::SeqCst);
                                    requests
                                        .post_withheld_bytes
                                        .fetch_add(body.len(), Ordering::SeqCst);
                                }
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = client.write_all(head.as_bytes()).await;
                                let _ = client.write_all(&body).await;
                                let _ = client.flush().await;
                            }
                        }
                    }
                    _ if carrier_for_downlink_path(&path).is_some() => {
                        let carrier =
                            carrier_for_downlink_path(&path).expect("matched profile path");
                        let filter = (mode == CarrierFault::DataOnlySseFilter).then_some(carrier);
                        if filter.is_some() {
                            requests
                                .profile_data_selected_paths
                                .fetch_add(1, Ordering::SeqCst);
                        }
                        forward_once(
                            &mut client,
                            hub,
                            &head,
                            length,
                            fault.clone(),
                            false,
                            filter,
                            requests.clone(),
                            capture.clone(),
                        )
                        .await;
                    }
                    _ => {
                        refuse(&mut client).await;
                    }
                }
            });
        }
    });
    addr
}

// Decode HTTP chunk framing before editing SSE events. Dropping raw SSE bytes
// inside an unchanged HTTP chunk would corrupt the chunk length and kill a
// supposedly healthy control carrier. The client side is close-delimited SSE.
async fn chunk_line<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    for _ in 0..1024 {
        line.push(reader.read_u8().await?);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "fixture HTTP chunk line too long",
    ))
}

async fn chunk_payload<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<Vec<u8>>> {
    let line = chunk_line(reader).await?;
    let size = std::str::from_utf8(&line)
        .ok()
        .and_then(|line| usize::from_str_radix(line.split(';').next()?.trim(), 16).ok())
        .filter(|size| *size <= wsnet_limits::MAX_HTTP_BODY)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid fixture chunk size",
            )
        })?;
    if size == 0 {
        for _ in 0..64 {
            if chunk_line(reader).await?.is_empty() {
                return Ok(None);
            }
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "too many fixture trailers",
        ));
    }
    let mut payload = vec![0; size];
    reader.read_exact(&mut payload).await?;
    let mut end = [0; 2];
    reader.read_exact(&mut end).await?;
    if end != *b"\r\n" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid fixture chunk ending",
        ));
    }
    Ok(Some(payload))
}

async fn forward_oracle_sse(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    head: &[u8],
    fault: watch::Receiver<CarrierFault>,
    requests: &FaultRequests,
) {
    let text = String::from_utf8_lossy(head);
    let chunked = text.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let mut output = String::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        if line.split_once(':').is_some_and(|(key, _)| {
            ["transfer-encoding", "content-length", "connection"]
                .iter()
                .any(|name| key.eq_ignore_ascii_case(name))
        }) {
            continue;
        }
        output.push_str(line);
        output.push_str("\r\n");
    }
    output.push_str("connection: close\r\n\r\n");
    if client.write_all(output.as_bytes()).await.is_err() {
        return;
    }
    let mut reader = tokio::io::BufReader::new(upstream);
    let mut pending = Vec::new();
    loop {
        let payload = if chunked {
            match chunk_payload(&mut reader).await {
                Ok(Some(payload)) => payload,
                Ok(None) => break,
                Err(_) => {
                    requests
                        .sse_data_invalid_events
                        .fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
        } else {
            let mut bytes = vec![0; 8192];
            match reader.read(&mut bytes).await {
                Ok(0) => break,
                Ok(size) => {
                    bytes.truncate(size);
                    bytes
                }
                Err(_) => return,
            }
        };
        pending.extend_from_slice(&payload);
        if pending.len() > wsnet_limits::MAX_HTTP_BODY {
            requests
                .sse_data_invalid_events
                .fetch_add(1, Ordering::SeqCst);
            return;
        }
        while let Some(end) = sse_event_end(&pending) {
            let event: Vec<_> = pending.drain(..end).collect();
            let mode = *fault.borrow();
            if !matches!(
                mode,
                CarrierFault::Healthy | CarrierFault::DataOnlySseFilter
            ) {
                return;
            }
            if (mode == CarrierFault::Healthy || data_only_sse_should_forward(&event, requests))
                && client.write_all(&event).await.is_err()
            {
                return;
            }
        }
    }
    if !pending.is_empty() {
        requests
            .sse_data_invalid_events
            .fetch_add(1, Ordering::SeqCst);
    }
}

/// Relays one request to the real Hub.
///
/// `stream` selects the long-lived SSE shape: that pipe is torn down the moment
/// the fault is raised, so the Hub sees its owner released and its own grace can
/// retire the target socket.
#[allow(clippy::too_many_arguments)]
async fn forward_once(
    client: &mut TcpStream,
    hub: SocketAddr,
    head: &[u8],
    length: Option<usize>,
    mut fault: watch::Receiver<CarrierFault>,
    stream: bool,
    downlink_carrier: Option<Carrier>,
    requests: Arc<FaultRequests>,
    capture: Option<Arc<ReplayCapture>>,
) {
    let Ok(mut upstream) = TcpStream::connect(hub).await else {
        return;
    };
    if upstream.write_all(head).await.is_err() {
        return;
    }
    let path = String::from_utf8_lossy(head)
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let request_carrier = carrier_for_downlink_path(&path);
    // An already in-flight healthy poll must also filter its response if the
    // fault is armed while it waits upstream.
    let downlink_carrier = downlink_carrier.or(request_carrier);
    let mut auth_record = None;
    if let Some(length) = length {
        let mut body = vec![0u8; length];
        if client.read_exact(&mut body).await.is_err() || upstream.write_all(&body).await.is_err() {
            return;
        }
        if let (Some(oracle), Some(carrier)) = (requests.classifier.as_ref(), request_carrier) {
            if let Ok(records) = carrier.decode(&body) {
                for bytes in records {
                    if let Ok(record) = Record::decode(&bytes) {
                        if record.kind == MessageKind::Auth {
                            if oracle.observe_auth(&record).is_err() {
                                requests.classifier_errors.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            auth_record = Some(record);
                        }
                    }
                }
            }
        }
    }
    if upstream.flush().await.is_err() {
        return;
    }
    let Some(response_head) = read_head(&mut upstream).await else {
        return;
    };
    if stream && requests.classifier.is_some() {
        forward_oracle_sse(client, &mut upstream, &response_head, fault, &requests).await;
        return;
    }
    if stream && client.write_all(&response_head).await.is_err() {
        return;
    }
    if stream {
        match capture {
            // Captureless mode still uses the same event boundary and selector when
            // the data-only fault is armed. Other faults keep the old transparent
            // relay/tear-down behavior.
            None => {
                let mut chunk = [0u8; 8192];
                let mode_probe = fault.clone();
                let mut mode = *mode_probe.borrow();
                let mut pending = Vec::new();
                loop {
                    tokio::select! {
                        read = upstream.read(&mut chunk) => match read {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                pending.extend_from_slice(&chunk[..read]);
                                let mut relayed = Vec::new();
                                while let Some(end) = sse_event_end(&pending) {
                                    let event: Vec<u8> = pending.drain(..end).collect();
                                    if mode != CarrierFault::DataOnlySseFilter
                                        || data_only_sse_should_forward(&event, &requests)
                                    {
                                        relayed.extend_from_slice(&event);
                                    }
                                }
                                if !relayed.is_empty() && client.write_all(&relayed).await.is_err() {
                                    break;
                                }
                            }
                        },
                        changed = fault.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            mode = *mode_probe.borrow();
                            if mode != CarrierFault::DataOnlySseFilter {
                                requests.sse_killed_at_fault.fetch_add(1, Ordering::SeqCst);
                                // All non-data-only faults still tear down the established
                                // subscription as soon as the fault is raised.
                                break;
                            }
                        }
                    }
                }
                if !pending.is_empty() {
                    if mode == CarrierFault::DataOnlySseFilter {
                        requests
                            .sse_data_invalid_events
                            .fetch_add(1, Ordering::SeqCst);
                    } else {
                        let _ = client.write_all(&pending).await;
                    }
                }
            }
            // Capture tap: the relayed bytes are identical (the tap only watches
            // them), and the same watch change still kills the subscription. An
            // SSE request has no client body after `GET`, so only the downlink
            // direction is pumped here.
            Some(capture) => {
                let mut decoder = SseDecoder::new();
                let mut chunk = [0u8; 8192];
                // A second receiver used only to *read* the current mode: reading
                // through `fault` inside a `select!` arm would need a borrow that the
                // `fault.changed()` future still holds.
                let mode_probe = fault.clone();
                // The request was accepted while the carrier was healthy, so that is
                // the mode this pipe starts in.
                let mut mode = *mode_probe.borrow();
                // Bytes of the downlink that are a complete-or-partial SSE event
                // while the withheld-fresh tap is armed. Only used in that mode, so
                // every other fault still relays chunk-for-chunk byte-for-byte.
                let mut withheld_pending: Vec<u8> = Vec::new();
                loop {
                    tokio::select! {
                        read = upstream.read(&mut chunk) => match read {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if mode == CarrierFault::ParkedDuplicate {
                                    // B-L1: the fault leaves this pipe attached and
                                    // relays whatever the Hub still sends (its own
                                    // keep-alive comments). Counting the bytes is what
                                    // shows it stayed alive rather than being torn down,
                                    // and no sealed record is relayed while parked.
                                    requests.sse_parked_bytes.fetch_add(read, Ordering::SeqCst);
                                }
                                if mode == CarrierFault::WithheldFresh {
                                    requests
                                        .sse_withheld_parked_bytes
                                        .fetch_add(read, Ordering::SeqCst);
                                }
                                if capture.capturing() {
                                    if let Ok(envelopes) = decoder.feed(&chunk[..read]) {
                                        for envelope in envelopes {
                                            requests.sse_envelopes.fetch_add(1, Ordering::SeqCst);
                                            capture.store_sse_envelope(&envelope);
                                        }
                                    }
                                }
                                // R06 residual: while the withheld-fresh tap is armed
                                // (and only then) the relay is reframed one SSE event at
                                // a time so sealed records can be suppressed and kept.
                                let reframe = (capture.withholding()
                                    && matches!(mode, CarrierFault::Healthy | CarrierFault::WithheldFresh))
                                    || mode == CarrierFault::DataOnlySseFilter;
                                if !reframe {
                                    if client.write_all(&chunk[..read]).await.is_err() {
                                        break;
                                    }
                                } else {
                                    withheld_pending.extend_from_slice(&chunk[..read]);
                                    let mut relayed: Vec<u8> = Vec::new();
                                    while let Some(end) = sse_event_end(&withheld_pending) {
                                        let event: Vec<u8> =
                                            withheld_pending.drain(..end).collect();
                                        if mode == CarrierFault::DataOnlySseFilter {
                                            if data_only_sse_should_forward(&event, &requests) {
                                                relayed.extend_from_slice(&event);
                                            }
                                        } else if sse_event_has_data(&event) {
                                            requests.sse_withheld_events.fetch_add(1, Ordering::SeqCst);
                                            requests.sse_withheld_event_bytes.fetch_add(event.len(), Ordering::SeqCst);
                                            if let Ok(envelopes) = SseDecoder::new().feed(&event) {
                                                for envelope in envelopes {
                                                    requests.withheld_envelopes.fetch_add(1, Ordering::SeqCst);
                                                    capture.offer_withheld(CapturedRecord::from_sse_envelope(&envelope));
                                                }
                                            }
                                        } else {
                                            relayed.extend_from_slice(&event);
                                        }
                                    }
                                    if !relayed.is_empty()
                                        && client.write_all(&relayed).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        },
                        _ = fault.changed() => {
                            mode = *mode_probe.borrow();
                            if matches!(
                                mode,
                                CarrierFault::ParkedDuplicate
                                    | CarrierFault::WithheldFresh
                                    | CarrierFault::DataOnlySseFilter
                            ) {
                                // These modes keep the established subscription attached:
                                // ParkedDuplicate/WithheldFresh observe its liveness, while
                                // DataOnlySseFilter must inspect and suppress complete Data
                                // events without making capture presence a behavior switch.
                                if mode == CarrierFault::ParkedDuplicate {
                                    requests.sse_parked_at_fault.fetch_add(1, Ordering::SeqCst);
                                } else if mode == CarrierFault::WithheldFresh {
                                    requests
                                        .sse_withheld_parked_at_fault
                                        .fetch_add(1, Ordering::SeqCst);
                                }
                            } else {
                                // Fake200/SilentStall/ReplayCaptured tear the established
                                // subscription down; returning to Healthy releases a parked
                                // generation after the Node has retired the session.
                                requests.sse_killed_at_fault.fetch_add(1, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }
            }
        }
        return;
    }
    match content_length(&response_head) {
        Some(length) => {
            let mut body = vec![0u8; length];
            if upstream.read_exact(&mut body).await.is_ok() {
                if let Some(auth) = auth_record.as_ref() {
                    let oracle = requests
                        .classifier
                        .as_ref()
                        .expect("observed Auth has oracle");
                    let response = request_carrier
                        .and_then(|carrier| carrier.decode(&body).ok())
                        .and_then(|records| {
                            records.into_iter().find_map(|bytes| {
                                Record::decode(&bytes)
                                    .ok()
                                    .filter(|record| record.kind == MessageKind::AuthOk)
                            })
                        });
                    if response
                        .as_ref()
                        .is_none_or(|reply| oracle.observe_authok(auth, reply).is_err())
                    {
                        requests.classifier_errors.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    // Bootstrap is unsealed and was authenticated above. Never run
                    // it through the sealed H2N classifier, including on reconnect.
                    if client.write_all(&response_head).await.is_ok() {
                        let _ = client.write_all(&body).await;
                        let _ = client.flush().await;
                    }
                    return;
                }
                let filter_carrier = downlink_carrier.filter(|_| {
                    *fault.borrow() == CarrierFault::DataOnlySseFilter
                        && !requests.sse_data_only.load(Ordering::SeqCst)
                });
                if let Some(carrier) = filter_carrier {
                    let profile = !matches!(carrier, Carrier::Post);
                    if profile {
                        requests
                            .profile_data_filtered_bodies
                            .fetch_add(1, Ordering::SeqCst);
                    } else {
                        requests
                            .post_data_filtered_bodies
                            .fetch_add(1, Ordering::SeqCst);
                    }
                    match carrier.decode(&body) {
                        Ok(envelopes) => {
                            let mut kept = Vec::with_capacity(envelopes.len());
                            for envelope in envelopes {
                                if is_h2n_data_envelope(&envelope, &requests) {
                                    if profile {
                                        requests
                                            .profile_data_filtered_envelopes
                                            .fetch_add(1, Ordering::SeqCst);
                                    } else {
                                        requests
                                            .post_data_filtered_envelopes
                                            .fetch_add(1, Ordering::SeqCst);
                                    }
                                } else {
                                    if profile {
                                        requests
                                            .profile_data_forwarded_controls
                                            .fetch_add(1, Ordering::SeqCst);
                                    } else {
                                        requests
                                            .post_data_forwarded_controls
                                            .fetch_add(1, Ordering::SeqCst);
                                    }
                                    kept.push(envelope);
                                }
                            }
                            let filtered = match carrier.encode(&kept) {
                                Ok(bytes) => bytes,
                                Err(_) => {
                                    if profile {
                                        requests
                                            .profile_data_invalid_responses
                                            .fetch_add(1, Ordering::SeqCst);
                                    } else {
                                        requests
                                            .post_data_invalid_responses
                                            .fetch_add(1, Ordering::SeqCst);
                                    }
                                    return;
                                }
                            };
                            let Some(head) = replace_content_length(&response_head, filtered.len())
                            else {
                                if profile {
                                    requests
                                        .profile_data_invalid_responses
                                        .fetch_add(1, Ordering::SeqCst);
                                } else {
                                    requests
                                        .post_data_unframed_responses
                                        .fetch_add(1, Ordering::SeqCst);
                                }
                                return;
                            };
                            if client.write_all(&head).await.is_err() {
                                return;
                            }
                            let _ = client.write_all(&filtered).await;
                            let _ = client.flush().await;
                            return;
                        }
                        Err(_) => {
                            if profile {
                                requests
                                    .profile_data_invalid_responses
                                    .fetch_add(1, Ordering::SeqCst);
                            } else {
                                requests
                                    .post_data_invalid_responses
                                    .fetch_add(1, Ordering::SeqCst);
                            }
                            // A malformed response cannot bypass the selector by
                            // falling back to transparent forwarding.
                            return;
                        }
                    }
                } else if client.write_all(&response_head).await.is_err() {
                    return;
                }
                if let Some(capture) = capture.as_ref() {
                    if capture.capturing() && !body.is_empty() {
                        requests.response_bodies.fetch_add(1, Ordering::SeqCst);
                        capture.store_post_response(&body);
                    }
                }
                let _ = client.write_all(&body).await;
                let _ = client.flush().await;
            }
        }
        None => {
            let filter_response = downlink_carrier.is_some()
                && *fault.borrow() == CarrierFault::DataOnlySseFilter
                && !requests.sse_data_only.load(Ordering::SeqCst);
            if filter_response {
                if downlink_carrier.is_some_and(|carrier| !matches!(carrier, Carrier::Post)) {
                    requests
                        .profile_data_invalid_responses
                        .fetch_add(1, Ordering::SeqCst);
                } else {
                    requests
                        .post_data_unframed_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                // Unsupported response framing is invalid under the selector;
                // never fall back to a transparent byte relay.
                return;
            }
            if !stream && client.write_all(&response_head).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
        }
    }
}

async fn consume_body(client: &mut TcpStream, length: Option<usize>) {
    if let Some(length) = length {
        let mut body = vec![0u8; length];
        let _ = client.read_exact(&mut body).await;
    }
}

/// Reads one bounded request body into memory so it can be forwarded verbatim.
async fn read_body(client: &mut TcpStream, length: Option<usize>) -> Vec<u8> {
    match length {
        Some(length) => {
            let mut body = vec![0u8; length];
            if client.read_exact(&mut body).await.is_ok() {
                body
            } else {
                Vec::new()
            }
        }
        None => Vec::new(),
    }
}

/// Forwards one request to the real Hub and throws the answer away.
///
/// This is what keeps the Hub healthy while the Node is lied to: the Hub sees
/// the Node's own sealed traffic (its keepalives included) and keeps producing
/// genuine same-session records. A non-empty response body is itself a genuine
/// Hub→Node record that this adapter withholds, so it is offered to the tap
/// before being discarded. The forward is bounded so a silent Hub cannot wedge
/// the fixture.
async fn forward_discard(
    hub: SocketAddr,
    head: &[u8],
    body: &[u8],
    capture: Option<&ReplayCapture>,
    requests: &FaultRequests,
) -> bool {
    let attempt = async {
        let mut upstream = TcpStream::connect(hub).await.ok()?;
        upstream.write_all(head).await.ok()?;
        if !body.is_empty() {
            upstream.write_all(body).await.ok()?;
        }
        upstream.flush().await.ok()?;
        let response_head = read_head(&mut upstream).await?;
        if let Some(length) = content_length(&response_head) {
            let mut discarded = vec![0u8; length];
            if upstream.read_exact(&mut discarded).await.is_ok() && !discarded.is_empty() {
                if let Some(capture) = capture {
                    if capture.withholding() {
                        requests.withheld_post_bodies.fetch_add(1, Ordering::SeqCst);
                        capture.offer_withheld(CapturedRecord::from_post_response(&discarded));
                    }
                }
            }
        }
        Some(())
    };
    tokio::time::timeout(Duration::from_secs(5), attempt)
        .await
        .is_ok_and(|result| result.is_some())
}

/// Index just past the first complete SSE event terminator (`\n\n` or `\r\n\r\n`).
fn sse_event_end(buffer: &[u8]) -> Option<usize> {
    let mut index = 0usize;
    while index < buffer.len() {
        match buffer[index] {
            b'\n' if buffer.get(index + 1) == Some(&b'\n') => return Some(index + 2),
            b'\r'
                if buffer.get(index + 1) == Some(&b'\n')
                    && buffer.get(index + 2) == Some(&b'\r')
                    && buffer.get(index + 3) == Some(&b'\n') =>
            {
                return Some(index + 4)
            }
            _ => index += 1,
        }
    }
    None
}

/// Whether a complete SSE event block carries a `data:` field, i.e. a sealed
/// record rather than a comment such as `: keep-alive`.
fn sse_event_has_data(event: &[u8]) -> bool {
    event
        .split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(b"data:"))
}

async fn refuse(client: &mut TcpStream) {
    let _ = client
        .write_all(
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .await;
    let _ = client.flush().await;
}

async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }
    Some(head)
}

fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().ok();
        }
    }
    None
}

/// Reframe an already-decoded fixed-length POST response without touching any
/// surviving sealed-envelope bytes. Transfer-Encoding/chunked responses are
/// intentionally not guessed or rewritten; those make this fixture invalid.
fn replace_content_length(head: &[u8], length: usize) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(head).ok()?;
    if text.split("\r\n").any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    }) {
        return None;
    }
    let mut output = Vec::with_capacity(head.len() + 32);
    for line in text.trim_end_matches("\r\n").split("\r\n") {
        let is_length = line
            .split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        if !is_length {
            output.extend_from_slice(line.as_bytes());
            output.extend_from_slice(b"\r\n");
        }
    }
    output.extend_from_slice(format!("content-length: {length}\r\n\r\n").as_bytes());
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_data_selector_preserves_maximum_padded_controls_on_every_profile() {
        use wsnet_crypto::{seal, Direction, EnvelopeContext, PacketNoAllocator, Psk};
        use wsnet_protocol::Canonical;
        use wsnet_session::{auth_mac, authok_mac, session_keys, AuthFields, AuthOkFields};

        let psk = Psk::from_bytes([0x5a; 32]);
        let auth = AuthFields {
            version: 1,
            hub_id: "fixture-hub".into(),
            key_id: "fixture-key".into(),
            node_id: "fixture-node".into(),
            attempt_id: [1; 16],
            candidate_group_id: [2; 16],
            ts: 1000,
            nonce: [3; 32],
            capabilities: vec![],
        };
        let auth_mac = auth_mac(&psk, &auth);
        let auth_record = Record::new(MessageKind::Auth, auth.to_canonical(&auth_mac));
        let authok = AuthOkFields {
            attempt_id: auth.attempt_id,
            capabilities: vec![],
            expires_at: 2000,
            server_nonce: [4; 32],
            session_epoch: [5; 16],
            session_id: [6; 16],
        };
        let ok_mac = authok_mac(&psk, &auth_mac, &authok);
        let ok_record = Record::new(MessageKind::AuthOk, authok.to_canonical(&ok_mac));
        let oracle = A2Classifier::new([0x5a; 32]);
        oracle.observe_auth(&auth_record).unwrap();
        oracle.observe_authok(&auth_record, &ok_record).unwrap();
        let keys = session_keys(&psk, &auth, &authok);
        let ctx = EnvelopeContext::new(&auth.hub_id, authok.session_id, authok.session_epoch);
        let numbers = PacketNoAllocator::new();
        let mut control = Record::new(MessageKind::Ping, Canonical::empty_object());
        control.padding_len = wsnet_limits::MAX_PADDING as u16;
        let data = Record::with_payload(
            MessageKind::Data,
            Canonical::empty_object(),
            vec![7; 15 * 1024],
        );
        let sealed = |record: &Record| {
            seal(
                keys.message_key(Direction::ServerToClient),
                &ctx,
                Direction::ServerToClient,
                numbers.allocate().unwrap(),
                &record.encode().unwrap(),
            )
            .unwrap()
        };
        let control = sealed(&control);
        let data = sealed(&data);
        assert!(data.len() < control.len());
        assert!(
            data.len() <= H2N_CONTROL_ENVELOPE_MAX,
            "old length-only selection misses this real Data"
        );
        let requests = FaultRequests {
            classifier: Some(oracle.clone()),
            ..FaultRequests::default()
        };
        for carrier in [
            Carrier::Post,
            Carrier::JsonProfile,
            Carrier::HtmlProfile,
            Carrier::JsProfile,
            Carrier::CssProfile,
        ] {
            let body = carrier.encode(&[control.clone(), data.clone()]).unwrap();
            let records = carrier.decode(&body).unwrap();
            let kept: Vec<_> = records
                .into_iter()
                .filter(|record| !is_h2n_data_envelope(record, &requests))
                .collect();
            assert_eq!(kept, vec![control.clone()], "profile {carrier:?}");
            assert_eq!(
                carrier.decode(&carrier.encode(&kept).unwrap()).unwrap(),
                kept
            );
        }
        let control_event = wsnet_transport::sse::encode(std::slice::from_ref(&control)).unwrap();
        let data_event = wsnet_transport::sse::encode(std::slice::from_ref(&data)).unwrap();
        assert!(data_only_sse_should_forward(&control_event, &requests));
        assert!(!data_only_sse_should_forward(&data_event, &requests));
        assert_eq!(requests.sse_data_filtered_events.load(Ordering::SeqCst), 1);
        assert_eq!(requests.classifier_errors.load(Ordering::SeqCst), 0);
        assert!(
            oracle.is_data(&data).unwrap(),
            "classification must not consume replay state"
        );
        let mut tampered = data;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(oracle.is_data(&tampered).is_err());
    }

    #[tokio::test]
    async fn sse_http_chunks_are_decoded_before_event_filtering() {
        let events = b"data: AQID\n\ndata: BAUG\n\n";
        // Two events coalesced into one HTTP chunk, with an extension and trailer.
        let wire = format!(
            "{:x};fixture=1\r\n{}\r\n0\r\nx-fixture: end\r\n\r\n",
            events.len(),
            std::str::from_utf8(events).unwrap()
        );
        let mut reader = wire.as_bytes();
        let decoded = chunk_payload(&mut reader).await.unwrap().unwrap();
        assert_eq!(decoded, events);
        assert_eq!(
            SseDecoder::new().feed(&decoded).unwrap(),
            vec![vec![1, 2, 3], vec![4, 5, 6]]
        );
        assert_eq!(chunk_payload(&mut reader).await.unwrap(), None);
        let mut invalid: &[u8] = b"1\r\naXX";
        assert!(chunk_payload(&mut invalid).await.is_err());
    }

    /// The capture evidence claims a SHA-256, so the digest itself is pinned
    /// against the FIPS 180-4 vectors.
    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// The withheld-fresh reframer is what decides which downlink bytes reach the
    /// Node, so its event framing is pinned here: the production encoder's
    /// `data: <base64>\n\n`, the Hub's `: keep-alive\n\n` comment, CRLF framing,
    /// and an event split across two chunks.
    #[test]
    fn withheld_reframer_finds_event_boundaries() {
        let sealed = b"data: AQID\n\n".to_vec();
        assert_eq!(sse_event_end(&sealed), Some(sealed.len()));
        assert!(sse_event_has_data(&sealed));

        let comment = b": keep-alive\n\n";
        assert_eq!(sse_event_end(comment), Some(comment.len()));
        assert!(!sse_event_has_data(comment));

        let crlf = b": connected\r\n\r\ndata: AQID\r\n\r\n";
        assert_eq!(sse_event_end(crlf), Some(15));
        assert_eq!(sse_event_end(&crlf[15..]), Some(14));
        assert!(sse_event_has_data(&crlf[15..]));

        // A chunk boundary inside an event must not dispatch a partial record.
        let mut pending = b"data: AQ".to_vec();
        assert_eq!(sse_event_end(&pending), None);
        pending.extend_from_slice(b"ID\n\n");
        assert_eq!(sse_event_end(&pending), Some(pending.len()));

        // Two events in one chunk: only the first is complete.
        let two = b"data: AQID\n\ndata: BAUG\n\n";
        assert_eq!(sse_event_end(two), Some(12));
        assert_eq!(sse_event_end(&two[12..]), Some(12));
    }
}
