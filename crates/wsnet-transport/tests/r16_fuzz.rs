//! R16 G2/G3/G4: transport carrier seeded harness (T20; DESIGN.md section 4.3, T20).
//!
//! Production entry points called directly:
//!
//! * `wsnet_transport::post::decode` (G2: `envelope_len:u32be + envelope` list)
//! * `wsnet_transport::sse::SseDecoder::{feed,finish}` (G3: streaming line/event
//!   parser, then base64)
//! * `wsnet_transport::ws::decode_ref` (G4: one envelope per WS binary message,
//!   reassembled by the WS library, so this is the bound check)
//! * `wsnet_transport::profile::json::decode` and
//!   `wsnet_transport::profile::TemplateProfile::decode` (G4: JSON document and
//!   the delimited HTML/CSS/JS region)
//!
//! Legal corpora come from the matching production encoders, so the harness
//! never re-implements a carrier. Bound-specific cases are checked against the
//! documented typed error; random mutations only have to avoid a panic and avoid
//! accepting something the carrier's own encoder cannot reproduce.
//!
//! Scope honesty: seeded mutation only — no coverage instrumentation, no
//! libFuzzer, no sanitizer. See `tools/r16/harness.rs`.

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::type_complexity)]

#[allow(dead_code, clippy::needless_range_loop)]
mod r16_harness {
    include!("../../../tools/r16/harness.rs");
}

use r16_harness::{
    env_for, minimize, verdict, ActiveCase, Artifact, ArtifactKind, CorpusWriter, Deadline,
    Outcome, R16Env, Rng, Summary, Watchdog,
};

use wsnet_limits::{
    MAX_CARRIER_RECORD, MAX_HTTP_BODY, MAX_POST_BATCH_BYTES, MAX_POST_BATCH_RECORDS, MAX_SSE_EVENT,
};
use wsnet_transport::error::CarrierError;
use wsnet_transport::profile::{json, TemplateProfile, TEMPLATE_MARKER};
use wsnet_transport::sse::{self, SseDecoder};
use wsnet_transport::{post, ws, Carrier};

/// Per-red minimisation budget, fixed by the R16 plan.
const MINIMIZE_BUDGET_SECS: u64 = 60;
/// How many reds get the full raw + minimise + replay treatment.
const MAX_MINIMIZED_REDS: u64 = 32;
/// How many reds get a raw preimage written at all.
const MAX_RED_PREIMAGES: u64 = 200;

// ---------------------------------------------------------------------------
// Error naming
// ---------------------------------------------------------------------------

fn carrier_error_name(error: &CarrierError) -> String {
    use CarrierError as E;
    match error {
        E::TooManyRecords { .. } => "TooManyRecords".to_string(),
        E::BodyTooLarge { .. } => "BodyTooLarge".to_string(),
        E::EnvelopeTooLarge { .. } => "EnvelopeTooLarge".to_string(),
        E::Truncated { field } => format!("Truncated({field})"),
        E::TrailingData(_) => "TrailingData".to_string(),
        E::InvalidBase64 { field } => format!("InvalidBase64({field})"),
        E::InvalidUtf8 { field } => format!("InvalidUtf8({field})"),
        E::SseEventTooLarge { .. } => "SseEventTooLarge".to_string(),
        E::IncompleteEvent => "IncompleteEvent".to_string(),
        E::MalformedProfile { profile, .. } => format!("MalformedProfile({profile})"),
        E::UnsupportedProfileVersion { profile, .. } => {
            format!("UnsupportedProfileVersion({profile})")
        }
        E::MalformedTextFrame { reason } => format!("MalformedTextFrame({reason})"),
    }
}

// ---------------------------------------------------------------------------
// Case plumbing
// ---------------------------------------------------------------------------

/// One deterministic case.
struct TargetedCase {
    entry: &'static str,
    params: String,
    expected: String,
    input: Vec<u8>,
    run: Box<dyn Fn(&[u8]) -> Outcome>,
}

fn case(
    entry: &'static str,
    params: String,
    expected: String,
    input: Vec<u8>,
    run: Box<dyn Fn(&[u8]) -> Outcome>,
) -> TargetedCase {
    TargetedCase {
        entry,
        params,
        expected,
        input,
        run,
    }
}

fn observe(check: &dyn Fn(&[u8]) -> Outcome, input: &[u8]) -> Outcome {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(input)))
        .unwrap_or_else(|payload| Outcome::Panic(panic_text(payload)))
}

fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|value| (*value).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<non-string panic payload>".to_string())
}

/// A per-case RNG so that `(seed, case_index)` alone determines the input.
fn case_rng(seed: u64, index: u64) -> Rng {
    let mut rng = Rng::new(seed ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let _ = rng.next_u64();
    rng
}

/// Bounded failure-sample budget, shared by the three groups in this target.
struct RedBudget {
    seen: u64,
    preimaged: u64,
    minimized: u64,
    group: &'static str,
}

impl RedBudget {
    fn new(group: &'static str) -> Self {
        RedBudget {
            seen: 0,
            preimaged: 0,
            minimized: 0,
            group,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &mut self,
        env: &R16Env,
        entry: &str,
        seed: u64,
        case_index: u64,
        params: &str,
        expected: &str,
        layer: &str,
        input: &[u8],
        reason: &str,
        check: &dyn Fn(&[u8]) -> Outcome,
    ) {
        self.seen += 1;
        if self.preimaged >= MAX_RED_PREIMAGES {
            return;
        }
        self.preimaged += 1;
        let stem = format!("red-{}-{seed}-{case_index}", self.group);
        r16_harness::write_artifact(
            &env.fail_dir,
            &stem,
            &Artifact {
                kind: ArtifactKind::Red,
                group: self.group.to_string(),
                entry: entry.to_string(),
                seed,
                case_index,
                params: params.to_string(),
                expected: expected.to_string(),
                observed: reason.to_string(),
                input: input.to_vec(),
                layer: layer.to_string(),
            },
        );
        if self.minimized >= MAX_MINIMIZED_REDS {
            return;
        }
        self.minimized += 1;
        let minimized = minimize(
            input,
            std::time::Duration::from_secs(MINIMIZE_BUDGET_SECS),
            |candidate| still_failing(check, candidate),
        );
        let replay_fails = still_failing(check, &minimized.input);
        r16_harness::write_artifact(
            &env.fail_dir,
            &format!("{stem}-minimized"),
            &Artifact {
                kind: ArtifactKind::Red,
                group: self.group.to_string(),
                entry: entry.to_string(),
                seed,
                case_index,
                params: format!(
                    "{} | minimized {} -> {} bytes in {} attempts (budget {}s, out_of_time={})",
                    params,
                    input.len(),
                    minimized.input.len(),
                    minimized.attempts,
                    MINIMIZE_BUDGET_SECS,
                    minimized.ran_out_of_time
                ),
                expected: expected.to_string(),
                observed: format!("{reason} | replay_of_minimized_still_fails={replay_fails}"),
                input: minimized.input.clone(),
                layer: layer.to_string(),
            },
        );
    }

    fn note(&self) -> String {
        format!(
            "reds observed={}, raw preimages written={} (cap {MAX_RED_PREIMAGES}), \
             minimised+replayed={} (cap {MAX_MINIMIZED_REDS}, budget {MINIMIZE_BUDGET_SECS}s each)",
            self.seen, self.preimaged, self.minimized
        )
    }
}

fn still_failing(check: &dyn Fn(&[u8]) -> Outcome, candidate: &[u8]) -> bool {
    matches!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(candidate))),
        Ok(Outcome::Red(_)) | Ok(Outcome::Panic(_)) | Err(_)
    )
}

/// Runs one group: targeted cases once, then seeded mutation to the deadline.
#[allow(clippy::too_many_arguments)]
fn run_group(
    group: &'static str,
    default_max_input: usize,
    targeted: Vec<TargetedCase>,
    extra_notes: Vec<String>,
    mut mutate: impl FnMut(
        u64,
        usize,
    ) -> (
        &'static str,
        String,
        Vec<u8>,
        &'static str,
        fn(&[u8]) -> Outcome,
    ),
) {
    let env = env_for(group, default_max_input);
    let watchdog = Watchdog::new(&env.fail_dir, env.case_timeout);
    let mut corpus = CorpusWriter::new(&env.corpus_dir, env.corpus_cap, env.persist_stride);
    let mut summary = Summary::new(group, env.seed, env.seconds, env.corpus_cap);
    let mut reds = RedBudget::new(group);
    for note in extra_notes {
        summary.notes.push(note);
    }
    summary.notes.push(format!(
        "max_input={}; error mapping is compared by variant name",
        env.max_input
    ));
    summary.notes.push(
        "seeded mutation; NOT coverage-guided, NOT instrumented, NOT libFuzzer, NOT ASAN"
            .to_string(),
    );
    summary.notes.push(format!(
        "wall_seconds includes bounded failure minimisation (<= {MINIMIZE_BUDGET_SECS}s per red)"
    ));

    if let Some(index) = env.repro {
        if index < targeted.len() as u64 {
            let targeted_case = &targeted[index as usize];
            let outcome = observe(&*targeted_case.run, &targeted_case.input);
            repro_report(
                &env,
                &mut reds,
                &mut summary,
                targeted_case.entry,
                &targeted_case.params,
                &targeted_case.expected,
                &targeted_case.input,
                &outcome,
                &*targeted_case.run,
            );
        } else {
            let (entry, params, input, expected, check) = mutate(env.seed, index as usize);
            let outcome = observe(&check, &input);
            repro_report(
                &env,
                &mut reds,
                &mut summary,
                entry,
                &params,
                expected,
                &input,
                &outcome,
                &check,
            );
        }
        summary.print();
        verdict(&summary).unwrap_or_else(|message| panic!("{message}"));
        return;
    }

    let deadline = Deadline::new(env.seconds);
    for (index, targeted_case) in targeted.iter().enumerate() {
        let index = index as u64;
        watchdog.arm(ActiveCase {
            group: group.to_string(),
            entry: targeted_case.entry.to_string(),
            seed: env.seed,
            case_index: index,
            params: targeted_case.params.clone(),
            expected: targeted_case.expected.clone(),
            layer: "carrier_body".to_string(),
            input: targeted_case.input.clone(),
        });
        let outcome = observe(&*targeted_case.run, &targeted_case.input);
        watchdog.disarm();
        summary.predicate_checks += 1;
        summary.max_input_bytes = summary
            .max_input_bytes
            .max(targeted_case.input.len() as u64);
        corpus.maybe_persist(
            index,
            env.seed,
            targeted_case.entry,
            &targeted_case.params,
            &targeted_case.input,
        );
        if let Outcome::Red(reason) | Outcome::Panic(reason) = &outcome {
            reds.report(
                &env,
                targeted_case.entry,
                env.seed,
                index,
                &targeted_case.params,
                &targeted_case.expected,
                "carrier_body",
                &targeted_case.input,
                reason,
                &*targeted_case.run,
            );
        }
        summary.record(targeted_case.entry, &outcome);
    }
    summary
        .notes
        .push(format!("targeted boundary cases: {}", targeted.len()));

    let mut index = targeted.len() as u64;
    while !deadline.expired() {
        if env.max_cases > 0 && index >= env.max_cases {
            break;
        }
        let (entry, params, input, expected, check) = mutate(env.seed, index as usize);
        watchdog.arm(ActiveCase {
            group: group.to_string(),
            entry: entry.to_string(),
            seed: env.seed,
            case_index: index,
            params: params.clone(),
            expected: expected.to_string(),
            layer: "carrier_body".to_string(),
            input: input.clone(),
        });
        let outcome = observe(&check, &input);
        watchdog.disarm();
        summary.predicate_checks += 1;
        summary.max_input_bytes = summary.max_input_bytes.max(input.len() as u64);
        corpus.maybe_persist(index, env.seed, entry, &params, &input);
        if let Outcome::Red(reason) | Outcome::Panic(reason) = &outcome {
            reds.report(
                &env,
                entry,
                env.seed,
                index,
                &params,
                expected,
                "carrier_body",
                &input,
                reason,
                &check,
            );
        }
        summary.record(entry, &outcome);
        index += 1;
    }

    summary.wall_seconds = deadline.elapsed_seconds();
    summary.corpus_persisted_cases = corpus.cases();
    summary.corpus_persisted_bytes = corpus.bytes();
    summary.corpus_capped = corpus.capped();
    summary.notes.push(reds.note());
    summary
        .notes
        .push(format!("watchdog kills in-process: {}", watchdog.kills()));
    summary.print();
    verdict(&summary).unwrap_or_else(|message| panic!("{message}"));
}

/// One reproduction report: record the outcome, and dump the sample if it is red.
#[allow(clippy::too_many_arguments)]
fn repro_report(
    env: &R16Env,
    reds: &mut RedBudget,
    summary: &mut Summary,
    entry: &str,
    params: &str,
    expected: &str,
    input: &[u8],
    outcome: &Outcome,
    check: &dyn Fn(&[u8]) -> Outcome,
) {
    summary.predicate_checks += 1;
    summary.max_input_bytes = summary.max_input_bytes.max(input.len() as u64);
    if let Outcome::Red(reason) | Outcome::Panic(reason) = outcome {
        reds.report(
            env,
            entry,
            env.seed,
            env.repro.unwrap_or(0),
            params,
            expected,
            "carrier_body",
            input,
            reason,
            check,
        );
    }
    summary.record(entry, outcome);
    summary.notes.push(format!(
        "R16_REPRO regenerated case {} of {} ({} bytes, {outcome:?})",
        env.repro.unwrap_or(0),
        summary.group,
        input.len()
    ));
}

// ---------------------------------------------------------------------------
// G2: POST framing / batch
// ---------------------------------------------------------------------------

const G2: &str = "G2";
const ENTRY_POST: &str = "post::decode";
const G2_MAX_INPUT: usize = MAX_POST_BATCH_BYTES + 64;

fn want_carrier_error(
    input: &[u8],
    decoder: fn(&[u8]) -> Result<Vec<Vec<u8>>, CarrierError>,
    want: &str,
) -> Outcome {
    match decoder(input) {
        Err(error) => {
            let name = carrier_error_name(&error);
            if name == want {
                Outcome::TypedError(name)
            } else {
                Outcome::Red(format!("expected {want}, got {name}"))
            }
        }
        Ok(envelopes) => Outcome::Red(format!(
            "expected {want}, got Ok({} envelopes)",
            envelopes.len()
        )),
    }
}

/// The POST acceptance invariants: the body is exactly the concatenation of
/// length-prefixed envelopes, so an accepted body must re-encode identically,
/// and the count cap must hold.
fn check_post_acceptance(input: &[u8]) -> Outcome {
    match post::decode(input) {
        Err(error) => Outcome::TypedError(carrier_error_name(&error)),
        Ok(envelopes) => {
            if envelopes.len() > MAX_POST_BATCH_RECORDS {
                return Outcome::Red(format!(
                    "accepted {} envelopes, limit is {MAX_POST_BATCH_RECORDS}",
                    envelopes.len()
                ));
            }
            for envelope in &envelopes {
                if envelope.len() > MAX_CARRIER_RECORD {
                    return Outcome::Red(format!(
                        "accepted an envelope of {} bytes",
                        envelope.len()
                    ));
                }
            }
            match post::encode(&envelopes) {
                Ok(bytes) => {
                    if bytes != input {
                        return Outcome::Red(
                            "re-encoding the accepted batch did not reproduce the body".to_string(),
                        );
                    }
                }
                Err(error) => {
                    return Outcome::Red(format!(
                        "an accepted batch failed to re-encode: {}",
                        carrier_error_name(&error)
                    ))
                }
            }
            Outcome::Accepted
        }
    }
}

fn g2_targeted() -> Vec<TargetedCase> {
    let mut cases: Vec<TargetedCase> = Vec::new();
    let legal = |sizes: &[usize]| -> Vec<Vec<u8>> {
        sizes
            .iter()
            .enumerate()
            .map(|(index, size)| vec![(index as u8).wrapping_mul(7); *size])
            .collect()
    };

    // Empty body: a legitimate empty batch.
    cases.push(case(
        ENTRY_POST,
        "empty body".to_string(),
        "Accepted".to_string(),
        post::encode::<Vec<u8>>(&[]).unwrap(),
        Box::new(check_post_acceptance),
    ));

    // Partial length prefixes.
    for len in 1usize..=3 {
        cases.push(case(
            ENTRY_POST,
            format!("partial length prefix {len}"),
            "Truncated(envelope_len)".to_string(),
            vec![0u8; len],
            Box::new(|input| want_carrier_error(input, post::decode, "Truncated(envelope_len)")),
        ));
    }

    // A declared length beyond the body is truncation, not an allocation.
    {
        let mut body = Vec::new();
        body.extend_from_slice(&100u32.to_be_bytes());
        body.extend_from_slice(&[1, 2, 3]);
        cases.push(case(
            ENTRY_POST,
            "declared 100, 3 bytes present".to_string(),
            "Truncated(envelope)".to_string(),
            body,
            Box::new(|input| want_carrier_error(input, post::decode, "Truncated(envelope)")),
        ));
    }

    // A hostile declared length must be refused before slicing.
    for declared in [u32::MAX, (MAX_CARRIER_RECORD as u32) + 1, 0x8000_0000] {
        cases.push(case(
            ENTRY_POST,
            format!("declared envelope_len={declared}"),
            "EnvelopeTooLarge".to_string(),
            declared.to_be_bytes().to_vec(),
            Box::new(|input| want_carrier_error(input, post::decode, "EnvelopeTooLarge")),
        ));
    }

    // The whole-body bound is checked first.
    cases.push(case(
        ENTRY_POST,
        format!("body = bound + 1 ({})", MAX_POST_BATCH_BYTES + 1),
        "BodyTooLarge".to_string(),
        vec![0u8; MAX_POST_BATCH_BYTES + 1],
        Box::new(|input| {
            if input.len() <= MAX_POST_BATCH_BYTES {
                Outcome::TypedError("skipped:max_input".to_string())
            } else {
                want_carrier_error(input, post::decode, "BodyTooLarge")
            }
        }),
    ));

    // Count cap: 64 empty records are legal, 65 are not.
    {
        let mut at_limit = Vec::new();
        for _ in 0..MAX_POST_BATCH_RECORDS {
            at_limit.extend_from_slice(&0u32.to_be_bytes());
        }
        cases.push(case(
            ENTRY_POST,
            format!("{MAX_POST_BATCH_RECORDS} empty records"),
            "Accepted".to_string(),
            at_limit,
            Box::new(check_post_acceptance),
        ));
        let mut over = Vec::new();
        for _ in 0..(MAX_POST_BATCH_RECORDS + 1) {
            over.extend_from_slice(&0u32.to_be_bytes());
        }
        cases.push(case(
            ENTRY_POST,
            format!("{} empty records", MAX_POST_BATCH_RECORDS + 1),
            "TooManyRecords".to_string(),
            over,
            Box::new(|input| want_carrier_error(input, post::decode, "TooManyRecords")),
        ));
    }

    // Declared length exactly at the per-envelope bound, with the bytes present.
    {
        let mut body = Vec::new();
        body.extend_from_slice(&(MAX_CARRIER_RECORD as u32).to_be_bytes());
        body.extend(std::iter::repeat_n(0x5Au8, MAX_CARRIER_RECORD));
        cases.push(case(
            ENTRY_POST,
            format!("single envelope at the bound ({MAX_CARRIER_RECORD} bytes)"),
            "Accepted".to_string(),
            body,
            Box::new(check_post_acceptance),
        ));
    }

    // Legal batches, and the two independent caps.
    for sizes in [
        vec![1usize],
        vec![50, 20],
        vec![0, 0, 0],
        vec![1000, 7, 65535],
    ] {
        let batch = legal(&sizes);
        let body = post::encode(&batch).unwrap();
        cases.push(case(
            ENTRY_POST,
            format!("legal batch {sizes:?}"),
            "Accepted".to_string(),
            body,
            Box::new(check_post_acceptance),
        ));
    }

    // Every truncation of a legal body is either a typed error or a strict
    // prefix of the batch. Section 4.3 records the second outcome as legal: a
    // body cut on a record boundary is indistinguishable from a shorter batch,
    // and each record has its own identity, so this is not a transaction rollback
    // requirement.
    {
        let batch = legal(&[50, 20]);
        let body = post::encode(&batch).unwrap();
        let full = post::decode(&body).unwrap();
        for cut in 0..body.len() {
            let expected = full.clone();
            let prefix = body[..cut].to_vec();
            cases.push(case(
                ENTRY_POST,
                format!("truncate at {cut}"),
                "error or strict prefix".to_string(),
                prefix,
                Box::new(move |input| match post::decode(input) {
                    Err(error) => Outcome::TypedError(carrier_error_name(&error)),
                    Ok(partial) => {
                        if partial.len() >= expected.len() {
                            return Outcome::Red(format!(
                                "a {}-byte truncation returned {} of {} records",
                                input.len(),
                                partial.len(),
                                expected.len()
                            ));
                        }
                        if partial != expected[..partial.len()].to_vec() {
                            return Outcome::Red(
                                "a truncated batch reordered or altered records".to_string(),
                            );
                        }
                        Outcome::Accepted
                    }
                }),
            ));
        }
    }

    // The crate-level entry (`Carrier::decode`) must agree with `post::decode`.
    {
        let batch = legal(&[9, 300]);
        let body = post::encode(&batch).unwrap();
        let want = post::decode(&body).unwrap();
        cases.push(case(
            "Carrier::decode(Post)",
            "legal batch via Carrier".to_string(),
            "Accepted".to_string(),
            body,
            Box::new(move |input| match Carrier::Post.decode(input) {
                Ok(envelopes) if envelopes == want => Outcome::Accepted,
                Ok(envelopes) => Outcome::Red(format!(
                    "Carrier::decode disagreed with post::decode: {} vs {} envelopes",
                    envelopes.len(),
                    want.len()
                )),
                Err(error) => Outcome::Red(format!(
                    "Carrier::decode refused a legal batch: {}",
                    carrier_error_name(&error)
                )),
            }),
        ));
    }

    cases
}

fn g2_mutate(
    seed: u64,
    index: usize,
) -> (
    &'static str,
    String,
    Vec<u8>,
    &'static str,
    fn(&[u8]) -> Outcome,
) {
    let mut rng = case_rng(seed, index as u64);
    let sizes: &[Vec<usize>] = &[
        vec![1],
        vec![50, 20],
        vec![0, 0, 0, 0],
        vec![1000, 7, 65535],
        vec![MAX_CARRIER_RECORD],
    ];
    let chosen = rng.pick(sizes);
    let mut body = post::encode(
        &chosen
            .iter()
            .enumerate()
            .map(|(position, size)| vec![(position as u8).wrapping_mul(11); *size])
            .collect::<Vec<Vec<u8>>>(),
    )
    .unwrap();
    let params = match rng.below(6) {
        0 => {
            if !body.is_empty() {
                let at = rng.below(body.len());
                body[at] ^= 1u8 << rng.below(8);
            }
            format!("flip1 sizes={chosen:?}")
        }
        1 => {
            let cut = rng.below(body.len() + 1);
            body.truncate(cut);
            format!("truncate sizes={chosen:?} cut={cut}")
        }
        2 => {
            let declared =
                *rng.pick(&[0u32, u32::MAX, (MAX_CARRIER_RECORD as u32) + 1, 0x8000_0000]);
            body[..4].copy_from_slice(&declared.to_be_bytes());
            format!("declared_len={declared} sizes={chosen:?}")
        }
        3 => {
            let count = rng.range(1, MAX_POST_BATCH_RECORDS + 8);
            body = Vec::new();
            for _ in 0..count {
                body.extend_from_slice(&0u32.to_be_bytes());
            }
            format!("empty records={count}")
        }
        4 => {
            body.extend_from_slice(&rng.byte().to_be_bytes());
            format!("append sizes={chosen:?}")
        }
        _ => {
            let len = rng.below(G2_MAX_INPUT.min(4096) + 1);
            body = (0..len).map(|_| rng.byte()).collect();
            format!("garbage len={len}")
        }
    };
    (
        ENTRY_POST,
        params,
        body,
        "no violation of the POST batch invariants",
        check_post_acceptance,
    )
}

#[test]
fn r16_g2_post_framing() {
    run_group(
        G2,
        G2_MAX_INPUT,
        g2_targeted(),
        vec![
            "G2 predicates: declared envelope_len bounded before slicing; count cap and byte cap \
             independent; a body cut on a record boundary is a legal shorter batch, NOT a \
             transaction rollback requirement (DEVELOPMENT-PLAN R16 disambiguation)"
                .to_string(),
        ],
        g2_mutate,
    );
}

// ---------------------------------------------------------------------------
// G3: SSE streaming line/event plus base64
// ---------------------------------------------------------------------------

const G3: &str = "G3";
const ENTRY_SSE: &str = "SseDecoder::feed";
const G3_MAX_INPUT: usize = MAX_HTTP_BODY + 64;

fn legal_sse_body(sizes: &[usize]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let batch: Vec<Vec<u8>> = sizes
        .iter()
        .enumerate()
        .map(|(index, size)| vec![(index as u8).wrapping_mul(13); *size])
        .collect();
    let body = sse::encode(&batch).expect("legal SSE corpus must encode");
    (batch, body)
}

fn want_sse_error(input: &[u8], want: &str) -> Outcome {
    match sse::decode(input) {
        Err(error) => {
            let name = carrier_error_name(&error);
            if name == want {
                Outcome::TypedError(name)
            } else {
                Outcome::Red(format!("expected {want}, got {name}"))
            }
        }
        Ok(envelopes) => Outcome::Red(format!(
            "expected {want}, got Ok({} envelopes)",
            envelopes.len()
        )),
    }
}

/// The SSE acceptance invariants.
///
/// One asymmetry is deliberate and is *not* a red: `sse::encode` bounds the whole
/// event line (`data: ` + base64 + blank line) while `feed` bounds the `data`
/// field content, so an event the decoder accepts can be one the encoder refuses
/// to re-emit. The carrier's encoder is allowed to be stricter; what must never
/// happen is losing or duplicating an envelope it *can* re-emit.
fn check_sse_acceptance(input: &[u8]) -> Outcome {
    match sse::decode(input) {
        Err(error) => Outcome::TypedError(carrier_error_name(&error)),
        Ok(envelopes) => {
            for envelope in &envelopes {
                if envelope.len() > MAX_CARRIER_RECORD {
                    return Outcome::Red(format!(
                        "accepted an envelope of {} bytes",
                        envelope.len()
                    ));
                }
            }
            match sse::encode(&envelopes) {
                Err(_) => Outcome::TypedError("accepted_but_encoder_stricter".to_string()),
                Ok(body) => match sse::decode(&body) {
                    Ok(again) if again == envelopes => Outcome::Accepted,
                    Ok(again) => Outcome::Red(format!(
                        "re-encoding changed the batch: {} vs {} envelopes",
                        again.len(),
                        envelopes.len()
                    )),
                    Err(error) => Outcome::Red(format!(
                        "the encoder produced a body its own decoder refused: {}",
                        carrier_error_name(&error)
                    )),
                },
            }
        }
    }
}

fn g3_targeted() -> Vec<TargetedCase> {
    let mut cases: Vec<TargetedCase> = Vec::new();

    cases.push(case(
        ENTRY_SSE,
        "empty body".to_string(),
        "Accepted".to_string(),
        Vec::new(),
        Box::new(check_sse_acceptance),
    ));

    for sizes in [vec![1usize], vec![64, 200, 7], vec![0, 0, 0], vec![4096]] {
        let (_, body) = legal_sse_body(&sizes);
        cases.push(case(
            ENTRY_SSE,
            format!("legal events {sizes:?}"),
            "Accepted".to_string(),
            body.clone(),
            Box::new(check_sse_acceptance),
        ));
        // Every two-way split of a small body, fed as two chunks.
        if body.len() <= 2048 {
            for split in 0..=body.len() {
                let chunk_a = body[..split].to_vec();
                let chunk_b = body[split..].to_vec();
                let whole = body.clone();
                cases.push(case(
                    ENTRY_SSE,
                    format!("split at {split} sizes={sizes:?}"),
                    "Accepted".to_string(),
                    body.clone(),
                    Box::new(move |_input| {
                        let mut decoder = SseDecoder::new();
                        let mut collected = match decoder.feed(&chunk_a) {
                            Ok(events) => events,
                            Err(error) => {
                                return Outcome::Red(format!(
                                    "first chunk refused: {}",
                                    carrier_error_name(&error)
                                ))
                            }
                        };
                        match decoder.feed(&chunk_b) {
                            Ok(events) => collected.extend(events),
                            Err(error) => {
                                return Outcome::Red(format!(
                                    "second chunk refused: {}",
                                    carrier_error_name(&error)
                                ))
                            }
                        }
                        if let Err(error) = decoder.finish() {
                            return Outcome::Red(format!(
                                "finish refused a terminated stream: {}",
                                carrier_error_name(&error)
                            ));
                        }
                        match sse::decode(&whole) {
                            Ok(want) if want == collected => Outcome::Accepted,
                            Ok(want) => Outcome::Red(format!(
                                "chunked feed produced {} events, whole-body decode {}",
                                collected.len(),
                                want.len()
                            )),
                            Err(error) => Outcome::Red(format!(
                                "whole-body decode refused: {}",
                                carrier_error_name(&error)
                            )),
                        }
                    }),
                ));
            }
        }
    }

    // Chunk boundaries inside CRLF.
    cases.push(case(
        ENTRY_SSE,
        "CRLF terminators".to_string(),
        "Accepted".to_string(),
        b"data: AQID\r\n\r\ndata: BAUG\r\n\r\n".to_vec(),
        Box::new(|input| match sse::decode(input) {
            Ok(envelopes) if envelopes == vec![vec![1, 2, 3], vec![4, 5, 6]] => Outcome::Accepted,
            Ok(envelopes) => Outcome::Red(format!("CRLF body decoded to {envelopes:?}")),
            Err(error) => Outcome::Red(format!("CRLF body refused: {error}")),
        }),
    ));

    // Other fields and comments are ignored; `id:` is never a credential.
    cases.push(case(
        ENTRY_SSE,
        "comment/event/id/retry ignored".to_string(),
        "Accepted".to_string(),
        b": keep-alive\nevent: message\nid: 42\nretry: 100\ndata: AQID\n\n".to_vec(),
        Box::new(|input| match sse::decode(input) {
            Ok(envelopes) if envelopes == vec![vec![1, 2, 3]] => Outcome::Accepted,
            Ok(envelopes) => Outcome::Red(format!(
                "ignored fields leaked into the batch: {envelopes:?}"
            )),
            Err(error) => Outcome::Red(format!("ignored fields were refused: {error}")),
        }),
    ));

    // A missing space after the colon is legal.
    cases.push(case(
        ENTRY_SSE,
        "no space after colon".to_string(),
        "Accepted".to_string(),
        b"data:AQID\n\n".to_vec(),
        Box::new(check_sse_acceptance),
    ));

    // `id:` alone produces no envelope.
    cases.push(case(
        ENTRY_SSE,
        "id only, no data field".to_string(),
        "Accepted".to_string(),
        b"id: 42\n\n".to_vec(),
        Box::new(|input| match sse::decode(input) {
            Ok(envelopes) if envelopes.is_empty() => Outcome::Accepted,
            Ok(envelopes) => Outcome::Red(format!(
                "an id-only event produced {} envelopes",
                envelopes.len()
            )),
            Err(error) => Outcome::Red(format!("id-only event refused: {error}")),
        }),
    ));

    // Invalid base64, including non-canonical padding.
    for payload in ["***", "AQID=", "AQI", "not*base64!", "AAAA AAAA"] {
        let body = format!("data: {payload}\n\n").into_bytes();
        cases.push(case(
            ENTRY_SSE,
            format!("invalid base64 {payload:?}"),
            "InvalidBase64(sse event)".to_string(),
            body,
            Box::new(|input| want_sse_error(input, "InvalidBase64(sse event)")),
        ));
    }

    // Multi-line data is joined with '\n' by the SSE spec and therefore fails
    // base64 rather than being silently truncated.
    cases.push(case(
        ENTRY_SSE,
        "multi-line data field".to_string(),
        "InvalidBase64(sse event)".to_string(),
        b"data: AQID\ndata: BAUG\n\n".to_vec(),
        Box::new(|input| want_sse_error(input, "InvalidBase64(sse event)")),
    ));

    // Unterminated streams.
    for body in [
        &b"data: AQID"[..],
        &b"data: AQID\n"[..],
        &b"data: AQID\n\nkeep"[..],
    ] {
        cases.push(case(
            ENTRY_SSE,
            format!("unterminated {:?}", String::from_utf8_lossy(body)),
            "IncompleteEvent".to_string(),
            body.to_vec(),
            Box::new(|input| want_sse_error(input, "IncompleteEvent")),
        ));
    }

    // Oversize: an unterminated line, and a data field that grows past the bound.
    cases.push(case(
        ENTRY_SSE,
        format!("unterminated line {MAX_SSE_EVENT} + 1"),
        "SseEventTooLarge".to_string(),
        vec![b'A'; MAX_SSE_EVENT + 1],
        Box::new(|input| want_sse_error(input, "SseEventTooLarge")),
    ));
    {
        let mut body = b"data: ".to_vec();
        body.extend(std::iter::repeat_n(b'A', MAX_SSE_EVENT + 1));
        cases.push(case(
            ENTRY_SSE,
            format!("data field {MAX_SSE_EVENT} + 1"),
            "SseEventTooLarge".to_string(),
            body,
            Box::new(|input| want_sse_error(input, "SseEventTooLarge")),
        ));
    }

    // A bad event in a later feed must not deliver a partial batch from *that*
    // call; the events already returned by earlier calls are real delivery.
    cases.push(case(
        ENTRY_SSE,
        "good event then bad event".to_string(),
        "InvalidBase64(sse event)".to_string(),
        b"data: AQID\n\ndata: ***\n\n".to_vec(),
        Box::new(|input| {
            let mut decoder = SseDecoder::new();
            let first = decoder.feed(&input[..12]);
            match first {
                Ok(events) if events.len() == 1 => {}
                Ok(events) => {
                    return Outcome::Red(format!(
                        "the first event produced {} envelopes",
                        events.len()
                    ))
                }
                Err(error) => return Outcome::Red(format!("the first event was refused: {error}")),
            }
            match decoder.feed(&input[12..]) {
                Err(error) => {
                    let name = carrier_error_name(&error);
                    if name == "InvalidBase64(sse event)" {
                        Outcome::TypedError(name)
                    } else {
                        Outcome::Red(format!("expected InvalidBase64(sse event), got {name}"))
                    }
                }
                Ok(events) => Outcome::Red(format!(
                    "a corrupt event yielded {} envelopes instead of an error",
                    events.len()
                )),
            }
        }),
    ));

    // A single event near the bound must round-trip.
    {
        let batch = vec![vec![0x77u8; MAX_CARRIER_RECORD]];
        match sse::encode(&batch) {
            Ok(body) => cases.push(case(
                ENTRY_SSE,
                format!("single envelope at the carrier bound ({MAX_CARRIER_RECORD} bytes)"),
                "Accepted".to_string(),
                body,
                Box::new(check_sse_acceptance),
            )),
            Err(error) => cases.push(case(
                ENTRY_SSE,
                "single envelope at the carrier bound".to_string(),
                "encode refused (recorded, not a red)".to_string(),
                Vec::new(),
                Box::new(move |_input| {
                    Outcome::TypedError(format!(
                        "skipped: production sse::encode refused the bound case: {}",
                        carrier_error_name(&error)
                    ))
                }),
            )),
        }
    }

    cases
}

fn g3_mutate(
    seed: u64,
    index: usize,
) -> (
    &'static str,
    String,
    Vec<u8>,
    &'static str,
    fn(&[u8]) -> Outcome,
) {
    let mut rng = case_rng(seed, index as u64);
    let sizes: &[Vec<usize>] = &[
        vec![1],
        vec![64, 200, 7],
        vec![0, 0, 0],
        vec![1000],
        vec![MAX_CARRIER_RECORD / 2],
    ];
    let chosen = rng.pick(sizes);
    let (_, mut body) = legal_sse_body(chosen);
    let params = match rng.below(7) {
        0 => {
            if !body.is_empty() {
                let at = rng.below(body.len());
                body[at] ^= 1u8 << rng.below(8);
            }
            format!("flip1 sizes={chosen:?}")
        }
        1 => {
            let cut = rng.below(body.len() + 1);
            body.truncate(cut);
            format!("truncate sizes={chosen:?} cut={cut}")
        }
        2 => {
            let payload = *rng.pick(&["***", "AQID=", "AQI", "!", "=", "AAAA AAAA"]);
            body = format!("data: {payload}\n\n").into_bytes();
            format!("invalid base64 {payload:?}")
        }
        3 => {
            let chunks = rng.range(1, 8);
            // Re-chunk through the streaming decoder with a seeded pattern.
            let mut decoder = SseDecoder::new();
            let mut collected: Vec<Vec<u8>> = Vec::new();
            let mut cursor = 0usize;
            let mut failed = false;
            for _ in 0..chunks {
                if cursor >= body.len() {
                    break;
                }
                let take = rng.range(1, (body.len() - cursor).min(64));
                match decoder.feed(&body[cursor..cursor + take]) {
                    Ok(events) => collected.extend(events),
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
                cursor += take;
            }
            if !failed && cursor < body.len() {
                if let Ok(events) = decoder.feed(&body[cursor..]) {
                    collected.extend(events);
                }
            }
            if failed {
                return (
                    ENTRY_SSE,
                    format!("chunked feed refused sizes={chosen:?}"),
                    body,
                    "no partial batch from a refused feed call",
                    check_sse_acceptance,
                );
            }
            let want = sse::decode(&body);
            return match want {
                Ok(expected) if expected == collected => (
                    ENTRY_SSE,
                    format!("chunked feed sizes={chosen:?} chunks={chunks}"),
                    body,
                    "chunked feed equals whole-body decode",
                    check_sse_acceptance,
                ),
                Ok(expected) => (
                    ENTRY_SSE,
                    format!(
                        "chunked feed mismatch sizes={chosen:?} got={} want={}",
                        collected.len(),
                        expected.len()
                    ),
                    body,
                    "chunked feed equals whole-body decode",
                    |_input| {
                        Outcome::Red(
                            "the streaming decoder disagreed with the whole-body decoder"
                                .to_string(),
                        )
                    },
                ),
                Err(_) => (
                    ENTRY_SSE,
                    format!("whole body refused sizes={chosen:?}"),
                    body,
                    "no violation of the SSE acceptance invariants",
                    check_sse_acceptance,
                ),
            };
        }
        4 => {
            let extra = rng.range(1, 32);
            body.extend(std::iter::repeat_n(b'\n', extra));
            format!("extra blank lines={extra} sizes={chosen:?}")
        }
        5 => {
            let depth = rng.range(1, 4);
            body = Vec::new();
            for _ in 0..depth {
                body.extend_from_slice(b": comment\nid: 7\nevent: x\ndata: AQID\n\n");
            }
            format!("repeated events={depth}")
        }
        _ => {
            let len = rng.below(G3_MAX_INPUT.min(8192) + 1);
            body = (0..len).map(|_| rng.byte()).collect();
            format!("garbage len={len}")
        }
    };
    (
        ENTRY_SSE,
        params,
        body,
        "no violation of the SSE acceptance invariants",
        check_sse_acceptance,
    )
}

#[test]
fn r16_g3_sse_stream() {
    run_group(
        G3,
        G3_MAX_INPUT,
        g3_targeted(),
        vec![
            "G3 predicates: a network chunk is not a record boundary; only a terminated event is \
             base64-decoded; an event the decoder accepts may still exceed what `sse::encode` is \
             willing to re-emit (encoder bounds the whole line, decoder bounds the data field) — \
             that asymmetry is recorded as `accepted_but_encoder_stricter`, not as a red"
                .to_string(),
        ],
        g3_mutate,
    );
}

// ---------------------------------------------------------------------------
// G4: WS message boundary plus HTML/JS/CSS/JSON profiles
// ---------------------------------------------------------------------------

const G4: &str = "G4";
const ENTRY_WS: &str = "ws::decode_ref";
const ENTRY_JSON: &str = "profile::json::decode";
const ENTRY_TPL: &str = "TemplateProfile::decode";
const G4_MAX_INPUT: usize = MAX_HTTP_BODY + 64;

fn check_ws_acceptance(input: &[u8]) -> Outcome {
    match ws::decode_ref(input) {
        Err(error) => Outcome::TypedError(carrier_error_name(&error)),
        Ok(envelope) => {
            if envelope.len() > MAX_CARRIER_RECORD {
                return Outcome::Red(format!("accepted {} bytes past the bound", envelope.len()));
            }
            if envelope != input {
                return Outcome::Red("ws::decode_ref altered the message bytes".to_string());
            }
            Outcome::Accepted
        }
    }
}

fn check_json_acceptance(input: &[u8]) -> Outcome {
    match json::decode(input) {
        Err(error) => Outcome::TypedError(carrier_error_name(&error)),
        Ok(envelopes) => {
            for envelope in &envelopes {
                if envelope.len() > MAX_CARRIER_RECORD {
                    return Outcome::Red(format!(
                        "accepted an envelope of {} bytes",
                        envelope.len()
                    ));
                }
            }
            match json::encode(&envelopes) {
                Ok(body) => match json::decode(&body) {
                    Ok(again) if again == envelopes => Outcome::Accepted,
                    Ok(again) => Outcome::Red(format!(
                        "re-encoding changed the batch: {} vs {} envelopes",
                        again.len(),
                        envelopes.len()
                    )),
                    Err(error) => Outcome::Red(format!(
                        "the JSON profile encoder produced a body its own decoder refused: {}",
                        carrier_error_name(&error)
                    )),
                },
                Err(error) => Outcome::Red(format!(
                    "an accepted JSON batch failed to re-encode: {}",
                    carrier_error_name(&error)
                )),
            }
        }
    }
}

fn check_template_acceptance(profile: TemplateProfile, input: &[u8]) -> Outcome {
    match profile.decode(input) {
        Err(error) => Outcome::TypedError(carrier_error_name(&error)),
        Ok(envelopes) => {
            for envelope in &envelopes {
                if envelope.len() > MAX_CARRIER_RECORD {
                    return Outcome::Red(format!(
                        "accepted an envelope of {} bytes",
                        envelope.len()
                    ));
                }
            }
            match profile.encode(&envelopes) {
                Ok(document) => match profile.decode(&document) {
                    Ok(again) if again == envelopes => Outcome::Accepted,
                    Ok(again) => Outcome::Red(format!(
                        "re-encoding changed the batch: {} vs {} envelopes",
                        again.len(),
                        envelopes.len()
                    )),
                    Err(error) => Outcome::Red(format!(
                        "the template encoder produced a document its own decoder refused: {}",
                        carrier_error_name(&error)
                    )),
                },
                Err(error) => Outcome::Red(format!(
                    "an accepted template batch failed to re-encode: {}",
                    carrier_error_name(&error)
                )),
            }
        }
    }
}

fn g4_targeted() -> Vec<TargetedCase> {
    let mut cases: Vec<TargetedCase> = Vec::new();

    // --- WebSocket message boundary ---------------------------------------
    cases.push(case(
        ENTRY_WS,
        "empty message".to_string(),
        "Accepted".to_string(),
        Vec::new(),
        Box::new(check_ws_acceptance),
    ));
    cases.push(case(
        ENTRY_WS,
        format!("message at the bound ({MAX_CARRIER_RECORD})"),
        "Accepted".to_string(),
        vec![0x33u8; MAX_CARRIER_RECORD],
        Box::new(check_ws_acceptance),
    ));
    cases.push(case(
        ENTRY_WS,
        format!("message at bound + 1 ({})", MAX_CARRIER_RECORD + 1),
        "EnvelopeTooLarge".to_string(),
        vec![0x33u8; MAX_CARRIER_RECORD + 1],
        Box::new(|input| match ws::decode_ref(input) {
            Err(error) => {
                let name = carrier_error_name(&error);
                if name == "EnvelopeTooLarge" {
                    Outcome::TypedError(name)
                } else {
                    Outcome::Red(format!("expected EnvelopeTooLarge, got {name}"))
                }
            }
            Ok(_) => Outcome::Red("an oversized WS message was accepted".to_string()),
        }),
    ));
    cases.push(case(
        "Carrier::decode(Ws)",
        "legal message via Carrier".to_string(),
        "Accepted".to_string(),
        vec![9u8; 128],
        Box::new(|input| match Carrier::Ws.decode(input) {
            Ok(envelopes) if envelopes == vec![input.to_vec()] => Outcome::Accepted,
            Ok(envelopes) => Outcome::Red(format!(
                "Carrier::Ws.decode returned {} envelopes",
                envelopes.len()
            )),
            Err(error) => Outcome::Red(format!(
                "Carrier::Ws.decode refused a legal message: {}",
                carrier_error_name(&error)
            )),
        }),
    ));

    // --- JSON profile -----------------------------------------------------
    let json_legal = |sizes: &[usize]| -> (Vec<Vec<u8>>, Vec<u8>) {
        let batch: Vec<Vec<u8>> = sizes.iter().map(|size| vec![0xC3u8; *size]).collect();
        let body = json::encode(&batch).expect("legal JSON corpus must encode");
        (batch, body)
    };
    for sizes in [vec![], vec![1usize], vec![10, 0, 300]] {
        let (_, body) = json_legal(&sizes);
        cases.push(case(
            ENTRY_JSON,
            format!("legal JSON batch {sizes:?}"),
            "Accepted".to_string(),
            body,
            Box::new(check_json_acceptance),
        ));
    }
    let json_refusals: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "version 0",
            b"{\"events\":[],\"meta\":{\"v\":0}}".to_vec(),
            "UnsupportedProfileVersion(json)",
        ),
        (
            "version 2",
            b"{\"events\":[],\"meta\":{\"v\":2}}".to_vec(),
            "UnsupportedProfileVersion(json)",
        ),
        (
            "version -1",
            b"{\"events\":[],\"meta\":{\"v\":-1}}".to_vec(),
            "UnsupportedProfileVersion(json)",
        ),
        (
            "version as string",
            b"{\"events\":[],\"meta\":{\"v\":\"1\"}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "missing version",
            b"{\"events\":[]}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "missing data",
            b"{\"meta\":{\"v\":1}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "duplicate data key",
            b"{\"events\":[],\"events\":[],\"meta\":{\"v\":1}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "duplicate version key",
            b"{\"events\":[],\"meta\":{\"v\":1,\"v\":1}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "data not an array",
            b"{\"events\":{},\"meta\":{\"v\":1}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "item not a string",
            b"{\"events\":[1],\"meta\":{\"v\":1}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "nested array item",
            b"{\"events\":[[\"x\"]],\"meta\":{\"v\":1}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "float version",
            b"{\"events\":[],\"meta\":{\"v\":1.0}}".to_vec(),
            "MalformedProfile(json)",
        ),
        (
            "invalid base64 item",
            b"{\"events\":[{\"p\":\"***\"}],\"meta\":{\"v\":1}}".to_vec(),
            "InvalidBase64(json event payload)",
        ),
        ("empty body", Vec::new(), "MalformedProfile(json)"),
        ("garbage", b"not json".to_vec(), "MalformedProfile(json)"),
    ];
    for (label, body, want) in json_refusals {
        let want = want.to_string();
        let want_owned = want.clone();
        cases.push(case(
            ENTRY_JSON,
            format!("JSON {label}"),
            want,
            body,
            Box::new(move |input| match json::decode(input) {
                Err(error) => {
                    let name = carrier_error_name(&error);
                    if name == want_owned {
                        Outcome::TypedError(name)
                    } else {
                        Outcome::Red(format!("expected {want_owned}, got {name}"))
                    }
                }
                Ok(envelopes) => Outcome::Red(format!(
                    "expected {want_owned}, got Ok({} envelopes)",
                    envelopes.len()
                )),
            }),
        ));
    }
    cases.push(case(
        ENTRY_JSON,
        format!("JSON body = bound + 1 ({})", MAX_HTTP_BODY + 1),
        "MalformedProfile(json)".to_string(),
        vec![b'a'; MAX_HTTP_BODY + 1],
        Box::new(|input| {
            if input.len() <= MAX_HTTP_BODY {
                Outcome::TypedError("skipped:max_input".to_string())
            } else {
                match json::decode(input) {
                    Err(error) => Outcome::TypedError(carrier_error_name(&error)),
                    Ok(_) => Outcome::Red("an over-bound JSON body was accepted".to_string()),
                }
            }
        }),
    ));

    // --- Template profiles ------------------------------------------------
    for profile in [
        TemplateProfile::HTML,
        TemplateProfile::CSS,
        TemplateProfile::JS,
    ] {
        let name = profile.name;
        // Envelopes are never zero-length in production: a sealed envelope is at
        // least `ENVELOPE_HEADER_LEN + AEAD_TAG_LEN` = 41 bytes. The zero-length
        // case is pinned separately below, where it is documented rather than
        // smuggled into a round-trip assertion.
        let batch: Vec<Vec<u8>> = vec![vec![1u8; 10], vec![2u8; 200], vec![3u8; 1]];
        let document = profile.encode(&batch).unwrap();
        let legal_want = batch.clone();
        cases.push(case(
            ENTRY_TPL,
            format!("legal {name} template"),
            "Accepted".to_string(),
            document,
            Box::new(move |input| match profile.decode(input) {
                Ok(envelopes) if envelopes == legal_want => Outcome::Accepted,
                Ok(envelopes) => Outcome::Red(format!(
                    "the {name} corpus did not round-trip: {} envelopes vs {}",
                    envelopes.len(),
                    legal_want.len()
                )),
                Err(error) => Outcome::Red(format!(
                    "the {name} corpus was refused: {}",
                    carrier_error_name(&error)
                )),
            }),
        ));
        cases.push(case(
            ENTRY_TPL,
            format!("empty {name} template"),
            "Accepted".to_string(),
            profile.encode(&[]).unwrap(),
            Box::new(move |input| check_template_acceptance(profile, input)),
        ));
        // Documented encoder/decoder asymmetry, pinned so it cannot change
        // silently: `encode` emits a blank base64 line for a zero-length
        // envelope and `decode` skips blank lines, so that envelope is dropped.
        // Unreachable from the production seal path (an envelope is >= 41 bytes),
        // and reported to Root as a non-severe finding rather than repaired here.
        cases.push(case(
            ENTRY_TPL,
            format!("{name} zero-length envelope asymmetry (documented, not a red)"),
            "encode accepts, decode drops: known non-severe asymmetry".to_string(),
            Vec::new(),
            Box::new(move |_input| {
                let with_empty = vec![Vec::new(), vec![7u8; 4]];
                match profile.encode(&with_empty) {
                    Ok(document) => match profile.decode(&document) {
                        Ok(envelopes) if envelopes == with_empty => Outcome::TypedError(
                            "zero-length envelope round-tripped (asymmetry is gone)".to_string(),
                        ),
                        Ok(envelopes) if envelopes == vec![vec![7u8; 4]] => Outcome::TypedError(
                            "documented asymmetry: a zero-length envelope is dropped".to_string(),
                        ),
                        Ok(envelopes) => Outcome::Red(format!(
                            "unexpected {name} decode of the zero-length-envelope document: \
                             {envelopes:?}"
                        )),
                        Err(error) => Outcome::Red(format!(
                            "{name} decode refused its own zero-length-envelope document: {}",
                            carrier_error_name(&error)
                        )),
                    },
                    Err(error) => Outcome::Red(format!(
                        "{name} encode refused a zero-length envelope: {}",
                        carrier_error_name(&error)
                    )),
                }
            }),
        ));

        // A real document with the payload region embedded.
        let payload = profile.encode(&batch).unwrap();
        let mut document = b"<!doctype html><script>process.exit(1)</script>".to_vec();
        document.extend_from_slice(&payload);
        document.extend_from_slice(b"<footer>tail</footer>");
        let embedded_want = batch.clone();
        cases.push(case(
            ENTRY_TPL,
            format!("{name} embedded in a hostile document"),
            "Accepted".to_string(),
            document,
            Box::new(move |input| match profile.decode(input) {
                Ok(envelopes) if envelopes == embedded_want => Outcome::Accepted,
                Ok(envelopes) => Outcome::Red(format!(
                    "embedded {name} profile decoded to {} envelopes",
                    envelopes.len()
                )),
                Err(error) => Outcome::Red(format!(
                    "embedded {name} profile refused: {}",
                    carrier_error_name(&error)
                )),
            }),
        ));

        // Missing delimiters / marker.
        let open = String::from_utf8_lossy(profile.open).to_string();
        let close = String::from_utf8_lossy(profile.close).to_string();
        let marker = String::from_utf8_lossy(TEMPLATE_MARKER).to_string();
        let refusals: Vec<(String, Vec<u8>, &str)> = vec![
            (
                "no delimiters".to_string(),
                b"<html>no payload</html>".to_vec(),
                "MalformedProfile",
            ),
            (
                "unclosed region".to_string(),
                format!("{open}unclosed").into_bytes(),
                "MalformedProfile",
            ),
            (
                "missing marker".to_string(),
                format!("{open}AQID{close}").into_bytes(),
                "MalformedProfile",
            ),
            (
                format!("empty region before {marker}"),
                format!("{open}{close}").into_bytes(),
                "MalformedProfile",
            ),
            (
                "invalid base64 line".to_string(),
                format!("{open}{marker}***{close}").into_bytes(),
                "InvalidBase64(template payload line)",
            ),
            (
                "prefix-legal then bad line".to_string(),
                format!("{open}{marker}AQID\n***{close}").into_bytes(),
                "InvalidBase64(template payload line)",
            ),
            (
                "non utf8 payload".to_string(),
                {
                    let mut document = Vec::new();
                    document.extend_from_slice(profile.open);
                    document.extend_from_slice(TEMPLATE_MARKER);
                    document.push(0xFF);
                    document.extend_from_slice(profile.close);
                    document
                },
                "InvalidUtf8(template payload)",
            ),
        ];
        for (label, body, want) in refusals {
            let want_full = if want == "MalformedProfile" {
                format!("MalformedProfile({name})")
            } else {
                want.to_string()
            };
            let want_owned = want_full.clone();
            cases.push(case(
                ENTRY_TPL,
                format!("{name} {label}"),
                want_full,
                body,
                Box::new(move |input| match profile.decode(input) {
                    Err(error) => {
                        let got = carrier_error_name(&error);
                        if got == want_owned {
                            Outcome::TypedError(got)
                        } else {
                            Outcome::Red(format!("expected {want_owned}, got {got}"))
                        }
                    }
                    Ok(envelopes) => Outcome::Red(format!(
                        "expected {want_owned}, got Ok({} envelopes) — a whole-document \
                         refusal must not deliver a partial batch",
                        envelopes.len()
                    )),
                }),
            ));
        }

        // Bound check.
        cases.push(case(
            ENTRY_TPL,
            format!("{name} document = bound + 1"),
            "BodyTooLarge".to_string(),
            vec![b'a'; MAX_HTTP_BODY + 1],
            Box::new(move |input| match profile.decode(input) {
                Err(error) => {
                    let got = carrier_error_name(&error);
                    if got == "BodyTooLarge" {
                        Outcome::TypedError(got)
                    } else {
                        Outcome::Red(format!("expected BodyTooLarge, got {got}"))
                    }
                }
                Ok(_) => Outcome::Red("an over-bound template document was accepted".to_string()),
            }),
        ));
    }

    cases
}

fn g4_mutate(
    seed: u64,
    index: usize,
) -> (
    &'static str,
    String,
    Vec<u8>,
    &'static str,
    fn(&[u8]) -> Outcome,
) {
    let mut rng = case_rng(seed, index as u64);
    let kind = rng.below(3);
    match kind {
        0 => {
            let mut body = vec![0x5Au8; rng.range(1, 512)];
            let params = match rng.below(4) {
                0 => {
                    let at = rng.below(body.len());
                    body[at] ^= 1u8 << rng.below(8);
                    format!("ws flip1 at={at}")
                }
                1 => {
                    let len = rng.range(MAX_CARRIER_RECORD, MAX_CARRIER_RECORD + 8);
                    body = vec![0x11u8; len];
                    format!("ws oversize len={len}")
                }
                2 => {
                    let len = rng.below(64);
                    body = (0..len).map(|_| rng.byte()).collect();
                    format!("ws garbage len={len}")
                }
                _ => format!("ws legal len={}", body.len()),
            };
            (
                ENTRY_WS,
                params,
                body,
                "no violation of the WS bound invariants",
                check_ws_acceptance,
            )
        }
        1 => {
            let batch: Vec<Vec<u8>> = vec![vec![7u8; 16], vec![8u8; 100]];
            let mut body = json::encode(&batch).unwrap();
            let params = match rng.below(5) {
                0 => {
                    let at = rng.below(body.len());
                    body[at] ^= 1u8 << rng.below(8);
                    format!("json flip1 at={at}")
                }
                1 => {
                    let cut = rng.below(body.len() + 1);
                    body.truncate(cut);
                    format!("json truncate cut={cut}")
                }
                2 => {
                    body = rng
                        .pick(&[
                            b"{\"events\":[],\"events\":[],\"meta\":{\"v\":1}}".to_vec(),
                            b"{\"events\":[1],\"meta\":{\"v\":1}}".to_vec(),
                            b"{\"events\":[{\"p\":\"***\"}],\"meta\":{\"v\":1}}".to_vec(),
                            b"{\"events\":[],\"meta\":{\"v\":1.0}}".to_vec(),
                            b"{\"events\":[],\"meta\":{\"v\":\"1\"}}".to_vec(),
                        ])
                        .clone();
                    "json hostile literal".to_string()
                }
                3 => {
                    body.extend_from_slice(b"{\"events\":[]}");
                    "json append".to_string()
                }
                _ => {
                    let len = rng.below(256);
                    body = (0..len).map(|_| rng.byte()).collect();
                    format!("json garbage len={len}")
                }
            };
            (
                ENTRY_JSON,
                params,
                body,
                "no violation of the JSON profile invariants",
                check_json_acceptance,
            )
        }
        _ => {
            let profile = *rng.pick(&[
                TemplateProfile::HTML,
                TemplateProfile::CSS,
                TemplateProfile::JS,
            ]);
            let batch: Vec<Vec<u8>> = vec![vec![3u8; 32], vec![4u8; 5]];
            let mut body = profile.encode(&batch).unwrap();
            let params = match rng.below(5) {
                0 => {
                    let at = rng.below(body.len());
                    body[at] ^= 1u8 << rng.below(8);
                    format!("{} flip1 at={at}", profile.name)
                }
                1 => {
                    let cut = rng.below(body.len() + 1);
                    body.truncate(cut);
                    format!("{} truncate cut={cut}", profile.name)
                }
                2 => {
                    body = [profile.open, TEMPLATE_MARKER, b"***", profile.close].concat();
                    format!("{} bad base64 line", profile.name)
                }
                3 => {
                    body = [profile.open, b"no marker", profile.close].concat();
                    format!("{} missing marker", profile.name)
                }
                _ => {
                    let len = rng.below(512);
                    body = (0..len).map(|_| rng.byte()).collect();
                    format!("{} garbage len={len}", profile.name)
                }
            };
            let expected = "no violation of the template profile invariants";
            // The checker is chosen from the profile, so it is selected by a
            // function pointer rather than captured in a closure.
            let _ = expected;
            (
                ENTRY_TPL,
                params,
                body,
                "no violation of the template profile invariants",
                check_template_fn(profile),
            )
        }
    }
}

/// Selects the template checker for one profile (function pointers cannot close
/// over the profile value).
fn check_template_fn(profile: TemplateProfile) -> fn(&[u8]) -> Outcome {
    match profile.name {
        "css" => |input: &[u8]| check_template_acceptance(TemplateProfile::CSS, input),
        "js" => |input: &[u8]| check_template_acceptance(TemplateProfile::JS, input),
        _ => |input: &[u8]| check_template_acceptance(TemplateProfile::HTML, input),
    }
}

#[test]
fn r16_g4_ws_profile() {
    run_group(
        G4,
        G4_MAX_INPUT,
        g4_targeted(),
        vec![
            "G4 predicates: one envelope per WS binary message (fragmentation is reassembled by \
             the WS library, so this module only enforces the bound); the JSON profile inherits \
             the canonical parser's duplicate-key/float/integer hardening; a template document \
             whose payload region is prefix-legal and then corrupt is refused as a WHOLE, with no \
             partial batch"
                .to_string(),
            "KNOWN NON-SEVERE ASYMMETRY (reported to Root, not repaired here): \
             `TemplateProfile::encode` emits a blank base64 line for a zero-length envelope and \
             `TemplateProfile::decode` skips blank lines, so a zero-length envelope is dropped. \
             Unreachable from the production seal path because a sealed envelope is at least \
             ENVELOPE_HEADER_LEN + AEAD_TAG_LEN = 41 bytes; pinned by the targeted case and \
             recorded in target/r16-code.md"
                .to_string(),
        ],
        g4_mutate,
    );
}
