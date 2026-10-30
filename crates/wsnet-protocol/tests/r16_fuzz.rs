//! R16 G1: protocol pure-decode seeded harness (T20; DESIGN.md sections 4.1/4.3).
//!
//! The production entry points are called directly:
//!
//! * `wsnet_protocol::Record::decode_prefix` / `Record::decode`
//! * `wsnet_protocol::Canonical::from_bytes_bounded` (and `to_bounded_bytes`)
//!
//! Nothing is re-implemented: legal corpora come from the production encoder
//! (`Record::encode`, `Canonical::to_bytes`) and every verdict comes from the
//! production decoder. The harness is a *seeded mutation* driver, not
//! coverage-guided, not instrumented and not libFuzzer; see
//! `tools/r16/harness.rs` for the scope notes.
//!
//! Predicates, per the fixed R16 plan:
//!   * no panic for any input;
//!   * an accepted record must report a consumed length matching its own declared
//!     wire framing (`RECORD_OVERHEAD + declared metadata_len + declared
//!     payload_len + declared padding_len`, read from the input itself, never
//!     from the canonical re-encoding) and, when its metadata bytes were already
//!     canonical, must re-encode byte-identically against the raw wire metadata;
//!   * declared metadata/payload/padding lengths and the whole-input bound are
//!     refused *before* the corresponding slice is taken, with the documented
//!     typed error;
//!   * duplicate keys, floats, over-long integers, depth beyond the bound and
//!     invalid UTF-8/escapes are typed errors, never silent acceptance.

#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::type_complexity)]

#[allow(dead_code, clippy::needless_range_loop)]
mod r16_harness {
    include!("../../../tools/r16/harness.rs");
}

use r16_harness::{
    env_for, minimize, parse_repro, sha256_hex, verdict, ActiveCase, Artifact, ArtifactKind,
    CorpusWriter, Deadline, Outcome, R16Env, Rng, Summary, Watchdog,
};

use wsnet_limits::{MAX_METADATA, MAX_PADDING, MAX_RECORD_PLAINTEXT, MAX_TCP_PAYLOAD};
use wsnet_protocol::canon::{CanonError, MAX_CANON_DEPTH};
use wsnet_protocol::{Canonical, MessageKind, Record, RecordError, RECORD_OVERHEAD};

/// The group id this target implements.
const GROUP: &str = "G1";
/// Entry name for the record decoder.
const ENTRY_RECORD: &str = "Record::decode_prefix";
/// Entry name for the canonical-metadata parser.
const ENTRY_CANON: &str = "Canonical::from_bytes_bounded";
/// Largest input this group builds: the record bound plus one framing margin.
const DEFAULT_MAX_INPUT: usize = MAX_RECORD_PLAINTEXT + 64;
/// Offset of the metadata field inside an encoded record.
const METADATA_AT: usize = 5;
/// Offset of the declared `metadata_len:u32be` wire field, immediately before
/// the metadata bytes.
const METADATA_LEN_AT: usize = METADATA_AT - 4;
/// Per-red minimisation budget, as fixed by the R16 plan.
const MINIMIZE_BUDGET_SECS: u64 = 60;
/// How many reds get the full raw + minimise + replay treatment.
const MAX_MINIMIZED_REDS: u64 = 32;
/// How many reds get a raw preimage written at all.
const MAX_RED_PREIMAGES: u64 = 200;

// ---------------------------------------------------------------------------
// Error naming (the harness compares variant names, not messages)
// ---------------------------------------------------------------------------

fn record_error_name(error: &RecordError) -> String {
    use RecordError as E;
    match error {
        E::TooLarge { .. } => "TooLarge".to_string(),
        E::MetadataTooLarge(_) => "MetadataTooLarge".to_string(),
        E::PayloadTooLarge { .. } => "PayloadTooLarge".to_string(),
        E::PaddingTooLarge(_) => "PaddingTooLarge".to_string(),
        E::Truncated { .. } => "Truncated".to_string(),
        E::UnknownKind(_) => "UnknownKind".to_string(),
        E::Metadata(inner) => format!("Metadata({})", canon_error_name(inner)),
        E::TrailingData(_) => "TrailingData".to_string(),
    }
}

fn canon_error_name(error: &CanonError) -> String {
    use CanonError as E;
    match error {
        E::TooLarge { .. } => "TooLarge".to_string(),
        E::UnexpectedEnd(_) => "UnexpectedEnd".to_string(),
        E::TrailingData(_) => "TrailingData".to_string(),
        E::UnexpectedByte { .. } => "UnexpectedByte".to_string(),
        E::DuplicateKey(_) => "DuplicateKey".to_string(),
        E::FloatNotAllowed(_) => "FloatNotAllowed".to_string(),
        E::IntegerTooLarge(_) => "IntegerTooLarge".to_string(),
        E::InvalidNumber(_) => "InvalidNumber".to_string(),
        E::TooDeep => "TooDeep".to_string(),
        E::InvalidUtf8 => "InvalidUtf8".to_string(),
        E::InvalidEscape(_) => "InvalidEscape".to_string(),
        E::InvalidUnicodeEscape(_) => "InvalidUnicodeEscape".to_string(),
        E::NotDecimal(_) => "NotDecimal".to_string(),
        E::Missing(_) => "Missing".to_string(),
        E::WrongType(_) => "WrongType".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Predicates
// ---------------------------------------------------------------------------

/// `Record::decode_prefix` must refuse with a variant named exactly `want`.
fn want_record_error(input: &[u8], want: &str) -> Outcome {
    match Record::decode_prefix(input) {
        Err(error) => {
            let name = record_error_name(&error);
            if name == want {
                Outcome::TypedError(name)
            } else {
                Outcome::Red(format!("expected {want}, got {name}"))
            }
        }
        Ok((record, consumed)) => Outcome::Red(format!(
            "expected {want}, got Ok(kind={}, consumed={consumed})",
            record.kind
        )),
    }
}

/// `Record::decode` (whole-input form) must refuse with a variant named `want`.
fn want_record_decode_error(input: &[u8], want: &str) -> Outcome {
    match Record::decode(input) {
        Err(error) => {
            let name = record_error_name(&error);
            if name == want {
                Outcome::TypedError(name)
            } else {
                Outcome::Red(format!("expected {want}, got {name}"))
            }
        }
        Ok(record) => Outcome::Red(format!("expected {want}, got Ok(kind={})", record.kind)),
    }
}

/// `Canonical::from_bytes_bounded` must refuse with a variant named `want`.
fn want_canon_error(input: &[u8], want: &str) -> Outcome {
    match Canonical::from_bytes_bounded(input, MAX_METADATA) {
        Err(error) => {
            let name = canon_error_name(&error);
            if name == want {
                Outcome::TypedError(name)
            } else {
                Outcome::Red(format!("expected {want}, got {name}"))
            }
        }
        Ok(value) => Outcome::Red(format!("expected {want}, got Ok({value})")),
    }
}

/// A record that must decode and (when canonical) re-encode byte-identically.
fn want_record_ok(input: &[u8]) -> Outcome {
    check_record_acceptance(input)
}

/// A canonical document that must parse and round-trip.
fn want_canon_ok(input: &[u8]) -> Outcome {
    check_canon_acceptance(input)
}

/// Reads a declared `u32` big-endian wire field, if the input carries it.
fn declared_u32_at(input: &[u8], at: usize) -> Option<usize> {
    input
        .get(at..at + 4)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
}

/// Reads a declared `u16` big-endian wire field, if the input carries it.
fn declared_u16_at(input: &[u8], at: usize) -> Option<usize> {
    input
        .get(at..at + 2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
}

/// The acceptance invariants shared by every record case.
///
/// The expected framing length is derived from the *declared wire fields* of the
/// input, never from the decoded record's canonical re-encoding. The wire
/// `metadata_len` is the original byte count the decoder is told to `take`,
/// while `record.metadata.to_bytes()` re-encodes the parsed value canonically
/// and is therefore shorter whenever the wire metadata was not already
/// canonical (for example a record whose metadata carries one incidental
/// newline). Deriving the framing from the re-encoded length reports a false red
/// for every legal non-canonical wire encoding; the declared length is the wire
/// fact (`record.rs`: `decode_prefix` advances by the declared lengths).
fn check_record_acceptance(input: &[u8]) -> Outcome {
    match Record::decode_prefix(input) {
        Err(error) => Outcome::TypedError(record_error_name(&error)),
        Ok((record, consumed)) => {
            if consumed > input.len() {
                return Outcome::Red(format!(
                    "consumed {consumed} exceeds input length {}",
                    input.len()
                ));
            }
            if record.padding_len as usize > MAX_PADDING {
                return Outcome::Red(format!("padding_len {} exceeds bound", record.padding_len));
            }
            let payload_limit = record.kind.max_payload();
            if record.payload.len() > payload_limit {
                return Outcome::Red(format!(
                    "{kind} payload {len} exceeds {payload_limit}",
                    kind = record.kind,
                    len = record.payload.len()
                ));
            }
            let metadata = record.metadata.to_bytes();
            if metadata.len() > MAX_METADATA {
                return Outcome::Red(format!("metadata {} exceeds bound", metadata.len()));
            }
            // The declared wire framing: the decoder consumes exactly these
            // bytes, so this - not the canonical re-encoding - is the length the
            // consumed count must match.
            let Some(declared_metadata_len) = declared_u32_at(input, METADATA_LEN_AT) else {
                return Outcome::Red(
                    "a decoded record does not carry its declared metadata_len".to_string(),
                );
            };
            let payload_len_at = METADATA_AT + declared_metadata_len;
            let Some(declared_payload_len) = declared_u32_at(input, payload_len_at) else {
                return Outcome::Red(format!(
                    "a decoded record does not carry its declared payload_len at {payload_len_at}"
                ));
            };
            let padding_len_at = payload_len_at + 4 + declared_payload_len;
            let Some(declared_padding_len) = declared_u16_at(input, padding_len_at) else {
                return Outcome::Red(format!(
                    "a decoded record does not carry its declared padding_len at {padding_len_at}"
                ));
            };
            if declared_payload_len != record.payload.len() {
                return Outcome::Red(format!(
                    "declared payload {declared_payload_len} but the decoder kept {} bytes",
                    record.payload.len()
                ));
            }
            if declared_padding_len != record.padding_len as usize {
                return Outcome::Red(format!(
                    "declared padding {declared_padding_len} but the decoder kept {}",
                    record.padding_len
                ));
            }
            let expected = RECORD_OVERHEAD
                + declared_metadata_len
                + declared_payload_len
                + declared_padding_len;
            if expected != consumed {
                return Outcome::Red(format!(
                    "reported consumed {consumed} but the declared framing is {expected}"
                ));
            }
            // The re-encode consistency predicate still applies, but only against
            // the raw wire metadata bytes and only when the canonical re-encoding
            // has the same length as the declared wire field. A length difference
            // means the wire metadata was non-canonical: the framing check above
            // is then the applicable predicate and this case must not be red.
            let wire_metadata = input.get(METADATA_AT..METADATA_AT + declared_metadata_len);
            let canonical_metadata = metadata.len() == declared_metadata_len
                && wire_metadata == Some(metadata.as_slice());
            if canonical_metadata {
                match record.encode() {
                    Ok(bytes) => {
                        // Padding is a length, not data: the production encoder
                        // deliberately emits zero padding bytes and the decoder
                        // retains only the length (`record.rs` module docs). The
                        // identity predicate therefore covers the framed prefix
                        // and checks the padding length and zero-fill separately,
                        // instead of demanding that arbitrary padding bytes
                        // round-trip — which the wire format does not preserve.
                        let framed = consumed - record.padding_len as usize;
                        if bytes.len() != consumed {
                            return Outcome::Red(format!(
                                "re-encode is {} bytes, consumed was {consumed}",
                                bytes.len()
                            ));
                        }
                        if bytes[..framed] != input[..framed] {
                            return Outcome::Red(format!(
                                "re-encode differs from the consumed {consumed} bytes \
                                 before the padding"
                            ));
                        }
                        if bytes[framed..].iter().any(|byte| *byte != 0) {
                            return Outcome::Red(
                                "the encoder emitted non-zero padding bytes".to_string(),
                            );
                        }
                    }
                    Err(error) => {
                        return Outcome::Red(format!(
                            "a decoded record failed to re-encode: {error}"
                        ))
                    }
                }
            }
            Outcome::Accepted
        }
    }
}

/// The acceptance invariants shared by every canonical-JSON case.
fn check_canon_acceptance(input: &[u8]) -> Outcome {
    match Canonical::from_bytes_bounded(input, MAX_METADATA) {
        Err(error) => Outcome::TypedError(canon_error_name(&error)),
        Ok(value) => {
            let encoded = match value.to_bounded_bytes() {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Outcome::Red(format!("accepted value cannot re-encode: {error}"))
                }
            };
            match Canonical::from_bytes_bounded(&encoded, MAX_METADATA) {
                Ok(again) => {
                    if again == value {
                        Outcome::Accepted
                    } else {
                        Outcome::Red("canonical re-parse produced a different value".to_string())
                    }
                }
                Err(error) => Outcome::Red(format!(
                    "canonical bytes were rejected by the parser: {}",
                    canon_error_name(&error)
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Legal corpora (produced by the production encoder)
// ---------------------------------------------------------------------------

/// A legal record plus the label used in case parameters.
struct LegalRecord {
    label: String,
    bytes: Vec<u8>,
}

fn legal_records() -> Vec<LegalRecord> {
    let mut out: Vec<LegalRecord> = Vec::new();
    let mut add = |label: &str, record: Record| {
        let bytes = record.encode().expect("legal corpus must encode");
        out.push(LegalRecord {
            label: label.to_string(),
            bytes,
        });
    };

    add(
        "ping-min",
        Record::new(MessageKind::Ping, Canonical::empty_object()),
    );
    add(
        "ping-ts",
        Record::new(
            MessageKind::Ping,
            Canonical::object([("ts", Canonical::u64_decimal(1_700_000_000))]),
        ),
    );
    add(
        "data-small",
        Record::with_payload(
            MessageKind::Data,
            Canonical::object([
                ("stream_id", Canonical::u64_decimal(7)),
                ("offset", Canonical::u64_decimal(4096)),
            ]),
            b"hello wsnet".to_vec(),
        ),
    );
    add(
        "data-max-payload",
        Record::with_payload(
            MessageKind::Data,
            Canonical::object([
                ("stream_id", Canonical::u64_decimal(u64::MAX)),
                ("offset", Canonical::u64_decimal(u64::MAX)),
            ]),
            vec![0xA5; MAX_TCP_PAYLOAD],
        ),
    );
    add(
        "datagram",
        Record::with_payload(
            MessageKind::Datagram,
            Canonical::object([("datagram_id", Canonical::u64_decimal(3))]),
            vec![1u8; 1200],
        ),
    );
    add(
        "fin",
        Record::new(
            MessageKind::Fin,
            Canonical::object([
                ("stream_id", Canonical::u64_decimal(1)),
                ("final_offset", Canonical::u64_decimal(1234)),
            ]),
        ),
    );
    add(
        "open-nested",
        Record::new(
            MessageKind::Open,
            Canonical::object([
                (
                    "via",
                    Canonical::Array(vec![Canonical::str("a"), Canonical::str("b")]),
                ),
                ("request_id", Canonical::str("0000000000000001")),
                (
                    "destination",
                    Canonical::object([
                        ("host", Canonical::str("example.internal")),
                        ("port", Canonical::int(443)),
                    ]),
                ),
            ]),
        ),
    );
    let mut padded = Record::with_payload(
        MessageKind::Data,
        Canonical::object([("stream_id", Canonical::u64_decimal(11))]),
        b"padded".to_vec(),
    );
    padded.padding_len = 64;
    add("data-padded", padded);

    out
}

/// Legal canonical-JSON documents.
fn legal_canon() -> Vec<(String, Vec<u8>)> {
    vec![
        (
            "empty-object".to_string(),
            Canonical::empty_object().to_bytes(),
        ),
        (
            "empty-array".to_string(),
            Canonical::Array(Vec::new()).to_bytes(),
        ),
        ("null".to_string(), Canonical::Null.to_bytes()),
        ("bool".to_string(), Canonical::Bool(true).to_bytes()),
        ("int-min".to_string(), Canonical::Int(i64::MIN).to_bytes()),
        ("int-max".to_string(), Canonical::Int(i64::MAX).to_bytes()),
        (
            "unicode".to_string(),
            Canonical::str("a\"b\\c\nd\te\u{1F600}\u{7}").to_bytes(),
        ),
        (
            "nested".to_string(),
            Canonical::object([
                (
                    "outer",
                    Canonical::object([(
                        "inner",
                        Canonical::Array(vec![
                            Canonical::int(1),
                            Canonical::str("two"),
                            Canonical::Bool(false),
                        ]),
                    )]),
                ),
                ("z", Canonical::u64_decimal(u64::MAX)),
            ])
            .to_bytes(),
        ),
        (
            "depth-bound".to_string(),
            ("[".repeat(MAX_CANON_DEPTH) + &"]".repeat(MAX_CANON_DEPTH)).into_bytes(),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Targeted boundary cases (deterministic; the documented typed error required)
// ---------------------------------------------------------------------------

/// One deterministic case: exact input, exact expectation, exact entry.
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

fn record_with_fields(kind: u8, metadata_len: u32, metadata: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(kind);
    out.extend_from_slice(&metadata_len.to_be_bytes());
    out.extend_from_slice(metadata);
    out.extend_from_slice(rest);
    out
}

/// The metadata-only tail of a record: `payload_len:u32be | padding_len:u16be`.
fn tail_without_payload(payload_len: u32, padding_len: u16) -> Vec<u8> {
    let mut rest = Vec::with_capacity(6);
    rest.extend_from_slice(&payload_len.to_be_bytes());
    rest.extend_from_slice(&padding_len.to_be_bytes());
    rest
}

#[allow(clippy::too_many_lines)]
fn targeted_cases(max_input: usize) -> Vec<TargetedCase> {
    let legal = legal_records();
    let data = &legal[2];
    let ping = &legal[0];
    let mut cases: Vec<TargetedCase> = Vec::new();

    // 1. Truncation of the kind byte itself.
    cases.push(case(
        ENTRY_RECORD,
        "empty".to_string(),
        "Truncated".to_string(),
        Vec::new(),
        Box::new(|input| want_record_error(input, "Truncated")),
    ));

    // 2. Unknown kind discriminants.
    for byte in [0u8, 20, 200, 255] {
        let mut input = ping.bytes.clone();
        input[0] = byte;
        cases.push(case(
            ENTRY_RECORD,
            format!("kind={byte}"),
            "UnknownKind".to_string(),
            input,
            Box::new(|input| want_record_error(input, "UnknownKind")),
        ));
    }

    // 3. Declared metadata length beyond the bound: refused from the declared
    //    value alone, before any slice is taken.
    for declared in [u32::MAX, u32::MAX - 1, (MAX_METADATA as u32) + 1] {
        cases.push(case(
            ENTRY_RECORD,
            format!("metadata_len={declared}"),
            "MetadataTooLarge".to_string(),
            record_with_fields(MessageKind::Ping.as_u8(), declared, b"", b""),
            Box::new(|input| want_record_error(input, "MetadataTooLarge")),
        ));
    }

    // 4. A declared metadata length inside the bound but longer than the input is
    //    a truncation, not an allocation.
    cases.push(case(
        ENTRY_RECORD,
        "metadata_len=bound, short body".to_string(),
        "Truncated".to_string(),
        record_with_fields(MessageKind::Ping.as_u8(), MAX_METADATA as u32, b"{}", b""),
        Box::new(|input| want_record_error(input, "Truncated")),
    ));

    // 5. Payload length beyond the kind's limit; any payload for a metadata-only
    //    kind.
    for declared in [u32::MAX, (MAX_TCP_PAYLOAD as u32) + 1] {
        cases.push(case(
            ENTRY_RECORD,
            format!("Data payload_len={declared}"),
            "PayloadTooLarge".to_string(),
            record_with_fields(MessageKind::Data.as_u8(), 2, b"{}", &declared.to_be_bytes()),
            Box::new(|input| want_record_error(input, "PayloadTooLarge")),
        ));
    }
    cases.push(case(
        ENTRY_RECORD,
        "Ping payload_len=1".to_string(),
        "PayloadTooLarge".to_string(),
        record_with_fields(MessageKind::Ping.as_u8(), 2, b"{}", &1u32.to_be_bytes()),
        Box::new(|input| want_record_error(input, "PayloadTooLarge")),
    ));

    // 6. Padding beyond the bound.
    for declared in [(MAX_PADDING as u16) + 1, u16::MAX] {
        cases.push(case(
            ENTRY_RECORD,
            format!("padding_len={declared}"),
            "PaddingTooLarge".to_string(),
            record_with_fields(
                MessageKind::Ping.as_u8(),
                2,
                b"{}",
                &tail_without_payload(0, declared),
            ),
            Box::new(|input| want_record_error(input, "PaddingTooLarge")),
        ));
    }

    // 7. The whole-input bound is checked first.
    cases.push(case(
        ENTRY_RECORD,
        format!("input = bound + 1 ({})", MAX_RECORD_PLAINTEXT + 1),
        "TooLarge".to_string(),
        vec![0u8; MAX_RECORD_PLAINTEXT + 1],
        Box::new(|input| {
            if input.len() <= MAX_RECORD_PLAINTEXT {
                Outcome::TypedError("skipped:max_input".to_string())
            } else {
                want_record_error(input, "TooLarge")
            }
        }),
    ));
    let _ = max_input;

    // 8. Metadata parse failures surface as `Metadata(inner)`.
    let metadata_cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "duplicate key",
            br#"{"a":1,"a":2}"#.to_vec(),
            "DuplicateKey",
        ),
        (
            "nested duplicate key",
            br#"{"o":{"x":1,"x":2}}"#.to_vec(),
            "DuplicateKey",
        ),
        (
            "escaped duplicate key",
            br#"{"a":1,"\u0061":2}"#.to_vec(),
            "DuplicateKey",
        ),
        ("float", br#"{"n":1.5}"#.to_vec(), "FloatNotAllowed"),
        ("exponent", br#"{"n":1e3}"#.to_vec(), "FloatNotAllowed"),
        (
            "integer too large",
            br#"{"n":9223372036854775808}"#.to_vec(),
            "IntegerTooLarge",
        ),
        (
            "u64 as bare integer",
            b"18446744073709551615".to_vec(),
            "IntegerTooLarge",
        ),
        ("leading zero", b"01".to_vec(), "InvalidNumber"),
        ("trailing data", br#"{"a":1} x"#.to_vec(), "TrailingData"),
        ("raw control byte", b"\"a\nb\"".to_vec(), "UnexpectedByte"),
        ("invalid utf8", vec![b'"', 0xff, 0xfe, b'"'], "InvalidUtf8"),
        ("bad escape", br#""a\q""#.to_vec(), "InvalidEscape"),
        (
            "lone high surrogate",
            br#""\ud83d""#.to_vec(),
            "InvalidUnicodeEscape",
        ),
        (
            "lone low surrogate",
            br#""\udc00""#.to_vec(),
            "InvalidUnicodeEscape",
        ),
        ("unexpected end", b"{\"a\":".to_vec(), "UnexpectedEnd"),
        ("unexpected byte", b"{,}".to_vec(), "UnexpectedByte"),
        (
            "depth beyond bound",
            "[".repeat(MAX_CANON_DEPTH + 1).into_bytes(),
            "TooDeep",
        ),
    ];
    for (label, metadata, want) in metadata_cases {
        let full = format!("Metadata({want})");
        let want_owned = full.clone();
        let input = record_with_fields(
            MessageKind::Ping.as_u8(),
            metadata.len() as u32,
            &metadata,
            &tail_without_payload(0, 0),
        );
        cases.push(case(
            ENTRY_RECORD,
            format!("metadata {label}"),
            full,
            input,
            Box::new(move |bytes| want_record_error(bytes, &want_owned)),
        ));
    }

    // 9. Trailing bytes after a complete record, via the whole-input decoder.
    for trailing in [1usize, 2, 5] {
        let mut input = data.bytes.clone();
        input.extend(std::iter::repeat_n(0u8, trailing));
        cases.push(case(
            ENTRY_RECORD,
            format!("trailing {trailing}"),
            "TrailingData".to_string(),
            input,
            Box::new(|input| want_record_decode_error(input, "TrailingData")),
        ));
    }

    // 10. Every truncation of a legal record must be a typed error (never a
    //     silent partial decode).
    {
        let mut record = Record::with_payload(
            MessageKind::Data,
            Canonical::object([("stream_id", Canonical::u64_decimal(7))]),
            b"payload-bytes".to_vec(),
        );
        record.padding_len = 8;
        let encoded = record.encode().unwrap();
        for cut in 0..encoded.len() {
            cases.push(case(
                ENTRY_RECORD,
                format!("truncate at {cut}"),
                "any refusal".to_string(),
                encoded[..cut].to_vec(),
                Box::new(|input| match Record::decode(input) {
                    Err(error) => Outcome::TypedError(record_error_name(&error)),
                    Ok(record) => Outcome::Red(format!(
                        "a {}-byte truncation decoded as {}",
                        input.len(),
                        record.kind
                    )),
                }),
            ));
        }
    }

    // 11. Legal records must decode and re-encode identically (positive control
    //     that the harness really drives the production parser), and a legal
    //     record followed by another must decode as a prefix.
    for legal_record in &legal {
        cases.push(case(
            ENTRY_RECORD,
            format!("legal {}", legal_record.label),
            "Accepted".to_string(),
            legal_record.bytes.clone(),
            Box::new(want_record_ok),
        ));
        let mut long = legal_record.bytes.clone();
        long.extend_from_slice(&data.bytes);
        cases.push(case(
            ENTRY_RECORD,
            format!("legal prefix {}", legal_record.label),
            "Accepted".to_string(),
            long,
            Box::new(check_record_acceptance),
        ));
    }

    // 12. Canonical-JSON boundary cases.
    cases.push(case(
        ENTRY_CANON,
        format!("canon input = bound + 1 ({})", MAX_METADATA + 1),
        "TooLarge".to_string(),
        vec![b'a'; MAX_METADATA + 1],
        Box::new(|input| {
            if input.len() <= MAX_METADATA {
                Outcome::TypedError("skipped:max_input".to_string())
            } else {
                want_canon_error(input, "TooLarge")
            }
        }),
    ));
    cases.push(case(
        ENTRY_CANON,
        "canon depth bound + 1".to_string(),
        "TooDeep".to_string(),
        "[".repeat(MAX_CANON_DEPTH + 1).into_bytes(),
        Box::new(|input| want_canon_error(input, "TooDeep")),
    ));
    cases.push(case(
        ENTRY_CANON,
        "canon depth bound (exact)".to_string(),
        "Accepted".to_string(),
        ("[".repeat(MAX_CANON_DEPTH) + &"]".repeat(MAX_CANON_DEPTH)).into_bytes(),
        Box::new(want_canon_ok),
    ));
    cases.push(case(
        ENTRY_CANON,
        "canon duplicate key".to_string(),
        "DuplicateKey".to_string(),
        br#"{"a":1,"a":2}"#.to_vec(),
        Box::new(|input| want_canon_error(input, "DuplicateKey")),
    ));
    cases.push(case(
        ENTRY_CANON,
        "canon invalid utf8".to_string(),
        "InvalidUtf8".to_string(),
        vec![b'"', 0xff, b'"'],
        Box::new(|input| want_canon_error(input, "InvalidUtf8")),
    ));
    cases.push(case(
        ENTRY_CANON,
        "canon empty input".to_string(),
        "UnexpectedEnd".to_string(),
        Vec::new(),
        Box::new(|input| want_canon_error(input, "UnexpectedEnd")),
    ));
    for (label, bytes) in legal_canon() {
        cases.push(case(
            ENTRY_CANON,
            format!("canon legal {label}"),
            "Accepted".to_string(),
            bytes,
            Box::new(want_canon_ok),
        ));
    }

    cases
}

// ---------------------------------------------------------------------------
// Seeded mutation
// ---------------------------------------------------------------------------

/// Field offsets of a legal encoded record, located through the production
/// decoder rather than by re-implementing the framing.
struct Layout {
    md_len_at: usize,
    metadata_at: usize,
    payload_len_at: usize,
    padding_len_at: usize,
}

fn layout_of(encoded: &[u8]) -> Option<Layout> {
    let (record, _) = Record::decode_prefix(encoded).ok()?;
    let metadata_len = record.metadata.to_bytes().len();
    let metadata_at = METADATA_AT;
    let payload_len_at = metadata_at + metadata_len;
    let payload_at = payload_len_at + 4;
    let padding_len_at = payload_at + record.payload.len();
    if padding_len_at + 2 > encoded.len() {
        return None;
    }
    Some(Layout {
        md_len_at: 1,
        metadata_at,
        payload_len_at,
        padding_len_at,
    })
}

fn write_u32(input: &mut [u8], at: usize, value: u32) {
    if at + 4 <= input.len() {
        input[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
}

fn write_u16(input: &mut [u8], at: usize, value: u16) {
    if at + 2 <= input.len() {
        input[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }
}

/// Builds one seeded mutational case for the record entry.
fn mutate_record(rng: &mut Rng, legal: &[LegalRecord], max_input: usize) -> (String, Vec<u8>) {
    let chosen = &legal[rng.below(legal.len())];
    let mut input = chosen.bytes.clone();
    let params = match rng.below(10) {
        0 => {
            if !input.is_empty() {
                let at = rng.below(input.len());
                input[at] ^= 1u8 << rng.below(8);
                format!("flip1 kind={} at={at}", chosen.label)
            } else {
                format!("flip1 kind={} empty", chosen.label)
            }
        }
        1 => {
            let count = rng.range(1, 8);
            for _ in 0..count {
                if input.is_empty() {
                    break;
                }
                let at = rng.below(input.len());
                input[at] = rng.byte();
            }
            format!("writeN kind={} n={count}", chosen.label)
        }
        2 => {
            let cut = rng.below(chosen.bytes.len() + 1);
            input.truncate(cut);
            format!("truncate kind={} cut={cut}", chosen.label)
        }
        3 => {
            if let Some(layout) = layout_of(&chosen.bytes) {
                let declared = *rng.pick(&[
                    0u32,
                    1,
                    2,
                    u32::MAX,
                    u32::MAX - 1,
                    MAX_METADATA as u32,
                    (MAX_METADATA as u32) + 1,
                    0x8000_0000,
                ]);
                write_u32(&mut input, layout.md_len_at, declared);
                format!("metadata_len kind={} declared={declared}", chosen.label)
            } else {
                format!("metadata_len kind={} (no layout)", chosen.label)
            }
        }
        4 => {
            if let Some(layout) = layout_of(&chosen.bytes) {
                let declared =
                    *rng.pick(&[0u32, (MAX_TCP_PAYLOAD as u32) + 1, u32::MAX, 0x7fff_ffff]);
                write_u32(&mut input, layout.payload_len_at, declared);
                format!("payload_len kind={} declared={declared}", chosen.label)
            } else {
                format!("payload_len kind={} (no layout)", chosen.label)
            }
        }
        5 => {
            if let Some(layout) = layout_of(&chosen.bytes) {
                let declared = *rng.pick(&[0u16, 1, (MAX_PADDING as u16) + 1, u16::MAX]);
                write_u16(&mut input, layout.padding_len_at, declared);
                format!("padding_len kind={} declared={declared}", chosen.label)
            } else {
                format!("padding_len kind={} (no layout)", chosen.label)
            }
        }
        6 => {
            if let Some(layout) = layout_of(&chosen.bytes) {
                let hostile: &[&[u8]] = &[
                    br#"{"a":1,"a":2}"#,
                    br#"{"n":1.5}"#,
                    br#"{"n":9223372036854775808}"#,
                    b"",
                    b"{",
                    b"[]",
                    b"null",
                    b"\"\\ud83d\"",
                    &[b'"', 0xff, b'"'],
                ];
                let replacement = *rng.pick(hostile);
                let mut rebuilt = Vec::with_capacity(input.len());
                rebuilt.extend_from_slice(&input[..layout.md_len_at]);
                rebuilt.extend_from_slice(&(replacement.len() as u32).to_be_bytes());
                rebuilt.extend_from_slice(replacement);
                rebuilt.extend_from_slice(&input[layout.payload_len_at..]);
                input = rebuilt;
                format!(
                    "metadata_replace kind={} len={}",
                    chosen.label,
                    replacement.len()
                )
            } else {
                format!("metadata_replace kind={} (no layout)", chosen.label)
            }
        }
        7 => {
            if !input.is_empty() {
                input[0] = rng.byte();
            }
            format!("kind_byte kind={} -> random", chosen.label)
        }
        8 => {
            let other = &legal[rng.below(legal.len())];
            input.extend_from_slice(&other.bytes);
            format!("splice {} + {}", chosen.label, other.label)
        }
        _ => {
            let len = rng.below(max_input.min(4096) + 1);
            input = (0..len).map(|_| rng.byte()).collect();
            format!("garbage len={len}")
        }
    };
    (params, input)
}

/// Builds one seeded mutational case for the canonical-JSON entry.
fn mutate_canon(rng: &mut Rng, legal: &[(String, Vec<u8>)], bound: usize) -> (String, Vec<u8>) {
    let chosen = &legal[rng.below(legal.len())];
    let mut input = chosen.1.clone();
    let params = match rng.below(8) {
        0 => {
            if !input.is_empty() {
                let at = rng.below(input.len());
                input[at] ^= 1u8 << rng.below(8);
            }
            format!("flip1 base={}", chosen.0)
        }
        1 => {
            let cut = rng.below(chosen.1.len() + 1);
            input.truncate(cut);
            format!("truncate base={} cut={cut}", chosen.0)
        }
        2 => {
            input.extend_from_slice(b"{\"a\":1,\"a\":2}");
            format!("append duplicate base={}", chosen.0)
        }
        3 => {
            input = rng
                .pick(&[
                    br#"{"a":1,"a":2}"#.to_vec(),
                    br#"{"n":1.5}"#.to_vec(),
                    br#"{"n":1e3}"#.to_vec(),
                    br#"{"n":9223372036854775808}"#.to_vec(),
                    b"01".to_vec(),
                    b"-".to_vec(),
                    b"[1,]".to_vec(),
                    b"{\"a\":1,}".to_vec(),
                    vec![b'"', 0xff, b'"'],
                    b"nul".to_vec(),
                    b"tru".to_vec(),
                    b"\"\\ud83d\"".to_vec(),
                    b"\"\\udc00\"".to_vec(),
                    b"\"\\u12\"".to_vec(),
                    b"\"a\\qb\"".to_vec(),
                ])
                .clone();
            format!("hostile literal base={}", chosen.0)
        }
        4 => {
            let depth = rng.range(1, MAX_CANON_DEPTH + 4);
            input = ("[".repeat(depth) + &"]".repeat(depth)).into_bytes();
            format!("depth={depth}")
        }
        5 => {
            let extra = rng.range(1, 64);
            input.extend(std::iter::repeat_n(b' ', extra));
            format!("trailing spaces {extra} base={}", chosen.0)
        }
        6 => {
            let len = rng.below(bound.min(4096) + 1);
            input = (0..len).map(|_| rng.byte()).collect();
            format!("garbage len={len}")
        }
        _ => {
            input = rng
                .pick(&[
                    br#"{"a":1,"\u0061":2}"#.to_vec(),
                    br#"{"\u0041":1,"A":2}"#.to_vec(),
                    br#"{"k":"\ud83d\ude00","k":1}"#.to_vec(),
                    br#"{"":1,"":2}"#.to_vec(),
                ])
                .clone();
            format!("escaped duplicate base={}", chosen.0)
        }
    };
    (params, input)
}

/// A per-case RNG, so that `(seed, case_index)` alone determines the input.
fn case_rng(seed: u64, index: u64) -> Rng {
    let mut rng = Rng::new(seed ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let _ = rng.next_u64();
    rng
}

fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|value| (*value).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<non-string panic payload>".to_string())
}

/// Runs one checker under `catch_unwind`, so a product panic is a category of its
/// own instead of aborting the group.
fn observe(check: &dyn Fn(&[u8]) -> Outcome, input: &[u8]) -> Outcome {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(input)))
        .unwrap_or_else(|payload| Outcome::Panic(panic_text(payload)))
}

/// Whether a candidate still violates the same predicate (used for minimisation).
fn still_failing(check: &dyn Fn(&[u8]) -> Outcome, candidate: &[u8]) -> bool {
    matches!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(candidate))),
        Ok(Outcome::Red(_)) | Ok(Outcome::Panic(_)) | Err(_)
    )
}

// ---------------------------------------------------------------------------
// Red handling: raw preimage first, then bounded minimisation and replay
// ---------------------------------------------------------------------------

/// Keeps the failure-sample budget bounded and honest.
struct RedBudget {
    seen: u64,
    preimaged: u64,
    minimized: u64,
}

impl RedBudget {
    fn new() -> Self {
        RedBudget {
            seen: 0,
            preimaged: 0,
            minimized: 0,
        }
    }

    /// Writes the raw input, then minimises and replays within the fixed 60s
    /// budget. The raw preimage is written first and never overwritten.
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
        let stem = format!("red-{GROUP}-{seed}-{case_index}");
        let artifact = Artifact {
            kind: ArtifactKind::Red,
            group: GROUP.to_string(),
            entry: entry.to_string(),
            seed,
            case_index,
            params: params.to_string(),
            expected: expected.to_string(),
            observed: reason.to_string(),
            input: input.to_vec(),
            layer: layer.to_string(),
        };
        r16_harness::write_artifact(&env.fail_dir, &stem, &artifact);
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
        let minimized_artifact = Artifact {
            kind: ArtifactKind::Red,
            group: GROUP.to_string(),
            entry: entry.to_string(),
            seed,
            case_index,
            params: format!(
                "{} | minimized from {} to {} bytes in {} attempts (budget {}s, out_of_time={})",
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
        };
        r16_harness::write_artifact(
            &env.fail_dir,
            &format!("{stem}-minimized"),
            &minimized_artifact,
        );
    }

    /// A one-line summary for the group's notes.
    fn note(&self) -> String {
        format!(
            "reds observed={}, raw preimages written={} (cap {MAX_RED_PREIMAGES}), \
             minimised+replayed={} (cap {MAX_MINIMIZED_REDS}, budget {MINIMIZE_BUDGET_SECS}s each)",
            self.seen, self.preimaged, self.minimized
        )
    }
}

// ---------------------------------------------------------------------------
// The group test
// ---------------------------------------------------------------------------

/// Builds one mutational case for `case_index`, shared by the main loop and by
/// `R16_REPRO` reproduction.
fn mutational_case(
    seed: u64,
    index: u64,
    legal: &[LegalRecord],
    canon_legal: &[(String, Vec<u8>)],
    max_input: usize,
    canon_bound: usize,
) -> (
    &'static str,
    String,
    Vec<u8>,
    &'static str,
    fn(&[u8]) -> Outcome,
) {
    if index % 5 == 4 {
        let (params, bytes) = mutate_canon(&mut case_rng(seed, index), canon_legal, canon_bound);
        (
            ENTRY_CANON,
            params,
            bytes,
            "no violation of the canonical-JSON acceptance invariants",
            check_canon_acceptance,
        )
    } else {
        let (params, bytes) = mutate_record(&mut case_rng(seed, index), legal, max_input);
        (
            ENTRY_RECORD,
            params,
            bytes,
            "no violation of the record acceptance invariants",
            check_record_acceptance,
        )
    }
}

#[test]
fn r16_g1_protocol_decode() {
    let env = env_for(GROUP, DEFAULT_MAX_INPUT);
    let legal = legal_records();
    let canon_legal = legal_canon();
    let canon_bound = (MAX_METADATA + 64).min(env.max_input);
    let targeted = targeted_cases(env.max_input);

    let watchdog = Watchdog::new(&env.fail_dir, env.case_timeout);
    let mut corpus = CorpusWriter::new(&env.corpus_dir, env.corpus_cap, env.persist_stride);
    let mut summary = Summary::new(GROUP, env.seed, env.seconds, env.corpus_cap);
    let mut reds = RedBudget::new();

    summary.notes.push(format!(
        "prod entries: {ENTRY_RECORD} (crates/wsnet-protocol/src/record.rs), \
         {ENTRY_CANON} (crates/wsnet-protocol/src/canon.rs); production API only"
    ));
    summary.notes.push(format!(
        "bounds: MAX_RECORD_PLAINTEXT={MAX_RECORD_PLAINTEXT}, MAX_METADATA={MAX_METADATA}, \
         MAX_PADDING={MAX_PADDING}, MAX_TCP_PAYLOAD={MAX_TCP_PAYLOAD}; max_input={}",
        env.max_input
    ));
    summary.notes.push(
        "seeded mutation; NOT coverage-guided, NOT instrumented, NOT libFuzzer, NOT ASAN"
            .to_string(),
    );
    summary.notes.push(format!(
        "wall_seconds is real elapsed time and therefore includes bounded failure \
         minimisation (<= {MINIMIZE_BUDGET_SECS}s per red, first {MAX_MINIMIZED_REDS} reds)"
    ));

    if let Some(index) = env.repro {
        reproduce(
            &env,
            index,
            &targeted,
            &legal,
            &canon_legal,
            canon_bound,
            &mut summary,
        );
        summary.print();
        verdict(&summary).unwrap_or_else(|message| panic!("{message}"));
        return;
    }

    // Phase 1: every deterministic boundary case, once.
    let deadline = Deadline::new(env.seconds);
    for (index, targeted_case) in targeted.iter().enumerate() {
        let index = index as u64;
        watchdog.arm(ActiveCase {
            group: GROUP.to_string(),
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

    // Phase 2: seeded mutation until the wall budget is spent.
    let mut index = targeted.len() as u64;
    while !deadline.expired() {
        if env.max_cases > 0 && index >= env.max_cases {
            break;
        }
        let (entry, params, input, expected, check) = mutational_case(
            env.seed,
            index,
            &legal,
            &canon_legal,
            env.max_input,
            canon_bound,
        );
        watchdog.arm(ActiveCase {
            group: GROUP.to_string(),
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

/// `R16_REPRO=<group>:<seed>:<caseIndex>`: regenerate exactly one case.
#[allow(clippy::too_many_arguments)]
fn reproduce(
    env: &R16Env,
    index: u64,
    targeted: &[TargetedCase],
    legal: &[LegalRecord],
    canon_legal: &[(String, Vec<u8>)],
    canon_bound: usize,
    summary: &mut Summary,
) {
    let mut reds = RedBudget::new();
    let (entry, bytes, outcome): (&str, usize, Outcome) = if index < targeted.len() as u64 {
        let targeted_case = &targeted[index as usize];
        let outcome = observe(&*targeted_case.run, &targeted_case.input);
        if let Outcome::Red(reason) | Outcome::Panic(reason) = &outcome {
            reds.report(
                env,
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
        (targeted_case.entry, targeted_case.input.len(), outcome)
    } else {
        let (entry, params, input, expected, check) = mutational_case(
            env.seed,
            index,
            legal,
            canon_legal,
            env.max_input,
            canon_bound,
        );
        let outcome = observe(&check, &input);
        if let Outcome::Red(reason) | Outcome::Panic(reason) = &outcome {
            reds.report(
                env,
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
        (entry, input.len(), outcome)
    };
    summary.predicate_checks += 1;
    summary.max_input_bytes = summary.max_input_bytes.max(bytes as u64);
    summary.record(entry, &outcome);
    summary.notes.push(format!(
        "R16_REPRO regenerated case {index} of {GROUP} ({bytes} bytes, {outcome:?})"
    ));
}

// ---------------------------------------------------------------------------
// Harness self-test
// ---------------------------------------------------------------------------

/// Fixed regression for the declared-vs-canonical framing predicate (R16 Root
/// ruling 7). Byte-for-byte the 113-byte sample captured as
/// `target/r16-fail/red-G1-8896736046450947017-10171455.raw`: an `Open` record
/// (kind `0x05`) whose declared wire `metadata_len` is `0x66` = 102 while the
/// canonical re-encoding of the parsed metadata is 101 bytes, because the wire
/// metadata carries one incidental `0x0a` newline. `Record::decode_prefix`
/// correctly reports `consumed = 113`; the framing predicate must derive that
/// expectation from the declared wire length and accept the record.
const NONCANONICAL_REGRESSION: &[u8] = b"\x05\x00\x00\x00\x66{\"destin5tion\":{\"host\":\"example.internal\",\"port\":44\x0a},\"request_id\":\"0000000000000001\",\"via\":[\"a\",\"b\"]}\x00\x00\x00\x00\x00\x00";

/// Validates the harness itself: SHA-256 vectors, splitmix64 determinism, the
/// minimiser's ability to shrink, the reproduction-request parser, and the fixed
/// non-canonical-metadata framing regression.
#[test]
fn r16_harness_self_test() {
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

    let mut first = Rng::new(42);
    let mut second = Rng::new(42);
    for _ in 0..8 {
        assert_eq!(first.next_u64(), second.next_u64());
    }
    assert_ne!(Rng::new(1).next_u64(), Rng::new(2).next_u64());

    let seed_input: Vec<u8> = (0..64u8).collect();
    let minimized = minimize(
        &seed_input,
        std::time::Duration::from_secs(5),
        |candidate| candidate.len() > 4,
    );
    assert!(
        minimized.input.len() <= 5,
        "the minimiser did not shrink: {} bytes",
        minimized.input.len()
    );

    assert_eq!(parse_repro(""), None);

    // Fixed regression (R16 Root ruling 7): the first G1 red of the r16-formal-1
    // round (seed 8896736046450947017, case 10171455) is a legal record whose
    // declared metadata length is one byte longer than its canonical
    // re-encoding. It must be Accepted, with `consumed` matching the declared
    // wire framing, and it must never be reported as a framing mismatch again.
    assert_eq!(NONCANONICAL_REGRESSION.len(), 113);
    assert_eq!(
        declared_u32_at(NONCANONICAL_REGRESSION, METADATA_LEN_AT),
        Some(102)
    );
    let (regression_record, regression_consumed) = Record::decode_prefix(NONCANONICAL_REGRESSION)
        .expect("the fixed regression sample must decode");
    assert_eq!(regression_consumed, 113);
    assert_eq!(
        regression_record.metadata.to_bytes().len(),
        101,
        "the regression sample must be non-canonical on the wire"
    );
    assert_eq!(
        check_record_acceptance(NONCANONICAL_REGRESSION),
        Outcome::Accepted
    );

    // The captured sample itself, when the round's artifacts are still on disk,
    // must be readable and unchanged. `target/` is build output and is not part
    // of the repository, so a fresh checkout legitimately has no `r16-fail/`
    // directory: the pinned bytes above are the authoritative copy, and this is
    // the extra on-disk comparison for the tree that produced them.
    let sample_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/r16-fail/red-G1-8896736046450947017-10171455.raw");
    match std::fs::read(&sample_path) {
        Ok(sample) => {
            assert_eq!(
                sample, NONCANONICAL_REGRESSION,
                "the captured regression sample changed on disk"
            );
            assert_eq!(check_record_acceptance(&sample), Outcome::Accepted);
        }
        Err(error) => {
            eprintln!(
                "r16 self-test: no captured artifact at {} ({error}); the pinned bytes stand alone",
                sample_path.display()
            );
        }
    }
}
