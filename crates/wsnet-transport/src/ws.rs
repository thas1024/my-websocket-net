//! WebSocket carrier (DESIGN.md §4.3).
//!
//! > WS | 一条 RFC6455 Binary message 一份完整信封；先由库重组 WS fragmentation，
//! > 再解码；不把 TCP read 边界当消息边界
//!
//! There is deliberately no framing to implement here: a WebSocket library hands
//! the application whole messages, so reassembling `fragmentation` and ignoring
//! TCP read boundaries is the library's contract. This module is the validation
//! boundary that guarantees the property the design actually cares about —
//! exactly one sealed envelope per binary message, within the size bound.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::error::CarrierError;
use wsnet_limits::MAX_CARRIER_RECORD;

/// Encodes one sealed envelope as a WebSocket binary message payload.
///
/// The bytes are passed through unchanged; this exists so that the WS carrier
/// enforces the same bound as every other carrier instead of relying on the
/// caller.
pub fn encode(envelope: &[u8]) -> Result<Vec<u8>, CarrierError> {
    check(envelope)?;
    Ok(envelope.to_vec())
}

/// Validates and returns one WebSocket binary message payload as an envelope.
pub fn decode(message: &[u8]) -> Result<Vec<u8>, CarrierError> {
    check(message)?;
    Ok(message.to_vec())
}

/// Returns the envelope without copying, after validating its bound.
pub fn decode_ref(message: &[u8]) -> Result<&[u8], CarrierError> {
    check(message)?;
    Ok(message)
}

fn check(envelope: &[u8]) -> Result<(), CarrierError> {
    if envelope.len() > MAX_CARRIER_RECORD {
        return Err(CarrierError::EnvelopeTooLarge {
            actual: envelope.len(),
            limit: MAX_CARRIER_RECORD,
        });
    }
    Ok(())
}

/// The `t` value a sealed envelope's text frame carries.
pub const TEXT_KIND_MESSAGE: &str = "msg";
/// The `t` value the unauthenticated `Auth` bootstrap's text frame carries.
pub const TEXT_KIND_AUTH: &str = "auth";

/// The one subprotocol both ends offer for the carrier socket.
///
/// `chat` rather than a product name (TRAFFIC.md section 6 item 6). The value is
/// negotiated in the clear, so an observer reads it without breaking anything: a
/// generic word is what a real socket application offers, and it says nothing
/// about who is on the other end.
///
/// It lives here, next to the frame shape, so the two ends of the wire cannot
/// disagree about it: the Hub selects it and the node offers it.
pub const CARRIER_SUBPROTOCOL: &str = "chat";

/// The one shape a text frame takes: `{"t":"<kind>","d":"<base64>"}`.
///
/// A binary frame is a hard fingerprint (TRAFFIC.md section 6 item 6). Browsers'
/// own applications — chat, notifications, collaborative editing, streaming —
/// overwhelmingly send JSON text over a WebSocket, and a socket that only ever
/// emits octets announces that it is not one of them. The envelope inside is
/// unchanged; only its presentation is.
///
/// The shape is deliberately one flat object with two string fields: it is what a
/// hand-written client emits, it round-trips through `JSON.parse` trivially, and
/// it has no optional members for a decoder to disagree about.
pub fn encode_text(kind: &str, envelope: &[u8]) -> Result<String, CarrierError> {
    check(envelope)?;
    if !is_legal_kind(kind) {
        return Err(CarrierError::MalformedTextFrame {
            reason: "kind is not a short ascii word",
        });
    }
    Ok(format!(
        "{{\"t\":\"{kind}\",\"d\":\"{}\"}}",
        STANDARD.encode(envelope)
    ))
}

/// Parses one text frame back into `(kind, envelope)`.
///
/// Strict by construction: the object must be exactly `{"t":"…","d":"…"}` with
/// the two fields in that order, no whitespace, no extra members, and `d` must be
/// valid base64 that decodes to at most [`MAX_CARRIER_RECORD`] bytes. Anything
/// else is a refusal — a decoder that guessed would be the place a malformed frame
/// turned into a business command.
pub fn decode_text(message: &str) -> Result<(String, Vec<u8>), CarrierError> {
    const HEAD: &str = "{\"t\":\"";
    const MIDDLE: &str = "\",\"d\":\"";
    const TAIL: &str = "\"}";
    let rest = message
        .strip_prefix(HEAD)
        .ok_or(CarrierError::MalformedTextFrame {
            reason: "does not start with {\"t\":\"",
        })?;
    let (kind, rest) = rest
        .split_once(MIDDLE)
        .ok_or(CarrierError::MalformedTextFrame {
            reason: "no ,\"d\":\" between the two fields",
        })?;
    let payload = rest
        .strip_suffix(TAIL)
        .ok_or(CarrierError::MalformedTextFrame {
            reason: "does not end with \"}",
        })?;
    if !is_legal_kind(kind) {
        return Err(CarrierError::MalformedTextFrame {
            reason: "kind is not a short ascii word",
        });
    }
    let bytes = STANDARD
        .decode(payload)
        .map_err(|_| CarrierError::InvalidBase64 { field: "d" })?;
    check(&bytes)?;
    Ok((kind.to_string(), bytes))
}

/// The largest text frame this carrier will ever build for a legal envelope.
///
/// base64 expands by 4/3 and the two-field object adds a fixed prefix, the kind and
/// the quotes. The bound is published so the WebSocket admission can be set from it
/// instead of inheriting a library default.
pub const fn max_text_frame_bytes() -> usize {
    MAX_CARRIER_RECORD / 3 * 4 + 64
}

fn is_legal_kind(kind: &str) -> bool {
    !kind.is_empty() && kind.len() <= 8 && kind.bytes().all(|b| b.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_is_byte_identical() {
        let envelope = vec![7u8; 1000];
        let message = encode(&envelope).unwrap();
        assert_eq!(message, envelope);
        assert_eq!(decode(&message).unwrap(), envelope);
    }

    #[test]
    fn empty_envelope_is_allowed() {
        // An empty message is a legal seal of an empty plaintext; the record
        // layer, not the carrier, decides whether the contents are meaningful.
        assert!(encode(&[]).is_ok());
        assert_eq!(decode(&[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn oversized_message_is_rejected() {
        let huge = vec![0u8; MAX_CARRIER_RECORD + 1];
        assert_eq!(
            encode(&huge).unwrap_err(),
            CarrierError::EnvelopeTooLarge {
                actual: MAX_CARRIER_RECORD + 1,
                limit: MAX_CARRIER_RECORD
            }
        );
        assert!(decode(&huge).is_err());
        assert!(decode_ref(&huge).is_err());
    }

    #[test]
    fn decode_ref_borrows_without_copying() {
        let envelope = vec![1u8, 2, 3];
        let borrowed = decode_ref(&envelope).unwrap();
        assert_eq!(borrowed, &envelope[..]);
        assert_eq!(borrowed.as_ptr(), envelope.as_ptr());
    }

    #[test]
    fn maximum_size_message_is_accepted() {
        let envelope = vec![0u8; MAX_CARRIER_RECORD];
        assert!(decode(&envelope).is_ok());
    }

    #[test]
    fn a_text_frame_round_trips_and_is_parseable_json() {
        let envelope = vec![0xab; 300];
        let text = encode_text(TEXT_KIND_MESSAGE, &envelope).unwrap();
        assert!(text.starts_with("{\"t\":\"msg\",\"d\":\""));
        assert!(text.ends_with("\"}"));
        // The one property that makes it a plausible socket message: a JSON parser
        // accepts it, and the payload survives unchanged.
        let (kind, decoded) = decode_text(&text).unwrap();
        assert_eq!(kind, TEXT_KIND_MESSAGE);
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn the_auth_bootstrap_uses_the_same_shape_under_its_own_kind() {
        let auth = vec![1u8, 2, 3, 4];
        let text = encode_text(TEXT_KIND_AUTH, &auth).unwrap();
        assert_eq!(text, "{\"t\":\"auth\",\"d\":\"AQIDBA==\"}");
        assert_eq!(decode_text(&text).unwrap(), ("auth".to_string(), auth));
    }

    #[test]
    fn a_malformed_text_frame_is_refused_rather_than_guessed() {
        for bad in [
            "",
            "{}",
            "{\"t\":\"msg\"}",
            "{\"d\":\"AAAA\"}",
            // wrong order
            "{\"d\":\"AAAA\",\"t\":\"msg\"}",
            // extra member
            "{\"t\":\"msg\",\"d\":\"AAAA\",\"x\":1}",
            // whitespace the encoder never emits
            "{ \"t\":\"msg\",\"d\":\"AAAA\"}",
            // bad base64
            "{\"t\":\"msg\",\"d\":\"!!!!\"}",
            // kind that is not a short ascii word
            "{\"t\":\"M-SG\",\"d\":\"AAAA\"}",
        ] {
            assert!(
                decode_text(bad).is_err(),
                "accepted a malformed frame: {bad}"
            );
        }
    }

    #[test]
    fn an_oversized_envelope_is_refused_in_text_form_too() {
        let huge = vec![0u8; MAX_CARRIER_RECORD + 1];
        assert!(encode_text(TEXT_KIND_MESSAGE, &huge).is_err());
        // A frame that decodes to more than the record bound is refused by the
        // decoder, not by the transport's frame limit.
        let oversized_text = format!("{{\"t\":\"msg\",\"d\":\"{}\"}}", STANDARD.encode(&huge));
        assert!(decode_text(&oversized_text).is_err());
    }

    #[test]
    fn the_published_text_bound_covers_every_legal_envelope() {
        let largest = vec![0u8; MAX_CARRIER_RECORD];
        let text = encode_text(TEXT_KIND_MESSAGE, &largest).unwrap();
        assert!(text.len() <= max_text_frame_bytes());
        assert!(
            max_text_frame_bytes() > MAX_CARRIER_RECORD,
            "base64 expands"
        );
    }
}
