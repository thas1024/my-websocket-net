//! Site-shape profiles (DESIGN.md §6.4, TRAFFIC.md §2).
//!
//! > 形态 profile 是应用层编码，不修改 HTTP/TLS/WS 标准。
//!
//! Two shapes are provided:
//!
//! * [`json`] — a real event-report document (`{"events":[{"p":"…"}],"meta":{"v":1}}`),
//!   parsed with the workspace's own bounded canonical-JSON parser, so duplicate
//!   keys, floats, and over-long integers are refused.
//! * [`template`] — a payload region inside a *complete* HTML, CSS, or JS document.
//!   The document itself is never rendered or executed: the decoder scans bytes for
//!   the configured markers, which is why §6.4's "不执行 JS、不任意渲染 HTML" holds
//!   by construction rather than by discipline.
//!
//! ## Why the shell exists
//!
//! An observer who cannot break TLS can still do one cheap thing: replay a captured
//! response body into a parser for the type it claims to be. A body that is *only*
//! a marker and a base64 blob fails that test immediately — `text/html` that is not
//! a document, `text/css` with no rule in it, `text/javascript` with no statement.
//! So every template profile emits a **complete, valid document** of its declared
//! type and puts the payload in a syntactically legal comment inside it.
//!
//! Two properties make this safe rather than clever:
//!
//! * base64's alphabet (`A–Z a–z 0–9 + / =`) cannot spell `-->` (`-` is absent) or
//!   `*/` (`*` is absent), so a payload can never terminate its own comment;
//! * the shell contains no second comment delimiter, so "first `open` to first
//!   `close`" is unambiguous. `the_shell_holds_exactly_one_delimiter_pair` asserts
//!   that for every profile instead of leaving it to whoever edits the shell next.
//!
//! The marker itself is [`TEMPLATE_MARKER`]; see its own documentation for why it
//! does not name this software.

use crate::error::CarrierError;

/// The profile version this build emits and accepts.
pub const PROFILE_VERSION: i64 = 1;
/// The marker text that identifies a payload inside a template.
///
/// A decoder's fixed bytes are the one part of a disguised body that an observer
/// can search for offline without a key, so this string has to be something a
/// build tool would plausibly emit. `build` is a word every bundler writes and
/// every minifier preserves in `/*! … */`; the product's own name is not.
pub const TEMPLATE_MARKER: &[u8] = b"build:v1:";

/// JSON event-report profile.
///
/// The document is shaped like a beacon endpoint's traffic rather than like a
/// protocol frame: an `events` array of objects carrying one opaque `p` field
/// each, and a `meta` object holding the encoding version. Nothing in it names a
/// transport, a session, or a record.
pub mod json {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    use super::PROFILE_VERSION;
    use crate::error::CarrierError;
    use wsnet_limits::{MAX_CARRIER_RECORD, MAX_HTTP_BODY};
    use wsnet_protocol::Canonical;

    /// The array carrying one object per envelope.
    pub const EVENTS_KEY: &str = "events";
    /// The field carrying one envelope's base64 payload.
    pub const PAYLOAD_KEY: &str = "p";
    /// The object carrying document metadata.
    pub const META_KEY: &str = "meta";
    /// The field carrying the profile version.
    pub const VERSION_KEY: &str = "v";

    /// Encodes sealed envelopes as an event-report document.
    pub fn encode(envelopes: &[Vec<u8>]) -> Result<Vec<u8>, CarrierError> {
        let mut items = Vec::with_capacity(envelopes.len());
        for envelope in envelopes {
            if envelope.len() > MAX_CARRIER_RECORD {
                return Err(CarrierError::EnvelopeTooLarge {
                    actual: envelope.len(),
                    limit: MAX_CARRIER_RECORD,
                });
            }
            items.push(Canonical::object([(
                PAYLOAD_KEY,
                Canonical::str(STANDARD.encode(envelope)),
            )]));
        }

        let document = Canonical::object([
            (EVENTS_KEY, Canonical::Array(items)),
            (
                META_KEY,
                Canonical::object([(VERSION_KEY, Canonical::int(PROFILE_VERSION))]),
            ),
        ]);
        let body = document.to_bytes();
        if body.len() > MAX_HTTP_BODY {
            return Err(CarrierError::BodyTooLarge {
                actual: body.len(),
                limit: MAX_HTTP_BODY,
            });
        }
        Ok(body)
    }

    /// Decodes an event-report document into sealed envelopes.
    pub fn decode(body: &[u8]) -> Result<Vec<Vec<u8>>, CarrierError> {
        let document = Canonical::from_bytes_bounded(body, MAX_HTTP_BODY).map_err(|_| {
            CarrierError::MalformedProfile {
                profile: "json",
                reason: "body is not canonical JSON within the body bound",
            }
        })?;

        let version = document
            .field(META_KEY)
            .and_then(|meta| meta.get_i64(VERSION_KEY))
            .map_err(|_| CarrierError::MalformedProfile {
                profile: "json",
                reason: "missing or non-integer version field",
            })?;
        if version != PROFILE_VERSION {
            return Err(CarrierError::UnsupportedProfileVersion {
                profile: "json",
                found: version.unsigned_abs(),
            });
        }

        let items = document
            .get_array(EVENTS_KEY)
            .map_err(|_| CarrierError::MalformedProfile {
                profile: "json",
                reason: "missing events array",
            })?;

        let mut envelopes = Vec::with_capacity(items.len());
        for item in items {
            let encoded =
                item.get_str(PAYLOAD_KEY)
                    .map_err(|_| CarrierError::MalformedProfile {
                        profile: "json",
                        reason: "every event must be an object with a string payload",
                    })?;
            let envelope =
                STANDARD
                    .decode(encoded.as_bytes())
                    .map_err(|_| CarrierError::InvalidBase64 {
                        field: "json event payload",
                    })?;
            if envelope.len() > MAX_CARRIER_RECORD {
                return Err(CarrierError::EnvelopeTooLarge {
                    actual: envelope.len(),
                    limit: MAX_CARRIER_RECORD,
                });
            }
            envelopes.push(envelope);
        }
        Ok(envelopes)
    }
}

/// A delimited HTML/CSS/JS template profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateProfile {
    /// Name used in diagnostics, matching §6.4's table.
    pub name: &'static str,
    /// The document text before the payload comment.
    pub prefix: &'static [u8],
    /// Bytes that open the payload comment.
    pub open: &'static [u8],
    /// Bytes that close the payload comment.
    pub close: &'static [u8],
    /// The document text after the payload comment.
    pub suffix: &'static [u8],
}

impl TemplateProfile {
    /// A complete HTML document; the payload is a comment in `<head>`.
    pub const HTML: TemplateProfile = TemplateProfile {
        name: "html",
        prefix: b"<!doctype html>\n\
                  <html lang=\"en\">\n\
                  <head>\n\
                  <meta charset=\"utf-8\">\n\
                  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
                  <title>Application</title>\n",
        open: b"<!--",
        close: b"-->",
        suffix: b"\n</head>\n<body>\n<div id=\"root\"></div>\n</body>\n</html>\n",
    };

    /// A stylesheet with real rules; the payload is a preserved comment.
    pub const CSS: TemplateProfile = TemplateProfile {
        name: "css",
        prefix: b":root{--bg:#fff;--fg:#111;--link:#2563eb}\n\
                  *,::before,::after{box-sizing:border-box}\n\
                  body{margin:0;font:16px/1.5 system-ui,-apple-system,\"Segoe UI\",sans-serif;\
                  color:var(--fg);background:var(--bg)}\n\
                  a{color:var(--link);text-decoration:none}\n",
        open: b"/*!",
        close: b"*/",
        suffix: b"\n",
    };

    /// A script with a real statement; the payload is a preserved comment.
    pub const JS: TemplateProfile = TemplateProfile {
        name: "js",
        prefix: b"\"use strict\";\n\
                  (function(){var e=document.getElementById(\"root\");\
                  if(e){e.setAttribute(\"data-ready\",\"1\")}})();\n",
        open: b"/*!",
        close: b"*/",
        suffix: b"\n",
    };

    /// Encodes sealed envelopes into a complete document of this type.
    pub fn encode(&self, envelopes: &[Vec<u8>]) -> Result<Vec<u8>, CarrierError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        let mut out = Vec::with_capacity(self.prefix.len() + self.suffix.len() + 128);
        out.extend_from_slice(self.prefix);
        out.extend_from_slice(self.open);
        out.extend_from_slice(TEMPLATE_MARKER);
        for (index, envelope) in envelopes.iter().enumerate() {
            if envelope.len() > MAX_CARRIER_RECORD {
                return Err(CarrierError::EnvelopeTooLarge {
                    actual: envelope.len(),
                    limit: MAX_CARRIER_RECORD,
                });
            }
            if index > 0 {
                out.push(b'\n');
            }
            out.extend_from_slice(STANDARD.encode(envelope).as_bytes());
        }
        out.extend_from_slice(self.close);
        out.extend_from_slice(self.suffix);
        if out.len() > MAX_HTTP_BODY {
            return Err(CarrierError::BodyTooLarge {
                actual: out.len(),
                limit: MAX_HTTP_BODY,
            });
        }
        Ok(out)
    }

    /// Extracts and decodes the payload region from a document.
    ///
    /// The document is only scanned; nothing is executed or rendered.
    pub fn decode(&self, document: &[u8]) -> Result<Vec<Vec<u8>>, CarrierError> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        if document.len() > MAX_HTTP_BODY {
            return Err(CarrierError::BodyTooLarge {
                actual: document.len(),
                limit: MAX_HTTP_BODY,
            });
        }

        let open_at = find(document, self.open).ok_or(CarrierError::MalformedProfile {
            profile: self.name,
            reason: "opening delimiter not found",
        })?;
        let after_open = open_at + self.open.len();
        let close_at = find(&document[after_open..], self.close)
            .map(|offset| after_open + offset)
            .ok_or(CarrierError::MalformedProfile {
                profile: self.name,
                reason: "closing delimiter not found",
            })?;

        let region = &document[after_open..close_at];
        let payload =
            region
                .strip_prefix(TEMPLATE_MARKER)
                .ok_or(CarrierError::MalformedProfile {
                    profile: self.name,
                    reason: "payload region is missing the build marker",
                })?;

        let text = std::str::from_utf8(payload).map_err(|_| CarrierError::InvalidUtf8 {
            field: "template payload",
        })?;
        let mut envelopes = Vec::new();
        for line in text.split('\n') {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let envelope =
                STANDARD
                    .decode(line.as_bytes())
                    .map_err(|_| CarrierError::InvalidBase64 {
                        field: "template payload line",
                    })?;
            if envelope.len() > MAX_CARRIER_RECORD {
                return Err(CarrierError::EnvelopeTooLarge {
                    actual: envelope.len(),
                    limit: MAX_CARRIER_RECORD,
                });
            }
            envelopes.push(envelope);
        }
        Ok(envelopes)
    }
}

use wsnet_limits::{MAX_CARRIER_RECORD, MAX_HTTP_BODY};

/// Finds the first occurrence of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(byte: u8, len: usize) -> Vec<u8> {
        vec![byte; len]
    }

    #[test]
    fn json_round_trip() {
        let batch = vec![envelope(1, 10), envelope(2, 0), envelope(3, 300)];
        let body = json::encode(&batch).unwrap();
        assert_eq!(json::decode(&body).unwrap(), batch);
    }

    #[test]
    fn json_document_shape_is_as_documented() {
        let body = json::encode(&[envelope(0xAB, 1)]).unwrap();
        let text = String::from_utf8(body).unwrap();
        // Keys are sorted, so "events" precedes "meta".
        assert!(
            text.starts_with(r#"{"events":[{"p":"#),
            "unexpected document: {text}"
        );
        assert!(
            text.ends_with(r#""}],"meta":{"v":1}}"#),
            "unexpected document: {text}"
        );
    }

    /// T20: the JSON profile inherits the canonical parser's hardening.
    #[test]
    fn json_duplicate_keys_are_rejected() {
        assert!(json::decode(br#"{"events":[],"events":[],"meta":{"v":1}}"#).is_err());
    }

    #[test]
    fn json_version_is_checked() {
        assert_eq!(
            json::decode(br#"{"events":[],"meta":{"v":2}}"#).unwrap_err(),
            CarrierError::UnsupportedProfileVersion {
                profile: "json",
                found: 2
            }
        );
        assert!(json::decode(br#"{"events":[]}"#).is_err());
        assert!(json::decode(br#"{"events":[],"meta":{"v":"1"}}"#).is_err());
    }

    #[test]
    fn json_non_string_items_are_rejected() {
        assert!(json::decode(br#"{"events":[1],"meta":{"v":1}}"#).is_err());
        assert!(json::decode(br#"{"events":[["x"]],"meta":{"v":1}}"#).is_err());
        assert!(json::decode(br#"{"events":[{"p":1}],"meta":{"v":1}}"#).is_err());
    }

    #[test]
    fn json_invalid_base64_is_rejected() {
        assert_eq!(
            json::decode(br#"{"events":[{"p":"***"}],"meta":{"v":1}}"#).unwrap_err(),
            CarrierError::InvalidBase64 {
                field: "json event payload"
            }
        );
    }

    #[test]
    fn json_empty_batch_round_trips() {
        let body = json::encode(&[]).unwrap();
        assert_eq!(json::decode(&body).unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn template_round_trips_for_every_profile() {
        let batch = vec![envelope(1, 10), envelope(2, 200)];
        for profile in [
            TemplateProfile::HTML,
            TemplateProfile::CSS,
            TemplateProfile::JS,
        ] {
            let document = profile.encode(&batch).unwrap();
            assert_eq!(
                profile.decode(&document).unwrap(),
                batch,
                "profile {} failed",
                profile.name
            );
        }
    }

    #[test]
    fn template_embeds_inside_a_real_document() {
        let batch = vec![envelope(9, 32)];
        let payload = TemplateProfile::HTML.encode(&batch).unwrap();
        let mut document = b"<!doctype html><html><head><title>site</title></head><body>".to_vec();
        document.extend_from_slice(&payload);
        document.extend_from_slice(b"</body></html>");
        assert_eq!(TemplateProfile::HTML.decode(&document).unwrap(), batch);
    }

    /// §6.4: a profile document must not be executed. The decoder only scans, so
    /// hostile script text next to the payload is inert data.
    #[test]
    fn hostile_script_text_is_never_executed() {
        let batch = vec![envelope(3, 8)];
        let payload = TemplateProfile::JS.encode(&batch).unwrap();
        let mut document = b"<script>process.exit(1)</script>".to_vec();
        document.extend_from_slice(&payload);
        assert_eq!(TemplateProfile::JS.decode(&document).unwrap(), batch);
    }

    #[test]
    fn template_missing_delimiters_are_rejected() {
        assert!(matches!(
            TemplateProfile::HTML
                .decode(b"<html>no payload</html>")
                .unwrap_err(),
            CarrierError::MalformedProfile {
                profile: "html",
                ..
            }
        ));
        assert!(matches!(
            TemplateProfile::HTML.decode(b"<!--unclosed").unwrap_err(),
            CarrierError::MalformedProfile {
                profile: "html",
                ..
            }
        ));
    }

    #[test]
    fn template_missing_marker_is_rejected() {
        assert!(matches!(
            TemplateProfile::HTML.decode(b"<!--AQID-->").unwrap_err(),
            CarrierError::MalformedProfile {
                profile: "html",
                ..
            }
        ));
    }

    #[test]
    fn template_invalid_base64_is_rejected() {
        assert_eq!(
            TemplateProfile::HTML
                .decode(b"<!--build:v1:***-->")
                .unwrap_err(),
            CarrierError::InvalidBase64 {
                field: "template payload line"
            }
        );
    }

    #[test]
    fn template_empty_batch_round_trips() {
        let document = TemplateProfile::CSS.encode(&[]).unwrap();
        assert_eq!(
            TemplateProfile::CSS.decode(&document).unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }

    /// The decoder takes the *first* `open` to the *first* `close`, so a shell
    /// that held a second delimiter pair would silently truncate or swallow the
    /// payload. Every profile's shell is therefore checked, not just the one that
    /// happens to be under review.
    #[test]
    fn the_shell_holds_exactly_one_delimiter_pair() {
        for profile in [
            TemplateProfile::HTML,
            TemplateProfile::CSS,
            TemplateProfile::JS,
        ] {
            let document = profile.encode(&[envelope(7, 64)]).unwrap();
            assert_eq!(
                count(&document, profile.open),
                1,
                "profile {} emits {} opening delimiters",
                profile.name,
                count(&document, profile.open)
            );
            assert_eq!(
                count(&document, profile.close),
                1,
                "profile {} emits {} closing delimiters",
                profile.name,
                count(&document, profile.close)
            );
        }
    }

    /// The shell must be a document of its declared type, not a marker with a
    /// blob in it. These are the cheapest structural facts a parser needs.
    #[test]
    fn every_shell_looks_like_its_declared_type() {
        let html = TemplateProfile::HTML.encode(&[envelope(1, 8)]).unwrap();
        let text = String::from_utf8(html).unwrap();
        assert!(text.starts_with("<!doctype html>"), "html shell: {text}");
        assert!(text.contains("<head>") && text.contains("<body>"));
        assert!(text.trim_end().ends_with("</html>"));

        let css = TemplateProfile::CSS.encode(&[envelope(1, 8)]).unwrap();
        let text = String::from_utf8(css).unwrap();
        assert!(text.contains(":root{"), "css shell: {text}");
        assert!(text.contains("box-sizing:border-box"));
        assert!(text.contains("}"), "a stylesheet with no rule block");

        let js = TemplateProfile::JS.encode(&[envelope(1, 8)]).unwrap();
        let text = String::from_utf8(js).unwrap();
        assert!(text.starts_with("\"use strict\";"), "js shell: {text}");
        assert!(text.contains("function("), "a script with no statement");
    }

    /// A captured body must not be searchable for the product's name. This is the
    /// assertion that keeps a future edit from putting it back.
    #[test]
    fn no_encoded_body_names_this_software() {
        let batch = vec![envelope(0x5A, 400)];
        let bodies = [
            json::encode(&batch).unwrap(),
            TemplateProfile::HTML.encode(&batch).unwrap(),
            TemplateProfile::CSS.encode(&batch).unwrap(),
            TemplateProfile::JS.encode(&batch).unwrap(),
        ];
        for body in bodies {
            let text = String::from_utf8(body).unwrap().to_ascii_lowercase();
            assert!(!text.contains("wsnet"), "a body names the software: {text}");
        }
    }

    /// base64 cannot spell either closing delimiter, which is what lets the
    /// payload live inside a comment without escaping.
    #[test]
    fn base64_cannot_terminate_its_own_comment() {
        let all_bytes: Vec<u8> = (0..=255u8).collect();
        let document = TemplateProfile::HTML
            .encode(std::slice::from_ref(&all_bytes))
            .unwrap();
        assert_eq!(
            TemplateProfile::HTML.decode(&document).unwrap(),
            [all_bytes]
        );
    }

    fn count(haystack: &[u8], needle: &[u8]) -> usize {
        let mut hits = 0;
        let mut at = 0;
        while let Some(offset) = find(&haystack[at..], needle) {
            hits += 1;
            at += offset + needle.len();
        }
        hits
    }

    #[test]
    fn find_helper_handles_edges() {
        assert_eq!(find(b"", b"x"), None);
        assert_eq!(find(b"abc", b""), None);
        assert_eq!(find(b"abc", b"cd"), None);
        assert_eq!(find(b"abc", b"bc"), Some(1));
        assert_eq!(find(b"abc", b"a"), Some(0));
    }
}
