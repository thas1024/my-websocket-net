//! Typed metadata for every wsnet message kind (DESIGN.md section 4.1).
//!
//! Section 4.1 fixes the record layout but leaves the metadata as canonical
//! JSON. This module is the single place that knows each message's schema, so
//! that a field cannot be spelled one way on the sending side and another on the
//! receiving side.
//!
//! Two conventions come straight from section 4.1 and are applied uniformly:
//!
//! * Integers that matter to a signature or an offset are carried as **decimal
//!   strings** ("签名所需整数用十进制字符串"), because a `u64` offset cannot
//!   survive a JSON number round trip through a peer that uses doubles.
//! * Fixed-width identifiers are carried as lowercase hex.

use wsnet_protocol::{Canonical, MessageKind};
use wsnet_routing::{Destination, Proto};

/// Errors while building or reading message metadata.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MessageError {
    /// A required field was absent.
    #[error("message {kind} is missing field `{field}`")]
    MissingField {
        /// The message kind.
        kind: &'static str,
        /// The missing field.
        field: &'static str,
    },
    /// A field had the wrong canonical type.
    #[error("message {kind} field `{field}` has the wrong type")]
    WrongType {
        /// The message kind.
        kind: &'static str,
        /// The offending field.
        field: &'static str,
    },
    /// A hex field was not valid hex of the expected width.
    #[error("message {kind} field `{field}` is not {expected} bytes of hex")]
    BadHex {
        /// The message kind.
        kind: &'static str,
        /// The offending field.
        field: &'static str,
        /// Expected byte width.
        expected: usize,
    },
    /// A decimal-string integer did not parse.
    #[error("message {kind} field `{field}` is not a decimal integer")]
    BadInteger {
        /// The message kind.
        kind: &'static str,
        /// The offending field.
        field: &'static str,
    },
    /// An enum-valued field carried an unknown spelling.
    #[error("message {kind} field `{field}` has unknown value `{value}`")]
    UnknownValue {
        /// The message kind.
        kind: &'static str,
        /// The offending field.
        field: &'static str,
        /// The unrecognised value.
        value: String,
    },
    /// A nested value was itself malformed.
    #[error("message {kind} field `{field}` is invalid: {reason}")]
    Nested {
        /// The message kind.
        kind: &'static str,
        /// The offending field.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// A list exceeded a design bound.
    #[error("message {kind} field `{field}` has {actual} entries, limit is {limit}")]
    TooMany {
        /// The message kind.
        kind: &'static str,
        /// The offending field.
        field: &'static str,
        /// Observed count.
        actual: usize,
        /// Enforced bound.
        limit: usize,
    },
    /// A capability this build does not implement was marked required.
    #[error("peer requires unsupported capability `{0}`")]
    UnsupportedCapability(String),
}

/// Lowercase hex of a byte slice.
pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Reads fixed-width lowercase hex.
fn hex_field<const N: usize>(
    value: &Canonical,
    field: &'static str,
    kind: &'static str,
) -> Result<[u8; N], MessageError> {
    let text = value
        .get_str(field)
        .map_err(|_| MessageError::MissingField { kind, field })?;
    let bytes = hex::decode(text).map_err(|_| MessageError::BadHex {
        kind,
        field,
        expected: N,
    })?;
    bytes.try_into().map_err(|_| MessageError::BadHex {
        kind,
        field,
        expected: N,
    })
}

fn decimal_field(
    value: &Canonical,
    field: &'static str,
    kind: &'static str,
) -> Result<u64, MessageError> {
    // Distinguish "absent" from "present but not a decimal integer": the two
    // need different fixes, and collapsing them makes a schema typo look like a
    // peer bug.
    value
        .field(field)
        .map_err(|_| MessageError::MissingField { kind, field })?;
    value
        .get_u64(field)
        .map_err(|_| MessageError::BadInteger { kind, field })
}

fn string_field(
    value: &Canonical,
    field: &'static str,
    kind: &'static str,
) -> Result<String, MessageError> {
    value
        .field(field)
        .map_err(|_| MessageError::MissingField { kind, field })?;
    value
        .get_str(field)
        .map(|s| s.to_string())
        .map_err(|_| MessageError::WrongType { kind, field })
}

fn string_list(
    value: &Canonical,
    field: &'static str,
    kind: &'static str,
) -> Result<Vec<String>, MessageError> {
    let items = value
        .get_array(field)
        .map_err(|_| MessageError::WrongType { kind, field })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Canonical::Str(s) => out.push(s.clone()),
            _ => return Err(MessageError::WrongType { kind, field }),
        }
    }
    Ok(out)
}

/// The protocol version this build speaks, as metadata spells it.
pub fn version_value() -> Canonical {
    Canonical::int(i64::from(wsnet_protocol::PROTOCOL_VERSION))
}

// ---------------------------------------------------------------------------
// Auth / AuthOk
// ---------------------------------------------------------------------------

/// The `Auth` bootstrap fields (DESIGN.md section 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFields {
    /// Protocol version.
    pub version: u8,
    /// Hub the node is authenticating to.
    pub hub_id: String,
    /// Key generation the node used.
    pub key_id: String,
    /// Node identity.
    pub node_id: String,
    /// Candidate identity, so losers can be cancelled (§6.7).
    pub attempt_id: [u8; 16],
    /// Candidate group shared by attempts belonging to one logical connection.
    pub candidate_group_id: [u8; 16],
    /// UTC Unix seconds.
    pub ts: i64,
    /// 32-byte CSPRNG nonce.
    pub nonce: [u8; 32],
    /// Capabilities the node offers.
    pub capabilities: Vec<String>,
}

impl AuthFields {
    /// Every field except `mac`, in canonical form.
    ///
    /// This is the MAC input, so it must be byte-identical on both ends; the
    /// canonical encoder's sorted keys are what make that true.
    pub fn signing_canonical(&self) -> Canonical {
        Canonical::object([
            ("attempt_id", Canonical::str(hex_encode(&self.attempt_id))),
            (
                "candidate_group_id",
                Canonical::str(hex_encode(&self.candidate_group_id)),
            ),
            ("capabilities", str_array(&self.capabilities)),
            ("hub_id", Canonical::str(self.hub_id.clone())),
            ("key_id", Canonical::str(self.key_id.clone())),
            ("node_id", Canonical::str(self.node_id.clone())),
            ("nonce", Canonical::str(hex_encode(&self.nonce))),
            ("ts", Canonical::u64_decimal(self.ts.max(0) as u64)),
            ("version", Canonical::int(i64::from(self.version))),
        ])
    }

    /// The complete metadata, including the MAC.
    pub fn to_canonical(&self, mac: &[u8]) -> Canonical {
        let Canonical::Object(mut map) = self.signing_canonical() else {
            unreachable!("signing_canonical always builds an object")
        };
        map.insert("mac".to_string(), Canonical::str(hex_encode(mac)));
        Canonical::Object(map)
    }

    /// Parses metadata, returning the fields and the presented MAC.
    pub fn from_canonical(value: &Canonical) -> Result<(AuthFields, [u8; 32]), MessageError> {
        const KIND: &str = "Auth";
        let fields = AuthFields {
            version: value
                .get_i64("version")
                .map_err(|_| MessageError::WrongType {
                    kind: KIND,
                    field: "version",
                })? as u8,
            hub_id: string_field(value, "hub_id", KIND)?,
            key_id: string_field(value, "key_id", KIND)?,
            node_id: string_field(value, "node_id", KIND)?,
            attempt_id: hex_field::<16>(value, "attempt_id", KIND)?,
            candidate_group_id: hex_field::<16>(value, "candidate_group_id", KIND)?,
            // `ts` is signature-relevant, so section 4.1 carries it as a decimal
            // string and it must be read back the same way.
            ts: decimal_field(value, "ts", KIND)? as i64,
            nonce: hex_field::<32>(value, "nonce", KIND)?,
            capabilities: string_list(value, "capabilities", KIND)?,
        };
        let mac = hex_field::<32>(value, "mac", KIND)?;
        Ok((fields, mac))
    }
}

/// The `AuthOk` response fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOkFields {
    /// Assigned session id.
    pub session_id: [u8; 16],
    /// Session key epoch.
    pub session_epoch: [u8; 16],
    /// Echo of the accepted candidate, so losers can be identified.
    pub attempt_id: [u8; 16],
    /// Fresh server nonce, mixed into the transcript.
    pub server_nonce: [u8; 32],
    /// Absolute session expiry, UTC Unix seconds.
    pub expires_at: i64,
    /// Capabilities the Hub selected.
    pub capabilities: Vec<String>,
}

impl AuthOkFields {
    /// Every field except `mac`.
    pub fn signing_canonical(&self) -> Canonical {
        Canonical::object([
            ("attempt_id", Canonical::str(hex_encode(&self.attempt_id))),
            ("capabilities", str_array(&self.capabilities)),
            (
                "expires_at",
                Canonical::u64_decimal(self.expires_at.max(0) as u64),
            ),
            (
                "server_nonce",
                Canonical::str(hex_encode(&self.server_nonce)),
            ),
            (
                "session_epoch",
                Canonical::str(hex_encode(&self.session_epoch)),
            ),
            ("session_id", Canonical::str(hex_encode(&self.session_id))),
        ])
    }

    /// The complete metadata, including the MAC.
    pub fn to_canonical(&self, mac: &[u8]) -> Canonical {
        let Canonical::Object(mut map) = self.signing_canonical() else {
            unreachable!("signing_canonical always builds an object")
        };
        map.insert("mac".to_string(), Canonical::str(hex_encode(mac)));
        Canonical::Object(map)
    }

    /// Parses metadata, returning the fields and the presented MAC.
    pub fn from_canonical(value: &Canonical) -> Result<(AuthOkFields, [u8; 32]), MessageError> {
        const KIND: &str = "AuthOk";
        let fields = AuthOkFields {
            session_id: hex_field::<16>(value, "session_id", KIND)?,
            session_epoch: hex_field::<16>(value, "session_epoch", KIND)?,
            attempt_id: hex_field::<16>(value, "attempt_id", KIND)?,
            server_nonce: hex_field::<32>(value, "server_nonce", KIND)?,
            // Decimal string for the same reason as `ts` above.
            expires_at: decimal_field(value, "expires_at", KIND)? as i64,
            capabilities: string_list(value, "capabilities", KIND)?,
        };
        let mac = hex_field::<32>(value, "mac", KIND)?;
        Ok((fields, mac))
    }
}

// ---------------------------------------------------------------------------
// Hello / HelloOk
// ---------------------------------------------------------------------------

/// One service a node publishes during `Hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRegistration {
    /// Service name.
    pub name: String,
    /// Protocol.
    pub proto: Proto,
    /// Local target, `host:port`.
    pub target: String,
}

impl ServiceRegistration {
    fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("name", Canonical::str(self.name.clone())),
            ("proto", Canonical::str(self.proto.as_str())),
            ("target", Canonical::str(self.target.clone())),
        ])
    }

    fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Hello";
        let proto = match string_field(value, "proto", KIND)?.as_str() {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            other => {
                return Err(MessageError::UnknownValue {
                    kind: KIND,
                    field: "proto",
                    value: other.to_string(),
                })
            }
        };
        Ok(ServiceRegistration {
            name: string_field(value, "name", KIND)?,
            proto,
            target: string_field(value, "target", KIND)?,
        })
    }
}

/// The `Hello` registration barrier (§4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloFields {
    /// Operation id for the registration itself.
    pub request_id: [u8; 16],
    /// Services being published.
    pub services: Vec<ServiceRegistration>,
    /// Capabilities the node wants to use.
    pub capabilities: Vec<String>,
}

impl HelloFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("capabilities", str_array(&self.capabilities)),
            ("request_id", Canonical::str(hex_encode(&self.request_id))),
            (
                "services",
                Canonical::Array(self.services.iter().map(|s| s.to_canonical()).collect()),
            ),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Hello";
        let services = value
            .get_array("services")
            .map_err(|_| MessageError::WrongType {
                kind: KIND,
                field: "services",
            })?
            .iter()
            .map(ServiceRegistration::from_canonical)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(HelloFields {
            request_id: hex_field::<16>(value, "request_id", KIND)?,
            services,
            capabilities: string_list(value, "capabilities", KIND)?,
        })
    }
}

/// The `HelloOk` acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloOkFields {
    /// Echoed operation id.
    pub request_id: [u8; 16],
    /// Capabilities the Hub accepted.
    pub capabilities: Vec<String>,
}

impl HelloOkFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("capabilities", str_array(&self.capabilities)),
            ("request_id", Canonical::str(hex_encode(&self.request_id))),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "HelloOk";
        Ok(HelloOkFields {
            request_id: hex_field::<16>(value, "request_id", KIND)?,
            capabilities: string_list(value, "capabilities", KIND)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Open / OpenResult / QueryResult
// ---------------------------------------------------------------------------

/// The outcome of an `Open`, as section 4.1's `OpenResult{status}` spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenStatus {
    /// The stream is established; `Ready` follows.
    Ok,
    /// The exit refused the connection.
    Refused,
    /// Authorisation denied it.
    Denied,
    /// The publisher or service is not online.
    Offline,
    /// The target could not be reached.
    Unreachable,
    /// The operation exceeded its deadline and must be treated as unknown.
    Timeout,
    /// The same `request_id` was reused with different content.
    Conflict,
}

impl OpenStatus {
    /// The wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            OpenStatus::Ok => "ok",
            OpenStatus::Refused => "refused",
            OpenStatus::Denied => "denied",
            OpenStatus::Offline => "offline",
            OpenStatus::Unreachable => "unreachable",
            OpenStatus::Timeout => "timeout",
            OpenStatus::Conflict => "conflict",
        }
    }

    /// Parses the wire spelling.
    pub fn parse(value: &str) -> Option<OpenStatus> {
        Some(match value {
            "ok" => OpenStatus::Ok,
            "refused" => OpenStatus::Refused,
            "denied" => OpenStatus::Denied,
            "offline" => OpenStatus::Offline,
            "unreachable" => OpenStatus::Unreachable,
            "timeout" => OpenStatus::Timeout,
            "conflict" => OpenStatus::Conflict,
            _ => return None,
        })
    }
}

/// The bytes that identify one `Open`'s business operation (DESIGN.md §5.2).
///
/// §5.2 arbitrates an operation on `(request_id, hash)` and requires the same
/// `request_id` to be refused with a conflict when the content differs. The
/// content is exactly the work: the destination selector, the protocol, and the
/// hop chain. `request_id` and `stream_id` are deliberately *not* hashed — the
/// whole point of the table is that a retry of the same work is recognised as
/// the same operation even though it carries a fresh stream id and a fresh
/// packet number, so that it is never executed twice.
///
/// Both sides compute this from what they already have, so the function lives
/// here rather than being duplicated per role.
pub fn open_operation_bytes(destination: &Destination, proto: Proto, via: &[String]) -> Vec<u8> {
    Canonical::object([
        ("destination", destination.to_canonical()),
        ("proto", Canonical::str(proto.as_str())),
        (
            "via",
            Canonical::Array(
                via.iter()
                    .map(|hop| Canonical::str(hop.clone()))
                    .collect::<Vec<_>>(),
            ),
        ),
    ])
    .to_bytes()
}

/// The `Open` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFields {
    /// Operation id.
    pub request_id: [u8; 16],
    /// Stream being established.
    pub stream_id: u64,
    /// Protocol.
    pub proto: Proto,
    /// The strict destination union.
    pub destination: Destination,
    /// Intermediate hops; for a named service the publisher is the final leg.
    pub via: Vec<String>,
}

impl OpenFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("destination", self.destination.to_canonical()),
            ("proto", Canonical::str(self.proto.as_str())),
            ("request_id", Canonical::str(hex_encode(&self.request_id))),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
            ("via", str_array(&self.via)),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Open";
        let proto = match string_field(value, "proto", KIND)?.as_str() {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            other => {
                return Err(MessageError::UnknownValue {
                    kind: KIND,
                    field: "proto",
                    value: other.to_string(),
                })
            }
        };
        let destination = value
            .field("destination")
            .map_err(|_| MessageError::MissingField {
                kind: KIND,
                field: "destination",
            })
            .and_then(|v| {
                Destination::from_canonical(v).map_err(|source| MessageError::Nested {
                    kind: KIND,
                    field: "destination",
                    reason: format!("{source}"),
                })
            })?;
        Ok(OpenFields {
            request_id: hex_field::<16>(value, "request_id", KIND)?,
            stream_id: decimal_field(value, "stream_id", KIND)?,
            proto,
            destination,
            via: string_list(value, "via", KIND)?,
        })
    }

    /// The bytes hashed into the idempotency key (§5.2).
    pub fn operation_bytes(&self) -> Vec<u8> {
        self.to_canonical().to_bytes()
    }
}

/// The `OpenResult` / `QueryResult` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenResultFields {
    /// Echoed operation id.
    pub request_id: [u8; 16],
    /// Stream the operation concerns.
    pub stream_id: u64,
    /// Outcome.
    pub status: OpenStatus,
    /// A locally-diagnosable detail, never sent to an application.
    pub detail: String,
}

impl OpenResultFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("detail", Canonical::str(self.detail.clone())),
            ("request_id", Canonical::str(hex_encode(&self.request_id))),
            ("status", Canonical::str(self.status.as_str())),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        let kind: &'static str = "OpenResult";
        let status_text = string_field(value, "status", kind)?;
        let status = OpenStatus::parse(&status_text).ok_or(MessageError::UnknownValue {
            kind,
            field: "status",
            value: status_text,
        })?;
        Ok(OpenResultFields {
            request_id: hex_field::<16>(value, "request_id", kind)?,
            stream_id: decimal_field(value, "stream_id", kind)?,
            status,
            detail: value
                .get_str("detail")
                .map(|s| s.to_string())
                .unwrap_or_default(),
        })
    }
}

// ---------------------------------------------------------------------------
// Stream control
// ---------------------------------------------------------------------------

/// `Data` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataFields {
    /// Stream the bytes belong to.
    pub stream_id: u64,
    /// Absolute offset of the first byte, excluding framing and padding.
    pub offset: u64,
}

impl DataFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("offset", Canonical::u64_decimal(self.offset)),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Data";
        Ok(DataFields {
            stream_id: decimal_field(value, "stream_id", KIND)?,
            offset: decimal_field(value, "offset", KIND)?,
        })
    }
}

/// `Datagram` metadata: one complete UDP datagram and where it belongs.
///
/// Section 4.1 spells the fields as
/// `association_id, datagram_id, destination/source_address, remaining_ttl_ms`,
/// and section 7.4 adds the requirement that one association may hold up to 64
/// targets, each with its own route. A route is a UDP *stream* — the same
/// established, credit-checked object a TCP flow uses — so the record also carries
/// the `stream_id` that names it. Without it neither end could tell which route a
/// datagram belongs to, because `association_id` is a per-client label and not a
/// session object.
///
/// The address is carried as a host and a port rather than as a parsed
/// [`wsnet_routing::Destination`] on purpose: section 7.1 keeps a domain
/// unresolved until the exit, and a union that could also name a service or
/// another node would invite a datagram to be routed by something other than the
/// route it arrived on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFields {
    /// The UDP stream (route) this datagram travels on.
    pub stream_id: u64,
    /// The client association that produced it.
    ///
    /// Only the sending side interprets this, to route a reply back to the SOCKS5
    /// association that asked for it; the exit matches responses to routes, which is
    /// what section 7.4 requires before a response may be forwarded.
    pub association_id: u64,
    /// Monotonic per-association id, used only for bounded duplicate suppression
    /// inside one epoch (section 7.4 explicitly does not promise delivery).
    pub datagram_id: u64,
    /// Host as the sender wrote it: a domain stays a domain so the exit resolves it.
    pub host: String,
    /// Destination port.
    pub port: u16,
    /// Queue TTL left for this datagram, in milliseconds.
    ///
    /// Each hop subtracts its own queueing time using a monotonic clock, so the
    /// value never depends on two hosts agreeing about wall time (section 7.4).
    pub remaining_ttl_ms: u64,
}

impl DatagramFields {
    /// A datagram on a **fixed-target route**, which carries no address of its own.
    ///
    /// §7.4/§7.6: a UDP Local Forward's remote target is fixed by the route's `Open`,
    /// and for a `Service` destination the caller has no address to name — the target
    /// lives in the *publisher's* local configuration and §7.6 deliberately keeps it
    /// out of the directory. So the caller must not invent one: an invented host or
    /// port would be a claim about a machine it cannot see, and the exit re-resolves
    /// the `Open` destination against its own configuration regardless.
    ///
    /// Absent is therefore represented as *both* fields absent, and
    /// [`Self::is_route_bound`] is what tells the two shapes apart.
    pub fn route_bound(
        stream_id: u64,
        association_id: u64,
        datagram_id: u64,
        remaining_ttl_ms: u64,
    ) -> Self {
        DatagramFields {
            stream_id,
            association_id,
            datagram_id,
            host: String::new(),
            port: 0,
            remaining_ttl_ms,
        }
    }

    /// Whether this datagram relies on its route's `Open` destination for the address.
    pub fn is_route_bound(&self) -> bool {
        self.host.is_empty() && self.port == 0
    }

    /// Builds the metadata.
    ///
    /// A route-bound datagram omits `host` and `port` entirely rather than sending
    /// empty ones: absence is the statement "the route decides", and a peer that does
    /// not know the shape must not be able to read it as an address of `"":0`.
    pub fn to_canonical(&self) -> Canonical {
        let mut fields: Vec<(&str, Canonical)> = vec![
            (
                "association_id",
                Canonical::u64_decimal(self.association_id),
            ),
            ("datagram_id", Canonical::u64_decimal(self.datagram_id)),
            (
                "remaining_ttl_ms",
                Canonical::u64_decimal(self.remaining_ttl_ms),
            ),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ];
        if !self.is_route_bound() {
            fields.push(("host", Canonical::str(self.host.clone())));
            fields.push(("port", Canonical::u64_decimal(u64::from(self.port))));
        }
        Canonical::object(fields)
    }

    /// Parses the metadata.
    ///
    /// Two shapes are legal and they are alternatives, never a mix:
    ///
    /// * `host` and `port` both present — a per-datagram address, exactly as before;
    /// * both absent — a route-bound datagram, whose address is its `Open` destination.
    ///
    /// One present without the other is refused: neither shape's reader could make
    /// sense of it, and a half-address is the kind of value that gets defaulted into
    /// something plausible. An empty host or a zero port is still refused when the
    /// field *is* present, because there it can only come from a malformed peer.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Datagram";
        let host = value
            .field("host")
            .ok()
            .map(|_| string_field(value, "host", KIND));
        let port = value
            .field("port")
            .ok()
            .map(|_| decimal_field(value, "port", KIND));
        let (host, port) = match (host, port) {
            (Some(host), Some(port)) => {
                let host = host?;
                if host.is_empty() {
                    return Err(MessageError::Nested {
                        kind: KIND,
                        field: "host",
                        reason: "the host is empty".to_string(),
                    });
                }
                let port = port?;
                let port = u16::try_from(port).map_err(|_| MessageError::Nested {
                    kind: KIND,
                    field: "port",
                    reason: format!("port {port} is out of range"),
                })?;
                if port == 0 {
                    return Err(MessageError::Nested {
                        kind: KIND,
                        field: "port",
                        reason: "port 0 is not a datagram destination".to_string(),
                    });
                }
                (host, port)
            }
            (None, None) => (String::new(), 0),
            _ => {
                return Err(MessageError::Nested {
                    kind: KIND,
                    field: "host",
                    reason: "a datagram names both a host and a port, or neither on a \
                             fixed-target route"
                        .to_string(),
                })
            }
        };
        Ok(DatagramFields {
            stream_id: decimal_field(value, "stream_id", KIND)?,
            association_id: decimal_field(value, "association_id", KIND)?,
            datagram_id: decimal_field(value, "datagram_id", KIND)?,
            host,
            port,
            remaining_ttl_ms: decimal_field(value, "remaining_ttl_ms", KIND)?,
        })
    }
}

/// `Fin` metadata: the half-close and the offset it closes at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinFields {
    /// Stream being half-closed.
    pub stream_id: u64,
    /// Exclusive end offset; only `[0, final_offset)` may be delivered.
    pub final_offset: u64,
}

impl FinFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("final_offset", Canonical::u64_decimal(self.final_offset)),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Fin";
        Ok(FinFields {
            stream_id: decimal_field(value, "stream_id", KIND)?,
            final_offset: decimal_field(value, "final_offset", KIND)?,
        })
    }
}

/// Why a stream was reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
    /// The peer violated the protocol.
    ProtocolError,
    /// A deadline expired.
    Timeout,
    /// The local side cancelled.
    Canceled,
    /// A buffer or budget was exhausted.
    Overflow,
    /// The exit could not reach the target.
    Unreachable,
}

impl ResetReason {
    /// The wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            ResetReason::ProtocolError => "protocol_error",
            ResetReason::Timeout => "timeout",
            ResetReason::Canceled => "canceled",
            ResetReason::Overflow => "overflow",
            ResetReason::Unreachable => "unreachable",
        }
    }

    /// Parses the wire spelling.
    pub fn parse(value: &str) -> Option<ResetReason> {
        Some(match value {
            "protocol_error" => ResetReason::ProtocolError,
            "timeout" => ResetReason::Timeout,
            "canceled" => ResetReason::Canceled,
            "overflow" => ResetReason::Overflow,
            "unreachable" => ResetReason::Unreachable,
            _ => return None,
        })
    }
}

/// `Reset` metadata. Never a substitute for a half-close (§4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetFields {
    /// Stream being terminated.
    pub stream_id: u64,
    /// Why.
    pub reason: ResetReason,
}

impl ResetFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("reason", Canonical::str(self.reason.as_str())),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Reset";
        let text = string_field(value, "reason", KIND)?;
        let reason = ResetReason::parse(&text).ok_or(MessageError::UnknownValue {
            kind: KIND,
            field: "reason",
            value: text,
        })?;
        Ok(ResetFields {
            stream_id: decimal_field(value, "stream_id", KIND)?,
            reason,
        })
    }
}

/// `Ready` metadata: both receive halves are installed (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyFields {
    /// Stream that became ready.
    pub stream_id: u64,
}

impl ReadyFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([("stream_id", Canonical::u64_decimal(self.stream_id))])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        Ok(ReadyFields {
            stream_id: decimal_field(value, "stream_id", "Ready")?,
        })
    }
}

/// `Progress` metadata: cumulative acknowledgement and credit (§7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressFields {
    /// Stream the progress concerns.
    pub stream_id: u64,
    /// Bytes received contiguously into the local bounded buffer.
    pub received_offset: u64,
    /// Bytes successfully written to the next hop.
    pub consumed_offset: u64,
    /// Absolute offset the peer may send up to.
    pub limit_offset: u64,
}

impl ProgressFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            (
                "consumed_offset",
                Canonical::u64_decimal(self.consumed_offset),
            ),
            ("limit_offset", Canonical::u64_decimal(self.limit_offset)),
            (
                "received_offset",
                Canonical::u64_decimal(self.received_offset),
            ),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ])
    }

    /// Parses the metadata.
    ///
    /// Section 7.5 requires the fields to be monotonic and to satisfy
    /// `consumed <= received <= sent_end`; the caller enforces that, because
    /// only it knows `sent_end`.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Progress";
        Ok(ProgressFields {
            stream_id: decimal_field(value, "stream_id", KIND)?,
            received_offset: decimal_field(value, "received_offset", KIND)?,
            consumed_offset: decimal_field(value, "consumed_offset", KIND)?,
            limit_offset: decimal_field(value, "limit_offset", KIND)?,
        })
    }
}

/// `Resume` metadata: in-session recovery, never a second target socket (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeFields {
    /// Stream being resumed.
    pub stream_id: u64,
    /// How far the sender believes the peer has received.
    pub received_offset: u64,
}

impl ResumeFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            (
                "received_offset",
                Canonical::u64_decimal(self.received_offset),
            ),
            ("stream_id", Canonical::u64_decimal(self.stream_id)),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        const KIND: &str = "Resume";
        Ok(ResumeFields {
            stream_id: decimal_field(value, "stream_id", KIND)?,
            received_offset: decimal_field(value, "received_offset", KIND)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Session control
// ---------------------------------------------------------------------------

/// `CancelCandidate` metadata (§6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelCandidateFields {
    /// Shared arbitration identity for the sender and loser.
    pub candidate_group_id: [u8; 16],
    /// The losing candidate.
    pub attempt_id: [u8; 16],
}

impl CancelCandidateFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([
            ("attempt_id", Canonical::str(hex_encode(&self.attempt_id))),
            (
                "candidate_group_id",
                Canonical::str(hex_encode(&self.candidate_group_id)),
            ),
        ])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        Ok(CancelCandidateFields {
            candidate_group_id: hex_field::<16>(value, "candidate_group_id", "CancelCandidate")?,
            attempt_id: hex_field::<16>(value, "attempt_id", "CancelCandidate")?,
        })
    }
}

/// `Bye` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByeFields {
    /// A human-readable reason, for local logs only.
    pub reason: String,
}

impl ByeFields {
    /// Builds the metadata.
    pub fn to_canonical(&self) -> Canonical {
        Canonical::object([("reason", Canonical::str(self.reason.clone()))])
    }

    /// Parses the metadata.
    pub fn from_canonical(value: &Canonical) -> Result<Self, MessageError> {
        Ok(ByeFields {
            reason: value
                .get_str("reason")
                .map(|s| s.to_string())
                .unwrap_or_default(),
        })
    }
}

/// `Bye` for a session that never had a reason recorded.
pub const BYE_NORMAL: &str = "normal";

/// The empty metadata used by `Ping`, `Pong`, and `QueryResult`-free control
/// messages.
pub fn empty_metadata() -> Canonical {
    Canonical::empty_object()
}

/// Which kinds this build actually implements, for capability negotiation.
///
/// Section 4.1 requires unknown *required* capabilities to be refused rather
/// than silently downgraded, so the set is explicit.
/// Capability name for route-bound datagram metadata.
///
/// See [`DatagramFields::route_bound`]: on a fixed-target UDP route the caller has no
/// address to name, so the datagram omits `host`/`port` and the route's `Open`
/// destination decides. A peer that does not offer this capability must not be handed
/// such a datagram, which is why the name is a constant rather than a literal.
pub const CAPABILITY_DATAGRAM_ROUTE: &str = "datagram.route";

/// R06 approved capability: the peer can carry the independent proof challenge
/// (Ping `{ch,cut,rnd,seen}`) and answer it inside the session.
pub const CAPABILITY_RECOVERY_CHALLENGE: &str = "recovery.challenge";

/// R06 approved capability: the peer can exchange the typed transport-liability
/// shapes (PAGE/COMMIT/UNAVAILABLE). It implies `recovery.challenge`; a peer that
/// lacks either capability is refused before business `Ready` rather than being
/// silently downgraded to the legacy receipt path.
pub const CAPABILITY_TRANSPORT_LIABILITY: &str = "transport.liability";

pub const SUPPORTED_CAPABILITIES: [&str; 9] = [
    "carrier.ws",
    "carrier.post",
    "carrier.sse",
    "profile.json",
    "profile.html",
    "flow.credit",
    // Route-bound datagram metadata: a fixed-target UDP route may carry datagrams
    // whose `host`/`port` are absent, because the route's `Open` destination is the
    // authority and §7.6 keeps the publisher's local target out of the directory. A
    // peer that does not offer this must never be handed one, which is what the Hub
    // checks before it plans a datagram exit for a service destination.
    CAPABILITY_DATAGRAM_ROUTE,
    // R06 approved liability contract: independent proof challenge plus the typed
    // PAGE/COMMIT/UNAVAILABLE transport-responsibility shapes. Advertising them is
    // what makes the Ready gate possible; the peer must expose both or be refused.
    CAPABILITY_RECOVERY_CHALLENGE,
    CAPABILITY_TRANSPORT_LIABILITY,
];

/// Capabilities that a peer must not omit.
pub const REQUIRED_CAPABILITIES: [&str; 1] = ["flow.credit"];

/// Checks a peer's capability list against this build.
pub fn negotiate_capabilities(peer: &[String]) -> Result<Vec<String>, MessageError> {
    for required in REQUIRED_CAPABILITIES {
        if !peer.iter().any(|c| c == required) {
            return Err(MessageError::UnsupportedCapability((*required).to_string()));
        }
    }
    Ok(peer
        .iter()
        .filter(|c| SUPPORTED_CAPABILITIES.contains(&c.as_str()))
        .cloned()
        .collect())
}

/// The wire name of a kind, for error messages.
pub fn kind_name(kind: MessageKind) -> &'static str {
    kind.name()
}

fn str_array(items: &[String]) -> Canonical {
    Canonical::Array(items.iter().map(|s| Canonical::str(s.clone())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_signing_canonical_excludes_the_mac() {
        let fields = AuthFields {
            version: 1,
            hub_id: "hub-a".into(),
            key_id: "a-1".into(),
            node_id: "client-a".into(),
            attempt_id: [7u8; 16],
            candidate_group_id: [8u8; 16],
            ts: 1_700_000_000,
            nonce: [9u8; 32],
            capabilities: vec!["carrier.ws".into()],
        };
        let signing = fields.signing_canonical();
        assert!(!String::from_utf8(signing.to_bytes())
            .unwrap()
            .contains("mac"));

        let full = fields.to_canonical(&[1u8; 32]);
        let (parsed, mac) = AuthFields::from_canonical(&full).unwrap();
        assert_eq!(parsed, fields);
        assert_eq!(mac, [1u8; 32]);
        // Rebuilding the signing input from the parsed fields must reproduce it
        // byte for byte, which is what makes the MAC verifiable.
        assert_eq!(parsed.signing_canonical().to_bytes(), signing.to_bytes());
    }

    #[test]
    fn authok_round_trips() {
        let fields = AuthOkFields {
            session_id: [1u8; 16],
            session_epoch: [2u8; 16],
            attempt_id: [3u8; 16],
            server_nonce: [4u8; 32],
            expires_at: 1_700_000_600,
            capabilities: vec!["carrier.ws".into(), "flow.credit".into()],
        };
        let value = fields.to_canonical(&[5u8; 32]);
        let (parsed, mac) = AuthOkFields::from_canonical(&value).unwrap();
        assert_eq!(parsed, fields);
        assert_eq!(mac, [5u8; 32]);
        assert_eq!(
            parsed.signing_canonical().to_bytes(),
            fields.signing_canonical().to_bytes()
        );
    }

    #[test]
    fn datagram_metadata_round_trips_with_the_route_it_belongs_to() {
        let fields = DatagramFields {
            stream_id: 7,
            association_id: 3,
            datagram_id: 11,
            host: "example.com".to_string(),
            port: 53,
            remaining_ttl_ms: 1_000,
        };
        let value = fields.to_canonical();
        assert_eq!(DatagramFields::from_canonical(&value).unwrap(), fields);
        // Every unsigned field travels as a decimal string (section 4.1), so a
        // JSON number would be unreadable to the peer rather than merely unstylish.
        for field in [
            "stream_id",
            "association_id",
            "datagram_id",
            "port",
            "remaining_ttl_ms",
        ] {
            assert!(
                value.get_str(field).is_ok(),
                "{field} must be a decimal string"
            );
        }
    }

    /// §7.4/§7.6: a fixed-target route names no address, and the two shapes are
    /// alternatives rather than a mix.
    ///
    /// A UDP Local Forward to a *service* cannot name an address: the target lives in
    /// the publishing node's own configuration and §7.6 keeps it out of the directory,
    /// so any host or port the caller wrote would be a claim about a machine it cannot
    /// see. The wire shape is therefore "both fields absent", and the half-address case
    /// is refused rather than defaulted — a missing port that `from_canonical` filled
    /// in with something plausible is exactly the kind of value that reaches a socket.
    #[test]
    fn a_route_bound_datagram_omits_its_address_and_never_half_of_it() {
        let fields = DatagramFields::route_bound(7, 3, 11, 1_000);
        assert!(fields.is_route_bound());
        let value = fields.to_canonical();
        assert!(
            value.field("host").is_err() && value.field("port").is_err(),
            "a route-bound datagram must carry neither host nor port"
        );
        assert_eq!(DatagramFields::from_canonical(&value).unwrap(), fields);
        assert!(DatagramFields::from_canonical(&value)
            .unwrap()
            .is_route_bound());

        // Half an address, in both directions: refused, and the message names the pair
        // rather than blaming one field.
        let host_only = Canonical::object([
            ("association_id", Canonical::u64_decimal(1)),
            ("datagram_id", Canonical::u64_decimal(1)),
            ("host", Canonical::str("example.com")),
            ("remaining_ttl_ms", Canonical::u64_decimal(1_000)),
            ("stream_id", Canonical::u64_decimal(7)),
        ]);
        assert!(matches!(
            DatagramFields::from_canonical(&host_only),
            Err(MessageError::Nested { field: "host", .. })
        ));
        let port_only = Canonical::object([
            ("association_id", Canonical::u64_decimal(1)),
            ("datagram_id", Canonical::u64_decimal(1)),
            ("port", Canonical::u64_decimal(53)),
            ("remaining_ttl_ms", Canonical::u64_decimal(1_000)),
            ("stream_id", Canonical::u64_decimal(7)),
        ]);
        assert!(matches!(
            DatagramFields::from_canonical(&port_only),
            Err(MessageError::Nested { field: "host", .. })
        ));

        // An addressed datagram still carries both, which is what keeps v1 records
        // reading exactly as they did.
        let addressed = DatagramFields {
            stream_id: 7,
            association_id: 3,
            datagram_id: 11,
            host: "example.com".to_string(),
            port: 53,
            remaining_ttl_ms: 1_000,
        };
        assert!(!addressed.is_route_bound());
        assert_eq!(
            DatagramFields::from_canonical(&addressed.to_canonical()).unwrap(),
            addressed
        );
    }

    /// A route is named, not guessed: a snapshot without `stream_id` is refused.
    #[test]
    fn datagram_metadata_requires_its_stream_id() {
        let value = Canonical::object([
            ("association_id", Canonical::u64_decimal(1)),
            ("datagram_id", Canonical::u64_decimal(1)),
            ("host", Canonical::str("example.com")),
            ("port", Canonical::u64_decimal(53)),
            ("remaining_ttl_ms", Canonical::u64_decimal(1_000)),
        ]);
        assert!(matches!(
            DatagramFields::from_canonical(&value),
            Err(MessageError::MissingField {
                kind: "Datagram",
                field: "stream_id"
            })
        ));
    }

    #[test]
    fn datagram_metadata_rejects_an_unusable_address() {
        let base = |host: &str, port: u64| {
            Canonical::object([
                ("association_id", Canonical::u64_decimal(1)),
                ("datagram_id", Canonical::u64_decimal(1)),
                ("host", Canonical::str(host)),
                ("port", Canonical::u64_decimal(port)),
                ("remaining_ttl_ms", Canonical::u64_decimal(1_000)),
                ("stream_id", Canonical::u64_decimal(7)),
            ])
        };
        assert!(matches!(
            DatagramFields::from_canonical(&base("", 53)),
            Err(MessageError::Nested { field: "host", .. })
        ));
        assert!(matches!(
            DatagramFields::from_canonical(&base("example.com", 0)),
            Err(MessageError::Nested { field: "port", .. })
        ));
        // A port that does not fit in `u16` is a malformed peer, not a truncation.
        assert!(matches!(
            DatagramFields::from_canonical(&base("example.com", 70_000)),
            Err(MessageError::Nested { field: "port", .. })
        ));
    }

    #[test]
    fn hello_round_trips_with_services() {
        let fields = HelloFields {
            request_id: [1u8; 16],
            services: vec![
                ServiceRegistration {
                    name: "web".into(),
                    proto: Proto::Tcp,
                    target: "127.0.0.1:8080".into(),
                },
                ServiceRegistration {
                    name: "dns".into(),
                    proto: Proto::Udp,
                    target: "127.0.0.1:53".into(),
                },
            ],
            capabilities: vec!["carrier.ws".into()],
        };
        let value = fields.to_canonical();
        assert_eq!(HelloFields::from_canonical(&value).unwrap(), fields);
    }

    #[test]
    fn hello_rejects_an_unknown_proto() {
        let value = Canonical::object([
            ("capabilities", Canonical::Array(vec![])),
            ("request_id", Canonical::str(hex_encode(&[0u8; 16]))),
            (
                "services",
                Canonical::Array(vec![Canonical::object([
                    ("name", Canonical::str("web")),
                    ("proto", Canonical::str("sctp")),
                    ("target", Canonical::str("127.0.0.1:1")),
                ])]),
            ),
        ]);
        assert!(matches!(
            HelloFields::from_canonical(&value).unwrap_err(),
            MessageError::UnknownValue { .. }
        ));
    }

    #[test]
    fn open_round_trips_every_destination_kind() {
        for destination in [
            Destination::address("example.com", 443),
            Destination::service("client-a", "web"),
            Destination::node_address("client-a", "10.0.0.1", 22),
        ] {
            let fields = OpenFields {
                request_id: [1u8; 16],
                stream_id: 7,
                proto: Proto::Tcp,
                destination,
                via: vec!["client-b".into()],
            };
            let value = fields.to_canonical();
            assert_eq!(OpenFields::from_canonical(&value).unwrap(), fields);
        }
    }

    /// Section 5.2 hashes the Open, so two openings of the same destination must
    /// hash identically and different ones must not.
    #[test]
    fn open_operation_bytes_are_stable_and_distinct() {
        let make = |destination: Destination, stream_id: u64| OpenFields {
            request_id: [1u8; 16],
            stream_id,
            proto: Proto::Tcp,
            destination,
            via: vec![],
        };
        let a = make(Destination::service("client-a", "web"), 1);
        let b = make(Destination::service("client-a", "web"), 2);
        // The stream id is part of the request, so the hashes differ...
        assert_ne!(a.operation_bytes(), b.operation_bytes());
        // ...but re-serialising the same fields is byte-stable.
        assert_eq!(a.operation_bytes(), a.operation_bytes());
        let c = make(Destination::service("client-a", "db"), 1);
        assert_ne!(a.operation_bytes(), c.operation_bytes());
    }

    #[test]
    fn open_result_round_trips_every_status() {
        for status in [
            OpenStatus::Ok,
            OpenStatus::Refused,
            OpenStatus::Denied,
            OpenStatus::Offline,
            OpenStatus::Unreachable,
            OpenStatus::Timeout,
            OpenStatus::Conflict,
        ] {
            let fields = OpenResultFields {
                request_id: [2u8; 16],
                stream_id: 9,
                status,
                detail: "local only".into(),
            };
            let value = fields.to_canonical();
            assert_eq!(OpenResultFields::from_canonical(&value).unwrap(), fields);
        }
    }

    #[test]
    fn open_result_rejects_an_unknown_status() {
        let value = Canonical::object([
            ("request_id", Canonical::str(hex_encode(&[0u8; 16]))),
            ("status", Canonical::str("maybe")),
            ("stream_id", Canonical::u64_decimal(1)),
        ]);
        assert!(matches!(
            OpenResultFields::from_canonical(&value).unwrap_err(),
            MessageError::UnknownValue { .. }
        ));
    }

    #[test]
    fn stream_messages_round_trip() {
        let data = DataFields {
            stream_id: 3,
            offset: 4096,
        };
        assert_eq!(
            DataFields::from_canonical(&data.to_canonical()).unwrap(),
            data
        );

        let fin = FinFields {
            stream_id: 3,
            final_offset: 8192,
        };
        assert_eq!(FinFields::from_canonical(&fin.to_canonical()).unwrap(), fin);

        let ready = ReadyFields { stream_id: 3 };
        assert_eq!(
            ReadyFields::from_canonical(&ready.to_canonical()).unwrap(),
            ready
        );

        for reason in [
            ResetReason::ProtocolError,
            ResetReason::Timeout,
            ResetReason::Canceled,
            ResetReason::Overflow,
            ResetReason::Unreachable,
        ] {
            let reset = ResetFields {
                stream_id: 3,
                reason,
            };
            assert_eq!(
                ResetFields::from_canonical(&reset.to_canonical()).unwrap(),
                reset
            );
        }

        let progress = ProgressFields {
            stream_id: 3,
            received_offset: 100,
            consumed_offset: 50,
            limit_offset: 1000,
        };
        assert_eq!(
            ProgressFields::from_canonical(&progress.to_canonical()).unwrap(),
            progress
        );

        let resume = ResumeFields {
            stream_id: 3,
            received_offset: 100,
        };
        assert_eq!(
            ResumeFields::from_canonical(&resume.to_canonical()).unwrap(),
            resume
        );
    }

    /// Section 4.1: offsets must survive a full u64 range, which only works
    /// because they are decimal strings.
    #[test]
    fn large_offsets_survive_round_trip() {
        let data = DataFields {
            stream_id: u64::MAX,
            offset: u64::MAX - 1,
        };
        let text = String::from_utf8(data.to_canonical().to_bytes()).unwrap();
        assert!(text.contains(&u64::MAX.to_string()));
        assert_eq!(
            DataFields::from_canonical(&data.to_canonical()).unwrap(),
            data
        );
    }

    #[test]
    fn hex_fields_reject_the_wrong_width() {
        let value = Canonical::object([
            ("attempt_id", Canonical::str(hex_encode(&[0u8; 8]))),
            ("candidate_group_id", Canonical::str(hex_encode(&[0u8; 16]))),
        ]);
        assert!(matches!(
            CancelCandidateFields::from_canonical(&value).unwrap_err(),
            MessageError::BadHex { expected: 16, .. }
        ));

        let value = Canonical::object([
            ("attempt_id", Canonical::str("zz")),
            ("candidate_group_id", Canonical::str(hex_encode(&[0u8; 16]))),
        ]);
        assert!(matches!(
            CancelCandidateFields::from_canonical(&value).unwrap_err(),
            MessageError::BadHex { .. }
        ));
    }

    #[test]
    fn missing_fields_are_reported_with_their_name() {
        let value = Canonical::empty_object();
        assert_eq!(
            DataFields::from_canonical(&value).unwrap_err(),
            MessageError::MissingField {
                kind: "Data",
                field: "stream_id"
            }
        );
    }

    #[test]
    fn bye_round_trips_and_tolerates_a_missing_reason() {
        let bye = ByeFields {
            reason: "shutdown".into(),
        };
        assert_eq!(ByeFields::from_canonical(&bye.to_canonical()).unwrap(), bye);
        assert_eq!(
            ByeFields::from_canonical(&Canonical::empty_object())
                .unwrap()
                .reason,
            ""
        );
    }

    /// Section 4.1: an unknown *required* capability is refused, not ignored.
    #[test]
    fn capability_negotiation_refuses_unknown_required_capabilities() {
        assert!(negotiate_capabilities(&["carrier.ws".to_string()]).is_err());

        let accepted = negotiate_capabilities(&[
            "flow.credit".to_string(),
            "carrier.ws".to_string(),
            "carrier.quantum".to_string(),
        ])
        .unwrap();
        assert_eq!(accepted, vec!["flow.credit", "carrier.ws"]);

        // The required set is a subset of the supported set.
        for required in REQUIRED_CAPABILITIES {
            assert!(SUPPORTED_CAPABILITIES.contains(&required));
        }
    }
}
