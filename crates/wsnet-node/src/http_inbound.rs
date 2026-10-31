//! The optional transparent HTTP/HTTPS entry proxy (D batch).
//!
//! One listener shape, two modes:
//!
//! * **plain** (the standard port is 80): the request's target domain is read
//!   from the request line (absolute-form) or the `Host` header (origin-form),
//!   and the whole connection — including the bytes already read — is spliced
//!   onto an upstream flow to that host, in plaintext.
//! * **TLS** (the standard port is 443): the SNI names the target before any
//!   byte is proxied, the local CA issues a leaf certificate for that name, the
//!   node terminates TLS, and what the client sent is then plaintext HTTP —
//!   spliced exactly like the plain mode, but the upstream leg re-establishes
//!   TLS to the target. What comes in as HTTPS leaves as HTTPS: the node never
//!   downgrades an intercepted flow to plaintext.
//!
//! Routing is the SOCKS5 listener's routing, deliberately unchanged: the same
//! `RouterTable::decide` semantics where a matched rule tunnels through the
//! named chain and the `final` fallback decides everything else.
//!
//! Two loop-safety rules are structural. First, the direct-fallback path never
//! touches the operating system's resolver: it queries `dns_servers` directly,
//! so a hosts entry like `github.com <proxy address>` cannot make the proxy
//! dial itself. Second, a direct dial whose target is one of this node's own
//! listeners is refused outright — even a genuinely correct DNS answer that
//! points back at the proxy cannot become an infinite loop.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info};

use wsnet_config::HttpInboundSection;
use wsnet_routing::{Destination, FinalRoute, Proto, RouterTable};
use wsnet_socks::{BoxDuplex, IpPrefix};

use crate::node::{FlowOpener, NodeError};
use crate::select::HubChoice;
use crate::tls;

/// How long a client may take to deliver a complete request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// The largest request head the sniffer will read before giving up.
const MAX_HEAD_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// The local CA
// ---------------------------------------------------------------------------

/// The local certificate authority behind the TLS entry point.
///
/// The CA key is created once and persisted as PKCS#8 PEM; it is the
/// authority. The CA *certificate* is a self-signed rendering of that key
/// with fixed parameters, kept on disk only so it can be distributed to
/// clients: on every start it is rebuilt from the key and refreshed on disk
/// when the bytes differ. This is sound because a trust anchor's authority is
/// its public key — a leaf verifies against whichever copy of the CA
/// certificate a client pinned, and every copy carries the same key and
/// subject.
///
/// Leaf certificates are issued on demand, one per SNI name, and cached for
/// the life of the process.
pub struct LocalCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for LocalCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCa").finish_non_exhaustive()
    }
}

impl LocalCa {
    /// Loads the CA key (creating it on first start) and refreshes the
    /// distributable certificate file.
    pub fn load_or_create(cert_path: &Path, key_path: &Path) -> Result<Self, NodeError> {
        if key_path.exists() {
            let key_pem = std::fs::read_to_string(key_path).map_err(|error| {
                NodeError::Transport(format!(
                    "cannot read the HTTP-inbound CA key `{}`: {error}",
                    key_path.display()
                ))
            })?;
            let key = rcgen::KeyPair::from_pem(&key_pem).map_err(|error| {
                NodeError::Transport(format!("the HTTP-inbound CA key is unusable: {error}"))
            })?;
            let ca = Self::for_key(key)?;
            let pem = ca.cert_pem();
            let needs_write = match std::fs::read_to_string(cert_path) {
                Ok(existing) => existing != pem,
                Err(_) => true,
            };
            if needs_write {
                if let Some(parent) = cert_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|error| {
                            NodeError::Transport(format!(
                                "cannot create the directory for `{}`: {error}",
                                cert_path.display()
                            ))
                        })?;
                    }
                }
                std::fs::write(cert_path, &pem).map_err(|error| {
                    NodeError::Transport(format!(
                        "cannot write the HTTP-inbound CA certificate `{}`: {error}",
                        cert_path.display()
                    ))
                })?;
                info!(
                    cert = %cert_path.display(),
                    "refreshed the HTTP-inbound CA certificate from the existing CA key"
                );
            }
            Ok(ca)
        } else if cert_path.exists() {
            // Half a CA is worse than no CA: the key is the authority and the
            // operator must decide what happened to it.
            Err(NodeError::Transport(format!(
                "the HTTP-inbound CA is inconsistent: `{}` exists but the CA key `{}` is \
                 missing; restore the key or delete both to re-issue (clients that trusted the \
                 old CA must trust the new one)",
                cert_path.display(),
                key_path.display(),
            )))
        } else {
            let ca = Self::generate()?;
            if let Some(parent) = cert_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|error| {
                        NodeError::Transport(format!(
                            "cannot create the directory for `{}`: {error}",
                            cert_path.display()
                        ))
                    })?;
                }
            }
            std::fs::write(cert_path, ca.cert_pem()).map_err(|error| {
                NodeError::Transport(format!(
                    "cannot write the HTTP-inbound CA certificate `{}`: {error}",
                    cert_path.display()
                ))
            })?;
            std::fs::write(key_path, ca.key_pem()).map_err(|error| {
                NodeError::Transport(format!(
                    "cannot write the HTTP-inbound CA key `{}`: {error}",
                    key_path.display()
                ))
            })?;
            info!(
                cert = %cert_path.display(),
                key = %key_path.display(),
                "generated a new HTTP-inbound CA; install the certificate with `wsnet install-ca`"
            );
            Ok(ca)
        }
    }

    /// Builds the CA from PEM text (used by tests).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, NodeError> {
        let _ = cert_pem;
        let key = rcgen::KeyPair::from_pem(key_pem).map_err(|error| {
            NodeError::Transport(format!("the HTTP-inbound CA key is unusable: {error}"))
        })?;
        Self::for_key(key)
    }

    /// Generates a fresh CA (used on first start and by tests).
    pub fn generate() -> Result<Self, NodeError> {
        let key = rcgen::KeyPair::generate().map_err(|error| {
            NodeError::Transport(format!("cannot generate the CA key: {error}"))
        })?;
        Self::for_key(key)
    }

    /// The CA for an existing key: fixed parameters, so a rebuilt certificate
    /// names the same subject and carries the same public key as before.
    fn for_key(key: rcgen::KeyPair) -> Result<Self, NodeError> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|error| NodeError::Transport(format!("CA parameters: {error}")))?;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            rcgen::DnValue::Utf8String("wsnet HTTP inbound CA".to_string()),
        );
        // A local MITM CA has no revocation story; a long fixed window keeps
        // clocks that are slightly off from breaking every leaf.
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2045, 1, 1);
        let cert = params
            .self_signed(&key)
            .map_err(|error| NodeError::Transport(format!("CA self-signing: {error}")))?;
        Ok(LocalCa {
            cert,
            key,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate in PEM, for distribution to other machines.
    pub fn cert_pem(&self) -> String {
        self.cert.pem()
    }

    /// The CA private key in PEM. Treat it like any other private key.
    pub fn key_pem(&self) -> String {
        self.key.serialize_pem()
    }

    /// The leaf certificate chain and signing key for `name`, issued on demand.
    ///
    /// An IP-literal SNI is not a thing (SNI carries a hostname), but a client
    /// may connect to an IP directly with no SNI at all; that path is refused
    /// by the resolver returning `None`, and this method is only ever called
    /// with a name rustls already parsed from the hello.
    pub fn certified_key(&self, name: &str) -> Result<Arc<CertifiedKey>, NodeError> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(cached) = self.leaves.lock().expect("leaf cache").get(&name) {
            return Ok(Arc::clone(cached));
        }
        let leaf_key = rcgen::KeyPair::generate()
            .map_err(|error| NodeError::Transport(format!("leaf key generation: {error}")))?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|error| NodeError::Transport(format!("leaf parameters: {error}")))?;
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            rcgen::Ia5String::try_from(name.as_str())
                .map_err(|_| NodeError::Transport(format!("an unusable SNI name: {name}")))?,
        )];
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            rcgen::DnValue::Utf8String(name.clone()),
        );
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2045, 1, 1);
        let leaf = params
            .signed_by(&leaf_key, &self.cert, &self.key)
            .map_err(|error| NodeError::Transport(format!("leaf issuance: {error}")))?;
        let signing = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        ))
        .map_err(|error| NodeError::Transport(format!("leaf signing key: {error}")))?;
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(leaf.der().to_vec())],
            signing,
        ));
        self.leaves
            .lock()
            .expect("leaf cache")
            .insert(name, Arc::clone(&certified));
        Ok(certified)
    }
}

/// The rustls certificate resolver that issues per-SNI leaves from [`LocalCa`].
#[derive(Debug)]
struct IssuingResolver {
    ca: Arc<LocalCa>,
}

impl ResolvesServerCert for IssuingResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // No SNI, no certificate: an unidentified client cannot make the proxy
        // mint a cert for a name it did not state.
        let name = client_hello.server_name()?;
        match self.ca.certified_key(name) {
            Ok(certified) => Some(certified),
            Err(error) => {
                debug!(%error, "leaf issuance failed");
                None
            }
        }
    }
}

/// Builds the TLS acceptor the MITM listener serves with.
fn mitm_acceptor(ca: Arc<LocalCa>) -> Result<TlsAcceptor, NodeError> {
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(IssuingResolver { ca }));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// The node's MITM anchor: one CA and the acceptor that issues leaves from it.
///
/// Two entry points can terminate TLS — the `[http_inbound]` TLS listener and
/// the browser exit's SOCKS/`CONNECT` interception — and a client must trust
/// exactly one authority for both, or every intercepted name would need two
/// imports. So the anchor is built once, at startup, and handed to both; the
/// CA files stay where `[http_inbound] ca_cert`/`ca_key` point, because that is
/// where the operator already exports the PEM from.
pub(crate) struct Mitm {
    acceptor: TlsAcceptor,
}

impl Mitm {
    /// The acceptor both entry points terminate with.
    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }
}

/// Loads the shared MITM anchor when anything needs it.
///
/// `wanted` lets a feature that is not the TLS listener ask for the anchor:
/// without it, enabling the browser exit alone would leave SOCKS 443 with no
/// CA to issue from, and the feature would silently do nothing. Nothing is
/// created when neither needs it, so a node with both features off still
/// writes no files.
pub(crate) fn build_mitm(
    section: &HttpInboundSection,
    wanted: bool,
) -> Result<Option<Arc<Mitm>>, NodeError> {
    if section.listen_tls.is_none() && !wanted {
        return Ok(None);
    }
    let ca = Arc::new(LocalCa::load_or_create(
        Path::new(&section.ca_cert),
        Path::new(&section.ca_key),
    )?);
    let acceptor = mitm_acceptor(Arc::clone(&ca))?;
    Ok(Some(Arc::new(Mitm { acceptor })))
}

// ---------------------------------------------------------------------------
// Request sniffing
// ---------------------------------------------------------------------------

/// What the sniffer extracted from one request head.
#[derive(Debug)]
struct Sniffed {
    /// The target host, lowercased, with any trailing root dot removed.
    host: String,
    /// The upstream port to dial.
    port: u16,
    /// True for `CONNECT`: the client manages TLS itself and the upstream leg
    /// is a raw tunnel carrying whatever the client speaks.
    connect_tunnel: bool,
}

/// Extracts the target from one HTTP request head.
///
/// `default_port` is the port an origin-form request implies — 80 for the
/// plain entry point, 443 for the TLS one.
fn sniff_http_head(head: &[u8], default_port: u16) -> Result<Sniffed, String> {
    let text = std::str::from_utf8(head).map_err(|_| "the request head is not UTF-8")?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or("an empty request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("a request line with no method")?;
    let target = parts.next().ok_or("a request line with no target")?;
    let version = parts.next().ok_or("a request line with no version")?;
    if !version.starts_with("HTTP/") {
        return Err(format!("not an HTTP request line: {request_line:?}"));
    }

    // CONNECT carries an authority-form target and its own explicit port.
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_authority(target, default_port)
            .ok_or_else(|| format!("a CONNECT target must be host:port, got {target:?}"))?;
        return Ok(Sniffed {
            host,
            port,
            connect_tunnel: true,
        });
    }

    // Absolute-form: the client is using this listener as an explicit proxy.
    if let Some(rest) = target.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let (host, port) = split_authority(authority, default_port)
            .ok_or_else(|| format!("an unusable absolute-form target: {target:?}"))?;
        return Ok(Sniffed {
            host,
            port,
            connect_tunnel: false,
        });
    }
    // An `https://` absolute-form target through the *plain* entry point would
    // mean re-sending the request in plaintext — a downgrade this proxy never
    // performs. A client that wants a tunnel says CONNECT.
    if target.starts_with("https://") {
        return Err(
            "an https:// absolute-form target would have to be forwarded in plaintext; \
             use CONNECT or the TLS entry point"
                .to_string(),
        );
    }

    // Origin-form: the Host header names the target.
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            let value = value.trim();
            if value.is_empty() {
                return Err("an empty Host header".to_string());
            }
            let (host, port) = split_authority(value, default_port)
                .ok_or_else(|| format!("an unusable Host header: {value:?}"))?;
            return Ok(Sniffed {
                host,
                port,
                connect_tunnel: false,
            });
        }
    }
    Err("no Host header (HTTP/1.0 requests are not proxied)".to_string())
}

/// Splits `host[:port]`, accepting the bracketed IPv6 form.
fn split_authority(value: &str, default_port: u16) -> Option<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        // [v6]:port or [v6]
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None => default_port,
        };
        let host = host.to_ascii_lowercase();
        return if host.is_empty() {
            None
        } else {
            Some((host, port))
        };
    }
    // A bare IPv6 literal has more than one colon and no brackets, so the
    // "port" the split found is part of the address, not a port.
    if value.matches(':').count() > 1 {
        return Some((value.to_ascii_lowercase(), default_port));
    }
    match value.split_once(':') {
        Some((host, port)) => {
            let host = host.to_ascii_lowercase();
            if host.is_empty() {
                return None;
            }
            Some((host, port.parse().ok()?))
        }
        None => Some((value.to_ascii_lowercase(), default_port)),
    }
}

/// Reads one request head (through the header terminator) from `stream`.
///
/// Everything already read — the head and any body bytes that rode along — is
/// returned so the splice can replay it to the upstream exactly as it arrived.
pub(crate) async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, std::io::Error> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    timeout(HEAD_TIMEOUT, async {
        loop {
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                return Ok(());
            }
            if buffer.len() > MAX_HEAD_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the request head exceeds the sniffer bound",
                ));
            }
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the client closed before finishing the request head",
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the client did not finish the request head in time",
        )
    })??;
    Ok(buffer)
}

// ---------------------------------------------------------------------------
// Direct-fallback DNS: plain queries, never the hosts file
// ---------------------------------------------------------------------------

/// One minimal DNS stub resolver: UDP A/AAAA queries with a TCP fallback.
///
/// This exists for one reason: the system resolver applies the hosts file, and
/// the direct-fallback path must not. Servers are `ip` or `ip:port` literals
/// (port defaults to 53), the wire format is written and parsed here, and
/// there is no hosts-file or cache layer to bypass by accident.
struct DnsClient {
    servers: Vec<SocketAddr>,
}

impl DnsClient {
    /// Parses the configured server entries; a bare IP means port 53.
    fn parse(entries: &[String]) -> Result<Vec<SocketAddr>, String> {
        entries
            .iter()
            .map(|entry| {
                if let Ok(address) = entry.parse::<SocketAddr>() {
                    return Ok(address);
                }
                entry
                    .parse::<IpAddr>()
                    .map(|ip| SocketAddr::new(ip, 53))
                    .map_err(|_| format!("an unusable dns_servers entry: {entry}"))
            })
            .collect()
    }

    fn new(servers: Vec<SocketAddr>) -> Self {
        DnsClient { servers }
    }

    /// Resolves `name` to every address the servers answered with.
    ///
    /// Both A and AAAA are asked; IPv4 answers are tried first when dialing.
    /// A name that no server answers is an error — there is deliberately no
    /// system-resolver fallback behind this one.
    async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        if name.is_empty() || name.len() > 253 {
            return Err(format!("an unusable name: {name:?}"));
        }
        let mut out = Vec::new();
        for (qtype, parse) in [(1u16, 4usize), (28u16, 16usize)] {
            match self.query_first_server(name, qtype, parse).await {
                Ok(addrs) => out.extend(addrs),
                Err(error) => debug!(%name, %error, "DNS query failed"),
            }
        }
        if out.is_empty() {
            Err(format!("no DNS server answered for `{name}`"))
        } else {
            Ok(out)
        }
    }

    async fn query_first_server(
        &self,
        name: &str,
        qtype: u16,
        addr_len: usize,
    ) -> Result<Vec<IpAddr>, String> {
        let mut last = String::from("no DNS server configured");
        for server in &self.servers {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match self.query(*server, name, qtype, addr_len).await {
                    Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
                    Ok(_) => return Ok(Vec::new()),
                    Err(error) => {
                        last = error;
                        if attempt >= 2 {
                            break;
                        }
                    }
                }
            }
        }
        Err(last)
    }

    async fn query(
        &self,
        server: SocketAddr,
        name: &str,
        qtype: u16,
        addr_len: usize,
    ) -> Result<Vec<IpAddr>, String> {
        let id: u16 = rand::random();
        let query = build_query(id, name, qtype)?;
        // Try UDP; a truncated answer is retried over TCP.
        let mut addrs = match self.query_udp(server, &query, id, addr_len).await {
            Err(error) if error == "truncated" => {
                self.query_tcp(server, &query, id, addr_len).await?
            }
            other => other?,
        };
        addrs.sort_by_key(|addr| !addr.is_ipv4());
        Ok(addrs)
    }

    async fn query_udp(
        &self,
        server: SocketAddr,
        query: &[u8],
        id: u16,
        addr_len: usize,
    ) -> Result<Vec<IpAddr>, String> {
        let bind_addr: SocketAddr = if server.is_ipv4() {
            "0.0.0.0:0".parse().expect("a v4 wildcard")
        } else {
            "[::]:0".parse().expect("a v6 wildcard")
        };
        let socket = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(|error| format!("UDP bind: {error}"))?;
        socket
            .send_to(query, server)
            .await
            .map_err(|error| format!("UDP send: {error}"))?;
        let mut buffer = vec![0u8; 4096];
        let read = timeout(Duration::from_secs(2), socket.recv(&mut buffer))
            .await
            .map_err(|_| "the DNS answer timed out".to_string())?
            .map_err(|error| format!("UDP recv: {error}"))?;
        parse_response(&buffer[..read], id, addr_len)
    }

    async fn query_tcp(
        &self,
        server: SocketAddr,
        query: &[u8],
        id: u16,
        addr_len: usize,
    ) -> Result<Vec<IpAddr>, String> {
        let mut stream = timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(server),
        )
        .await
        .map_err(|_| "the DNS TCP connect timed out".to_string())?
        .map_err(|error| format!("DNS TCP connect: {error}"))?;
        use tokio::io::AsyncReadExt as _;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(query);
        stream
            .write_all(&framed)
            .await
            .map_err(|error| format!("DNS TCP send: {error}"))?;
        let mut length = [0u8; 2];
        timeout(Duration::from_secs(3), stream.read_exact(&mut length))
            .await
            .map_err(|_| "the DNS TCP answer timed out".to_string())?
            .map_err(|error| format!("DNS TCP recv: {error}"))?;
        let mut body = vec![0u8; u16::from_be_bytes(length) as usize];
        timeout(Duration::from_secs(3), stream.read_exact(&mut body))
            .await
            .map_err(|_| "the DNS TCP answer timed out".to_string())?
            .map_err(|error| format!("DNS TCP recv: {error}"))?;
        parse_response(&body, id, addr_len)
    }
}

/// Encodes one DNS query (RD=1, one question).
fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(17 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("an unusable name: {name:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

/// Parses one DNS response into its A/AAAA answers.
///
/// CNAME records are skipped: the registry sends the address records that
/// close the chain in the same answer, so following the chain is unnecessary
/// for this resolver's single purpose.
fn parse_response(message: &[u8], id: u16, addr_len: usize) -> Result<Vec<IpAddr>, String> {
    if message.len() < 12 {
        return Err("a truncated DNS message".to_string());
    }
    if u16::from_be_bytes([message[0], message[1]]) != id {
        return Err("a DNS answer with a foreign id".to_string());
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x000F != 0 {
        return Err(format!("the DNS server returned rcode {}", flags & 0x000F));
    }
    if flags & 0x0200 != 0 {
        return Err("truncated".to_string());
    }
    let answers = u16::from_be_bytes([message[6], message[7]]) as usize;
    let questions = u16::from_be_bytes([message[4], message[5]]) as usize;
    let mut cursor = 12usize;
    for _ in 0..questions {
        skip_question(message, &mut cursor)?;
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        skip_name(message, &mut cursor)?;
        if cursor + 10 > message.len() {
            return Err("a truncated DNS answer record".to_string());
        }
        let rtype = u16::from_be_bytes([message[cursor], message[cursor + 1]]);
        let rdlength = u16::from_be_bytes([message[cursor + 8], message[cursor + 9]]) as usize;
        cursor += 10;
        if cursor + rdlength > message.len() {
            return Err("a truncated DNS answer record".to_string());
        }
        let rdata = &message[cursor..cursor + rdlength];
        cursor += rdlength;
        if rtype == 1 && addr_len == 4 && rdata.len() == 4 {
            out.push(IpAddr::V4(std::net::Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
        } else if rtype == 28 && addr_len == 16 && rdata.len() == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            out.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
        }
    }
    Ok(out)
}

/// Skips the one question entry (QNAME with labels, QTYPE, QCLASS).
fn skip_question(message: &[u8], cursor: &mut usize) -> Result<(), String> {
    skip_name(message, cursor)?;
    *cursor += 4;
    if *cursor > message.len() {
        return Err("a truncated DNS question".to_string());
    }
    Ok(())
}

/// Skips one (possibly compressed) DNS name.
fn skip_name(message: &[u8], cursor: &mut usize) -> Result<(), String> {
    let mut steps = 0;
    loop {
        let Some(&length) = message.get(*cursor) else {
            return Err("a truncated DNS name".to_string());
        };
        if length & 0xC0 == 0xC0 {
            *cursor += 2;
            return Ok(());
        }
        if length == 0 {
            *cursor += 1;
            return Ok(());
        }
        *cursor += 1 + length as usize;
        steps += 1;
        if steps > 64 {
            return Err("an unbounded DNS name".to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// The entry proxy itself
// ---------------------------------------------------------------------------

/// One configured HTTP/HTTPS entry proxy pair.
pub(crate) struct HttpInbound {
    opener: Arc<dyn FlowOpener>,
    router: Arc<RouterTable>,
    allowlist: Vec<IpPrefix>,
    /// The listeners this proxy owns, for the self-dial guard.
    listeners: Mutex<Vec<SocketAddr>>,
    dns: DnsClient,
    /// The TLS entry point's acceptor; `None` when only the plain one is on.
    tls_acceptor: Option<TlsAcceptor>,
    /// The upstream TLS client: public roots plus any configured extras.
    connector: TlsConnector,
    /// The optional browser-exit route (E batch); `None` leaves every request
    /// on the tunnel.
    browser_exit: Option<Arc<crate::browser_exit::BrowserExit>>,
    http_port: u16,
    https_port: u16,
}

impl HttpInbound {
    /// Builds the proxy from a validated `[http_inbound]` section.
    ///
    /// Everything fallible — CA files, upstream trust, allowlist parsing — is
    /// resolved here, so a broken section fails at startup rather than on the
    /// first connection. `mitm` is the node's shared anchor; when it is absent
    /// this builds its own, so a caller that only wants the entry proxy needs
    /// no extra wiring.
    pub(crate) fn build(
        section: &HttpInboundSection,
        opener: Arc<dyn FlowOpener>,
        router: Arc<RouterTable>,
        mitm: Option<Arc<Mitm>>,
    ) -> Result<Self, NodeError> {
        let allowlist = section
            .allow_from
            .iter()
            .map(|entry| {
                IpPrefix::from_str(entry).map_err(|_| {
                    NodeError::Transport(format!("an unusable allow_from entry: {entry}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let dns_servers = DnsClient::parse(&section.dns_servers).map_err(NodeError::Transport)?;
        let mitm = match mitm {
            Some(mitm) => Some(mitm),
            None => build_mitm(section, false)?,
        };
        // The acceptor is only used when the TLS listener is on: a browser-exit
        // anchor alone must not make this proxy answer TLS on the plain port.
        let tls_acceptor = match (&mitm, section.listen_tls.is_some()) {
            (Some(mitm), true) => Some(mitm.acceptor()),
            _ => None,
        };
        let mut upstream_roots = Vec::new();
        for path in &section.upstream_extra_ca_files {
            let pem = std::fs::read(path).map_err(|error| {
                NodeError::Transport(format!(
                    "cannot read the upstream CA file `{path}`: {error}"
                ))
            })?;
            upstream_roots.extend(tls::certificates_from_pem(&pem).map_err(|detail| {
                NodeError::Transport(format!(
                    "the upstream CA file `{path}` is unusable: {detail}"
                ))
            })?);
        }
        let connector = TlsConnector::from(tls::client_config(upstream_roots)?);
        Ok(HttpInbound {
            opener,
            router,
            allowlist,
            listeners: Mutex::new(Vec::new()),
            dns: DnsClient::new(dns_servers),
            tls_acceptor,
            connector,
            browser_exit: None,
            http_port: section.http_upstream_port,
            https_port: section.https_upstream_port,
        })
    }

    /// Attaches the browser-exit route (E batch).
    ///
    /// Kept out of [`HttpInbound::build`] because the exit and this proxy are
    /// independent features: a deployment can have either, both, or neither,
    /// and neither one's absence changes the other's behaviour.
    pub(crate) fn with_browser_exit(
        mut self,
        browser_exit: Option<Arc<crate::browser_exit::BrowserExit>>,
    ) -> Self {
        self.browser_exit = browser_exit;
        self
    }

    /// Binds both configured listeners and starts their accept loops.
    ///
    /// Returns the addresses actually bound, including OS-assigned ports; the
    /// loops run until `shutdown` fires (or the sender is dropped). Binding is
    /// synchronous with this call, so a port conflict fails at startup.
    pub(crate) async fn serve(
        self: Arc<Self>,
        listen: Option<SocketAddr>,
        listen_tls: Option<SocketAddr>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Vec<SocketAddr>, NodeError> {
        let mut bound = Vec::new();
        if let Some(listen) = listen {
            let listener = TcpListener::bind(listen).await.map_err(|error| {
                NodeError::Transport(format!(
                    "cannot bind the HTTP entry point {listen}: {error}"
                ))
            })?;
            let local = listener.local_addr()?;
            info!(listen = %local, "http entry point started");
            bound.push(local);
            self.listeners.lock().expect("listener table").push(local);
            let me = Arc::clone(&self);
            let mut shutdown = shutdown.clone();
            tokio::spawn(async move {
                me.accept_loop(listener, &mut shutdown).await;
            });
        }
        if let Some(listen) = listen_tls {
            let acceptor = self
                .tls_acceptor
                .clone()
                .expect("a TLS acceptor when listen_tls is configured");
            let listener = TcpListener::bind(listen).await.map_err(|error| {
                NodeError::Transport(format!(
                    "cannot bind the HTTPS entry point {listen}: {error}"
                ))
            })?;
            let local = listener.local_addr()?;
            info!(listen = %local, "https (mitm) entry point started");
            bound.push(local);
            self.listeners.lock().expect("listener table").push(local);
            let me = Arc::clone(&self);
            let mut shutdown = shutdown.clone();
            tokio::spawn(async move {
                me.accept_loop_tls(listener, acceptor, &mut shutdown).await;
            });
        }
        Ok(bound)
    }

    /// One plain-text accept loop.
    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break };
                    if !self.permits(peer.ip()) {
                        debug!(%peer, "refusing a source outside http_inbound.allow_from");
                        continue;
                    }
                    let me = Arc::clone(&self);
                    tokio::spawn(async move {
                        me.serve_plain(stream, false).await;
                    });
                }
            }
        }
    }

    /// One TLS (MITM) accept loop.
    async fn accept_loop_tls(
        self: Arc<Self>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break };
                    if !self.permits(peer.ip()) {
                        debug!(%peer, "refusing a source outside http_inbound.allow_from");
                        continue;
                    }
                    let me = Arc::clone(&self);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            debug!("a TLS entry client failed the handshake");
                            return;
                        };
                        me.serve_plain(tls, true).await;
                    });
                }
            }
        }
    }

    /// Whether `ip` may use either listener. An empty allowlist only admits
    /// loopback sources — the same default the SOCKS listener applies.
    fn permits(&self, ip: IpAddr) -> bool {
        if self.allowlist.is_empty() {
            return ip.is_loopback();
        }
        self.allowlist.iter().any(|prefix| prefix.contains(ip))
    }

    /// Serves one decrypted-or-plaintext client connection.
    ///
    /// `is_tls_entry` says which listener this connection arrived on, and it has
    /// to be per connection: a node may run both listeners, and deriving the
    /// answer from "is a TLS acceptor configured" made the plain listener
    /// behave like the TLS one whenever both were on — dialling the HTTPS
    /// upstream port and re-wrapping an already-plaintext request in TLS.
    async fn serve_plain<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self: Arc<Self>,
        mut client: S,
        is_tls_entry: bool,
    ) {
        let head = match read_head(&mut client).await {
            Ok(head) => head,
            Err(error) => {
                debug!(%error, "http_inbound: no usable request head");
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        };
        // The TLS entry point means HTTPS upstream; the plain one means HTTP
        // upstream — except CONNECT, which tunnels whatever the client speaks.
        let default_port = if is_tls_entry {
            self.https_port
        } else {
            self.http_port
        };
        let sniffed = match sniff_http_head(&head, default_port) {
            Ok(sniffed) => sniffed,
            Err(reason) => {
                debug!(%reason, "http_inbound: refusing an unusable request");
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        };
        // A CONNECT through the TLS entry point would be TLS-in-TLS with no
        // domain policy applied twice; it is served, but only from the plain
        // entry point where it is an ordinary explicit-proxy request.
        if sniffed.connect_tunnel && is_tls_entry {
            let _ = client
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
        // The browser exit claims only what it can re-express as one HTTP
        // request (or one WebSocket). Everything it declines falls through to
        // the tunnel below with the same bytes it would have received before
        // this feature existed.
        if let Some(browser) = &self.browser_exit {
            if let Some(route) = browser.claim_address(&sniffed.host, sniffed.port) {
                if sniffed.connect_tunnel {
                    // Inside a tunnel the client waits for the established
                    // response before it sends anything, so the 200 has to go
                    // out first; from there the exit owns the connection and
                    // falls back to the tunnel itself if the bytes are not TLS.
                    if browser.has_mitm() {
                        let excess = head
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .map_or(0, |position| position + 4);
                        if client
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await
                            .is_ok()
                        {
                            browser
                                .serve_tunnel(&mut client, &route, head[excess..].to_vec())
                                .await;
                            return;
                        }
                    }
                } else if browser
                    .serve_head(&mut client, &route, &head, is_tls_entry)
                    .await
                {
                    return;
                }
            }
        }
        let upstream = self.connect_upstream(&sniffed, is_tls_entry).await;
        let mut upstream = match upstream {
            Ok(upstream) => upstream,
            Err(error) => {
                debug!(host = %sniffed.host, port = sniffed.port, %error, "http_inbound: no upstream");
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        };
        // Replay exactly what was read, then splice the rest. The bytes are
        // forwarded untouched: no header rewriting, no re-encoding.
        if sniffed.connect_tunnel {
            // Explicit-proxy CONNECT semantics: the request itself is consumed
            // here (the target never sees it); the client gets the standard
            // established response and then owns the tunnel. Any bytes that
            // rode in behind the head — a TLS ClientHello, typically — are
            // replayed verbatim as the first upstream bytes.
            let excess = head
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map_or(0, |position| position + 4);
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            if !head[excess..].is_empty() && upstream.write_all(&head[excess..]).await.is_err() {
                return;
            }
        } else if upstream.write_all(&head).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }

    /// Opens the upstream leg for one sniffed target.
    ///
    /// The protocol is preserved end to end: a plain request dials plaintext,
    /// an intercepted HTTPS request re-establishes TLS to the target (with
    /// SNI and full certificate verification), on the entry mode's upstream
    /// port.
    async fn connect_upstream(
        &self,
        sniffed: &Sniffed,
        tls_entry: bool,
    ) -> Result<BoxDuplex, NodeError> {
        let destination = Destination::address(&sniffed.host, sniffed.port);
        let decision = self.router.decide(&destination);
        let tcp: BoxDuplex = if decision.exit == FinalRoute::Direct {
            Box::new(self.dial_direct(&sniffed.host, sniffed.port).await?)
        } else {
            Box::new(
                self.opener
                    .open_flow(destination, Proto::Tcp, decision.via, HubChoice::Auto)
                    .await?,
            )
        };
        if sniffed.connect_tunnel {
            // The client manages its own TLS inside the tunnel; the upstream
            // leg is raw TCP to the target port.
            return Ok(tcp);
        }
        if tls_entry {
            // The entry point terminated TLS, so this leg re-establishes it:
            // what came in as HTTPS leaves as HTTPS.
            let name = ServerName::try_from(sniffed.host.clone()).map_err(|_| {
                NodeError::Transport(format!("an unusable upstream name: {}", sniffed.host))
            })?;
            let tls = self.connector.connect(name, tcp).await.map_err(|error| {
                NodeError::Transport(format!(
                    "the upstream TLS handshake to {} failed: {error}",
                    sniffed.host
                ))
            })?;
            return Ok(Box::new(tls));
        }
        Ok(tcp)
    }

    /// Dials one target from this node (the `final = direct` fallback).
    ///
    /// A name is resolved through the configured DNS servers only — never the
    /// system resolver, and therefore never the hosts file. Any candidate that
    /// is one of this proxy's own listeners is refused: the dial cannot come
    /// back to the proxy that is making it.
    async fn dial_direct(&self, host: &str, port: u16) -> Result<tokio::net::TcpStream, NodeError> {
        let candidates: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => self.dns.resolve(host).await.map_err(NodeError::Transport)?,
        };
        let mut last = String::from("no usable address");
        for ip in candidates {
            let address = SocketAddr::new(ip, port);
            if self.is_own_listener(address) {
                debug!(%address, "http_inbound: refusing a dial back to this proxy");
                return Err(NodeError::Transport(format!(
                    "refusing to dial this proxy's own listener {address}: that would loop"
                )));
            }
            match tokio::net::TcpStream::connect(address).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(error) => {
                    debug!(%address, %error, "direct dial failed");
                    last = format!("{address}: {error}");
                }
            }
        }
        Err(NodeError::Transport(format!("direct dial failed: {last}")))
    }

    /// Whether `address` is one of this proxy's listeners.
    ///
    /// A wildcard bind owns the port on every address *of its own family*, so
    /// an IPv4 wildcard claims any IPv4 dial to that port but never an IPv6
    /// one.
    fn is_own_listener(&self, address: SocketAddr) -> bool {
        self.listeners
            .lock()
            .expect("listener table")
            .iter()
            .any(|listener| {
                listener.port() == address.port()
                    && ((listener.ip().is_unspecified()
                        && listener.ip().is_ipv4() == address.ip().is_ipv4())
                        || listener.ip() == address.ip())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::SessionStream;

    /// An opener that fails loudly: the guard test never opens a flow.
    struct NoOpen;

    impl FlowOpener for NoOpen {
        fn open_flow(
            &self,
            _destination: Destination,
            _proto: Proto,
            _via: Vec<String>,
            _choice: HubChoice,
        ) -> wsnet_socks::BoxFuture<'static, Result<SessionStream, NodeError>> {
            Box::pin(async { Err(NodeError::NoHub) })
        }
    }

    fn head(request: &str) -> Vec<u8> {
        let mut bytes = request.as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\n\r\n");
        bytes
    }

    #[test]
    fn an_origin_form_request_uses_the_host_header() {
        let sniffed = sniff_http_head(
            &head("GET /path HTTP/1.1\r\nHost: github.com\r\nAccept: */*"),
            80,
        )
        .expect("a plain request");
        assert_eq!(sniffed.host, "github.com");
        assert_eq!(sniffed.port, 80);
        assert!(!sniffed.connect_tunnel);
    }

    #[test]
    fn an_origin_form_request_with_an_explicit_port_keeps_it() {
        let sniffed = sniff_http_head(&head("GET / HTTP/1.1\r\nHOST: Example.COM:8443"), 80)
            .expect("a request with a port");
        assert_eq!(sniffed.host, "example.com");
        assert_eq!(sniffed.port, 8443);
    }

    #[test]
    fn the_tls_entry_point_implies_its_own_upstream_port() {
        let sniffed = sniff_http_head(&head("GET / HTTP/1.1\r\nHost: github.com"), 443)
            .expect("a request through TLS");
        assert_eq!(sniffed.port, 443);
    }

    #[test]
    fn an_absolute_form_request_names_its_own_authority() {
        let sniffed = sniff_http_head(
            &head("GET http://example.com:8080/x?y=1 HTTP/1.1\r\nHost: ignored.example"),
            80,
        )
        .expect("an absolute-form request");
        assert_eq!(sniffed.host, "example.com");
        assert_eq!(sniffed.port, 8080);
    }

    /// An `https://` absolute-form target on the plain entry point would mean
    /// re-sending the request in plaintext — refused, never downgraded.
    #[test]
    fn an_https_absolute_form_request_is_refused_rather_than_downgraded() {
        let error = sniff_http_head(
            &head("GET https://example.com/x HTTP/1.1\r\nHost: example.com"),
            80,
        )
        .expect_err("a plaintext downgrade must be refused");
        assert!(error.contains("plaintext"), "the refusal names the reason");
    }

    #[test]
    fn a_bare_ipv6_host_header_is_not_split_into_labels() {
        let sniffed = sniff_http_head(&head("GET / HTTP/1.1\r\nHost: 2001:db8::1"), 80)
            .expect("a bare IPv6 host");
        assert_eq!(sniffed.host, "2001:db8::1");
        assert_eq!(sniffed.port, 80);
    }

    #[test]
    fn a_bracketed_ipv6_host_header_with_a_port_parses() {
        let sniffed = sniff_http_head(&head("GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080"), 80)
            .expect("a bracketed IPv6 host");
        assert_eq!(sniffed.host, "2001:db8::1");
        assert_eq!(sniffed.port, 8080);
    }

    #[test]
    fn connect_carries_an_explicit_port() {
        let sniffed = sniff_http_head(
            &head("CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443"),
            80,
        )
        .expect("a CONNECT");
        assert_eq!(sniffed.host, "github.com");
        assert_eq!(sniffed.port, 443);
        assert!(sniffed.connect_tunnel);
    }

    #[test]
    fn a_request_without_a_host_header_is_refused() {
        assert!(sniff_http_head(&head("GET / HTTP/1.0"), 80).is_err());
    }

    #[test]
    fn non_http_bytes_are_refused() {
        assert!(sniff_http_head(b"\x16\x03\x01\x00hello world", 80).is_err());
        assert!(sniff_http_head(&head("not a request"), 80).is_err());
    }

    #[test]
    fn a_host_header_with_no_port_is_not_eaten_by_the_ipv6_rule() {
        let sniffed = sniff_http_head(&head("GET / HTTP/1.1\r\nHost: example.com"), 80)
            .expect("a plain hostname");
        assert_eq!(sniffed.host, "example.com");
        assert_eq!(sniffed.port, 80);
    }

    #[test]
    fn the_ca_issues_and_caches_leaves_that_chain_to_it() {
        let ca = LocalCa::generate().expect("a CA");
        let first = ca.certified_key("target.test").expect("a leaf");
        let second = ca.certified_key("target.test").expect("a cached leaf");
        assert!(
            Arc::ptr_eq(&first, &second),
            "the same name must reuse the cached leaf"
        );
        assert_ne!(
            Arc::as_ptr(&first),
            Arc::as_ptr(&ca.certified_key("other.test").expect("a second leaf")),
            "a different name must get a different leaf"
        );
    }

    /// The CA key survives restarts: a leaf issued by the *reloaded* CA must
    /// verify against the certificate a client pinned at first start.
    #[tokio::test]
    async fn the_reloaded_ca_still_earns_the_original_certificates_trust() {
        let dir = std::env::temp_dir().join(format!("wsnet-http-ca-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch");
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca-key.pem");
        let created = LocalCa::load_or_create(&cert_path, &key_path).expect("create");
        let original_pem = created.cert_pem();

        // A restart: the same files, a fresh in-memory CA.
        let reloaded = LocalCa::load_or_create(&cert_path, &key_path).expect("reload");
        let acceptor = mitm_acceptor(Arc::new(reloaded)).expect("an acceptor");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.is_ok()
        });

        // The client trusts the ORIGINAL certificate file, not whatever the
        // reload wrote.
        let mut roots = rustls::RootCertStore::empty();
        for der in crate::tls::certificates_from_pem(original_pem.as_bytes()).unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("reload.test".to_string()).unwrap();
        let outcome = connector.connect(name, stream).await;
        assert!(
            outcome.is_ok(),
            "a leaf from the reloaded CA must verify against the original certificate"
        );
        assert!(
            server.await.unwrap(),
            "the server handshake must also complete"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_half_ca_on_disk_is_refused_rather_than_reissued() {
        let dir = std::env::temp_dir().join(format!("wsnet-http-ca-half-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch");
        let cert_path = dir.join("ca.pem");
        std::fs::write(&cert_path, "not a certificate").expect("write half");
        let error =
            LocalCa::load_or_create(&cert_path, &dir.join("missing-key.pem")).expect_err("half CA");
        assert!(error.to_string().contains("inconsistent"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_queries_are_well_formed_and_answers_parse() {
        let query = build_query(0x1234, "example.com", 1).expect("a query");
        assert_eq!(u16::from_be_bytes([query[0], query[1]]), 0x1234);
        assert_eq!(&query[2..4], &[0x01, 0x00], "RD must be set");

        // One A answer, name compressed with a pointer back to the question.
        let mut response = Vec::new();
        response.extend_from_slice(&0x1234u16.to_be_bytes());
        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&build_query(0x1234, "example.com", 1).unwrap()[12..]);
        response.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let addrs = parse_response(&response, 0x1234, 4).expect("parsed");
        assert_eq!(addrs, vec![IpAddr::from([93, 184, 216, 34])]);
    }

    #[test]
    fn a_foreign_dns_id_is_rejected() {
        let response = [0u8; 12];
        assert!(parse_response(&response, 0x1234, 4).is_err());
    }

    #[test]
    fn a_dns_error_rcode_is_rejected() {
        let mut response = vec![0x12, 0x34, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_response(&response, 0x1234, 4).is_err());
        response[3] = 0x80; // rcode 0
        assert!(parse_response(&response, 0x1234, 4).is_ok());
    }

    #[test]
    fn the_self_dial_guard_claims_wildcard_binds() {
        let inbound = HttpInbound {
            opener: Arc::new(NoOpen),
            router: Arc::new(
                RouterTable::new(&wsnet_routing::Router::default())
                    .expect("the default router compiles"),
            ),
            allowlist: Vec::new(),
            listeners: Mutex::new(vec![
                "127.0.0.1:18080".parse().unwrap(),
                "0.0.0.0:18443".parse().unwrap(),
            ]),
            dns: DnsClient::new(Vec::new()),
            tls_acceptor: None,
            browser_exit: None,
            connector: TlsConnector::from(Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )),
            http_port: 80,
            https_port: 443,
        };
        // Exactly the bound address.
        assert!(inbound.is_own_listener("127.0.0.1:18080".parse().unwrap()));
        // A wildcard bind owns the port on any address of its own family.
        assert!(inbound.is_own_listener("192.0.2.9:18443".parse().unwrap()));
        assert!(inbound.is_own_listener("127.0.0.1:18443".parse().unwrap()));
        // A different port is not ours, and neither is another family's
        // address on a wildcard-bound IPv4 port.
        assert!(!inbound.is_own_listener("127.0.0.1:18444".parse().unwrap()));
        assert!(!inbound.is_own_listener("[2001:db8::1]:18443".parse().unwrap()));
    }
}
