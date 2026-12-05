//! Edge157-derived TLS/H2 profile. The cipher list matches the 15-suite browser
//! reference including static RSA. Decision B (2026-11-24) restores those suites
//! for ClientHello-size parity, knowingly giving up TLS1.2 forward secrecy and
//! overturning the earlier T19 filtering. No preset source from wreq-util is
//! used; HTTP and WSS share explicit trust.
use wreq::{
    tls::{AlpnProtos, AlpsProtos},
    CertCompressionAlgorithm, EmulationProvider, Http2Config, PseudoOrder, SettingsOrder, SslCurve,
    TlsConfig, TlsVersion,
};

pub fn observed_edge157() -> EmulationProvider {
    profile(false)
}

pub fn observed_edge157_ws() -> EmulationProvider {
    profile(true)
}

fn profile(http1: bool) -> EmulationProvider {
    // IANA cipher IDs in capture-3/comparison.json, expressed with BoringSSL's
    // public cipher-list API. GREASE values and extension order are randomized
    // by BoringSSL, rather than copied from a single handshake.
    let tls = TlsConfig::builder()
        .min_tls_version(TlsVersion::TLS_1_2)
        .max_tls_version(TlsVersion::TLS_1_3)
        .alpn_protos(if http1 {
            AlpnProtos::HTTP1
        } else {
            AlpnProtos::ALL
        })
        .alps_protos(if http1 { None } else { Some(AlpsProtos::HTTP2) })
        .alps_use_new_codepoint(true)
        .grease_enabled(true)
        .permute_extensions(true)
        .enable_ech_grease(true)
        .pre_shared_key(true)
        .enable_ocsp_stapling(true)
        .enable_signed_cert_timestamps(true)
        .curves(vec![
            SslCurve::X25519_MLKEM768,
            SslCurve::X25519,
            SslCurve::SECP256R1,
            SslCurve::SECP384R1,
        ])
        .cipher_list(concat!(
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:",
            "TLS_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            // Decision B (2026-11-24), user-authorized and overturning T19:
            // restore the four static-RSA suites for full 15-suite parity with
            // the browser reference. This knowingly removes forward secrecy on
            // static-RSA TLS1.2 handshakes to lift ClientHello size to >=1718.
            "TLS_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_AES_256_CBC_SHA"
        ))
        .sigalgs_list(concat!(
            "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:",
            "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:",
            "rsa_pss_rsae_sha512:rsa_pkcs1_sha512"
        ))
        .cert_compression_algorithm(vec![CertCompressionAlgorithm::Brotli])
        .build();
    // Recorded SETTINGS order: 1/65536, 2/0, 4/6291456, 6/262144;
    // connection WINDOW_UPDATE = 15663105 (total window = 15728640).
    let http2 = Http2Config::builder()
        .header_table_size(65536)
        .enable_push(false)
        .initial_stream_window_size(6291456)
        .initial_connection_window_size(15728640)
        .max_header_list_size(262144)
        .settings_order([
            SettingsOrder::HeaderTableSize,
            SettingsOrder::EnablePush,
            SettingsOrder::InitialWindowSize,
            SettingsOrder::MaxHeaderListSize,
            SettingsOrder::MaxConcurrentStreams,
            SettingsOrder::MaxFrameSize,
            SettingsOrder::UnknownSetting8,
            SettingsOrder::UnknownSetting9,
        ])
        .headers_pseudo_order([
            PseudoOrder::Method,
            PseudoOrder::Authority,
            PseudoOrder::Scheme,
            PseudoOrder::Path,
        ])
        .build();
    EmulationProvider::builder()
        .tls_config(tls)
        .http2_config(http2)
        .build()
}

/// Construct the same explicit trust base for both outer carriers. Full X.509
/// DER certificates are needed by BoringSSL; rustls' trust-anchor fragments are
/// insufficient. Never silently substitute OS/default paths or discard extras.
fn cert_store(extra: &[Vec<u8>]) -> Result<wreq::tls::CertStore, crate::NodeError> {
    if webpki_root_certs::TLS_SERVER_ROOT_CERTS.is_empty() {
        return Err(crate::NodeError::Transport(
            "compiled public TLS roots are empty".into(),
        ));
    }
    let mut builder = wreq::tls::CertStore::builder();
    for certificate in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        builder = builder.add_der_cert(certificate.as_ref());
    }
    for certificate in extra {
        builder = builder.add_der_cert(certificate.as_slice());
    }
    builder.build().map_err(|error| {
        crate::NodeError::Transport(format!("cannot construct outer TLS trust store: {error}"))
    })
}

pub(crate) fn extra_roots(pem: &[u8]) -> Result<Vec<Vec<u8>>, crate::NodeError> {
    let roots = crate::tls::certificates_from_pem(pem).map_err(|detail| {
        crate::NodeError::Transport(format!("unusable root certificate: {detail}"))
    })?;
    if roots.is_empty() {
        return Err(crate::NodeError::Transport(
            "CA input contains no certificates".into(),
        ));
    }
    // Validate every certificate before accepting configuration.
    cert_store(&roots)?;
    Ok(roots)
}

pub(crate) fn client_builder(
    extra: &[Vec<u8>],
    websocket: bool,
) -> Result<wreq::ClientBuilder, crate::NodeError> {
    let mut builder = wreq::Client::builder()
        .emulation(if websocket {
            observed_edge157_ws()
        } else {
            observed_edge157()
        })
        .cert_store(cert_store(extra)?)
        .tcp_nodelay(!websocket)
        .redirect(wreq::redirect::Policy::none())
        // Retry authority belongs to the carrier and its physical-submission
        // accounting, never to a transparent retry of a signed BindProof/body.
        .http2_max_retry_count(0);
    // Order the explicit URL-derived Host first for H1-shaped local/test
    // authorities. DNS carriers receive :authority from hyper on h2 and no
    // longer inject a parallel plain host field. Missing headers are omitted
    // by the serializer.
    let order = [
        "host",
        "connection",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "upgrade-insecure-requests",
        "user-agent",
        "accept",
        "origin",
        "content-type",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "referer",
        "accept-encoding",
        "accept-language",
        "cookie",
        "authorization",
    ]
    .into_iter()
    .map(wreq::header::HeaderName::from_static)
    .collect::<Vec<_>>();
    builder = builder.headers_order(order);
    if websocket {
        builder = builder.http1_only();
    }
    Ok(builder)
}
