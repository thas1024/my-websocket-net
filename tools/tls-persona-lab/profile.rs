//! Experimental profile authored from the recorded Edge157 wire observations.
//! No preset source from wreq-util is used. This is not a product configuration.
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
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA"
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
