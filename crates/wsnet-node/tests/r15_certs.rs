//! Generates the R15 frontend PKI fixture under the authorized isolated root.
//!
//! Run explicitly by `tools/r15/deploy.sh` before nginx starts:
//!
//! ```text
//! cargo test --offline --locked -p wsnet-node --test r15_certs -- --ignored --nocapture
//! ```
//!
//! It uses the workspace's pinned `rcgen` (a test-only dependency that is already
//! in `Cargo.lock`, so no dependency or lock change), and it writes **only** under
//! `/root/wsnet-r15-isolated-20261016/frontend/nginx-r15/`. No system trust store,
//! service, or R14 path is touched, and no key leaves that directory.
//!
//! Four identities are produced:
//! * `ca` — the isolated test CA, `CA:TRUE`, the only root the gate may trust;
//! * `other-ca` — an independent CA that did **not** sign the front (negative control);
//! * `leaf-valid` — `CA:FALSE`, `IP:127.0.0.1` plus `DNS:r15.wsnet.test`, valid now;
//! * `leaf-wrong-name` — `CA:FALSE`, only `DNS:other.wsnet.test` (no IP SAN);
//! * `leaf-expired` — `CA:FALSE`, `IP:127.0.0.1`, valid 2019-01-01..2020-01-01.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};

/// The one root this generator may write into.
const ROOT: &str = "/root/wsnet-r15-isolated-20261016";
/// The DNS subject of the valid leaf.
const SERVER_NAME: &str = "r15.wsnet.test";
/// The DNS subject of the deliberately mismatched leaf.
const WRONG_NAME: &str = "other.wsnet.test";

fn certificate_dir() -> PathBuf {
    let root = Path::new(ROOT)
        .canonicalize()
        .expect("the authorized isolated R15 root must exist");
    let dir = root.join("frontend/nginx-r15/certs");
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|error| panic!("create {}: {error}", dir.display()));
    dir
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents)
        .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if name.ends_with(".key") { 0o600 } else { 0o644 };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("chmod {}: {error}", path.display()));
    }
    path
}

fn ca_params(common_name: &str, years: i32) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name.push(DnType::OrganizationName, "wsnet R15 isolated fixture");
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = date_time_ymd(2026, 1, 1);
    params.not_after = date_time_ymd(2026 + years, 1, 1);
    params
}

fn leaf_params(
    common_name: &str,
    sans: Vec<SanType>,
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name.push(DnType::OrganizationName, "wsnet R15 isolated fixture");
    params.distinguished_name = name;
    // CA:FALSE, stated explicitly so the leaf can never chain-sign anything.
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.subject_alt_names = sans;
    params.not_before = date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = date_time_ymd(not_after.0, not_after.1, not_after.2);
    params
}

fn nginx_tls_certificate(leaf: &str, ca: &str) -> String {
    format!("{leaf}{ca}")
}

fn fullchain(dir: &Path, stem: &str, leaf_pem: &str, ca_pem: &str) -> PathBuf {
    write(
        dir,
        &format!("{stem}-fullchain.pem"),
        &nginx_tls_certificate(leaf_pem, ca_pem),
    )
}

#[test]
#[ignore = "generates the isolated R15 fixture PKI under the authorized root"]
fn generate_the_r15_fixture_pki() {
    let dir = certificate_dir();

    // The one CA the gate is allowed to trust.
    let ca_key = KeyPair::generate().expect("generate the R15 CA key");
    let ca_cert = ca_params("wsnet R15 isolated test CA", 10)
        .self_signed(&ca_key)
        .expect("self-sign the R15 CA");
    let ca_pem = ca_cert.pem();
    write(&dir, "ca.pem", &ca_pem);
    write(&dir, "ca.key", &ca_key.serialize_pem());

    // The independent CA that did NOT sign the front: the untrusted-CA control.
    let other = KeyPair::generate().expect("generate the control CA key");
    let other_cert = ca_params("wsnet R15 unrelated control CA", 10)
        .self_signed(&other)
        .expect("self-sign the control CA");
    write(&dir, "other-ca.pem", &other_cert.pem());
    write(&dir, "other-ca.key", &other.serialize_pem());

    // The valid leaf: loopback IP plus the documented deployment name. The IP SAN is
    // what lets this workspace verify a loopback connection without touching the
    // host resolver or /etc/hosts, which it is not authorized to change.
    let valid_key = KeyPair::generate().expect("generate the valid leaf key");
    let valid = leaf_params(
        SERVER_NAME,
        vec![
            SanType::DnsName(SERVER_NAME.try_into().expect("a legal DNS name")),
            SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ],
        (2026, 1, 1),
        (2036, 1, 1),
    )
    .signed_by(&valid_key, &ca_cert, &ca_key)
    .expect("sign the valid leaf");
    write(&dir, "leaf-valid.pem", &valid.pem());
    write(&dir, "leaf-valid.key", &valid_key.serialize_pem());
    fullchain(&dir, "leaf-valid", &valid.pem(), &ca_pem);

    // The hostname-mismatch control: same CA, unexpired, but only another DNS name
    // and no IP SAN at all.
    let wrong_key = KeyPair::generate().expect("generate the wrong-name leaf key");
    let wrong = leaf_params(
        WRONG_NAME,
        vec![SanType::DnsName(
            WRONG_NAME.try_into().expect("a legal DNS name"),
        )],
        (2026, 1, 1),
        (2036, 1, 1),
    )
    .signed_by(&wrong_key, &ca_cert, &ca_key)
    .expect("sign the wrong-name leaf");
    write(&dir, "leaf-wrong-name.pem", &wrong.pem());
    write(&dir, "leaf-wrong-name.key", &wrong_key.serialize_pem());
    fullchain(&dir, "leaf-wrong-name", &wrong.pem(), &ca_pem);

    // The expiry control: correct IP SAN, signed by the same CA, expired in 2020.
    let expired_key = KeyPair::generate().expect("generate the expired leaf key");
    let expired = leaf_params(
        SERVER_NAME,
        vec![SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))],
        (2019, 1, 1),
        (2020, 1, 1),
    )
    .signed_by(&expired_key, &ca_cert, &ca_key)
    .expect("sign the expired leaf");
    write(&dir, "leaf-expired.pem", &expired.pem());
    write(&dir, "leaf-expired.key", &expired_key.serialize_pem());
    fullchain(&dir, "leaf-expired", &expired.pem(), &ca_pem);

    for name in [
        "ca.pem",
        "ca.key",
        "other-ca.pem",
        "other-ca.key",
        "leaf-valid.pem",
        "leaf-valid.key",
        "leaf-valid-fullchain.pem",
        "leaf-wrong-name.pem",
        "leaf-wrong-name.key",
        "leaf-wrong-name-fullchain.pem",
        "leaf-expired.pem",
        "leaf-expired.key",
        "leaf-expired-fullchain.pem",
    ] {
        let path = dir.join(name);
        let bytes = std::fs::metadata(&path)
            .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()))
            .len();
        assert!(bytes > 0, "{} must not be empty", path.display());
        println!("R15_CERT {name} bytes={bytes}");
    }
    println!("R15_CERTS_DIR {}", dir.display());
    let _ = Duration::from_secs(0);
}
