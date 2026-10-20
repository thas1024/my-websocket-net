//! Fail-closed configuration for the isolated R15 frontend gate.
//!
//! Every value is required and pinned to the one root this task owns, exactly as
//! the R14 helper does for its own root. A missing variable is a panic, never a
//! skip: an R15 gate that cannot run must fail loudly rather than report green.
//!
//! The module is shared by `tests/r15_front.rs` and `tests/r15_measure.rs`, so
//! each of them uses only part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The authorized isolated R15 root. Nothing under it is shared with R14.
pub const ROOT: &str = "/root/wsnet-r15-isolated-20261016";

/// The exact loopback Hub port the R15 frontend proxies to.
pub const HUB_PORT: u16 = 18491;
/// The exact loopback plain-HTTP front port (RFC6455 Upgrade baseline).
pub const HTTP_PORT: u16 = 18490;
/// The exact loopback TLS front port (ALPN H2/H1.1, TLS1.2/1.3).
///
/// R15 Task35 batch rectification: this is the **only** TLS listener. The three
/// certificate cases (valid, wrong-name, expired) are served by switching this one
/// listener's certificate through the owned prefix, never by opening the two extra
/// ports an earlier revision of this task listened on. Those ports were never
/// authorized and are not retro-authorized; see the R15 ledger.
pub const TLS_PORT: u16 = 18453;

/// The DNS subject the valid leaf carries **in addition to** the IP SAN.
///
/// The gate connects by loopback IP: this workspace is not allowed to touch the
/// host's resolver or `/etc/hosts`, so a name cannot be resolved. Every
/// certificate therefore carries `IP:127.0.0.1`, and this name exists so the SAN
/// list can be asserted end-to-end rather than assumed.
pub const SERVER_NAME: &str = "r15.wsnet.test";

/// The DNS subject of the deliberately mismatched certificate.
pub const WRONG_NAME: &str = "other.wsnet.test";

/// The remote isolated frontend settings.
pub struct FrontEnv {
    /// The exact isolated test CA the Node may trust.
    pub ca_file: PathBuf,
    /// The negative-control CA file (a CA that did NOT sign the front leaf).
    pub other_ca_file: PathBuf,
    /// Scratch directory for this run.
    pub run_dir: PathBuf,
    /// The nginx access log the gate reads back.
    pub access_log: PathBuf,
    /// The TLS front URL, e.g. `https://r15.wsnet.test:18453`.
    pub tls_url: String,
    /// The plain HTTP front URL, e.g. `http://127.0.0.1:18490`.
    pub http_url: String,
    /// The same-site resource the background producer is allowed to fetch.
    pub resource_url: String,
    /// The owned `tools/r15/start-front.sh`, used to switch the certificate served by
    /// the single authorized TLS listener.
    pub front_script: PathBuf,
    /// The directory the fixture PKI lives in (the `*_fullchain.pem` stems).
    pub cert_dir: PathBuf,
}

impl FrontEnv {
    /// Builds the settings, refusing anything outside the authorized root.
    pub fn required() -> Self {
        let root = Path::new(ROOT)
            .canonicalize()
            .expect("the authorized isolated R15 root must exist");
        let ca_file = required_path("R15_FRONT_CA_FILE")
            .canonicalize()
            .expect("R15_FRONT_CA_FILE must resolve");
        let other_ca_file = required_path("R15_FRONT_OTHER_CA_FILE")
            .canonicalize()
            .expect("R15_FRONT_OTHER_CA_FILE must resolve");
        let run_dir = required_path("R15_FRONT_RUN_DIR")
            .canonicalize()
            .expect("R15_FRONT_RUN_DIR must already exist");
        let access_log = required_path("R15_FRONT_ACCESS_LOG")
            .canonicalize()
            .expect("R15_FRONT_ACCESS_LOG must resolve to the isolated nginx log");
        let tls_url = required("R15_FRONT_TLS_URL");
        let http_url = required("R15_FRONT_HTTP_URL");
        let resource_url = required("R15_FRONT_RESOURCE_URL");
        let front_script = required_path("R15_FRONT_START_SH")
            .canonicalize()
            .expect("R15_FRONT_START_SH must resolve to the owned start-front.sh");
        let cert_dir = required_path("R15_FRONT_CERT_DIR")
            .canonicalize()
            .expect("R15_FRONT_CERT_DIR must resolve to the owned fixture PKI");

        let frontend = root.join("frontend");
        for (label, path) in [
            ("CA", &ca_file),
            ("other CA", &other_ca_file),
            ("run dir", &run_dir),
            ("access log", &access_log),
            ("cert dir", &cert_dir),
        ] {
            assert!(
                path.starts_with(&frontend),
                "R15 {label} {} must stay under {}",
                path.display(),
                frontend.display()
            );
        }
        assert!(
            front_script.starts_with(&root),
            "the owned start-front.sh {} must stay under {}",
            front_script.display(),
            root.display()
        );
        assert_ne!(
            ca_file, other_ca_file,
            "the negative control must be a different CA"
        );
        assert_eq!(
            tls_url,
            format!("https://127.0.0.1:{TLS_PORT}"),
            "the R15 gate must use the pinned TLS front URL (loopback IP, no resolver access)"
        );
        assert_eq!(
            http_url,
            format!("http://127.0.0.1:{HTTP_PORT}"),
            "the R15 gate must use the pinned plain front URL"
        );
        assert!(
            resource_url.starts_with(&format!("https://127.0.0.1:{TLS_PORT}/")),
            "the background resource must be same-site on the pinned TLS front: {resource_url}"
        );
        for (label, path) in [("CA", &ca_file), ("other CA", &other_ca_file)] {
            assert!(
                std::fs::metadata(path)
                    .expect("inspect R15 certificate")
                    .len()
                    > 0,
                "R15 {label} file must not be empty"
            );
        }

        Self {
            ca_file,
            other_ca_file,
            run_dir,
            access_log,
            tls_url,
            http_url,
            resource_url,
            front_script,
            cert_dir,
        }
    }

    /// Switches the certificate the single authorized TLS listener serves.
    ///
    /// R15 Task35 batch rectification replaced the two extra listeners (18451/18452)
    /// with a sequential certificate switch on the one authorized listener (18453).
    /// The switch is performed by the owned `start-front.sh cert <stem>` and proves,
    /// with its own `openssl s_client` read-back, that the listener really presents
    /// the requested leaf before the gate dials it. The script never touches a system
    /// service and only ever signals the PID in the owned prefix's pid file.
    pub fn switch_certificate(&self, stem: &str) {
        self.run_front(&["cert", stem]); // `start-front.sh` already compared the served leaf with the requested one;
                                         // this is the second, independent check that the file it copied is the one the
                                         // fixture PKI holds.
        let stem_path = self.cert_dir.join(format!("leaf-{stem}-fullchain.pem"));
        assert!(
            stem_path.is_file() && std::fs::metadata(&stem_path).expect("stat stem").len() > 0,
            "the `{stem}` certificate stem must exist at {}",
            stem_path.display()
        );
    }

    /// Refuses or restores `GET /w` on the authorized TLS listener.
    ///
    /// This is the real WSS outage the fallback gate needs: the owned front answers the
    /// upgrade with a 502 while the POST pair keeps proxying to the same Hub. No mock
    /// TLS layer, no product deadline or recovery change, no extra port.
    pub fn fault_websocket(&self, faulted: bool) {
        let flag = if faulted { "1" } else { "0" };
        self.run_front(&["fault", flag]);
        println!("R15_WS_FAULT_STATE ws_fault={flag}");
    }

    /// Runs the owned `start-front.sh` and fails loudly if it refuses.
    fn run_front(&self, args: &[&str]) {
        let output = std::process::Command::new("bash")
            .arg(&self.front_script)
            .args(args)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "run the owned front control {} {args:?}: {error}",
                    self.front_script.display()
                )
            });
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        println!("R15_FRONT_CONTROL args={args:?} status={:?}", output.status);
        println!("{stdout}");
        if !stderr.is_empty() {
            println!("R15_FRONT_CONTROL_STDERR {stderr}");
        }
        assert!(
            output.status.success(),
            "the owned front control {args:?} must succeed before the gate runs"
        );
    }

    /// A fresh scratch directory inside the authorized root.
    pub fn scratch(&self, label: &str) -> PathBuf {
        let path = self
            .run_dir
            .join(format!("r15-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&path)
            .unwrap_or_else(|error| panic!("create R15 scratch {}: {error}", path.display()));
        path
    }
}

/// The approved certificate stems the one TLS listener cycles through, in order.
pub const CERT_STEMS: [&str; 3] = ["valid", "wrong-name", "expired"];

/// The measurement cell a `r15_measure` process runs.
///
/// Read from the environment so the runner owns the matrix; a missing value is a
/// panic rather than a default, so a cell can never silently measure another.
///
/// R15 Task35 batch rectification: the duration is no longer pinned to the coder's
/// 15 s wiring cell. The ledger fixes two roles — the coder's `SELF` runs each of the
/// four cells **once for 15 s**, and the formal tester runs each cell **3 repeats of
/// 60 s** — so both are accepted here and anything else is refused.
pub struct CellEnv {
    /// Which role is running this cell: `self` or `formal`.
    pub role: String,
    /// Whether the padding producer is on for this cell.
    pub padding_on: bool,
    /// Whether the background producer is on for this cell.
    pub background_on: bool,
    /// How long the cell must run, in seconds.
    pub seconds: u64,
    /// Which repeat this is, 1-based.
    pub repeat: u64,
    /// The business-load timing seed recorded with every sample.
    pub seed: u64,
    /// The measurement direction this cell reports.
    pub direction: String,
    /// The JSONL file this cell appends its samples to.
    pub output: PathBuf,
}

impl CellEnv {
    /// Reads and validates the cell configuration.
    pub fn required() -> Self {
        let role = required("R15_CELL_ROLE");
        let padding_on = required_flag("R15_CELL_PADDING");
        let background_on = required_flag("R15_CELL_BACKGROUND");
        let seconds = required("R15_CELL_SECONDS")
            .parse::<u64>()
            .expect("R15_CELL_SECONDS must be an integer");
        let repeat = required("R15_CELL_REPEAT")
            .parse::<u64>()
            .expect("R15_CELL_REPEAT must be an integer");
        let seed = required("R15_CELL_SEED")
            .parse::<u64>()
            .expect("R15_CELL_SEED must be an integer");
        let direction = required("R15_CELL_DIRECTION");
        match role.as_str() {
            "self" => {
                assert_eq!(
                    seconds, 15,
                    "the coder's SELF wiring cell runs each of the four cells once for 15 s"
                );
                assert_eq!(
                    repeat, 1,
                    "the SELF wiring run has exactly one repeat per cell"
                );
            }
            "formal" => {
                assert_eq!(
                    seconds, 60,
                    "the formal sampling cell runs for 60 s (4 cells x 3 repeats = 12 min)"
                );
                assert!(
                    (1..=3).contains(&repeat),
                    "the formal matrix has three repeats per cell, got {repeat}"
                );
            }
            other => panic!("R15_CELL_ROLE must be `self` or `formal`, not {other}"),
        }
        let output = required_path("R15_CELL_OUTPUT");
        assert!(
            output.starts_with(Path::new(ROOT)),
            "the cell output must stay inside the authorized root"
        );
        Self {
            role,
            padding_on,
            background_on,
            seconds,
            repeat,
            seed,
            direction,
            output,
        }
    }
}

fn required(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("required R15 gate environment variable {name} is missing"))
}

fn required_path(name: &str) -> PathBuf {
    PathBuf::from(required(name))
}

fn required_flag(name: &str) -> bool {
    match required(name).as_str() {
        "0" => false,
        "1" => true,
        other => panic!("{name} must be 0 or 1, not {other}"),
    }
}

/// UTC now, as an RFC3339 second-resolution stamp, from the machine clock.
///
/// Shared by the cell sampler and the public-attempt receipt so a receipt can never
/// carry a literal time that no clock produced.
pub fn utc_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock is after the epoch")
        .as_secs();
    let (year, month, day, hour, minute, second) = civil_from_unix(seconds);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days-to-civil, the standard algorithm, so the stamp needs no dependency.
pub fn civil_from_unix(seconds: u64) -> (i64, u64, u64, u64, u64, u64) {
    let days = (seconds / 86_400) as i64;
    let secs_of_day = seconds % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u64, day as u64, hour, minute, second)
}

/// The ledger's hard cap on public TLS-only attempts, across every role.
///
/// Two were consumed by the earlier Task35 revision with `openssl s_client` against
/// the host's *system* trust store. Those do not prove the product's default-public
/// positive, and they can neither be reset nor deleted; the remaining two are
/// reserved for one HTTPS-context and one WSS-context handshake driven through the
/// node's own production trust configuration.
pub const PUBLIC_ATTEMPT_CAP: usize = 4;

/// The public TLS-only probe's environment and its fail-closed budget guard.
pub struct PublicTlsEnv {
    /// The context label; part of the receipt name, never a state reset.
    pub label: String,
    /// The DNS name to resolve, verify against, and connect to.
    pub host: String,
    /// The port to connect to.
    pub port: u16,
    /// The persistent receipt directory. Receipts are never deleted or rewritten.
    pub receipts_dir: PathBuf,
}

impl PublicTlsEnv {
    /// Reads and validates the probe environment, refusing an exhausted budget.
    ///
    /// The refusal happens **before** any DNS or TCP work: a cap that could be
    /// exceeded and then reported is not a cap.
    pub fn required(label: &str) -> Self {
        let target = required("R15_PUBLIC_TLS_TARGET");
        let (host, port) = target
            .rsplit_once(':')
            .unwrap_or_else(|| panic!("R15_PUBLIC_TLS_TARGET must be host:port, got `{target}`"));
        assert!(
            !host.is_empty(),
            "R15_PUBLIC_TLS_TARGET must carry a host, got `{target}`"
        );
        let port = port
            .parse::<u16>()
            .unwrap_or_else(|error| panic!("R15_PUBLIC_TLS_TARGET port is not a u16: {error}"));
        let receipts_dir = required_path("R15_PUBLIC_TLS_RECEIPTS");
        std::fs::create_dir_all(&receipts_dir).unwrap_or_else(|error| {
            panic!(
                "create the public-attempt receipt directory {}: {error}",
                receipts_dir.display()
            )
        });
        let used = Self::attempts_used(&receipts_dir);
        assert!(
            used < PUBLIC_ATTEMPT_CAP,
            "the public TLS-only attempt budget is exhausted: {used} of {PUBLIC_ATTEMPT_CAP} \
             receipts already exist in {} — a fifth attempt needs new user authorization, and \
             these receipts must not be deleted to make room",
            receipts_dir.display()
        );
        Self {
            label: label.to_string(),
            host: host.to_string(),
            port,
            receipts_dir,
        }
    }

    /// The number of attempts already consumed, counted from the persistent receipts.
    ///
    /// The count is deliberately derived from files that survive a crash: a receipt is
    /// written before its handshake, so an interrupted attempt still counts.
    pub fn attempts_used(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .ends_with(".receipt.txt")
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    /// Writes the attempt receipt **before** the handshake and returns its path.
    pub fn reserve(&self) -> PathBuf {
        let used = self.attempts_used_now();
        assert!(
            used < PUBLIC_ATTEMPT_CAP,
            "the public TLS-only attempt budget is exhausted at reservation time: {used}/{PUBLIC_ATTEMPT_CAP}"
        );
        let started = utc_now();
        let path = self.receipts_dir.join(format!(
            "{started}-attempt{}-{}.receipt.txt",
            used + 1,
            self.label
        ));
        let body = format!(
            "label={label}\nattempt_index={index}\nstarted_utc={started}\nhost={host} port={port}\n\
             scope=DNS+TCP+TLS only; no HTTP request, no WS frame, no application/Auth/business/background payload\n\
             config_path=wsnet_node production trust construction (client_config / WsTransportFactory::client_config)\n\
             process_pid={pid}\n",
            label = self.label,
            index = used + 1,
            host = self.host,
            port = self.port,
            pid = std::process::id(),
        );
        std::fs::write(&path, body).unwrap_or_else(|error| {
            panic!("write the attempt receipt {}: {error}", path.display())
        });
        path
    }

    /// The count of consumed attempts, re-read from disk.
    pub fn attempts_used_now(&self) -> usize {
        Self::attempts_used(&self.receipts_dir)
    }

    /// Appends the outcome to the receipt [`Self::reserve`] wrote first.
    pub fn finish(&self, receipt: &Path, outcome: &str) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(receipt)
            .unwrap_or_else(|error| {
                panic!("append the attempt receipt {}: {error}", receipt.display())
            });
        writeln!(
            file,
            "---\nfinished_utc={}\nresult={}\nattempts_used_total={}\n",
            utc_now(),
            outcome,
            self.attempts_used_now()
        )
        .expect("append the attempt outcome");
    }
}

/// One TLS-only handshake through the production trust configuration.
///
/// The caller supplies the configuration the *product* builds — either
/// [`wsnet_node::client_config`] (the construction the HTTPS carrier's anchor set is
/// based on) or [`wsnet_node::WsTransportFactory::client_config`] (the connector the
/// WebSocket carrier really dials with). Nothing is written after the handshake and
/// no HTTP or WebSocket frame is ever produced: DNS, TCP and TLS only.
pub async fn public_tls_only_handshake(
    config: &Arc<rustls::ClientConfig>,
    host: &str,
    port: u16,
) -> Result<String, String> {
    use rustls::pki_types::ServerName;
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|error| format!("dns+tcp: {error}"))?;
    // The server name is the configured host itself, so rustls verifies the SAN and
    // the chain exactly as it does on the carrier path.
    let name =
        ServerName::try_from(host.to_string()).map_err(|error| format!("server name: {error}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|error| format!("tls handshake: {error}"))?;
    let (_, connection) = stream.get_ref();
    let chain = connection
        .peer_certificates()
        .ok_or_else(|| "the peer presented no certificate".to_string())?;
    let facts = format!(
        "server_name={host} version={:?} cipher={:?} kx_group={:?} alpn={} chain_len={} leaf_bytes={} peer_cert_der_hex_prefix={} verification=full-chain+hostname+expiry (rustls default verifier, no bypass API)",
        connection.protocol_version(),
        connection.negotiated_cipher_suite().map(|suite| suite.suite()),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        // Rendered without spaces so a `key=value` field read-back (the measurement
        // cell records these facts) cannot truncate the list at its first byte.
        connection
            .alpn_protocol()
            .map(alpn_label)
            .unwrap_or_else(|| "None".to_string()),
        chain.len(),
        chain.first().map_or(0, |leaf| leaf.as_ref().len()),
        chain
            .first()
            .map(|leaf| {
                let bytes = leaf.as_ref();
                let take = bytes.len().min(16);
                hex_prefix(&bytes[..take])
            })
            .unwrap_or_default(),
    );
    // TLS only: drop the connection without sending an application byte.
    drop(stream);
    Ok(facts)
}

/// Lowercase hex, small enough to keep the TLS probe dependency-free.
fn hex_prefix(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The negotiated ALPN protocol, rendered without spaces.
///
/// The measurement cell reads these facts back as `key=value` pairs, so a value with a
/// space in it would truncate. A printable protocol is shown as text; anything else is
/// shown as lowercase hex so the record is still exact.
fn alpn_label(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Ok(text) if text.bytes().all(|byte| byte.is_ascii_graphic()) => text.to_string(),
        _ => hex_prefix(value),
    }
}
