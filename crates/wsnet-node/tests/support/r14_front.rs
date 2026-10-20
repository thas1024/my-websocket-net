//! Fail-closed configuration and scratch helpers for the isolated R14 nginx gate.

use std::path::{Path, PathBuf};

/// The remote isolated frontend settings. The test refuses defaults so it cannot
/// accidentally exercise a local fixture or silently skip the real nginx path.
pub struct FrontEnv {
    pub ca_file: PathBuf,
    pub run_dir: PathBuf,
    pub access_log: PathBuf,
    pub front_url: String,
    pub hub_port: u16,
}

impl FrontEnv {
    pub fn required() -> Self {
        let ca_file = required_path("R14_FRONT_CA_FILE");
        let run_dir = required_path("R14_FRONT_RUN_DIR");
        let front_url = required("R14_FRONT_URL");
        let access_log = required_path("R14_FRONT_ACCESS_LOG");
        let hub_port = required("R14_FRONT_HUB_PORT")
            .parse::<u16>()
            .expect("R14_FRONT_HUB_PORT must be a valid TCP port");

        assert_eq!(
            front_url, "https://localhost:18443",
            "R14 test must use the pinned TLS front URL"
        );
        assert_eq!(
            hub_port, 18481,
            "R14 test must use the pinned loopback Hub port"
        );
        let root = Path::new("/root/wsnet-r14-isolated-20261015")
            .canonicalize()
            .expect("authorized isolated R14 root must exist");
        let run = run_dir
            .canonicalize()
            .expect("R14_FRONT_RUN_DIR must already exist");
        assert!(
            run.starts_with(&root),
            "R14 test scratch must remain under the authorized isolated root"
        );
        let ca = ca_file
            .canonicalize()
            .expect("R14_FRONT_CA_FILE must resolve to the isolated fixture certificate");
        let expected_ca = root.join("frontend/nginx-r14/certs/localhost-ca.crt");
        assert_eq!(
            ca, expected_ca,
            "R14 test may trust only the exact isolated frontend CA"
        );
        assert!(
            std::fs::metadata(&ca).expect("inspect R14 CA file").len() > 0,
            "R14 CA file must not be empty"
        );
        let access_log = access_log
            .canonicalize()
            .expect("R14_FRONT_ACCESS_LOG must resolve to the isolated nginx log");
        let expected_access_log = root.join("frontend/nginx-r14/logs/access.log");
        assert_eq!(
            access_log, expected_access_log,
            "R14 test may inspect only the exact isolated metadata-only nginx access log"
        );
        Self {
            ca_file: ca,
            run_dir: run,
            access_log,
            front_url,
            hub_port,
        }
    }
}

fn required(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("required R14 gate environment variable {name} is missing"))
}

fn required_path(name: &str) -> PathBuf {
    PathBuf::from(required(name))
}
