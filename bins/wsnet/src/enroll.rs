//! `wsnet enroll`: ask a Hub to admit this machine, and collect the key it mints.
//!
//! This is the self-service path that replaces `wsnet hub node add` plus carrying a
//! key across the network by hand:
//!
//! 1. this machine's id comes from its hardware ([`wsnet_node::identity`]), so the
//!    operator sees a name that is stable and not chosen by whoever is asking;
//! 2. the request carries the deployment's **gate key** — the same key that makes
//!    every other request to this Hub possible, and the reason the Hub can believe
//!    the request came from someone who was told about it;
//! 3. an operator approves it on the management page;
//! 4. the PSK is collected **once** and written to a 0600 key file, and
//!    `client.toml` is generated around it.
//!
//! Nothing here is a protocol record. The exchange happens before this machine has
//! any key to seal a record with, which is the same reason `Auth` is the first
//! record on a carrier rather than the last.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use wsnet_node::identity::Identity;

use crate::init;

/// How often the client asks whether an operator has decided yet.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Longest single HTTP exchange, so a black-holed Hub fails instead of hanging.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// What the command line asked for.
pub struct Options {
    /// Hub base URL, in any of the shapes [`init::normalize_hub_url`] accepts.
    pub hub: String,
    /// The gate key itself, or `@path` naming a file that holds it.
    pub gate: String,
    /// Directory to write the identity, key and `client.toml` into.
    pub out: PathBuf,
    /// Enroll under this id instead of the hardware-derived one.
    pub node_id: Option<String>,
    /// Hub identity, which must match the Hub's own `hub_id`.
    pub hub_id: String,
    /// Local SOCKS5 address for the generated `client.toml`.
    pub socks: String,
    /// Free text shown to the operator on the management page.
    pub note: String,
    /// How long to wait for an operator, in seconds. `0` submits and returns.
    pub wait: u64,
    /// Replace existing configuration and key files.
    pub force: bool,
}

/// Submits the request and, unless told not to wait, collects the answer.
pub async fn run(options: &Options) -> anyhow::Result<()> {
    let hub = init::normalize_hub_url(&options.hub)?;
    let gate = resolve_gate(&options.gate)?;
    std::fs::create_dir_all(&options.out)
        .with_context(|| format!("creating {}", options.out.display()))?;

    // The identity is what the operator is being asked to admit, so it is decided
    // before anything is sent — and persisted, so a re-run asks under the same name
    // instead of filling the queue with near-duplicates.
    let identity = match &options.node_id {
        Some(node_id) => Identity {
            node_id: node_id.clone(),
            source: wsnet_node::IdSource::Persisted,
        },
        None => Identity::load_or_create(&options.out.join("identity.txt"))
            .context("reading or creating this machine's identity")?,
    };
    // Resolve conflicts before requesting a one-time credential. In particular,
    // do not rotate the key behind an existing client.toml without --force.
    let key_path = init::node_key_path(&options.out, &identity.node_id)?;
    if !options.force {
        for path in [key_path, options.out.join("client.toml")] {
            if path.try_exists()? {
                bail!(
                    "{} already exists; choose a new directory or pass --force",
                    path.display()
                );
            }
        }
        let path = options.out.join("gate.key");
        if path.try_exists()? && std::fs::read_to_string(&path)?.trim() != gate {
            bail!("{} contains a different gate key", path.display());
        }
    }
    println!("node id:  {}", identity.node_id);
    match identity.source {
        wsnet_node::IdSource::Hardware | wsnet_node::IdSource::Persisted => {}
        wsnet_node::IdSource::Generated => println!(
            "          (generated: this build could not read a hardware identifier, so the id is \
             random but persisted)"
        ),
    }
    println!("hub:      {hub}");

    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        // A redirect from an enrollment endpoint is not something to follow: the
        // gate key is on the request, and following would carry it elsewhere.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building the http client")?;

    let request_id = submit(&client, &hub, &gate, &identity.node_id, &options.note).await?;
    println!();
    println!("request submitted: {request_id}");
    println!("approve it on the Hub's management page, then this command collects the key.");

    if options.wait == 0 {
        println!();
        println!("not waiting (--wait 0). Keep the request id to collect the result later.");
        return Ok(());
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(options.wait);
    let mut last_note = String::new();
    loop {
        if std::time::Instant::now() >= deadline {
            bail!(
                "no answer within {}s; the request stays open on the Hub until it expires",
                options.wait
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
        let reply = poll(&client, &hub, &gate, &request_id).await?;
        match reply {
            Reply::Pending => {
                if last_note != "pending" {
                    println!("waiting for an operator…");
                    last_note = "pending".to_string();
                }
            }
            Reply::Denied => bail!("the operator denied this request"),
            Reply::Expired => {
                bail!("the request expired before an operator answered it; run this command again")
            }
            Reply::Approved { key_id, psk } => {
                return finish(options, &hub, &gate, &identity.node_id, &key_id, &psk);
            }
        }
    }
}

/// Writes the key and the configuration around it.
///
/// The key is delivered **once** by the Hub, so it is written before anything that
/// could fail: a generated `client.toml` is a convenience, the key file is the thing
/// that cannot be re-fetched.
fn finish(
    options: &Options,
    hub: &str,
    gate: &str,
    node_id: &str,
    key_id: &str,
    psk: &str,
) -> anyhow::Result<()> {
    let key_path = init::node_key_path(&options.out, node_id)?;
    // Another writer may have appeared during approval. Preserve both keys
    // without replacing the first writer's config or discarding this response.
    if let Err(error) = init::write_key(&key_path, psk, options.force) {
        let recovery = options
            .out
            .join(format!("{node_id}.approved-{}.psk", std::process::id()));
        init::write_key(&recovery, psk, false)
            .with_context(|| format!("could not save the approved key after {error}"))?;
        bail!(
            "approved key saved to {} after {error}; configuration unchanged",
            recovery.display()
        );
    }
    println!();
    println!("approved. key written to {}", key_path.display());
    println!("key id:   {key_id}");

    // Reuse `wsnet init`'s writer rather than a second spelling of the same
    // document: one generator means one place for the schema to be satisfied, and
    // it validates before writing.
    let init_options = init::Options {
        out: options.out.clone(),
        hub: hub.to_string(),
        hub_id: options.hub_id.clone(),
        node_id: node_id.to_string(),
        key_id: key_id.to_string(),
        socks: options.socks.clone(),
        force: options.force,
        secret: None,
        psk_hex: Some(psk.to_string()),
        // The gate key goes into the generated entry as well, not just onto this
        // command's requests: a `client.toml` without it would produce a node that
        // authenticates perfectly and is still answered 404 everywhere.
        gate_key: Some(gate.to_string()),
    };
    match init::run(&init_options) {
        Ok(written) => {
            println!("config:   {}", written.config.display());
            println!();
            println!("next: wsnet check --config {}", written.config.display());
            println!("      wsnet run   --config {}", written.config.display());
            Ok(())
        }
        Err(error) => {
            // A configuration already exists, or could not be written. The key is
            // safe on disk either way; say exactly what to paste.
            println!();
            println!("could not write client.toml automatically: {error}");
            println!(
                "update the `[[servers]]` entry for `{}` to:",
                options.hub_id
            );
            println!("  key_id = \"{key_id}\"");
            println!(
                "  secret_file = \"{}\"",
                key_path.display().to_string().replace('\\', "\\\\")
            );
            Ok(())
        }
    }
}

/// `POST /enroll`, returning the id to poll with.
async fn submit(
    client: &reqwest::Client,
    hub: &str,
    gate: &str,
    node_id: &str,
    note: &str,
) -> anyhow::Result<String> {
    let body = serde_json::json!({
        "node_id": node_id,
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "note": note,
    });
    // The body is serialised here rather than through reqwest's `json` feature: one
    // `json!` document is not worth turning a feature on for, and the request is
    // built with the same `CONTENT_TYPE` the Hub parses.
    let response = client
        .post(format!("{hub}/enroll"))
        // The gate also accepts the raw key as `Authorization: Basic` (either
        // half) — the operator path, same as a browser's credential dialog.
        .basic_auth("", Some(gate))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .context("asking the Hub for admission")?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::NOT_FOUND {
        // The gate refuses a request without its key with the same 404 an unknown
        // path gets, so a 404 here has three plausible causes and guessing wrong
        // sends the operator looking in the wrong place.
        bail!(
            "the Hub answered 404. Either `{hub}` is not this deployment, the gate key is wrong, \
             or enrollment is off (`[server.enroll]`). A wrong gate key is answered exactly like a \
             path that does not exist — that is by design."
        );
    }
    if !status.is_success() {
        bail!("the Hub refused the request ({status}): {}", text.trim());
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&text).context("the Hub's answer is not JSON")?;
    parsed
        .get("request_id")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
        .context("the Hub's answer carried no request id")
}

/// What one poll found.
enum Reply {
    Pending,
    Denied,
    Expired,
    Approved { key_id: String, psk: String },
}

async fn poll(
    client: &reqwest::Client,
    hub: &str,
    gate: &str,
    request_id: &str,
) -> anyhow::Result<Reply> {
    let response = client
        .get(format!("{hub}/enroll/{request_id}"))
        .basic_auth("", Some(gate))
        .send()
        .await
        .context("asking the Hub for the answer")?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("the Hub refused the poll ({status}): {}", text.trim());
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&text).context("the Hub's answer is not JSON")?;
    match parsed.get("status").and_then(|value| value.as_str()) {
        Some("pending") => Ok(Reply::Pending),
        Some("denied") => Ok(Reply::Denied),
        Some("expired") => Ok(Reply::Expired),
        Some("approved") => {
            let key_id = parsed
                .get("key_id")
                .and_then(|value| value.as_str())
                .context("an approved answer carried no key id")?;
            let psk = parsed
                .get("psk")
                .and_then(|value| value.as_str())
                .context("an approved answer carried no key")?;
            Ok(Reply::Approved {
                key_id: key_id.to_string(),
                psk: psk.to_string(),
            })
        }
        other => bail!("the Hub answered with an unknown status: {other:?}"),
    }
}

/// Reads the gate key from `--gate`, accepting `@file`.
///
/// A file is the shape an operator actually has: the Hub's own `[server.gate]
/// key_file` holds it, and pasting a secret into a shell history is what this
/// avoids.
pub(crate) fn resolve_gate(raw: &str) -> anyhow::Result<String> {
    let value = raw.trim();
    let key = match value.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("reading the gate key from {path}"))?
            .trim()
            .to_string(),
        None => value.to_string(),
    };
    if key.is_empty() {
        bail!("the gate key is empty");
    }
    if key.chars().any(|c| c.is_control()) {
        bail!("the gate key contains a control character; it cannot be sent in a header");
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enrollment_preserves_existing_and_already_approved_keys() {
        let dir = std::env::temp_dir().join(format!("wsnet-approval-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let opts = Options {
            hub: "http://127.0.0.1:1".into(),
            hub_id: "hub-a".into(),
            gate: "deployment-secret".into(),
            out: dir.clone(),
            node_id: Some("admin".into()),
            socks: "127.0.0.1:1080".into(),
            note: String::new(),
            wait: 1,
            force: false,
        };
        let existing = dir.join("admin.psk");
        std::fs::write(&existing, "original").unwrap();
        assert!(run(&opts)
            .await
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        // The same conflict arising after submission must not discard an approval.
        let psk = "ab".repeat(32);
        let err = finish(&opts, &opts.hub, &opts.gate, "admin", "k1", &psk).unwrap_err();
        assert!(!err.to_string().contains(&psk));
        let saved = dir.join(format!("admin.approved-{}.psk", std::process::id()));
        assert_eq!(std::fs::read_to_string(saved).unwrap().trim(), psk);
        assert_eq!(std::fs::read_to_string(existing).unwrap(), "original");
        assert!(!dir.join("client.toml").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_gate_key_may_come_from_a_file() {
        let directory = std::env::temp_dir().join(format!(
            "wsnet-enroll-cli-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("gate.key");
        std::fs::write(&path, "0123456789abcdef\n").unwrap();

        assert_eq!(
            resolve_gate(&format!("@{}", path.display())).unwrap(),
            "0123456789abcdef",
            "a trailing newline from the file must not become part of the key"
        );
        assert_eq!(
            resolve_gate(" 0123456789abcdef ").unwrap(),
            "0123456789abcdef"
        );
        assert!(resolve_gate("").is_err());
        assert!(resolve_gate("has\nnewline").is_err());
        let _ = std::fs::remove_dir_all(&directory);
    }
}
