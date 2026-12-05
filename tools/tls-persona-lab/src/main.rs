//! Isolated transport experiment; never used by the wsnet product binary.
use std::{net::SocketAddr, time::Duration};

use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wreq::{tls::CertStore, Body, Client};
#[path = "../profile.rs"]
mod profile;
mod ws_probe;

#[derive(Clone, Deserialize)]
struct Config {
    origin: String,
    #[serde(default)]
    resolve: Option<String>,
    #[serde(default)]
    ca: Option<String>,
    #[serde(default)]
    fixtures: bool,
    #[serde(default)]
    http1: bool,
}

fn client(config: &Config, trust_lab: bool) -> Result<Client> {
    let mut builder = Client::builder()
        .emulation(if config.http1 {
            profile::observed_edge157_ws()
        } else {
            profile::observed_edge157()
        })
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20));
    if config.http1 {
        builder = builder.http1_only();
    }
    if let Some(address) = &config.resolve {
        let host = wreq::Url::parse(&config.origin)?;
        builder = builder.resolve(
            host.host_str().context("origin hostname")?,
            address.parse::<SocketAddr>()?,
        );
    }
    if trust_lab {
        if let Some(ca) = &config.ca {
            builder = builder.cert_store(CertStore::from_pem_file(ca)?);
        }
    }
    Ok(builder.build()?)
}

async fn run(config: Config) -> Result<Value> {
    let mut checks = Vec::new();
    if config.ca.is_some() {
        let failed = client(&config, false)?
            .get(format!("{}/", config.origin))
            .send()
            .await
            .is_err();
        ensure!(failed, "untrusted lab CA was accepted");
        checks.push(json!({"name":"untrusted_certificate_rejected","passed":true}));
        let mut wrong = config.clone();
        let mut origin = wreq::Url::parse(&wrong.origin)?;
        origin
            .set_host(Some("wrong.wsnet.invalid"))
            .map_err(|_| anyhow::anyhow!("setting negative-control hostname"))?;
        wrong.origin = origin.as_str().trim_end_matches('/').to_owned();
        ensure!(
            client(&wrong, true)?
                .get(&wrong.origin)
                .send()
                .await
                .is_err(),
            "trusted CA with wrong hostname was accepted"
        );
        checks.push(json!({"name":"wrong_hostname_rejected","passed":true}));
    }
    // Fresh clients provide independent ClientHello samples; no UA overrides.
    for sample in 0..3 {
        let response = client(&config, true)?
            .get(format!("{}/", config.origin))
            .send()
            .await?;
        let status = response.status();
        let version = format!("{:?}", response.version());
        let body = response.bytes().await?;
        ensure!(status.is_success(), "GET HTTP {status}");
        checks.push(
            json!({"name":"get","sample":sample,"status":status.as_u16(),
            "version":version,"bytes":body.len(),"sha256":format!("{:x}",Sha256::digest(&body))}),
        );
    }
    if config.fixtures {
        let c = client(&config, true)?;
        let payload: Vec<u8> = (0..65_536).map(|i| (i * 37 + 11) as u8).collect();
        let parts = payload
            .chunks(4096)
            .map(Bytes::copy_from_slice)
            .collect::<Vec<_>>();
        let stream = futures_util::stream::unfold(parts.into_iter(), |mut parts| async {
            let part = parts.next()?;
            tokio::time::sleep(Duration::from_millis(50)).await;
            Some((Ok::<_, std::io::Error>(part), parts))
        });
        let response = c
            .post(format!("{}/echo", config.origin))
            .body(Body::wrap_stream(stream))
            .send()
            .await?;
        ensure!(response.status().is_success(), "stream POST status");
        let upload_span: u64 = response
            .headers()
            .get("x-lab-upload-span-ms")
            .context("server upload timing absent")?
            .to_str()?
            .parse()?;
        ensure!(
            upload_span >= 600,
            "upload was buffered before reaching server"
        );
        let echoed = response.bytes().await?;
        ensure!(echoed.as_ref() == payload, "stream POST changed bytes");
        checks.push(
            json!({"name":"stream_post","passed":true,"bytes":payload.len(),
            "server_first_to_last_ms":upload_span,
            "sha256":format!("{:x}",Sha256::digest(&payload))}),
        );

        let started = tokio::time::Instant::now();
        let response = c.get(format!("{}/sse", config.origin)).send().await?;
        ensure!(response.status().is_success(), "SSE status");
        let mut stream = response.bytes_stream();
        let mut data = Vec::new();
        let mut first_ms = None;
        while let Some(chunk) = stream.next().await {
            if first_ms.is_none() {
                first_ms = Some(started.elapsed().as_millis());
            }
            data.extend_from_slice(&chunk?);
        }
        let elapsed = started.elapsed().as_millis();
        ensure!(data == b"data: first\n\ndata: last\n\n", "SSE bytes/order");
        ensure!(first_ms.is_some_and(|ms| ms < 1000), "SSE was buffered");
        ensure!(elapsed >= 1200, "SSE fixture did not delay final event");
        checks.push(json!({"name":"sse_streaming","passed":true,
            "first_ms":first_ms,"total_ms":elapsed}));

        let before: Value = serde_json::from_slice(
            &c.get(format!("{}/after-cancel", config.origin))
                .send()
                .await?
                .bytes()
                .await?,
        )?;
        let cancelled_before = before["cancelled"].as_u64().context("cancel counter")?;
        let mut stream = c
            .get(format!("{}/cancel", config.origin))
            .send()
            .await?
            .bytes_stream();
        let first = tokio::time::timeout(Duration::from_secs(3), stream.next()).await?;
        ensure!(
            first.transpose()?.is_some(),
            "cancel fixture first chunk absent"
        );
        drop(stream);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after = c
            .get(format!("{}/after-cancel", config.origin))
            .send()
            .await?;
        ensure!(
            after.status().is_success(),
            "client unusable after stream cancel"
        );
        let evidence: Value = serde_json::from_slice(&after.bytes().await?)?;
        ensure!(
            evidence["cancelled"]
                .as_u64()
                .is_some_and(|n| n > cancelled_before),
            "server did not observe cancellation"
        );
        checks.push(json!({"name":"drop_stream_then_reuse","passed":true,
            "cancelled_before":cancelled_before,"server_cancellation_evidence":evidence}));
    }
    if config.fixtures {
        checks.push(ws_probe::check(&config).await?);
    }
    Ok(json!({"candidate":"wreq=0.15.3; no wreq-util",
        "profile":"observed Edge157 TLS/H2, independently authored, not a product preset","checks":checks,"passed":true}))
}

#[tokio::main]
async fn main() -> Result<()> {
    let file = std::env::args()
        .nth(1)
        .context("usage: wsnet-tls-persona-lab config.json")?;
    let config = serde_json::from_slice(&std::fs::read(file)?)?;
    let result = run(config).await;
    match result {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value)?),
        Err(error) => {
            println!("{}", json!({"passed":false,"error":format!("{error:#}")}));
            return Err(error);
        }
    }
    Ok(())
}
