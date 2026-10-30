//! R14 real-nginx vertical smoke: authenticated Node POST over TLS -> Hub -> TCP target.
//!
//! This test is intentionally ignored in ordinary suites. The R14 runner must invoke
//! it explicitly with `--ignored` and all required environment variables; it never
//! substitutes the in-process TLS proxy from `tls_front.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use wsnet_config::{ClientConfig, ServerConfig};
use wsnet_crypto::{open, seal, Direction, EnvelopeContext, PacketNoAllocator, Psk, SessionKeys};
use wsnet_hub::{
    binding_mac, body_hash, BindProof, BindTarget, Hub, NodeSecrets, ProfilePaths,
    BIND_PROOF_HEADER,
};
use wsnet_limits::BIND_PROOF_TTL_SECS;
use wsnet_node::{HttpTransportFactory, Node, NodeOptions};
use wsnet_protocol::{Canonical, MessageKind, Record};
use wsnet_routing::{Destination, Proto};
use wsnet_session::{
    auth_mac, fresh_attempt_id, fresh_nonce, fresh_session_id, session_keys, verify_authok,
    AuthFields, DataFields, HelloFields, HelloOkFields, OpenFields, OpenResultFields, OpenStatus,
    ReadyFields, SUPPORTED_CAPABILITIES,
};
use wsnet_transport::{post, profile, SseDecoder};

#[path = "support/r14_front.rs"]
mod r14_front;

const PSK: [u8; 32] = [0x39; 32];

fn psk_hex() -> String {
    PSK.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ephemeral_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve ephemeral loopback port")
        .local_addr()
        .expect("read ephemeral loopback port")
        .port()
}

fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn spawn_echo_target() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind R14 TCP echo target");
    let address = listener.local_addr().expect("echo target address");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut bytes = [0u8; 4096];
                loop {
                    match socket.read(&mut bytes).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if socket.write_all(&bytes[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (address, task)
}

async fn wait_until_ready(node: &Arc<Node>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if node
            .session("hub-a")
            .is_some_and(|session| session.is_ready())
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "authenticated Node never became Ready through real nginx"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_scratch(root: &Path) -> Scratch {
    let path = root.join(format!("r14-front-test-{}", std::process::id()));
    std::fs::create_dir(&path)
        .unwrap_or_else(|error| panic!("create R14 scratch {}: {error}", path.display()));
    Scratch(path)
}

const SECOND_PSK: [u8; 32] = [0x4a; 32];

struct ManualSession {
    node_id: String,
    session_id: [u8; 16],
    epoch: [u8; 16],
    expires_at: i64,
    keys: SessionKeys,
    context: EnvelopeContext,
    packets: PacketNoAllocator,
    poll_proof_counter: AtomicU64,
    server_packet_no: AtomicU64,
}

impl ManualSession {
    async fn authenticate(
        client: &reqwest::Client,
        front_url: &str,
        node_id: &str,
        key_id: &str,
        psk_bytes: [u8; 32],
    ) -> Self {
        let psk = Psk::from_bytes(psk_bytes);
        let auth = AuthFields {
            version: 1,
            hub_id: "hub-a".to_string(),
            key_id: key_id.to_string(),
            node_id: node_id.to_string(),
            attempt_id: fresh_attempt_id(),
            candidate_group_id: fresh_attempt_id(),
            ts: now_secs(),
            nonce: fresh_nonce(),
            capabilities: SUPPORTED_CAPABILITIES
                .iter()
                .map(|value| value.to_string())
                .collect(),
        };
        let mac = auth_mac(&psk, &auth);
        let record = Record::new(MessageKind::Auth, auth.to_canonical(&mac));
        let encoded = record.encode().expect("encode Auth record");
        let body = post::encode(&[encoded]).expect("encode Auth carrier batch");
        let response = client
            .post(format!("{front_url}/m"))
            .body(body)
            .send()
            .await
            .expect("send authenticated-session bootstrap through the TLS frontend");
        assert_eq!(
            response.status().as_u16(),
            200,
            "Auth bootstrap must succeed"
        );
        let body = response.bytes().await.expect("read AuthOk carrier body");
        let envelopes = post::decode(&body).expect("decode AuthOk carrier batch");
        assert_eq!(
            envelopes.len(),
            1,
            "AuthOk response must contain one envelope"
        );
        let authok_record = Record::decode(&envelopes[0]).expect("decode AuthOk record");
        assert_eq!(authok_record.kind, MessageKind::AuthOk);
        let authok = verify_authok(&psk, &auth.attempt_id, &mac, &authok_record.metadata)
            .expect("verify AuthOk against the offered attempt and PSK");
        let keys = session_keys(&psk, &auth, &authok);
        let session = Self {
            node_id: node_id.to_string(),
            session_id: authok.session_id,
            epoch: authok.session_epoch,
            expires_at: authok.expires_at,
            keys,
            context: EnvelopeContext::new("hub-a", authok.session_id, authok.session_epoch),
            packets: PacketNoAllocator::new(),
            poll_proof_counter: AtomicU64::new(0),
            server_packet_no: AtomicU64::new(u64::MAX),
        };
        session.send_hello_and_wait(client, front_url).await;
        session
    }

    async fn send_hello_and_wait(&self, client: &reqwest::Client, front_url: &str) {
        let hello = HelloFields {
            request_id: fresh_session_id(),
            services: Vec::new(),
            capabilities: SUPPORTED_CAPABILITIES
                .iter()
                .map(|value| value.to_string())
                .collect(),
        };
        let request_id = hello.request_id;
        let body =
            post_body(self.seal_record(&Record::new(MessageKind::Hello, hello.to_canonical())));
        let proof = self.proof_for_unique_request("POST", "/m", &body);
        let deadline = tokio::time::Instant::now() + OPEN_RESULT_DEADLINE;
        let mut observations = Vec::new();
        let mut last_packet_no = None;
        let (status, reply) = match tokio::time::timeout_at(
            deadline,
            post_bound(client, front_url, "/m", body, proof),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => hello_bootstrap_failure(self, 0, &observations, &error),
            Err(_) => hello_bootstrap_failure(
                self,
                0,
                &observations,
                "original HelloOk deadline expired during the single Hello POST",
            ),
        };
        if status != 200 {
            observations.push(format!("hello status={status} kinds=<not-decoded>"));
            hello_bootstrap_failure(
                self,
                0,
                &observations,
                "single Hello POST returned a non-success HTTP status",
            );
        }
        let hello_records = match open_records_with_sequence(self, &reply, &mut last_packet_no) {
            Ok(records) => records,
            Err(error) => {
                observations.push(format!("hello status={status} decode_error={error}"));
                hello_bootstrap_failure(self, 0, &observations, &error);
            }
        };
        observations.push(format!(
            "hello status={status} kinds=[{}]",
            open_response_kinds(&hello_records)
        ));
        let (mut hello_ok_packet_no, _) =
            match validate_hello_response_records(&hello_records, &request_id, false) {
                Ok(result) => result,
                Err(error) => hello_bootstrap_failure(self, 0, &observations, &error),
            };

        let mut poll_count = 0usize;
        while hello_ok_packet_no.is_none() {
            if tokio::time::Instant::now() >= deadline {
                hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    "original HelloOk deadline expired without a valid HelloOk",
                );
            }
            if poll_count >= MAX_OPEN_RESULT_POLLS {
                hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    "bounded empty-control poll budget exhausted without a valid HelloOk",
                );
            }
            if tokio::time::timeout_at(deadline, tokio::time::sleep(OPEN_RESULT_POLL_INTERVAL))
                .await
                .is_err()
            {
                hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    "original HelloOk deadline expired between empty-control polls",
                );
            }
            poll_count += 1;
            let ping = Record::new(MessageKind::Ping, wsnet_session::empty_metadata());
            let poll_body = post_body(self.seal_record(&ping));
            let poll_proof = self.proof_for_unique_request("POST", "/m", &poll_body);
            let (poll_status, poll_reply) = match tokio::time::timeout_at(
                deadline,
                post_bound(client, front_url, "/m", poll_body, poll_proof),
            )
            .await
            {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    &format!("bound empty-control poll failed: {error}"),
                ),
                Err(_) => hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    "original HelloOk deadline expired during an empty-control poll",
                ),
            };
            if poll_status != 200 {
                observations.push(format!(
                    "poll={poll_count} status={poll_status} kinds=<not-decoded>"
                ));
                hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    "bound empty-control poll returned a non-success HTTP status",
                );
            }
            let poll_records =
                match open_records_with_sequence(self, &poll_reply, &mut last_packet_no) {
                    Ok(records) => records,
                    Err(error) => {
                        observations.push(format!(
                            "poll={poll_count} status={poll_status} decode_error={error}"
                        ));
                        hello_bootstrap_failure(self, poll_count, &observations, &error);
                    }
                };
            observations.push(format!(
                "poll={poll_count} status={poll_status} kinds=[{}]",
                open_response_kinds(&poll_records)
            ));
            let (polled_hello_ok, pong_count) =
                match validate_hello_response_records(&poll_records, &request_id, true) {
                    Ok(result) => result,
                    Err(error) => hello_bootstrap_failure(self, poll_count, &observations, &error),
                };
            if pong_count != 1 {
                hello_bootstrap_failure(
                    self,
                    poll_count,
                    &observations,
                    &format!("each empty-control poll must receive exactly one Pong, observed={pong_count}"),
                );
            }
            hello_ok_packet_no = polled_hello_ok;
        }

        let hello_ok_packet_no =
            hello_ok_packet_no.expect("HelloOk loop exits only after a verified HelloOk");
        let server_packet_no =
            last_packet_no.expect("verified HelloOk has an authenticated server packet number");
        self.server_packet_no
            .store(server_packet_no, Ordering::SeqCst);
        eprintln!(
            "R14_HELLO_OK session_id={} hello_posts=1 poll_count={} hello_ok_kind=HelloOk hello_ok_count=1 hello_ok_packet_no={} server_last_packet_no={} phase=post_auth_pre_open observations=[{}]",
            hex::encode(self.session_id),
            poll_count,
            hello_ok_packet_no,
            server_packet_no,
            observations.join(";")
        );
    }

    fn seal_record(&self, record: &Record) -> Vec<u8> {
        let packet_no = self
            .packets
            .allocate()
            .expect("allocate unique packet number");
        seal(
            self.keys.message_key(Direction::ClientToServer),
            &self.context,
            Direction::ClientToServer,
            packet_no,
            &record.encode().expect("encode authenticated record"),
        )
        .expect("seal authenticated record")
    }

    fn proof(&self, method: &str, request_path: &str, body: &[u8], tag: u8) -> String {
        self.proof_for_session(method, request_path, body, tag, self.session_id)
    }

    fn proof_for_session(
        &self,
        method: &str,
        request_path: &str,
        body: &[u8],
        tag: u8,
        named_session: [u8; 16],
    ) -> String {
        self.proof_with_ids(
            method,
            request_path,
            body,
            [tag; 16],
            [tag.wrapping_add(67); 16],
            named_session,
        )
    }

    fn proof_for_unique_request(&self, method: &str, request_path: &str, body: &[u8]) -> String {
        let counter = self.poll_proof_counter.fetch_add(1, Ordering::Relaxed);
        let mut channel_id = [0u8; 16];
        channel_id[..8].copy_from_slice(b"R14POLL!");
        channel_id[8..].copy_from_slice(&counter.to_be_bytes());
        let bind_nonce = fresh_session_id();
        self.proof_with_ids(
            method,
            request_path,
            body,
            channel_id,
            bind_nonce,
            self.session_id,
        )
    }

    fn proof_with_ids(
        &self,
        method: &str,
        request_path: &str,
        body: &[u8],
        channel_id: [u8; 16],
        bind_nonce: [u8; 16],
        named_session: [u8; 16],
    ) -> String {
        let expires_at = (now_secs() + BIND_PROOF_TTL_SECS as i64).min(self.expires_at);
        let target = BindTarget {
            method,
            path: request_path,
            hub_id: "hub-a",
            session_id: named_session,
            session_epoch: self.epoch,
            channel_id,
            bind_nonce,
            body_hash: body_hash(body),
            expires_at,
        };
        let mac = binding_mac(self.keys.bind_key(), &target);
        BindProof {
            session_id: named_session,
            channel_id,
            bind_nonce,
            expires_at,
            mac,
        }
        .encode()
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after Unix epoch")
        .as_secs() as i64
}

struct TransferSpec {
    tag: String,
    request_path: String,
    body: Vec<u8>,
    proof: String,
    status: u16,
    session: usize,
}

struct AccessCase {
    tag: String,
    method: &'static str,
    request_path: &'static str,
    status: u16,
    protocol: &'static str,
}

fn encode_profile(path: &str, envelopes: &[Vec<u8>]) -> Vec<u8> {
    match path {
        "/static/app.html" => profile::TemplateProfile::HTML.encode(envelopes),
        "/static/app.js" => profile::TemplateProfile::JS.encode(envelopes),
        "/static/app.css" => profile::TemplateProfile::CSS.encode(envelopes),
        "/api/events" => profile::json::encode(envelopes),
        _ => panic!("unknown R14 profile path {path}"),
    }
    .expect("encode request using the exact production profile codec")
}

fn decode_profile(path: &str, body: &[u8]) -> Vec<Vec<u8>> {
    match path {
        "/static/app.html" => profile::TemplateProfile::HTML.decode(body),
        "/static/app.js" => profile::TemplateProfile::JS.decode(body),
        "/static/app.css" => profile::TemplateProfile::CSS.decode(body),
        "/api/events" => profile::json::decode(body),
        _ => panic!("unknown R14 profile path {path}"),
    }
    .expect("decode response using the exact production profile codec")
}

fn data_record(stream_id: u64, offset: u64, bytes: &[u8]) -> Record {
    Record::with_payload(
        MessageKind::Data,
        DataFields { stream_id, offset }.to_canonical(),
        bytes.to_vec(),
    )
}

fn post_body(envelope: Vec<u8>) -> Vec<u8> {
    post::encode(&[envelope]).expect("encode one authenticated carrier record")
}

async fn post_bound(
    client: &reqwest::Client,
    front_url: &str,
    request_path: &str,
    body: Vec<u8>,
    proof: String,
) -> Result<(u16, Vec<u8>), String> {
    let response = client
        .post(format!("{front_url}{request_path}"))
        .header(BIND_PROOF_HEADER, proof)
        .body(body)
        .send()
        .await
        .map_err(|error| format!("send bound POST: {error}"))?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("read bound POST response: {error}"))?
        .to_vec();
    Ok((status, bytes))
}

fn open_records(session: &ManualSession, body: &[u8]) -> Vec<(Vec<u8>, Record)> {
    post::decode(body)
        .expect("decode response carrier batch")
        .into_iter()
        .map(|envelope| {
            let opened = open(
                session.keys.message_key(Direction::ServerToClient),
                &session.context,
                Direction::ServerToClient,
                &envelope,
            )
            .expect("correct session must decrypt its own response");
            let record = Record::decode(&opened.plaintext).expect("decode server response record");
            (envelope, record)
        })
        .collect()
}

fn open_records_with_sequence(
    session: &ManualSession,
    body: &[u8],
    last_packet_no: &mut Option<u64>,
) -> Result<Vec<(Vec<u8>, u64, Record)>, String> {
    let envelopes =
        post::decode(body).map_err(|error| format!("decode response carrier batch: {error}"))?;
    let mut records = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        let opened = open(
            session.keys.message_key(Direction::ServerToClient),
            &session.context,
            Direction::ServerToClient,
            &envelope,
        )
        .map_err(|error| format!("authenticate response for this session and epoch: {error}"))?;
        if let Some(previous) = *last_packet_no {
            if opened.packet_no <= previous {
                return Err(format!(
                    "non-increasing server packet sequence: previous={previous} received={}",
                    opened.packet_no
                ));
            }
        }
        *last_packet_no = Some(opened.packet_no);
        let record = Record::decode(&opened.plaintext)
            .map_err(|error| format!("decode authenticated server record: {error}"))?;
        records.push((envelope, opened.packet_no, record));
    }
    Ok(records)
}

async fn spawn_observed_echo_target() -> (
    std::net::SocketAddr,
    mpsc::UnboundedReceiver<Vec<u8>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind observed TCP echo target");
    let address = listener
        .local_addr()
        .expect("read observed echo target address");
    let (observed_tx, observed_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let task_accept_count = Arc::clone(&accept_count);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            task_accept_count.fetch_add(1, Ordering::SeqCst);
            let observed_tx = observed_tx.clone();
            tokio::spawn(async move {
                let mut bytes = [0u8; 4096];
                loop {
                    match socket.read(&mut bytes).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            let _ = observed_tx.send(bytes[..count].to_vec());
                            if socket.write_all(&bytes[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (address, observed_rx, accept_count, task)
}

const OPEN_RESULT_DEADLINE: Duration = Duration::from_secs(10);
const OPEN_RESULT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_OPEN_RESULT_POLLS: usize = 200;

fn validate_peer_list_metadata(record: &Record) -> Result<(), String> {
    match &record.metadata {
        Canonical::Object(_) => Ok(()),
        _ => Err("PeerList metadata is not a canonical object".to_string()),
    }
}

fn hello_bootstrap_failure(
    session: &ManualSession,
    poll_count: usize,
    observations: &[String],
    reason: &str,
) -> ! {
    panic!(
        "R14_HELLO_BOOTSTRAP_FAILURE session_id={} hello_posts=1 poll_count={} phase=post_auth_pre_open reason={} observations=[{}]",
        hex::encode(session.session_id),
        poll_count,
        reason,
        observations.join(";")
    );
}

fn validate_hello_response_records(
    records: &[(Vec<u8>, u64, Record)],
    request_id: &[u8; 16],
    allow_pong: bool,
) -> Result<(Option<u64>, usize), String> {
    let mut hello_ok_packet_no = None;
    let mut pong_count = 0;
    for (_, packet_no, record) in records {
        match record.kind {
            MessageKind::HelloOk => {
                if hello_ok_packet_no.is_some() {
                    return Err("duplicate HelloOk for the single Hello request".to_string());
                }
                let hello_ok = HelloOkFields::from_canonical(&record.metadata)
                    .map_err(|error| format!("decode HelloOk: {error}"))?;
                if hello_ok.request_id != *request_id {
                    return Err(format!(
                        "HelloOk request_id mismatch: received={} expected={}",
                        hex::encode(hello_ok.request_id),
                        hex::encode(request_id)
                    ));
                }
                let expected_capabilities = SUPPORTED_CAPABILITIES
                    .iter()
                    .map(|capability| capability.to_string())
                    .collect::<Vec<_>>();
                if hello_ok.capabilities != expected_capabilities {
                    return Err(format!(
                        "HelloOk negotiated capabilities {:?}, expected {:?}",
                        hello_ok.capabilities, expected_capabilities
                    ));
                }
                hello_ok_packet_no = Some(*packet_no);
            }
            MessageKind::Pong if allow_pong => pong_count += 1,
            MessageKind::PeerList => validate_peer_list_metadata(record)?,
            kind => return Err(format!("unexpected response kind before HelloOk: {kind:?}")),
        }
    }
    Ok((hello_ok_packet_no, pong_count))
}

fn open_poll_failure(
    session: &ManualSession,
    stream_id: u64,
    poll_count: usize,
    observations: &[String],
    target_accepts: &AtomicUsize,
    reason: &str,
) -> ! {
    panic!(
        "R14_OPEN_RESULT_FAILURE session_id={} stream_id={} open_posts=1 poll_count={} target_accept_count={} reason={} observations=[{}]",
        hex::encode(session.session_id),
        stream_id,
        poll_count,
        target_accepts.load(Ordering::SeqCst),
        reason,
        observations.join(";")
    );
}

fn validate_open_result_records(
    records: &[(Vec<u8>, u64, Record)],
    request_id: &[u8; 16],
    stream_id: u64,
    allow_pong: bool,
) -> Result<bool, String> {
    let mut found = false;
    let mut ready_seen = false;
    for (_, _, record) in records {
        match record.kind {
            MessageKind::OpenResult => {
                if found {
                    return Err("duplicate OpenResult for the single Open request".to_string());
                }
                let result = OpenResultFields::from_canonical(&record.metadata)
                    .map_err(|error| format!("decode OpenResult: {error}"))?;
                if result.request_id != *request_id || result.stream_id != stream_id {
                    return Err(format!(
                        "OpenResult identity mismatch: request_id={} stream_id={} expected_request_id={} expected_stream_id={stream_id}",
                        hex::encode(result.request_id),
                        result.stream_id,
                        hex::encode(request_id)
                    ));
                }
                if result.status != OpenStatus::Ok {
                    return Err(format!("OpenResult status={}", result.status.as_str()));
                }
                found = true;
            }
            MessageKind::Ready => {
                if !found {
                    return Err("Ready arrived before the successful OpenResult".to_string());
                }
                if ready_seen {
                    return Err("duplicate Ready for the single Open request".to_string());
                }
                let ready = ReadyFields::from_canonical(&record.metadata)
                    .map_err(|error| format!("decode Ready: {error}"))?;
                if ready.stream_id != stream_id {
                    return Err(format!(
                        "Ready stream identity mismatch: stream_id={} expected_stream_id={stream_id}",
                        ready.stream_id
                    ));
                }
                ready_seen = true;
            }
            MessageKind::Pong if allow_pong => {}
            MessageKind::PeerList => validate_peer_list_metadata(record)?,
            kind => {
                return Err(format!(
                    "unexpected response kind before OpenResult: {kind:?}"
                ))
            }
        }
    }
    Ok(found)
}

fn open_response_kinds(records: &[(Vec<u8>, u64, Record)]) -> String {
    records
        .iter()
        .map(|(_, packet_no, record)| format!("{:?}@{packet_no}", record.kind))
        .collect::<Vec<_>>()
        .join(",")
}

async fn open_manual_stream(
    client: &reqwest::Client,
    front_url: &str,
    session: &ManualSession,
    target: std::net::SocketAddr,
    stream_id: u64,
    tag: u8,
    target_accepts: &AtomicUsize,
) -> Vec<(Vec<u8>, Record)> {
    let mut request_id = [0u8; 16];
    request_id[..8].copy_from_slice(&((u64::from(tag) << 32) | stream_id).to_be_bytes());
    let open = OpenFields {
        request_id,
        stream_id,
        proto: Proto::Tcp,
        destination: Destination::Address {
            host: target.ip().to_string(),
            port: target.port(),
        },
        via: Vec::new(),
    };
    let deadline = tokio::time::Instant::now() + OPEN_RESULT_DEADLINE;
    let mut observations = Vec::new();
    let previous_server_packet_no = session.server_packet_no.load(Ordering::SeqCst);
    assert_ne!(
        previous_server_packet_no,
        u64::MAX,
        "Open requires this fresh session's verified HelloOk first",
    );
    let mut last_packet_no = Some(previous_server_packet_no);
    let mut all_records = Vec::new();
    let body = post_body(session.seal_record(&Record::new(MessageKind::Open, open.to_canonical())));
    let proof = session.proof("POST", "/m", &body, tag);
    let (status, reply) =
        match tokio::time::timeout_at(deadline, post_bound(client, front_url, "/m", body, proof))
            .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                open_poll_failure(session, stream_id, 0, &observations, target_accepts, &error)
            }
            Err(_) => open_poll_failure(
                session,
                stream_id,
                0,
                &observations,
                target_accepts,
                "original 10-second Open leg deadline expired during the single Open POST",
            ),
        };
    if status != 200 {
        observations.push(format!("open status={status} kinds=<not-decoded>"));
        open_poll_failure(
            session,
            stream_id,
            0,
            &observations,
            target_accepts,
            "single Open POST returned a non-success HTTP status",
        );
    }
    let open_records = match open_records_with_sequence(session, &reply, &mut last_packet_no) {
        Ok(records) => records,
        Err(error) => {
            observations.push(format!("open status={status} decode_error={error}"));
            open_poll_failure(session, stream_id, 0, &observations, target_accepts, &error);
        }
    };
    observations.push(format!(
        "open status={status} kinds=[{}]",
        open_response_kinds(&open_records)
    ));
    let mut has_open_result =
        match validate_open_result_records(&open_records, &request_id, stream_id, false) {
            Ok(found) => found,
            Err(error) => {
                open_poll_failure(session, stream_id, 0, &observations, target_accepts, &error)
            }
        };
    all_records.extend(
        open_records
            .into_iter()
            .map(|(envelope, _, record)| (envelope, record)),
    );

    let mut poll_count = 0usize;
    while !has_open_result {
        if tokio::time::Instant::now() >= deadline {
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "original 10-second Open leg deadline expired without a valid OpenResult",
            );
        }
        if poll_count >= MAX_OPEN_RESULT_POLLS {
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "bounded empty-control poll budget exhausted without a valid OpenResult",
            );
        }
        if tokio::time::timeout_at(deadline, tokio::time::sleep(OPEN_RESULT_POLL_INTERVAL))
            .await
            .is_err()
        {
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "original 10-second Open leg deadline expired between empty-control polls",
            );
        }
        poll_count += 1;
        let ping = Record::new(MessageKind::Ping, wsnet_session::empty_metadata());
        let poll_body = post_body(session.seal_record(&ping));
        let poll_proof = session.proof_for_unique_request("POST", "/m", &poll_body);
        let (poll_status, poll_reply) = match tokio::time::timeout_at(
            deadline,
            post_bound(client, front_url, "/m", poll_body, poll_proof),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                &format!("bound empty-control poll failed: {error}"),
            ),
            Err(_) => open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "original 10-second Open leg deadline expired during an empty-control poll",
            ),
        };
        if poll_status != 200 {
            observations.push(format!(
                "poll={poll_count} status={poll_status} kinds=<not-decoded>"
            ));
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "bound empty-control poll returned a non-success HTTP status",
            );
        }
        let poll_records =
            match open_records_with_sequence(session, &poll_reply, &mut last_packet_no) {
                Ok(records) => records,
                Err(error) => {
                    observations.push(format!(
                        "poll={poll_count} status={poll_status} decode_error={error}"
                    ));
                    open_poll_failure(
                        session,
                        stream_id,
                        poll_count,
                        &observations,
                        target_accepts,
                        &error,
                    );
                }
            };
        observations.push(format!(
            "poll={poll_count} status={poll_status} kinds=[{}]",
            open_response_kinds(&poll_records)
        ));
        has_open_result =
            match validate_open_result_records(&poll_records, &request_id, stream_id, true) {
                Ok(found) => found,
                Err(error) => open_poll_failure(
                    session,
                    stream_id,
                    poll_count,
                    &observations,
                    target_accepts,
                    &error,
                ),
            };
        let pong_count = poll_records
            .iter()
            .filter(|(_, _, record)| record.kind == MessageKind::Pong)
            .count();
        if pong_count > 1 || (!has_open_result && pong_count != 1) {
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                &format!(
                    "each empty-control poll before OpenResult must receive exactly one Pong and no poll may receive duplicates, observed={pong_count} open_result_received={has_open_result}"
                ),
            );
        }
        all_records.extend(
            poll_records
                .into_iter()
                .map(|(envelope, _, record)| (envelope, record)),
        );
    }

    loop {
        let accepts = target_accepts.load(Ordering::SeqCst);
        if accepts > 1 {
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "target listener observed more than one accepted stream for the single Open",
            );
        }
        if accepts == 1 {
            break;
        }
        if tokio::time::timeout_at(deadline, tokio::time::sleep(Duration::from_millis(5)))
            .await
            .is_err()
        {
            open_poll_failure(
                session,
                stream_id,
                poll_count,
                &observations,
                target_accepts,
                "valid OpenResult arrived but target accept was not observed before the original deadline",
            );
        }
    }
    let last_packet_no =
        last_packet_no.expect("verified OpenResult has an authenticated server packet number");
    session
        .server_packet_no
        .store(last_packet_no, Ordering::SeqCst);
    eprintln!(
        "R14_OPEN_RESULT_OK session_id={} stream_id={} open_posts=1 poll_count={} target_accept_count=1 server_last_packet_no={} observations=[{}]",
        hex::encode(session.session_id),
        stream_id,
        poll_count,
        last_packet_no,
        observations.join(";")
    );
    all_records
}

struct DataRequest<'a> {
    session: &'a ManualSession,
    session_index: usize,
    stream_id: u64,
    offset: u64,
    payload: &'a [u8],
    tag: String,
    tag_byte: u8,
}

fn data_transfer(request: DataRequest<'_>) -> TransferSpec {
    let body = post_body(request.session.seal_record(&data_record(
        request.stream_id,
        request.offset,
        request.payload,
    )));
    let proof = request.session.proof("POST", "/m", &body, request.tag_byte);
    TransferSpec {
        tag: request.tag,
        request_path: "/m".to_string(),
        body,
        proof,
        status: 200,
        session: request.session_index,
    }
}

fn ping_transfer(
    session: &ManualSession,
    session_index: usize,
    tag: String,
    tag_byte: u8,
) -> TransferSpec {
    let ping = Record::new(MessageKind::Ping, wsnet_session::empty_metadata());
    let body = post_body(session.seal_record(&ping));
    let proof = session.proof("POST", "/m", &body, tag_byte);
    TransferSpec {
        tag,
        request_path: "/m".to_string(),
        body,
        proof,
        status: 200,
        session: session_index,
    }
}

/// Keep only the non-sensitive curl transport framing needed to diagnose a failed
/// batch: negotiated protocol/ALPN, connection reuse, wire stream ids, final status
/// lines, and the per-request write-out records. Request headers, bodies, and any
/// proof/nonce material are dropped before anything is written or printed.
fn filter_curl_diagnostics(stdout: &[u8], stderr: &[u8]) -> String {
    const TRANSPORT_MARKERS: [&str; 10] = [
        "ALPN",
        "Using Stream ID",
        "Re-using existing connection",
        "Connected to ",
        "Trying ",
        "SSL connection using",
        "using HTTP/2",
        "[HTTP/2]",
        "Closing connection",
        "Recv failure",
    ];
    const FORBIDDEN: [&str; 8] = [
        "bindproof",
        "x-r14-tag",
        "authorization",
        "content-length",
        "cookie",
        "nonce",
        "secret",
        "psk",
    ];
    let mut kept: Vec<String> = Vec::new();
    for raw in stdout.split(|byte| *byte == b'\n') {
        let text = String::from_utf8_lossy(raw);
        let trimmed = text.trim();
        if trimmed.starts_with("R14_TRANSFER|") {
            kept.push(trimmed.to_string());
        }
    }
    for raw in stderr.split(|byte| *byte == b'\n') {
        let text = String::from_utf8_lossy(raw);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lowered = trimmed.to_ascii_lowercase();
        if FORBIDDEN.iter().any(|token| lowered.contains(*token)) {
            continue;
        }
        let is_status_line = trimmed.starts_with("< HTTP/");
        let is_framing = trimmed.starts_with('*')
            && TRANSPORT_MARKERS
                .iter()
                .any(|marker| trimmed.contains(*marker));
        if is_status_line || is_framing {
            kept.push(trimmed.to_string());
        }
    }
    if kept.is_empty() {
        kept.push("no whitelisted curl transport diagnostic lines were emitted".to_string());
    }
    let mut joined = kept.join("\n");
    joined.push('\n');
    joined
}

/// Persist and echo the whitelisted curl transport diagnostics for a batch that is
/// about to fail an assertion, so a red run is diagnosable from the raw evidence
/// alone. Nothing here can expose request headers, bodies, or proof/nonce material
/// because `filter_curl_diagnostics` drops those lines first.
fn persist_curl_diagnostics(
    env: &r14_front::FrontEnv,
    label: &str,
    tag: &str,
    stdout: &[u8],
    stderr: &[u8],
) {
    let diagnostics = filter_curl_diagnostics(stdout, stderr);
    let diagnostics_path = env.run_dir.join(format!("{label}-{tag}-diag.txt"));
    std::fs::write(&diagnostics_path, &diagnostics)
        .expect("persist filtered curl transport diagnostics");
    eprintln!(
        "R14_CURL_DIAG label={label} tag={tag} path={} bytes={} lines={}",
        diagnostics_path.display(),
        diagnostics.len(),
        diagnostics.lines().count()
    );
    for line in diagnostics.lines() {
        eprintln!("R14_CURL_DIAG_LINE label={label} tag={tag} {line}");
    }
}

async fn run_curl_batch(
    env: &r14_front::FrontEnv,
    scratch: &Scratch,
    label: &str,
    http2: bool,
    specs: &[TransferSpec],
) -> Vec<Vec<u8>> {
    let curl =
        std::env::var("R14_CURL_BIN").expect("runner must provide the pinned curl executable");
    assert!(
        Path::new(&curl).is_file(),
        "R14_CURL_BIN must name an executable file"
    );
    let mut command = Command::new(&curl);
    command.arg("--silent").arg("--show-error").arg("--verbose");
    let mut output_paths = Vec::with_capacity(specs.len());
    for (index, spec) in specs.iter().enumerate() {
        if index != 0 {
            command.arg("--next");
        }
        let body_path = scratch.0.join(format!("{label}-{index:02}.request"));
        let response_path = scratch.0.join(format!("{label}-{index:02}.response"));
        std::fs::write(&body_path, &spec.body).expect("write scoped curl carrier body");
        output_paths.push(response_path.clone());
        command
            .arg(if http2 { "--http2" } else { "--http1.1" })
            .arg("--cacert")
            .arg(&env.ca_file)
            .arg("--connect-timeout")
            .arg("8")
            .arg("--max-time")
            .arg("20")
            .arg("--request")
            .arg("POST")
            .arg("--header")
            .arg(format!("X-R14-Tag: {}", spec.tag))
            .arg("--header")
            .arg(format!("{BIND_PROOF_HEADER}: {}", spec.proof))
            .arg("--header")
            .arg("Content-Type: application/octet-stream")
            .arg("--data-binary")
            .arg(format!("@{}", body_path.display()))
            .arg("--output")
            .arg(&response_path)
            .arg("--write-out")
            .arg("R14_TRANSFER|%{http_code}|%{http_version}\\n")
            .arg(format!("{}{}", env.front_url, spec.request_path));
    }
    // This gate runs on Tokio's default current-thread flavor and shares that runtime
    // with the in-process Hub tasks. The synchronous child wait must therefore happen
    // on the blocking pool so the runtime keeps polling Hub accept/POST work while
    // curl runs. Only the scheduling of the existing wait changes here: curl
    // parameters, the 20 s limit, TLS trust, and the authenticated protocol chain are
    // untouched, and the join/IO errors are not swallowed.
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .expect("join authenticated curl transfer batch blocking task")
        .expect("execute authenticated curl transfer batch");
    if !output.status.success() {
        // Persist a whitelisted protocol/connection/stream/status trace before the
        // failure assertion. Only non-sensitive transport framing lines are kept;
        // request headers, bodies, and proof/nonce material never reach the raw log.
        persist_curl_diagnostics(env, label, "curl-failure", &output.stdout, &output.stderr);
    }
    assert!(
        output.status.success(),
        "{label} curl transfers must exit successfully; code={:?}",
        output.status.code()
    );
    let result_lines: Vec<_> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with("R14_TRANSFER|"))
        .map(str::to_string)
        .collect();
    assert_eq!(
        result_lines.len(),
        specs.len(),
        "{label} curl must report one status per request"
    );
    for (spec, line) in specs.iter().zip(result_lines) {
        let fields: Vec<_> = line.split('|').collect();
        assert_eq!(fields.len(), 3, "{label} curl status record shape");
        assert_eq!(
            fields[1].parse::<u16>().expect("parse curl HTTP status"),
            spec.status,
            "tag={} HTTP status",
            spec.tag
        );
        assert_eq!(
            fields[2],
            if http2 { "2" } else { "1.1" },
            "tag={} negotiated HTTP version",
            spec.tag
        );
    }

    let verbose = String::from_utf8_lossy(&output.stderr);
    // curl 7.81 prints this record as `Using Stream ID: %x` (hex), so a 13-request
    // batch shows `1 3 5 7 9 b d f 11 13 15 17 19`. Parsing the token as decimal
    // silently drops every id containing a-f and undercounts real wire stream ids;
    // the format is proven by the native curl trace probe in
    // target/r14-acquire/20261016T091749Z-sched-fix/remote-curl-h2-probe.raw.txt.
    let stream_ids: Vec<u64> = verbose
        .lines()
        .filter_map(|line| {
            line.split_once("Using Stream ID: ")
                .map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""))
        })
        .filter_map(|value| u64::from_str_radix(value, 16).ok())
        .collect();
    let tags: Vec<String> = verbose
        .lines()
        .filter_map(|line| {
            let (_, rest) = line
                .split_once("x-r14-tag:")
                .or_else(|| line.split_once("X-R14-Tag:"))?;
            Some(
                rest.split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(['[', ']', '\"'])
                    .to_string(),
            )
        })
        .filter(|tag| tag.starts_with(label))
        .collect();
    if http2 {
        assert!(
            verbose.contains("h2"),
            "curl's TLS ALPN trace must show h2 negotiation"
        );
        if stream_ids.len() != specs.len() {
            persist_curl_diagnostics(env, label, "h2-stream-id", &output.stdout, &output.stderr);
        }
        assert_eq!(
            stream_ids.len(),
            specs.len(),
            "curl trace must expose an actual wire stream id for every HTTP/2 request"
        );
        assert_eq!(
            tags,
            specs
                .iter()
                .map(|spec| spec.tag.clone())
                .collect::<Vec<_>>(),
            "curl trace must expose each request tag in transfer order"
        );
        let mut unique_ids = stream_ids.clone();
        unique_ids.sort_unstable();
        unique_ids.dedup();
        assert_eq!(
            unique_ids.len(),
            specs.len(),
            "distinct HTTP/2 transfers must use distinct wire stream ids"
        );
        assert!(
            stream_ids.iter().all(|id| *id > 0 && *id % 2 == 1),
            "client HTTP/2 stream ids must be positive odd wire ids"
        );
        println!(
            "R14_WIRE_H2 label={label} alpn=h2 requests={} stream_ids={:?}",
            specs.len(),
            stream_ids
        );
    } else {
        assert!(
            verbose.contains("Re-using existing connection"),
            "curl trace must show reuse of its HTTP/1.1 TCP connection"
        );
        println!(
            "R14_WIRE_H1 label={label} requests={} reused_connection=true",
            specs.len()
        );
    }
    output_paths
        .into_iter()
        .map(|path| std::fs::read(path).expect("read curl response body"))
        .collect()
}

async fn assert_target_bytes(
    rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    expected: &[u8],
    name: &str,
) {
    let observed = timeout(Duration::from_secs(5), async {
        let mut bytes = Vec::new();
        while bytes.len() < expected.len() {
            if let Some(chunk) = rx.recv().await {
                bytes.extend_from_slice(&chunk);
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        while let Ok(chunk) = rx.try_recv() {
            bytes.extend_from_slice(&chunk);
        }
        bytes
    })
    .await
    .unwrap_or_else(|_| panic!("target {name} did not receive the complete valid byte sequence"));
    assert_eq!(
        observed, expected,
        "target {name} must receive only valid authenticated data, in order"
    );
}

async fn assert_access_log(
    env: &r14_front::FrontEnv,
    label: &str,
    specs: &[TransferSpec],
    http2: bool,
) {
    let expected: std::collections::HashMap<_, _> =
        specs.iter().map(|spec| (spec.tag.as_str(), spec)).collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let matching = loop {
        let content = std::fs::read_to_string(&env.access_log)
            .expect("read metadata-only isolated nginx access log");
        let entries: Vec<Vec<String>> = content
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split('|').map(str::to_string).collect();
                (fields.len() == 8 && fields[7].starts_with(label)).then_some(fields)
            })
            .collect();
        if entries.len() >= specs.len() {
            break entries;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "nginx did not log every tagged request"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(
        matching.len(),
        specs.len(),
        "every tagged request appears once in nginx access metadata"
    );
    let mut seen_tags = std::collections::HashSet::new();
    let mut connection: Option<String> = None;
    let mut previous_count = 0u64;
    for fields in matching {
        let spec = expected
            .get(fields[7].as_str())
            .expect("nginx tag belongs to this batch");
        assert!(
            seen_tags.insert(fields[7].clone()),
            "nginx tag is not duplicated"
        );
        let request_count = fields[1]
            .parse::<u64>()
            .expect("parse nginx connection request count");
        if let Some(prior_connection) = connection.as_ref() {
            assert_eq!(
                &fields[0], prior_connection,
                "all {} requests reuse the same TCP connection",
                label
            );
            assert!(
                request_count > previous_count,
                "nginx connection request count advances across each transfer"
            );
        } else {
            connection = Some(fields[0].clone());
        }
        previous_count = request_count;
        assert_eq!(
            fields[2],
            if http2 { "HTTP/2.0" } else { "HTTP/1.1" },
            "nginx observed negotiated protocol"
        );
        assert_eq!(fields[3], "POST", "nginx observed method");
        assert_eq!(fields[4], spec.request_path, "nginx observed path");
        assert_eq!(
            fields[5].parse::<u16>().expect("parse nginx status"),
            spec.status,
            "nginx observed response status"
        );
        assert_eq!(
            fields[6]
                .parse::<u16>()
                .expect("parse nginx upstream status"),
            spec.status,
            "Hub upstream returned expected status"
        );
    }
    assert_eq!(seen_tags.len(), specs.len());
    println!(
        "R14_NGINX_ACCESS label={label} requests={} connection={} protocol={}",
        specs.len(),
        connection.unwrap_or_default(),
        if http2 { "HTTP/2.0" } else { "HTTP/1.1" }
    );
}

async fn assert_matrix_access_log(env: &r14_front::FrontEnv, label: &str, cases: &[AccessCase]) {
    let expected: std::collections::HashMap<_, _> =
        cases.iter().map(|case| (case.tag.as_str(), case)).collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let entries = loop {
        let content = std::fs::read_to_string(&env.access_log)
            .expect("read metadata-only isolated nginx access log");
        let matching: Vec<Vec<String>> = content
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split('|').map(str::to_string).collect();
                (fields.len() == 8 && expected.contains_key(fields[7].as_str())).then_some(fields)
            })
            .collect();
        if matching.len() >= cases.len() {
            break matching;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "nginx did not log every tagged R14 matrix request"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(
        entries.len(),
        cases.len(),
        "each matrix request appears once in nginx metadata"
    );
    let mut seen_tags = std::collections::HashSet::new();
    for fields in &entries {
        let case = expected
            .get(fields[7].as_str())
            .expect("nginx tag belongs to the R14 matrix");
        assert!(
            seen_tags.insert(fields[7].clone()),
            "R14 matrix tag is not duplicated"
        );
        assert_eq!(
            fields[2], case.protocol,
            "nginx observed the expected frontend protocol"
        );
        assert_eq!(
            fields[3], case.method,
            "nginx observed the expected matrix method"
        );
        assert_eq!(
            fields[4], case.request_path,
            "nginx observed the exact matrix path without a query"
        );
        assert_eq!(
            fields[5].parse::<u16>().expect("parse matrix nginx status"),
            case.status
        );
        assert_eq!(
            fields[6]
                .parse::<u16>()
                .expect("parse matrix upstream status"),
            case.status
        );
    }
    assert_eq!(seen_tags.len(), cases.len());
    println!(
        "R14_NGINX_MATRIX label={label} requests={} paths_methods_statuses=verified",
        cases.len()
    );
}

#[tokio::test]
#[ignore = "requires explicitly launched, isolated real nginx R14 frontend"]
async fn rustls_private_ca_diagnostic_with_default_negative_control() {
    let env = r14_front::FrontEnv::required();
    let ca = std::fs::read(&env.ca_file).expect("read the exact isolated R14 trust root");
    let url = format!("{}/", env.front_url);

    let default_client = reqwest::Client::builder()
        .build()
        .expect("build default reqwest client");
    let default_result = default_client.get(&url).send().await;
    assert!(
        default_result.is_err(),
        "untrusted-default negative control must reject the private certificate"
    );
    print_reqwest_error_chain("untrusted-default", default_result.unwrap_err());

    let root = reqwest::Certificate::from_pem(&ca).expect("parse exact R14 CA PEM");
    let trusted_client = reqwest::Client::builder()
        .add_root_certificate(root)
        .build()
        .expect("build reqwest client with only the exact isolated R14 root");
    match trusted_client.get(&url).send().await {
        Ok(response) => println!("R14_RUSTLS_TRUSTED_CONTROL_OK status={}", response.status()),
        Err(error) => {
            print_reqwest_error_chain("fixture-root", error);
            panic!("reqwest/Rustls rejected the explicitly trusted R14 server certificate");
        }
    }
}

fn print_reqwest_error_chain(label: &str, error: reqwest::Error) {
    eprintln!("R14_REQWEST_ERROR label={label} debug={error:?}");
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(error) = source {
        eprintln!("R14_REQWEST_SOURCE label={label} source={error:?}");
        source = error.source();
    }
}

#[tokio::test]
#[ignore = "requires explicitly launched, isolated real nginx R14 frontend"]
async fn authenticated_post_through_real_nginx_reaches_tcp_target() {
    let env = r14_front::FrontEnv::required();
    let scratch = create_scratch(&env.run_dir);
    let key_path = scratch.0.join("shared.key");
    std::fs::write(&key_path, psk_hex()).expect("write scoped test PSK");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict test PSK permissions");
    }

    let hub_listener = TcpListener::bind(("127.0.0.1", env.hub_port))
        .await
        .unwrap_or_else(|error| {
            panic!(
                "bind authorized real Hub loopback port {}: {error}",
                env.hub_port
            )
        });
    let (target, target_task) = spawn_echo_target().await;
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{}"

[[nodes]]
id = "client-a"
key_id = "r14-test"
secret_file = "{}"

[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
        env.hub_port,
        toml_path(&key_path)
    );
    let server_config = ServerConfig::from_toml(&server_toml).expect("parse real Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load real Hub PSK");
    let hub = Arc::new(Hub::new(server_config, secrets).expect("construct production Hub"));
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let socks_port = ephemeral_loopback_port();
    let forward_port = loop {
        let port = ephemeral_loopback_port();
        if port != socks_port {
            break port;
        }
    };
    let client_toml = format!(
        r#"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:{}"

[[servers]]
hub_id = "hub-a"
url = "{}"
key_id = "r14-test"
secret_file = "{}"
priority = 1

[router]
final = "server"

[[forwards]]
name = "to-echo"
listen = "127.0.0.1:{}"
proto = "tcp"
hub = "auto"
destination = {{ type = "address", host = "{}", port = {} }}
"#,
        socks_port,
        env.front_url,
        toml_path(&key_path),
        forward_port,
        target.ip(),
        target.port()
    );
    let client_config =
        ClientConfig::from_toml(&client_toml).expect("parse production Node config");
    let ca = std::fs::read(&env.ca_file).expect("read isolated nginx CA certificate");
    let factory = HttpTransportFactory::new()
        .with_root_certificate(&ca)
        .expect("trust only the isolated nginx test CA while retaining normal TLS verification");
    let node = Node::build(
        client_config,
        NodeOptions::default().with_transport(Arc::new(factory)),
    )
    .expect("build production Node");
    timeout(Duration::from_secs(20), node.start())
        .await
        .expect("Node start timed out")
        .expect("Node must authenticate through real nginx");
    wait_until_ready(&node).await;

    let listen = node
        .forward_addr("to-echo")
        .expect("configured TCP forward is bound");
    let payload = b"R14-real-nginx-authenticated-post-to-hub-to-target";
    let mut client = timeout(Duration::from_secs(10), TcpStream::connect(listen))
        .await
        .expect("connect to Node forward timed out")
        .expect("Node forward must accept");
    client
        .write_all(payload)
        .await
        .expect("send target payload through Node");
    let mut echoed = vec![0; payload.len()];
    timeout(Duration::from_secs(15), client.read_exact(&mut echoed))
        .await
        .expect("echo response timed out")
        .expect("read exact bytes returned by the Hub target");
    assert_eq!(
        echoed, payload,
        "the bytes must have traversed authenticated POST, real Hub, and the TCP target"
    );
    println!(
        "R14_REAL_NGINX_CHAIN_OK hub_port={} front_url={} target={} bytes={}",
        env.hub_port,
        env.front_url,
        target,
        echoed.len()
    );

    node.shutdown();
    hub_task.abort();
    target_task.abort();
    drop(scratch);
}

fn append_transfer(specs: &mut Vec<TransferSpec>, request: DataRequest<'_>) {
    specs.push(data_transfer(request));
}

struct ChainBatch<'a> {
    label: &'a str,
    first_tag: u8,
    session_a: &'a ManualSession,
    session_b: &'a ManualSession,
    stream_a: u64,
    stream_b: u64,
    round_a: [&'a [u8]; 2],
    round_b: [&'a [u8]; 2],
    start_a: u64,
    start_b: u64,
}

fn build_chain_batch(batch: ChainBatch<'_>) -> Vec<TransferSpec> {
    let ChainBatch {
        label,
        first_tag,
        session_a,
        session_b,
        stream_a,
        stream_b,
        round_a,
        round_b,
        start_a,
        start_b,
    } = batch;
    let mut specs = Vec::new();
    let mut tag = first_tag;
    append_transfer(
        &mut specs,
        DataRequest {
            session: session_a,
            session_index: 0,
            stream_id: stream_a,
            offset: start_a,
            payload: round_a[0],
            tag: format!("{label}-a-data-1"),
            tag_byte: tag,
        },
    );
    tag += 1;
    append_transfer(
        &mut specs,
        DataRequest {
            session: session_b,
            session_index: 1,
            stream_id: stream_b,
            offset: start_b,
            payload: round_b[0],
            tag: format!("{label}-b-data-1"),
            tag_byte: tag,
        },
    );
    tag += 1;
    append_transfer(
        &mut specs,
        DataRequest {
            session: session_a,
            session_index: 0,
            stream_id: stream_a,
            offset: start_a + round_a[0].len() as u64,
            payload: round_a[1],
            tag: format!("{label}-a-data-2"),
            tag_byte: tag,
        },
    );
    tag += 1;
    append_transfer(
        &mut specs,
        DataRequest {
            session: session_b,
            session_index: 1,
            stream_id: stream_b,
            offset: start_b + round_b[0].len() as u64,
            payload: round_b[1],
            tag: format!("{label}-b-data-2"),
            tag_byte: tag,
        },
    );
    tag += 1;
    specs.push(ping_transfer(
        session_a,
        0,
        format!("{label}-a-poll-1"),
        tag,
    ));
    tag += 1;
    specs.push(ping_transfer(
        session_b,
        1,
        format!("{label}-b-poll-1"),
        tag,
    ));
    tag += 1;
    specs.push(ping_transfer(
        session_a,
        0,
        format!("{label}-a-poll-2"),
        tag,
    ));
    tag += 1;
    specs.push(ping_transfer(
        session_b,
        1,
        format!("{label}-b-poll-2"),
        tag,
    ));
    tag += 1;

    let cross_envelope = session_b.seal_record(&data_record(
        stream_b,
        start_b + (round_b[0].len() + round_b[1].len()) as u64,
        b"R14-CROSS-SESSION-MUST-NOT-REACH-TARGET",
    ));
    let cross_body = post_body(cross_envelope);
    let mut altered_cross_proof =
        BindProof::parse(&session_a.proof("POST", "/m", &cross_body, tag))
            .expect("parse proof valid for session A before changing its session identity");
    altered_cross_proof.session_id = session_b.session_id;
    specs.push(TransferSpec {
        tag: format!("{label}-cross-session"),
        request_path: "/m".to_string(),
        body: cross_body,
        proof: altered_cross_proof.encode(),
        status: 404,
        session: 1,
    });
    tag += 1;

    let path_envelope = session_a.seal_record(&data_record(
        stream_a,
        start_a + (round_a[0].len() + round_a[1].len()) as u64,
        b"R14-PATH-MAC-MUST-NOT-REACH-TARGET",
    ));
    let path_body =
        profile::json::encode(&[path_envelope]).expect("encode valid JSON profile carrier body");
    let path_proof = session_a.proof("POST", "/m", &path_body, tag);
    specs.push(TransferSpec {
        tag: format!("{label}-path-mac"),
        request_path: "/api/events".to_string(),
        body: path_body,
        proof: path_proof,
        status: 404,
        session: 0,
    });
    tag += 1;

    let body_to_send = post_body(session_a.seal_record(&data_record(
        stream_a,
        start_a + (round_a[0].len() + round_a[1].len()) as u64,
        b"R14-BODY-MAC-MUST-NOT-REACH-TARGET",
    )));
    let body_signed_instead = post_body(session_a.seal_record(&data_record(
        stream_a,
        start_a + (round_a[0].len() + round_a[1].len()) as u64,
        b"R14-DIFFERENT-VALID-BODY",
    )));
    let body_proof = session_a.proof("POST", "/m", &body_signed_instead, tag);
    specs.push(TransferSpec {
        tag: format!("{label}-body-mac"),
        request_path: "/m".to_string(),
        body: body_to_send,
        proof: body_proof,
        status: 404,
        session: 0,
    });
    tag += 1;
    specs.push(ping_transfer(
        session_a,
        0,
        format!("{label}-a-final-poll"),
        tag,
    ));
    tag += 1;
    specs.push(ping_transfer(
        session_b,
        1,
        format!("{label}-b-final-poll"),
        tag,
    ));
    specs
}

#[tokio::test]
#[ignore = "requires explicitly launched, isolated real nginx R14 frontend and pinned curl with HTTP/2"]
async fn authenticated_h1_h2_reuse_and_cross_session_chain() {
    let env = r14_front::FrontEnv::required();
    let scratch = create_scratch(&env.run_dir);
    let key_a_path = scratch.0.join("client-a.key");
    let key_b_path = scratch.0.join("client-b.key");
    std::fs::write(&key_a_path, psk_hex()).expect("write scoped client-A test PSK");
    std::fs::write(&key_b_path, format!("{}\n", hex_bytes(&SECOND_PSK)))
        .expect("write scoped client-B test PSK");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_a_path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict client-A PSK permissions");
        std::fs::set_permissions(&key_b_path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict client-B PSK permissions");
    }

    let hub_listener = TcpListener::bind(("127.0.0.1", env.hub_port))
        .await
        .unwrap_or_else(|error| {
            panic!(
                "bind authorized real Hub loopback port {}: {error}",
                env.hub_port
            )
        });
    let (target_a, mut target_a_rx, target_a_accepts, target_a_task) =
        spawn_observed_echo_target().await;
    let (target_b, mut target_b_rx, target_b_accepts, target_b_task) =
        spawn_observed_echo_target().await;
    let server_toml = format!(
        r#"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:{}"

[[nodes]]
id = "client-a"
key_id = "r14-a"
secret_file = "{}"

[[nodes]]
id = "client-b"
key_id = "r14-b"
secret_file = "{}"

[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true

[[acl]]
caller = "client-b"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"#,
        env.hub_port,
        toml_path(&key_a_path),
        toml_path(&key_b_path)
    );
    let server_config =
        ServerConfig::from_toml(&server_toml).expect("parse two-identity production Hub config");
    let secrets = NodeSecrets::from_server_config(&server_config).expect("load both real Hub PSKs");
    let hub = Arc::new(
        Hub::with_profiles(server_config, secrets, ProfilePaths::default())
            .expect("construct real Hub with default JSON profile route"),
    );
    let hub_task = tokio::spawn(Arc::clone(&hub).serve(hub_listener));

    let ca =
        reqwest::Certificate::from_pem(&std::fs::read(&env.ca_file).expect("read isolated R14 CA"))
            .expect("parse isolated R14 CA");
    let client = reqwest::Client::builder()
        .add_root_certificate(ca)
        .pool_max_idle_per_host(4)
        .build()
        .expect("build trusted test client for real Auth/Open operations");
    let session_a =
        ManualSession::authenticate(&client, &env.front_url, "client-a", "r14-a", PSK).await;
    let session_b =
        ManualSession::authenticate(&client, &env.front_url, "client-b", "r14-b", SECOND_PSK).await;
    assert_ne!(
        session_a.session_id, session_b.session_id,
        "independent identities must receive independent sessions"
    );
    assert_ne!(
        session_a.node_id, session_b.node_id,
        "sessions must belong to different authenticated nodes"
    );

    let stream_a = 0xA14u64;
    let stream_b = 0xB14u64;
    let open_a = open_manual_stream(
        &client,
        &env.front_url,
        &session_a,
        target_a,
        stream_a,
        20,
        &target_a_accepts,
    )
    .await;
    let open_b = open_manual_stream(
        &client,
        &env.front_url,
        &session_b,
        target_b,
        stream_b,
        21,
        &target_b_accepts,
    )
    .await;
    for (envelope, _) in &open_a {
        assert!(
            open(
                session_b.keys.message_key(Direction::ServerToClient),
                &session_b.context,
                Direction::ServerToClient,
                envelope,
            )
            .is_err(),
            "session B must not decrypt session A's Hub response"
        );
    }
    for (envelope, _) in &open_b {
        assert!(
            open(
                session_a.keys.message_key(Direction::ServerToClient),
                &session_a.context,
                Direction::ServerToClient,
                envelope,
            )
            .is_err(),
            "session A must not decrypt session B's Hub response"
        );
    }
    assert!(
        !open_a.is_empty() && !open_b.is_empty(),
        "each authenticated session receives its own encrypted OpenResult"
    );

    let access_log_start = std::fs::metadata(&env.access_log)
        .expect("inspect isolated nginx access log")
        .len();
    let run_label = format!("r14-{}-{}", std::process::id(), now_secs());
    let h1_label = format!("{run_label}-h1");
    let h2_label = format!("{run_label}-h2");
    let mut matrix_cases = Vec::new();
    let a_h1 = [b"R14-A-H1-ONE".as_slice(), b"R14-A-H1-TWO".as_slice()];
    let b_h1 = [b"R14-B-H1-ONE".as_slice(), b"R14-B-H1-TWO".as_slice()];
    let h1_specs = build_chain_batch(ChainBatch {
        label: &h1_label,
        first_tag: 1,
        session_a: &session_a,
        session_b: &session_b,
        stream_a,
        stream_b,
        round_a: a_h1,
        round_b: b_h1,
        start_a: 0,
        start_b: 0,
    });
    let h1_bodies = run_curl_batch(&env, &scratch, &h1_label, false, &h1_specs).await;
    let a_h2 = [b"R14-A-H2-ONE".as_slice(), b"R14-A-H2-TWO".as_slice()];
    let b_h2 = [b"R14-B-H2-ONE".as_slice(), b"R14-B-H2-TWO".as_slice()];
    let h2_specs = build_chain_batch(ChainBatch {
        label: &h2_label,
        first_tag: 41,
        session_a: &session_a,
        session_b: &session_b,
        stream_a,
        stream_b,
        round_a: a_h2,
        round_b: b_h2,
        start_a: (a_h1[0].len() + a_h1[1].len()) as u64,
        start_b: (b_h1[0].len() + b_h1[1].len()) as u64,
    });
    let h2_bodies = run_curl_batch(&env, &scratch, &h2_label, true, &h2_specs).await;
    assert_access_log(&env, &h1_label, &h1_specs, false).await;
    assert_access_log(&env, &h2_label, &h2_specs, true).await;

    let mut echoes: [Vec<(u64, Vec<u8>)>; 2] = [Vec::new(), Vec::new()];
    for (specs, bodies) in [(&h1_specs, &h1_bodies), (&h2_specs, &h2_bodies)] {
        for (spec, body) in specs.iter().zip(bodies) {
            if spec.status != 200 {
                continue;
            }
            let current = if spec.session == 0 {
                &session_a
            } else {
                &session_b
            };
            let wrong = if spec.session == 0 {
                &session_b
            } else {
                &session_a
            };
            for (envelope, record) in open_records(current, body) {
                if record.kind == MessageKind::Data {
                    let fields = DataFields::from_canonical(&record.metadata)
                        .expect("decode echoed Data metadata");
                    assert_eq!(
                        fields.stream_id,
                        if spec.session == 0 {
                            stream_a
                        } else {
                            stream_b
                        },
                        "echo belongs to its originating authenticated session"
                    );
                    assert!(
                        open(
                            wrong.keys.message_key(Direction::ServerToClient),
                            &wrong.context,
                            Direction::ServerToClient,
                            &envelope,
                        )
                        .is_err(),
                        "cross-session response decryption must fail"
                    );
                    echoes[spec.session].push((fields.offset, record.payload));
                }
            }
        }
    }
    let mut expected_a: Vec<u8> = [a_h1[0], a_h1[1], a_h2[0], a_h2[1]].concat();
    let mut expected_b: Vec<u8> = [b_h1[0], b_h1[1], b_h2[0], b_h2[1]].concat();
    assert_target_bytes(&mut target_a_rx, &expected_a, "client-a").await;
    assert_target_bytes(&mut target_b_rx, &expected_b, "client-b").await;

    for (owner, expected) in [(0usize, &expected_a), (1usize, &expected_b)] {
        echoes[owner].sort_by_key(|(offset, _)| *offset);
        let returned: Vec<u8> = echoes[owner]
            .iter()
            .flat_map(|(_, bytes)| bytes.iter().copied())
            .collect();
        assert_eq!(
            &returned,
            expected,
            "session {} must decrypt exactly its target's echo sequence",
            if owner == 0 { "A" } else { "B" }
        );
    }
    println!("R14_AUTH_CHAIN_OK identities=2 sessions=2 h1_requests={} h2_requests={} cross_session=404 path_mac=404 body_mac=404 target_bytes_a={} target_bytes_b={} access_log_offset_start={}", h1_specs.len(), h2_specs.len(), expected_a.len(), expected_b.len(), access_log_start);

    // Establish authenticated SSE for session B and prove the initial comment is
    // delivered before sending any business data (the live-flush property).
    let sse_tag = format!("{run_label}-sse");
    let sse_proof = session_b.proof("GET", "/api/stream", &[], 91);
    let sse_response = client
        .get(format!("{}/api/stream", env.front_url))
        .header("X-R14-Tag", &sse_tag)
        .header(BIND_PROOF_HEADER, sse_proof)
        .send()
        .await
        .expect("open authenticated SSE through the real TLS frontend");
    assert_eq!(
        sse_response.status().as_u16(),
        200,
        "authenticated SSE starts successfully"
    );
    assert_eq!(
        sse_response.version(),
        reqwest::Version::HTTP_2,
        "SSE uses negotiated HTTP/2"
    );
    assert_eq!(
        sse_response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream")
    );
    assert_eq!(
        sse_response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        sse_response
            .headers()
            .get("x-accel-buffering")
            .and_then(|value| value.to_str().ok()),
        Some("no")
    );
    let mut sse_stream = sse_response.bytes_stream();
    let mut initial_sse_bytes = Vec::new();
    while !initial_sse_bytes
        .windows(b": connected\n\n".len())
        .any(|window| window == b": connected\n\n")
    {
        let chunk = timeout(Duration::from_secs(3), sse_stream.next())
            .await
            .expect("SSE initial comment is flushed promptly")
            .expect("SSE remains open while waiting for the initial comment")
            .expect("read first SSE bytes");
        initial_sse_bytes.extend_from_slice(&chunk);
    }
    assert!(
        initial_sse_bytes
            .windows(b": connected\n\n".len())
            .any(|window| window == b": connected\n\n"),
        "SSE emits the Hub's initial connected comment"
    );
    matrix_cases.push(AccessCase {
        tag: sse_tag.clone(),
        method: "GET",
        request_path: "/api/stream",
        status: 200,
        protocol: "HTTP/2.0",
    });

    let sse_payload = b"R14-SSE-LIVE-ECHO";
    let sse_envelope =
        session_b.seal_record(&data_record(stream_b, expected_b.len() as u64, sse_payload));
    let sse_body = post_body(sse_envelope);
    let sse_post_tag = format!("{run_label}-sse-post");
    let sse_post_proof = session_b.proof("POST", "/m", &sse_body, 92);
    let sse_post_response = client
        .post(format!("{}/m", env.front_url))
        .header("X-R14-Tag", &sse_post_tag)
        .header(BIND_PROOF_HEADER, sse_post_proof)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(sse_body)
        .send()
        .await
        .expect("send authenticated SSE-session uplink data");
    assert_eq!(
        sse_post_response.status().as_u16(),
        200,
        "SSE-session POST is accepted"
    );
    assert_eq!(
        sse_post_response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let _ = sse_post_response
        .bytes()
        .await
        .expect("finish SSE-session POST response");
    matrix_cases.push(AccessCase {
        tag: sse_post_tag,
        method: "POST",
        request_path: "/m",
        status: 200,
        protocol: "HTTP/2.0",
    });

    let mut sse_decoder = SseDecoder::new();
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut sse_echo_bytes = Vec::new();
    let mut sse_echoed = false;
    let mut sse_replayed = 0usize;
    while !sse_echoed {
        let remaining = sse_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "SSE receives the live target echo within the bounded deadline"
        );
        let chunk = timeout(remaining, sse_stream.next())
            .await
            .expect("live SSE data event arrives before deadline")
            .expect("authenticated SSE stream stays open")
            .expect("read authenticated SSE data event");
        for envelope in sse_decoder
            .feed(&chunk)
            .expect("decode streaming SSE event framing")
        {
            let opened = open(
                session_b.keys.message_key(Direction::ServerToClient),
                &session_b.context,
                Direction::ServerToClient,
                &envelope,
            )
            .expect("session B decrypts its SSE event");
            let record = Record::decode(&opened.plaintext).expect("decode SSE event record");
            if record.kind == MessageKind::Data {
                let fields =
                    DataFields::from_canonical(&record.metadata).expect("decode SSE Data metadata");
                assert_eq!(
                    fields.stream_id, stream_b,
                    "SSE echo remains on session B's stream"
                );
                if fields.offset < expected_b.len() as u64 {
                    // Session fan-out keeps one cursor per carrier, so a late carrier can
                    // still be handed downlink records an earlier carrier already consumed.
                    // Classify them against the validated downlink bytes instead of
                    // mistaking one for the live SSE answer.
                    let start = fields.offset as usize;
                    let end = start + record.payload.len();
                    assert!(
                        end <= expected_b.len(),
                        "replayed downlink record must stay inside the validated stream"
                    );
                    assert_eq!(record.payload.as_slice(), &expected_b[start..end], "replayed downlink record must match the validated downlink bytes at its offset");
                    sse_replayed += 1;
                    continue;
                }
                assert_eq!(
                    fields.offset,
                    expected_b.len() as u64 + sse_echo_bytes.len() as u64,
                    "SSE echo preserves target offset"
                );
                sse_echo_bytes.extend_from_slice(&record.payload);
                assert!(
                    sse_payload.starts_with(&sse_echo_bytes),
                    "SSE data events remain a prefix of the exact target echo"
                );
                sse_echoed = sse_echo_bytes == sse_payload;
            }
        }
    }
    println!("R14_SSE_REPLAYED records={sse_replayed}");
    assert_target_bytes(&mut target_b_rx, sse_payload, "client-b SSE").await;
    expected_b.extend_from_slice(sse_payload);
    drop(sse_stream);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Drive every configured profile path with its production codec, proof bound
    // to that exact path, and a distinct target payload.
    let profile_cases = [
        (
            "/static/app.html",
            "text/html; charset=utf-8",
            b"R14-PROFILE-HTML".as_slice(),
        ),
        (
            "/static/app.js",
            "application/javascript",
            b"R14-PROFILE-JS".as_slice(),
        ),
        (
            "/static/app.css",
            "text/css; charset=utf-8",
            b"R14-PROFILE-CSS".as_slice(),
        ),
        (
            "/api/events",
            "application/json",
            b"R14-PROFILE-JSON".as_slice(),
        ),
    ];
    for (index, (path, content_type, payload)) in profile_cases.iter().enumerate() {
        let envelope =
            session_a.seal_record(&data_record(stream_a, expected_a.len() as u64, payload));
        let body = encode_profile(path, &[envelope]);
        let tag = format!("{run_label}-profile-{index}");
        let proof = session_a.proof("POST", path, &body, 100u8.wrapping_add(index as u8));
        let response = client
            .post(format!("{}{path}", env.front_url))
            .header("X-R14-Tag", &tag)
            .header(BIND_PROOF_HEADER, proof)
            .header(CONTENT_TYPE, *content_type)
            .body(body)
            .send()
            .await
            .unwrap_or_else(|_| {
                panic!("authenticated profile request to {path} reaches the real frontend")
            });
        assert_eq!(
            response.status().as_u16(),
            200,
            "exact configured profile route {path} accepts its valid bound request"
        );
        assert_eq!(
            response.version(),
            reqwest::Version::HTTP_2,
            "profile route uses negotiated HTTP/2"
        );
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "profile responses are not cacheable"
        );
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some(*content_type),
            "profile response content type matches its codec"
        );
        let response_body = response
            .bytes()
            .await
            .expect("read encoded profile response");
        let response_envelopes = decode_profile(path, &response_body);
        let response_as_post = post::encode(&response_envelopes)
            .expect("frame decoded profile response for authenticated decryption");
        for (_, record) in open_records(&session_a, &response_as_post) {
            if record.kind == MessageKind::Data {
                let fields = DataFields::from_canonical(&record.metadata)
                    .expect("decode profile echo Data metadata");
                assert_eq!(
                    fields.stream_id, stream_a,
                    "profile response belongs to session A's stream"
                );
            }
        }
        assert_target_bytes(&mut target_a_rx, payload, "client-a profile").await;
        expected_a.extend_from_slice(payload);
        matrix_cases.push(AccessCase {
            tag,
            method: "POST",
            request_path: path,
            status: 200,
            protocol: "HTTP/2.0",
        });
    }

    // Ordinary-site and exact-path fallback behavior remain distinct from the
    // authenticated carrier routes, including near-path and wrong-method cases.
    let home_tag = format!("{run_label}-home");
    let home = client
        .get(format!("{}/", env.front_url))
        .header("X-R14-Tag", &home_tag)
        .send()
        .await
        .expect("fetch normal decoy home page");
    assert_eq!(home.status().as_u16(), 200);
    assert_eq!(home.version(), reqwest::Version::HTTP_2);
    assert_eq!(
        home.headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    assert!(home
        .text()
        .await
        .expect("read decoy home page")
        .contains("<h1>Home</h1>"));
    matrix_cases.push(AccessCase {
        tag: home_tag,
        method: "GET",
        request_path: "/",
        status: 200,
        protocol: "HTTP/2.0",
    });

    let not_found_tag = format!("{run_label}-not-found");
    let not_found = client
        .get(format!("{}/r14-not-a-site-route", env.front_url))
        .header("X-R14-Tag", &not_found_tag)
        .send()
        .await
        .expect("fetch ordinary decoy 404");
    assert_eq!(not_found.status().as_u16(), 404);
    assert_eq!(
        not_found
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    assert!(not_found
        .text()
        .await
        .expect("read ordinary 404 page")
        .contains("404 Not Found"));
    matrix_cases.push(AccessCase {
        tag: not_found_tag,
        method: "GET",
        request_path: "/r14-not-a-site-route",
        status: 404,
        protocol: "HTTP/2.0",
    });

    let near_tag = format!("{run_label}-near-profile");
    let near = client
        .get(format!("{}/api/events/", env.front_url))
        .header("X-R14-Tag", &near_tag)
        .send()
        .await
        .expect("fetch near-path fallback");
    assert_eq!(
        near.status().as_u16(),
        404,
        "trailing-slash near path is not the exact profile endpoint"
    );
    assert_eq!(
        near.headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    assert!(near
        .text()
        .await
        .expect("read near-path fallback page")
        .contains("404 Not Found"));
    matrix_cases.push(AccessCase {
        tag: near_tag,
        method: "GET",
        request_path: "/api/events/",
        status: 404,
        protocol: "HTTP/2.0",
    });

    let method_tag = format!("{run_label}-profile-wrong-method");
    let wrong_method = client
        .get(format!("{}/api/events", env.front_url))
        .header("X-R14-Tag", &method_tag)
        .send()
        .await
        .expect("request configured profile path with wrong method");
    let wrong_method_status = wrong_method.status().as_u16();
    let wrong_method_cache = wrong_method
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("<absent>")
        .to_string();
    let wrong_method_body = wrong_method
        .bytes()
        .await
        .expect("read wrong-method profile refusal body");
    // The exact configured profile path is routed to the Hub's POST-only method router, so an
    // unauthenticated GET is refused with 405 rather than falling back to the ordinary-site 404
    // page. What R14 requires is the distinction: the refusal must not be a carrier batch and must
    // not be mistaken for a served profile response. The observed status/cache-control/body size
    // are recorded on the raw evidence line so a real front change cannot pass silently.
    println!(
        "R14_PROFILE_WRONG_METHOD status={wrong_method_status} cache_control={wrong_method_cache} body_bytes={}",
        wrong_method_body.len()
    );
    assert_eq!(
        wrong_method_status, 405,
        "GET does not activate the POST-only profile route"
    );
    assert!(
        wrong_method_body.is_empty(),
        "a refused wrong-method request must not return a carrier batch"
    );
    matrix_cases.push(AccessCase {
        tag: method_tag,
        method: "GET",
        request_path: "/api/events",
        status: 405,
        protocol: "HTTP/2.0",
    });

    // RFC6455 is exercised on the explicit cleartext HTTP/1.1 frontend. The
    // handshake proof binds GET /ws; a text frame carrying a sealed Data envelope
    // then traverses the upgraded socket and is verified at both target and
    // client decryptor.
    let ws_tag = format!("{run_label}-websocket");
    let ws_proof = session_a.proof("GET", "/ws", &[], 120);
    let mut ws_request = "ws://localhost:18480/ws"
        .into_client_request()
        .expect("build standard RFC6455 HTTP/1.1 request");
    ws_request.headers_mut().insert(
        "x-r14-tag",
        ws_tag.parse().expect("valid safe metadata tag"),
    );
    ws_request.headers_mut().insert(
        BIND_PROOF_HEADER,
        ws_proof
            .parse()
            .expect("valid encoded BindProof header value"),
    );
    let (mut websocket, ws_response) = tokio_tungstenite::connect_async(ws_request)
        .await
        .expect("authenticated standard WebSocket upgrades through real nginx H1");
    assert_eq!(
        ws_response.status().as_u16(),
        101,
        "standard RFC6455 handshake returns Switching Protocols"
    );
    assert!(
        ws_response.headers().get("sec-websocket-accept").is_some(),
        "RFC6455 accept handshake header is present"
    );
    assert!(
        ws_response
            .headers()
            .get("sec-websocket-extensions")
            .is_none(),
        "no unrequested WebSocket extensions are negotiated"
    );
    matrix_cases.push(AccessCase {
        tag: ws_tag,
        method: "GET",
        request_path: "/ws",
        status: 101,
        protocol: "HTTP/1.1",
    });
    let ws_payload = b"R14-WS-TEXT-ECHO";
    let ws_envelope =
        session_a.seal_record(&data_record(stream_a, expected_a.len() as u64, ws_payload));
    websocket
        .send(WsMessage::Text(
            wsnet_transport::ws::encode_text(
                wsnet_transport::ws::TEXT_KIND_MESSAGE,
                &ws_envelope,
            )
            .expect("a legal carrier record"),
        ))
        .await
        .expect("send sealed carrier envelope as a real WebSocket text frame");
    let ws_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut ws_echo_bytes = Vec::new();
    let mut ws_echoed = false;
    let mut ws_replayed: Vec<(u64, usize)> = Vec::new();
    while !ws_echoed {
        let remaining = ws_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "WebSocket text echo arrives within bounded deadline"
        );
        let message = timeout(remaining, websocket.next())
            .await
            .expect("WebSocket echo arrives before deadline")
            .expect("WebSocket remains open for echo")
            .expect("read WebSocket echo frame");
        if let WsMessage::Text(text) = message {
            let (kind, envelope) = wsnet_transport::ws::decode_text(&text)
                .expect("every downlink frame is a carrier text frame");
            assert_eq!(
                kind,
                wsnet_transport::ws::TEXT_KIND_MESSAGE,
                "business downlink never rides in an auth frame"
            );
            let opened = open(
                session_a.keys.message_key(Direction::ServerToClient),
                &session_a.context,
                Direction::ServerToClient,
                &envelope,
            )
            .expect("session A decrypts its WebSocket downlink");
            let record =
                Record::decode(&opened.plaintext).expect("decode WebSocket downlink record");
            if record.kind == MessageKind::Data {
                let fields = DataFields::from_canonical(&record.metadata)
                    .expect("decode WebSocket Data metadata");
                assert_eq!(
                    fields.stream_id, stream_a,
                    "WebSocket echo belongs to session A's stream"
                );
                if fields.offset < expected_a.len() as u64 {
                    // The session fan-out keeps one cursor per carrier, so this upgrade can
                    // still be handed the downlink records the preceding profile echoes
                    // produced on stream A. They are not the WebSocket echo; verify them
                    // against the already-validated downlink bytes rather than treating the
                    // first one as the reply.
                    let start = fields.offset as usize;
                    let end = start + record.payload.len();
                    assert!(
                        end <= expected_a.len(),
                        "replayed downlink record must stay inside the validated stream"
                    );
                    assert_eq!(record.payload.as_slice(), &expected_a[start..end], "replayed downlink record must match the validated downlink bytes at its offset");
                    ws_replayed.push((fields.offset, record.payload.len()));
                    continue;
                }
                assert_eq!(
                    fields.offset,
                    expected_a.len() as u64 + ws_echo_bytes.len() as u64,
                    "WebSocket echo preserves target offset"
                );
                ws_echo_bytes.extend_from_slice(&record.payload);
                assert!(
                    ws_payload.starts_with(&ws_echo_bytes),
                    "WebSocket text-carried data remains a prefix of the target echo"
                );
                ws_echoed = ws_echo_bytes == ws_payload;
            }
        }
    }
    println!(
        "R14_WS_REPLAYED records={} offsets={:?}",
        ws_replayed.len(),
        ws_replayed
    );
    assert_target_bytes(&mut target_a_rx, ws_payload, "client-a WebSocket").await;
    expected_a.extend_from_slice(ws_payload);
    websocket
        .close(None)
        .await
        .expect("close authenticated WebSocket cleanly");
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_matrix_access_log(&env, &run_label, &matrix_cases).await;
    println!("R14_LIVE_MATRIX_OK sse_initial_flush=true sse_live_echo=true websocket=HTTP/1.1-RFC6455-text profiles=4 cache_control=no-store site_home=200 near_path=404 wrong_method=405 target_bytes_a={} target_bytes_b={}", expected_a.len(), expected_b.len());

    hub_task.abort();
    target_a_task.abort();
    target_b_task.abort();
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
