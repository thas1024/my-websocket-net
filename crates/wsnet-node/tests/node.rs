//! End-to-end tests for the node against an in-process stub Hub.
//!
//! Every test builds a real node and a real hub-side `SessionHandle` and moves
//! production records and envelopes between them over a loopback TCP listener, so
//! what is exercised is the wire protocol, not a mock of it.

mod support;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use support::{free_port, wait_for, within, StubConfig, StubHub, StubNetwork};

use wsnet_config::{ClientConfig, ForwardConfig, ServerEntry, ServiceConfig};
use wsnet_crypto::Psk;
use wsnet_forward::ForwardSpec;
use wsnet_node::{HubSession, Node, NodeError, NodeOptions, SessionBudgets, SessionParams};
use wsnet_routing::{Destination, Proto};
use wsnet_session::{HandshakeError, SessionState, SUPPORTED_CAPABILITIES};

/// The pre-shared key every test uses.
const PSK: [u8; 32] = [0x42; 32];

fn psk() -> Psk {
    Psk::from_bytes(PSK)
}

/// A validated client document pointing at one or more stub Hubs.
fn client_config(servers: &[(&str, &str)], socks_listen: &str) -> ClientConfig {
    let mut config = ClientConfig::default();
    config.client.node_id = "client-a".to_string();
    config.client.socks_listen = socks_listen.to_string();
    config.servers = servers
        .iter()
        .enumerate()
        .map(|(index, (hub_id, url))| ServerEntry {
            hub_id: (*hub_id).to_string(),
            url: (*url).to_string(),
            key_id: format!("key-{}", index + 1),
            // The key is injected through `NodeOptions`, so the path is never read.
            secret_file: PathBuf::from("unused.key"),
            priority: index as u32 + 1,
            gate: None,
            gate_file: None,
        })
        .collect();
    config
}

/// Node options that reach the stub network with an injected key.
fn options(network: Arc<StubNetwork>, hello_timeout: Duration) -> NodeOptions {
    let mut options = NodeOptions::default()
        .with_transport(network)
        .with_hello_timeout(hello_timeout);
    for hub_id in ["hub-a", "hub-b"] {
        options = options.with_psk(hub_id, psk());
    }
    options
}

fn single_hub_options(hub: &StubHub) -> NodeOptions {
    options(
        Arc::new(StubNetwork::new(&[("hub-a", hub)])),
        Duration::from_secs(5),
    )
}

/// The SOCKS5 listener address for a test: never port 0, because the schema
/// requires a port the node will actually be reached on.
fn socks_listen() -> String {
    format!("127.0.0.1:{}", free_port())
}

/// Section 5.1 to 5.3: an authenticated, registered session, and the same key set
/// on both ends.
#[tokio::test]
async fn the_node_registers_with_a_stub_hub_using_the_same_keys() {
    let hub = within(StubHub::start(StubConfig::default())).await;
    let mut config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    config.services = vec![ServiceConfig {
        name: "web".to_string(),
        proto: Proto::Tcp,
        target: "127.0.0.1:8080".to_string(),
    }];
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    within(node.start()).await.unwrap();

    let session = node.session("hub-a").expect("a live session");
    assert_eq!(session.state(), SessionState::Ready);

    // The stub only records a `Hello` it could open and decode with the keys it
    // derived from the same transcript, so this is the key-agreement assertion.
    wait_for(|| !hub.observed.hellos.lock().unwrap().is_empty()).await;
    let hello = hub.observed.hellos.lock().unwrap()[0].clone();
    assert_eq!(hello.services.len(), 1);
    assert_eq!(hello.services[0].name, "web");
    assert_eq!(hello.services[0].target, "127.0.0.1:8080");
    assert_eq!(hub.observed.auth_ok_sent.load(Ordering::SeqCst), 1);
    node.shutdown();
}

/// Section 6.7: the real Node hedge starts an independent Auth after 250 ms,
/// keeps only the fast candidate, and sends a wire-level cancellation for its sibling.
#[tokio::test]
async fn node_hedges_auth_after_250ms_and_cancels_the_loser() {
    let config = StubConfig {
        candidate_auth_delays_ms: vec![600, 0],
        ..StubConfig::default()
    };
    let hub = within(StubHub::start(config)).await;
    let client = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(client, single_hub_options(&hub)).unwrap();

    let started = Instant::now();
    within(node.start()).await.unwrap();
    let elapsed = started.elapsed();
    let session = node.session("hub-a").expect("hedged session becomes ready");
    wait_for(|| hub.observed.candidate_auths.lock().unwrap().len() == 2).await;
    wait_for(|| hub.observed.candidate_cancellations.lock().unwrap().len() == 1).await;

    let auths = hub.observed.candidate_auths.lock().unwrap().clone();
    wait_for(|| {
        hub.observed
            .candidate_reply_write_failures
            .lock()
            .unwrap()
            .contains(&auths[0].1)
    })
    .await;
    assert_eq!(
        auths[0].0, auths[1].0,
        "candidates share one arbitration group"
    );
    assert_ne!(
        auths[0].1, auths[1].1,
        "each candidate has an independent attempt id"
    );
    assert_ne!(
        auths[0].2, auths[1].2,
        "each candidate has an independent nonce"
    );
    assert!(
        elapsed >= Duration::from_millis(200),
        "hedge fired too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(600),
        "fast hedge did not win promptly: {elapsed:?}"
    );
    assert_eq!(
        hub.observed.hello_attempts.lock().unwrap().as_slice(),
        &[auths[1].1]
    );
    let cancellations = hub.observed.candidate_cancellations.lock().unwrap();
    assert_eq!(cancellations[0].candidate_group_id, auths[0].0);
    assert_eq!(cancellations[0].attempt_id, auths[0].1);
    assert_eq!(session.state(), SessionState::Ready);
    node.shutdown();
}

/// Section 6.7: an `AuthOk` whose MAC does not verify must not create a session.
#[tokio::test]
async fn a_bad_authok_mac_is_refused() {
    let hub = within(StubHub::start(StubConfig::bad_authok())).await;
    let config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    let error = within(node.start()).await.err().unwrap();
    assert!(
        matches!(error, NodeError::Handshake(HandshakeError::BadMac)),
        "unexpected error: {error}"
    );
    assert!(node.session("hub-a").is_none());
}

/// An authentic response cannot grant a session whose authenticated lease ended.
#[tokio::test]
async fn an_expired_authok_is_refused_before_hello() {
    let hub = within(StubHub::start(StubConfig {
        auth_ttl_secs: -1,
        ..StubConfig::default()
    }))
    .await;
    let config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    let result = within(node.start()).await;
    node.shutdown();
    assert!(result.is_err(), "an expired AuthOk reached Ready");
    assert!(
        hub.observed.hellos.lock().unwrap().is_empty(),
        "expired authentication must not reach Hello"
    );
}

/// Idle suppresses probes, not the authenticated session's absolute lifetime.
#[tokio::test]
async fn authenticated_expiry_closes_idle_session_and_supervisor_reauthenticates() {
    let hub = within(StubHub::start(StubConfig {
        auth_ttl_secs: 8,
        ..StubConfig::default()
    }))
    .await;
    let config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    within(node.start()).await.unwrap();
    let original = node.session("hub-a").expect("initial session");
    let original_id = original.engine_session_id();
    let started = Instant::now();
    let mut idle_seen = false;
    while original.state() != SessionState::Closed && started.elapsed() < Duration::from_secs(10) {
        idle_seen |= original.liability_phase() == wsnet_session::LiabilityPhase::Idle;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let old_state = original.state();
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut replacement_ready = false;
    while Instant::now() < deadline {
        if node
            .session("hub-a")
            .is_some_and(|session| session.is_ready() && session.engine_session_id() != original_id)
        {
            replacement_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    node.shutdown();
    assert!(idle_seen, "the old session must exercise natural Idle");
    assert_eq!(
        old_state,
        SessionState::Closed,
        "expired session remained Ready"
    );
    assert!(
        replacement_ready,
        "supervisor did not replace the expired session"
    );
    assert!(hub.observed.auth_ok_sent.load(Ordering::SeqCst) >= 2);
}

/// Section 5.3: `HelloOk` is the business barrier, so an `Open` before it is
/// refused and the Hub never sees it.
#[tokio::test]
async fn hello_ok_gates_ready_and_refuses_an_early_open() {
    let silent = within(StubHub::start(StubConfig::silent_after_auth())).await;
    let transport = within(silent.transport()).await;
    let session = within(HubSession::connect(
        silent.endpoint("hub-a"),
        psk(),
        SessionParams {
            node_id: "client-a".to_string(),
            services: Vec::new(),
            inbound_policy: wsnet_node::InboundPolicy::deny_all(),
            capabilities: capabilities(),
            budgets: SessionBudgets::default(),
            udp_queue_ttl: std::time::Duration::from_millis(wsnet_limits::UDP_QUEUE_TTL_DEFAULT_MS),
            resume_grace: std::time::Duration::from_secs(wsnet_limits::CARRIER_GRACE_SECS),
            // R15 section 6.8 stays off in this suite: padding and background are
            // exercised by tests/r15_front.rs, not by the stub-Hub wiring tests.
            padding: wsnet_session::PaddingPolicy::disabled(),
            extra_budget: std::sync::Arc::new(wsnet_session::ExtraBudget::new(1)),
            padding_observation: None,
        },
        transport,
        // The stub Hub has one carrier set, so there is nothing to fall back to;
        // section 6.3's fallback is exercised where two sets exist.
        None,
    ))
    .await
    .unwrap();

    assert_eq!(session.state(), SessionState::HelloPending);
    assert!(!session.is_ready());

    let error = within(session.open(
        Destination::address("example.com", 80),
        Proto::Tcp,
        Vec::new(),
    ))
    .await
    .err()
    .unwrap();
    assert!(matches!(error, NodeError::NotReady), "unexpected: {error}");
    assert!(
        silent.observed.opens.lock().unwrap().is_empty(),
        "an Open before HelloOk reached the Hub"
    );

    let pending = within(session.wait_ready(Duration::from_millis(300))).await;
    assert!(matches!(pending, Err(NodeError::HelloTimeout)));

    // The same exchange against a Hub that answers lifts the barrier.
    let live = within(StubHub::start(StubConfig::default())).await;
    let transport = within(live.transport()).await;
    let session = within(HubSession::connect(
        live.endpoint("hub-a"),
        psk(),
        SessionParams {
            node_id: "client-a".to_string(),
            services: Vec::new(),
            inbound_policy: wsnet_node::InboundPolicy::deny_all(),
            capabilities: capabilities(),
            budgets: SessionBudgets::default(),
            udp_queue_ttl: std::time::Duration::from_millis(wsnet_limits::UDP_QUEUE_TTL_DEFAULT_MS),
            resume_grace: std::time::Duration::from_secs(wsnet_limits::CARRIER_GRACE_SECS),
            // R15 section 6.8 stays off in this suite: padding and background are
            // exercised by tests/r15_front.rs, not by the stub-Hub wiring tests.
            padding: wsnet_session::PaddingPolicy::disabled(),
            extra_budget: std::sync::Arc::new(wsnet_session::ExtraBudget::new(1)),
            padding_observation: None,
        },
        transport,
        // The stub Hub has one carrier set, so there is nothing to fall back to;
        // section 6.3's fallback is exercised where two sets exist.
        None,
    ))
    .await
    .unwrap();
    assert_eq!(session.state(), SessionState::HelloPending);
    within(session.wait_ready(Duration::from_secs(5)))
        .await
        .unwrap();
    assert!(session.is_ready());
}

/// Sections 7.1 and 9.3: a SOCKS5 CONNECT reaches the Hub with the domain still
/// unresolved, and bytes flow both ways.
#[tokio::test]
async fn a_socks_connect_passes_the_domain_through_and_relays_bytes() {
    let hub = within(StubHub::start(StubConfig::default())).await;
    let config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    within(node.start()).await.unwrap();

    let mut client = within(TcpStream::connect(node.socks_addr().unwrap()))
        .await
        .unwrap();

    // Method negotiation: no credentials are configured, so no-auth is chosen.
    within(client.write_all(&[0x05, 0x01, 0x00])).await.unwrap();
    let mut method = [0u8; 2];
    within(client.read_exact(&mut method)).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    // CONNECT example.com:80 as ATYP=DOMAIN.
    let mut request = vec![0x05, 0x01, 0x00, 0x03, 11];
    request.extend_from_slice(b"example.com");
    request.extend_from_slice(&80u16.to_be_bytes());
    within(client.write_all(&request)).await.unwrap();

    let mut head = [0u8; 4];
    within(client.read_exact(&mut head)).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "the connect was refused");
    // Skip BND.ADDR and BND.PORT.
    let bound = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        other => panic!("unexpected ATYP {other}"),
    };
    let mut tail = vec![0u8; bound];
    within(client.read_exact(&mut tail)).await.unwrap();

    within(client.write_all(b"ping")).await.unwrap();
    let mut echo = [0u8; 4];
    within(client.read_exact(&mut echo)).await.unwrap();
    assert_eq!(&echo, b"ping", "bytes did not flow back from the Hub");

    let destinations = hub.observed.destinations();
    assert_eq!(destinations.len(), 1);
    assert_eq!(
        destinations[0],
        Destination::address("example.com", 80),
        "the node resolved the domain locally"
    );
    node.shutdown();
}

/// Section 5.2: a retried `Open` with the same `request_id` is answered from the
/// operation table and never dialled twice.
#[tokio::test]
async fn a_retried_open_is_answered_from_the_cache() {
    let hub = within(StubHub::start(StubConfig::default())).await;
    let config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    within(node.start()).await.unwrap();

    let session = node.session("hub-a").expect("a live session");
    let destination = Destination::service("client-a", "web");
    let request_id = [7u8; 16];

    let first = within(session.open_with_request_id(
        destination.clone(),
        Proto::Tcp,
        Vec::new(),
        request_id,
    ))
    .await
    .unwrap();
    assert_eq!(
        first.stream_id() % 2,
        1,
        "the node side uses odd stream ids"
    );

    let retry =
        within(session.open_with_request_id(destination, Proto::Tcp, Vec::new(), request_id))
            .await
            .err()
            .unwrap();
    assert!(
        matches!(retry, NodeError::DuplicateOpen { .. }),
        "unexpected: {retry}"
    );
    assert_eq!(
        hub.observed.opens.lock().unwrap().len(),
        1,
        "the retry dialled the target a second time"
    );
    drop(first);
    node.shutdown();
}

/// §5.2: when the `OpenResult` is lost, the client asks for it and only treats a
/// valid answer as success.
///
/// The stub records the `Open` and stays silent, which is what a lost answer
/// looks like from the node. After the `Open` deadline the driver must send a
/// `QueryResult`; the stub answers it with an ordinary `OpenResult`, and the
/// caller — who is still waiting — receives the stream. Before this, the caller
/// simply timed out and the stream stayed stranded in the driver's table.
#[tokio::test]
async fn a_lost_open_result_is_recovered_by_querying_for_it() {
    let config = StubConfig::losing_open_results();
    let queries = Arc::clone(&config.queries);
    let hub = within(StubHub::start(config)).await;
    let client = client_config(&[("hub-a", &hub.url())], &socks_listen());
    let node = Node::build(client, single_hub_options(&hub)).unwrap();
    within(node.start()).await.unwrap();

    let session = node.session("hub-a").expect("a live session");
    // The whole §5.2 sequence takes the `Open` deadline plus the query grace, so
    // it needs a deadline of its own rather than the suite's 10 s helper.
    let opened = tokio::time::timeout(
        Duration::from_secs(25),
        session.open(
            Destination::service("client-a", "web"),
            Proto::Tcp,
            Vec::new(),
        ),
    )
    .await
    .expect("the query sequence must finish inside its deadline")
    .expect("the query must recover the lost answer");

    assert_eq!(
        queries.load(Ordering::SeqCst),
        1,
        "the node must ask exactly once about the unanswered open"
    );
    assert_eq!(
        hub.observed.opens.lock().unwrap().len(),
        1,
        "the open must be sent exactly once, and the retry must not dial again"
    );
    assert_eq!(
        opened.stream_id() % 2,
        1,
        "the node side uses odd stream ids"
    );

    drop(opened);
    node.shutdown();
}

/// §5.2 and §5.5: an **unknown outcome** is reported, never silently redone on another
/// Hub.
///
/// This is the last piece of T05's wording that had no test. The two rules have to hold
/// together, and each one alone is easy:
///
/// * §5.2 — when the `Open` deadline passes and the follow-up `QueryResult` is not
///   answered, the caller is told the outcome is **unknown**. The `Open` may have reached
///   the target, so reporting success would be a lie and reporting a plain failure invites
///   exactly the retry the next rule forbids.
/// * §5.5 — Hub selection is made **once per flow**. A second attempt on another Hub is a
///   second dial for one caller request, and if the first attempt did reach the target,
///   the target sees two connections for one request.
///
/// The test is built so the wrong behaviour is *attractive*: `hub-b` is fully healthy and
/// would answer `Ok` immediately, so an implementation that retried would return a stream
/// and this test would catch it at the `expect_err` — not at a timing assertion. `hub-a`
/// is priority 1, which is where selection must stay.
#[tokio::test]
async fn an_unknown_open_outcome_is_not_retried_on_another_hub() {
    let black_hole = StubConfig::never_answers_an_open();
    let queries = Arc::clone(&black_hole.queries);
    let hub_a = within(StubHub::start(black_hole)).await;
    // A healthy second Hub that would happily carry the flow. It has to authenticate *as*
    // hub-b: a stub that answered to another identity would leave the session un-ready, and
    // then the assertion below would be about a Hub that was never usable rather than about
    // selection.
    let hub_b = within(StubHub::start(StubConfig {
        hub_id: "hub-b".to_string(),
        ..StubConfig::default()
    }))
    .await;

    let network = Arc::new(StubNetwork::new(&[("hub-a", &hub_a), ("hub-b", &hub_b)]));
    let client = client_config(
        &[("hub-a", &hub_a.url()), ("hub-b", &hub_b.url())],
        &socks_listen(),
    );
    let node = Node::build(client, options(network, Duration::from_secs(5))).unwrap();
    within(node.start()).await.unwrap();
    // Both hubs have to be `Ready` for the assertion to be about *selection*: if hub-b
    // were not ready, an implementation that retried would have nothing to retry on, and
    // this test would pass for the wrong reason.
    wait_for(|| {
        node.session("hub-a")
            .is_some_and(|session| session.is_ready())
            && node
                .session("hub-b")
                .is_some_and(|session| session.is_ready())
    })
    .await;

    // Automatic selection takes hub-a, whose answer never comes. The whole §5.2
    // sequence (deadline + query grace) has to finish, so this needs its own deadline.
    let opened = tokio::time::timeout(
        Duration::from_secs(30),
        node.open_flow(
            Destination::service("client-a", "web"),
            Proto::Tcp,
            Vec::new(),
        ),
    )
    .await
    .expect("the §5.2 sequence must finish inside its deadline");
    // `SessionStream` has no `Debug`, so the success case is named rather than printed: a
    // stream here means the open was carried, which is the failure this test exists for.
    let error = match opened {
        Ok(stream) => panic!(
            "an unanswered open was reported as a carried flow (stream_id {})",
            stream.stream_id()
        ),
        Err(error) => error,
    };
    assert!(
        matches!(error, NodeError::OpenUnknown),
        "the caller must be told the outcome is unknown, got {error}"
    );

    assert_eq!(
        queries.load(Ordering::SeqCst),
        1,
        "the node must ask exactly once about the unanswered open"
    );
    assert_eq!(
        hub_a.observed.opens.lock().unwrap().len(),
        1,
        "the first hub must receive exactly one open"
    );
    assert_eq!(
        hub_b.observed.opens.lock().unwrap().len(),
        0,
        "an unknown outcome must not be re-attempted on the second hub: \
         selection is made once per flow, so a second dial here would be a second \
         connection for one request"
    );

    node.shutdown();
}

/// R03: one dynamic Auto Local Forward must not retry after an unknown Open.
///
/// Hub A's protocol-faithful stub makes a real TCP connection to the live target,
/// then withholds OpenResult and QueryResult. Hub B is Ready and advertises the same
/// service, so a retry would succeed there and produce a second Open for one request.
#[tokio::test]
async fn unknown_open_local_forward_does_not_redial_on_another_hub() {
    // Opt-in observation only: retain all protocol and cleanup assertions.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off")),
        )
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_accepts = Arc::new(AtomicUsize::new(0));
    let target_closes = Arc::new(AtomicUsize::new(0));
    let accepts = Arc::clone(&target_accepts);
    let closes = Arc::clone(&target_closes);
    let target_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = target_listener.accept().await {
            accepts.fetch_add(1, Ordering::SeqCst);
            let closes = Arc::clone(&closes);
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                if matches!(socket.read(&mut byte).await, Ok(0)) {
                    closes.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });

    let hub_a_config = StubConfig {
        hub_id: "hub-a".to_string(),
        hold_open: true,
        answer_queries: false,
        open_tcp_target: Some(target_addr),
        ..StubConfig::advertising(&[("client-a", "web")])
    };
    let queries = Arc::clone(&hub_a_config.queries);
    let hub_a = within(StubHub::start(hub_a_config)).await;
    let hub_b = within(StubHub::start(StubConfig {
        hub_id: "hub-b".to_string(),
        ..StubConfig::advertising(&[("client-a", "web")])
    }))
    .await;
    let network = Arc::new(StubNetwork::new(&[("hub-a", &hub_a), ("hub-b", &hub_b)]));
    let config = client_config(
        &[("hub-a", &hub_a.url()), ("hub-b", &hub_b.url())],
        &socks_listen(),
    );
    let node = Node::build(config, options(network, Duration::from_secs(5))).unwrap();
    within(node.start()).await.unwrap();
    wait_for(|| {
        ["hub-a", "hub-b"].into_iter().all(|hub_id| {
            node.runtime()
                .directory(hub_id)
                .is_some_and(|directory| directory.contains("client-a", "web"))
        })
    })
    .await;

    let manager = node
        .runtime()
        .forwards()
        .expect("running node's forward manager");
    let forward = manager
        .add(ForwardSpec::new(
            "unknown-auto",
            "127.0.0.1:0",
            Proto::Tcp,
            Destination::service("client-a", "web"),
        ))
        .expect("dynamically add Auto forward");
    let mut local = within(TcpStream::connect(forward.listen_addr()))
        .await
        .unwrap();
    within(local.write_all(b"one-request-one-open"))
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(30), local.read(&mut byte))
        .await
        .expect("unknown Open must resolve within the protocol retry deadline");
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "unknown Open stayed live: {closed:?}"
    );

    wait_for(|| target_accepts.load(Ordering::SeqCst) >= 1).await;
    wait_for(|| !hub_a.observed.opens.lock().unwrap().is_empty()).await;
    wait_for(|| queries.load(Ordering::SeqCst) >= 1).await;

    node.shutdown();
    wait_for(|| target_closes.load(Ordering::SeqCst) == 1).await;
    assert_eq!(hub_a.observed.opens.lock().unwrap().len(), 1);
    assert_eq!(hub_b.observed.opens.lock().unwrap().len(), 0);
    assert_eq!(target_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(target_closes.load(Ordering::SeqCst), 1);
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    target_task.abort();
}

/// Sections 7.6 and 5.5: a Local Forward reaches its service target, and once the
/// Hub fails new connections fail explicitly instead of falling back.
#[tokio::test]
async fn a_local_forward_reaches_its_service_and_fails_closed() {
    let hub = within(StubHub::start(StubConfig::default())).await;
    let mut config = client_config(&[("hub-a", &hub.url())], &socks_listen());
    config.forwards = vec![ForwardConfig {
        name: "a-web".to_string(),
        listen: format!("127.0.0.1:{}", free_port()),
        proto: Proto::Tcp,
        hub: "auto".to_string(),
        via: Vec::new(),
        allow_from: Vec::new(),
        destination: Some(Destination::service("client-a", "web")),
    }];
    let node = Node::build(config, single_hub_options(&hub)).unwrap();
    within(node.start()).await.unwrap();

    let listen = node.forward_addr("a-web").expect("a bound forward");
    let mut client = within(TcpStream::connect(listen)).await.unwrap();
    within(client.write_all(b"hello")).await.unwrap();
    let mut echo = [0u8; 5];
    within(client.read_exact(&mut echo)).await.unwrap();
    assert_eq!(&echo, b"hello");

    // The Hub goes away: existing sockets are not migrated, and new ones must
    // fail rather than being served directly (DESIGN.md section 5.5).
    node.mark_hub_offline("hub-a").unwrap();
    wait_for(|| {
        node.session("hub-a")
            .map(|session| session.state() == SessionState::Closed)
            .unwrap_or(false)
    })
    .await;

    let mut second = within(TcpStream::connect(listen)).await.unwrap();
    let mut byte = [0u8; 1];
    let read = within(second.read(&mut byte)).await;
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "the forward kept a dead connection open: {read:?}"
    );
    assert_eq!(
        hub.observed.opens.lock().unwrap().len(),
        1,
        "a second open was dialled after the Hub failed"
    );
}

/// Section 5.5: `hub = "auto"` skips a Hub whose publisher is not ready.
#[tokio::test]
async fn auto_selection_skips_a_hub_without_the_publisher() {
    // hub-a has the higher priority but advertises no services; hub-b advertises
    // the service the flow needs.
    let hub_a = within(StubHub::start(StubConfig {
        hub_id: "hub-a".to_string(),
        ..StubConfig::advertising(&[])
    }))
    .await;
    let hub_b = within(StubHub::start(StubConfig {
        hub_id: "hub-b".to_string(),
        ..StubConfig::advertising(&[("client-a", "web")])
    }))
    .await;
    let config = client_config(
        &[("hub-a", &hub_a.url()), ("hub-b", &hub_b.url())],
        &socks_listen(),
    );
    let network = Arc::new(StubNetwork::new(&[("hub-a", &hub_a), ("hub-b", &hub_b)]));
    let node = Node::build(config, options(network, Duration::from_secs(5))).unwrap();
    within(node.start()).await.unwrap();

    // Both directories must be known before selection can skip one.
    wait_for(|| {
        node.runtime()
            .directory("hub-a")
            .map(|directory| directory.is_known())
            .unwrap_or(false)
    })
    .await;
    wait_for(|| {
        node.runtime()
            .directory("hub-b")
            .map(|directory| directory.contains("client-a", "web"))
            .unwrap_or(false)
    })
    .await;

    let stream = within(node.open_flow(
        Destination::service("client-a", "web"),
        Proto::Tcp,
        Vec::new(),
    ))
    .await
    .unwrap();
    assert_eq!(stream.stream_id() % 2, 1);

    assert_eq!(hub_b.observed.opens.lock().unwrap().len(), 1);
    assert_eq!(
        hub_a.observed.opens.lock().unwrap().len(),
        0,
        "auto selection used a Hub that does not advertise the service"
    );
    node.shutdown();
}

/// R03: live Local Forwards preserve their own selection against two Hub directories.
///
/// The first Hub has a known-empty service directory, while the second advertises
/// the requested service. Auto must use the second Hub despite the empty snapshot;
/// an explicitly pinned forward must still use only its named Hub. Echoed payloads
/// and each Hub's authenticated Open log expose both the carried bytes and identity.
#[tokio::test]
async fn dynamic_forwards_select_and_pin_across_two_hub_directories() {
    let hub_a = within(StubHub::start(StubConfig {
        hub_id: "hub-a".to_string(),
        echo: true,
        ..StubConfig::advertising(&[])
    }))
    .await;
    let hub_b = within(StubHub::start(StubConfig {
        hub_id: "hub-b".to_string(),
        echo: true,
        ..StubConfig::advertising(&[("client-a", "web")])
    }))
    .await;
    let config = client_config(
        &[("hub-a", &hub_a.url()), ("hub-b", &hub_b.url())],
        &socks_listen(),
    );
    let network = Arc::new(StubNetwork::new(&[("hub-a", &hub_a), ("hub-b", &hub_b)]));
    let node = Node::build(config, options(network, Duration::from_secs(5))).unwrap();
    within(node.start()).await.unwrap();

    wait_for(|| {
        node.runtime()
            .directory("hub-a")
            .is_some_and(|directory| directory.is_known() && directory.is_empty())
            && node
                .runtime()
                .directory("hub-b")
                .is_some_and(|directory| directory.contains("client-a", "web"))
    })
    .await;
    let manager = node
        .runtime()
        .forwards()
        .expect("running node starts an empty manager");

    let auto = manager
        .add(ForwardSpec::new(
            "auto-live",
            "127.0.0.1:0",
            Proto::Tcp,
            Destination::service("client-a", "web"),
        ))
        .expect("dynamic auto forward binds");
    let mut client = within(TcpStream::connect(auto.listen_addr()))
        .await
        .unwrap();
    within(client.write_all(b"auto-to-hub-b")).await.unwrap();
    let mut echoed = [0u8; 13];
    within(client.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"auto-to-hub-b");
    assert_eq!(hub_a.observed.opens.lock().unwrap().len(), 0);
    assert_eq!(hub_b.observed.opens.lock().unwrap().len(), 1);

    let pinned = manager
        .add(
            ForwardSpec::new(
                "pinned-live",
                "127.0.0.1:0",
                Proto::Tcp,
                Destination::service("client-a", "web"),
            )
            .with_hub("hub-a"),
        )
        .expect("dynamic pinned forward binds");
    let mut client = within(TcpStream::connect(pinned.listen_addr()))
        .await
        .unwrap();
    within(client.write_all(b"pinned-to-hub-a")).await.unwrap();
    let mut echoed = [0u8; 15];
    within(client.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"pinned-to-hub-a");
    assert_eq!(hub_a.observed.opens.lock().unwrap().len(), 1);
    assert_eq!(hub_b.observed.opens.lock().unwrap().len(), 1);

    node.shutdown();
}

/// Section 9.3: a non-loopback SOCKS5 listener without credentials and a source
/// allowlist is refused at construction.
#[tokio::test]
async fn a_non_loopback_listener_without_credentials_is_refused() {
    let config = client_config(&[], "0.0.0.0:1080");
    let error = Node::build(config, NodeOptions::default()).err().unwrap();
    assert!(
        matches!(error, NodeError::UnsafeSocksListen(_)),
        "unexpected: {error}"
    );
}

/// The capability list a node offers, as `Hello` and `Auth` carry it.
fn capabilities() -> Vec<String> {
    SUPPORTED_CAPABILITIES
        .iter()
        .map(|capability| (*capability).to_string())
        .collect()
}
