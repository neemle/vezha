//! VEZHA-36 O1b, commit 1 (the hub's part of the golden; the rest is in `nats_o1b_golden_tests.rs`): the NATS sites of the gRPC
//! ingress tree as they behave TODAY, written before any of them moves onto the `EventBus` port.
//!
//! * the telemetry publish: subject, no reply subject, the JSON bytes the evaluator reads, PLAIN;
//! * the command listener's handler: a keyed node answers a signed command with a reply sealed for the INBOX subject (no reply
//!   subject of its own), an unkeyed node answers plain, a command that does not open is dropped and answered with nothing, the
//!   body of the answer when no agent is connected (the transport error word);
//! * the tunnel listener's handler: six tokens after `vezha.tunnel.`, a seventh is accepted and ignored (`parts.len() >= 6`, F11
//!   of the O1a QA), fewer than six or a word other than `to-agent` does nothing;
//! * the config subscriber under a key (a child process): a push that is unsigned, signed with another key, replayed, truncated
//!   (starts with the magic, too short), bound to another subject, or plain is dropped (each counted once by the
//!   authentication), a fresh signed push is taken; and without a key a plain push is taken and an envelope is dropped.
//!
//! The SEAM is `crate::nats_o1b_golden_tests::seam` (the handle and the two `drive_*` functions); a line marked `O1b DIFFERENCE`
//! is where the migration changes what is pinned.

use super::*;
use crate::alert_pipeline::{wait_for, wait_until};
use crate::nats_keyed_tests::{child_prelude, peer, run_child};
use crate::nats_o1b_golden_tests::seam;
use crate::nats_stub::NatsStub;

fn server_of(text: &str) -> Uuid {
    Uuid::parse_str(text).expect("a uuid")
}

#[tokio::test]
async fn golden_the_telemetry_sample_is_published_plain_as_the_json_the_evaluator_reads() {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let hub = AgentHub::new();
    let server = server_of("0b1b2b3b-4b5b-4b6b-8b7b-8b9bab0bcb0b");
    let sample = grpc::TelemetrySample {
        server_id: server.to_string(),
        session_id: "sess-1".to_string(),
        seq: 7,
        metrics: vec![
            grpc::MetricPoint {
                metric_key: "cpu.total_pct".to_string(),
                labels: HashMap::from([("core".to_string(), "0".to_string())]),
                value: 12.5,
            },
            grpc::MetricPoint {
                metric_key: "mem.used_pct".to_string(),
                labels: HashMap::new(),
                value: 40.0,
            },
        ],
        ..Default::default()
    };
    publish_telemetry_to_nats(&hub, &Some(nats.clone()), server, &sample).await;
    wait_until("the telemetry message", || {
        !stub.published_on("vezha.telemetry.accepted").is_empty()
    })
    .await;
    let published = stub.published_on("vezha.telemetry.accepted");
    assert_eq!(published.len(), 1);
    let message = &published[0];
    assert_eq!(message.subject, "vezha.telemetry.accepted");
    assert_eq!(message.reply, None);
    assert_eq!(
        String::from_utf8(message.payload.clone()).unwrap(),
        concat!(
            r#"{"metrics":[{"labels":{"core":"0"},"metric_key":"cpu.total_pct","value":12.5},"#,
            r#"{"labels":{},"metric_key":"mem.used_pct","value":40.0}],"#,
            r#""seq":7,"server_id":"0b1b2b3b-4b5b-4b6b-8b7b-8b9bab0bcb0b","session_id":"sess-1"}"#
        ),
        "the exact bytes (serde_json's sorted keys), no envelope: a PLAIN subject"
    );
    // no NATS: nothing is published and the call returns
    publish_telemetry_to_nats(&hub, &None, server, &sample).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(stub.published_on("vezha.telemetry.accepted").len(), 1);
}

/// O1b integration, F3 of the O1b QA: the telemetry publish of an agent's inbound loop while NATS is DOWN. The bus refuses it at once
/// (`Down`: nothing queued, nothing waited), so the loop is never held (before: the client's 2048 slots filled and every later publish
/// waited the whole `NATS_PUBLISH_BOUND` of 2 s, then paused the publishes of the hub), the refusals are COUNTED by the adapter
/// (`vezha_nats_publish_dropped_down_total`) and the hub's own gate sees no wedged server (`nats_publish_dropped` stays 0: no pause
/// starts, so the first sample after the server's return is published, not skipped).
#[tokio::test]
async fn golden_the_telemetry_publish_while_nats_is_down_is_dropped_counted_and_blocks_nothing() {
    let stub = NatsStub::start().await;
    let client = async_nats::connect(stub.url()).await.expect("connect");
    let adapter = std::sync::Arc::new(vezha_adapter_nats::NatsEventBus::with_sealer(
        client,
        std::sync::Arc::new(crate::nats_auth::adapter_sealer::AuthSealer::process_wide()),
    ));
    let bus: crate::SharedBus = adapter.clone();
    stub.go_away();
    crate::nats_stub::wait_until_down(&bus).await;
    let already = adapter.counters().dropped_down;
    let hub = AgentHub::new();
    let server = server_of("0b1b2b3b-4b5b-4b6b-8b7b-8b9bab0bcb0b");
    let sample = grpc::TelemetrySample {
        server_id: server.to_string(),
        session_id: "sess-down".to_string(),
        seq: 1,
        metrics: vec![grpc::MetricPoint {
            metric_key: "cpu.total_pct".to_string(),
            labels: HashMap::new(),
            value: 1.0,
        }],
        ..Default::default()
    };
    let started = std::time::Instant::now();
    let mut slowest = std::time::Duration::ZERO;
    for _ in 0..2000 {
        let call = std::time::Instant::now();
        publish_telemetry_to_nats(&hub, &Some(bus.clone()), server, &sample).await;
        slowest = slowest.max(call.elapsed());
    }
    let took = started.elapsed();
    eprintln!(
        "nats_failfast: 2000 telemetry publishes with NATS down: {took:?} in all, slowest {slowest:?}"
    );
    assert!(
        took < std::time::Duration::from_secs(2) && slowest < std::time::Duration::from_millis(250),
        "the loop was held: {took:?} in all, slowest {slowest:?} (before: 2 s each once the client's queue was full)"
    );
    assert_eq!(
        adapter.counters().dropped_down - already,
        2000,
        "every dropped sample is counted"
    );
    assert_eq!(
        hub.tunnel_relay_stats().nats_publish_dropped,
        0,
        "a refusal is not a wedged server: the hub's gate starts no pause"
    );
}

#[tokio::test]
async fn golden_the_command_handler_answers_on_the_reply_subject_plain_when_unkeyed_and_sealed_for_the_inbox_when_keyed()
 {
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let subject = format!("vezha.cmd.{server}");
    let request = br#"{"command_type":5,"params":{}}"#.to_vec();
    let expected_body = r#"{"error":"Agent not connected","output":"","success":false,"transport_error":"not_connected"}"#;

    // unkeyed: the request is the plain payload, the answer is plain (no agent here: the transport error word)
    seam::drive_command(
        None,
        &hub,
        server,
        &subject,
        Some("_INBOX.golden1"),
        request.clone(),
        &stub,
    )
    .await;
    wait_until("the answer", || {
        !stub.published_on("_INBOX.golden1").is_empty()
    })
    .await;
    let answer = stub.published_on("_INBOX.golden1").remove(0);
    assert_eq!(answer.subject, "_INBOX.golden1");
    assert_eq!(
        answer.reply, None,
        "the answer has no reply subject of its own"
    );
    assert_eq!(
        String::from_utf8(answer.payload.clone()).unwrap(),
        expected_body
    );

    // keyed (an own authentication: no child process needed): the request must be signed for subject AND inbox; the answer is
    // sealed for the INBOX subject, with no reply subject in the MAC
    let auth = peer();
    let wire = auth.sign_reply(&subject, Some("_INBOX.golden2"), &request);
    seam::drive_command(
        Some(Arc::new(peer())),
        &hub,
        server,
        &subject,
        Some("_INBOX.golden2"),
        wire,
        &stub,
    )
    .await;
    wait_until("the sealed answer", || {
        !stub.published_on("_INBOX.golden2").is_empty()
    })
    .await;
    let answer = stub.published_on("_INBOX.golden2").remove(0);
    assert_eq!(answer.reply, None);
    assert!(answer.payload.starts_with(crate::nats_auth::ENVELOPE_MAGIC));
    let opened = peer()
        .verify("_INBOX.golden2", &answer.payload)
        .expect("the answer verifies for the inbox subject");
    assert_eq!(String::from_utf8(opened.to_vec()).unwrap(), expected_body);

    // keyed, and the request is unsigned, signed for another inbox, signed under another key: no answer at all
    for (name, wire) in [
        ("unsigned", request.clone()),
        (
            "another inbox",
            peer().sign_reply(&subject, Some("_INBOX.other"), &request),
        ),
        (
            "another key",
            crate::nats_auth::NatsAuth::new(vec![9u8; 32]).sign_reply(
                &subject,
                Some("_INBOX.golden3"),
                &request,
            ),
        ),
    ] {
        seam::drive_command(
            Some(Arc::new(peer())),
            &hub,
            server,
            &subject,
            Some("_INBOX.golden3"),
            wire,
            &stub,
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            stub.published_on("_INBOX.golden3").is_empty(),
            "{name}: a command that does not open is answered with nothing"
        );
    }
    // a command with no reply subject runs and publishes nothing (the fire-and-forget upgrade)
    let count = |stub: &NatsStub| {
        stub.published()
            .iter()
            .filter(|p| !p.subject.starts_with("vezha.marker."))
            .count()
    };
    let published_before = count(&stub);
    seam::drive_command(None, &hub, server, &subject, None, request.clone(), &stub).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        count(&stub),
        published_before,
        "(the seam's own sync marker is not counted)"
    );
    // an unkeyed node drops a keyed peer's envelope (the mixed deployment) and answers nothing
    let envelope = peer().sign_reply(&subject, Some("_INBOX.golden4"), &request);
    seam::drive_command(
        None,
        &hub,
        server,
        &subject,
        Some("_INBOX.golden4"),
        envelope,
        &stub,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(stub.published_on("_INBOX.golden4").is_empty());
}

#[tokio::test]
async fn golden_the_tunnel_handler_takes_six_tokens_and_a_seventh_and_nothing_shorter() {
    let stub = NatsStub::start().await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (tx, mut commands) = mpsc::channel(16);
    let _registration = hub.register(server, tx).await;
    let base = format!("vezha.tunnel.{server}.to-agent.sess-g");
    let count = |rx: &mut mpsc::Receiver<Result<grpc::ServerToAgent, Status>>| {
        let mut n = 0;
        while rx.try_recv().is_ok() {
            n += 1;
        }
        n
    };
    // six tokens: a command reaches the agent
    seam::drive_tunnel(
        None,
        &hub,
        server,
        &format!("{base}.stop-terminal"),
        Vec::new(),
        &stub,
    )
    .await;
    assert_eq!(count(&mut commands), 1, "six tokens");
    // O1b DIFFERENCE: a seventh token was accepted and ignored before O1b (`parts.len() >= 6`: the command still ran); the registry's
    // parse is exactly six tokens and no publisher builds seven, so it is refused now (decision of A9, O1a QA F11)
    seam::drive_tunnel(
        None,
        &hub,
        server,
        &format!("{base}.stop-terminal.extra"),
        Vec::new(),
        &stub,
    )
    .await;
    assert_eq!(
        count(&mut commands),
        0,
        "a seventh token is refused (before O1b: ignored, the command ran)"
    );
    // fewer than six tokens, or a fourth token other than to-agent: nothing
    seam::drive_tunnel(
        None,
        &hub,
        server,
        &format!("vezha.tunnel.{server}.to-agent.sess-g"),
        Vec::new(),
        &stub,
    )
    .await;
    seam::drive_tunnel(
        None,
        &hub,
        server,
        &format!("vezha.tunnel.{server}.from-agent.sess-g.stop-terminal"),
        Vec::new(),
        &stub,
    )
    .await;
    assert_eq!(
        count(&mut commands),
        0,
        "a short subject and a wrong direction do nothing"
    );
    // keyed: an envelope bound to this subject opens, one that is not does nothing
    let subject = format!("{base}.stop-terminal");
    seam::drive_tunnel(
        Some(Arc::new(peer())),
        &hub,
        server,
        &subject,
        peer().sign(&subject, b""),
        &stub,
    )
    .await;
    assert_eq!(count(&mut commands), 1, "a signed tunnel message");
    seam::drive_tunnel(
        Some(Arc::new(peer())),
        &hub,
        server,
        &subject,
        Vec::new(),
        &stub,
    )
    .await;
    seam::drive_tunnel(
        Some(Arc::new(peer())),
        &hub,
        server,
        &subject,
        peer().sign("vezha.tunnel.other", b""),
        &stub,
    )
    .await;
    assert_eq!(
        count(&mut commands),
        0,
        "unsigned and mis-bound messages do nothing"
    );
    // unkeyed: an envelope of a keyed peer does nothing (it is never handed to the agent as input)
    seam::drive_tunnel(
        None,
        &hub,
        server,
        &subject,
        peer().sign(&subject, b""),
        &stub,
    )
    .await;
    assert_eq!(
        count(&mut commands),
        0,
        "an unkeyed node drops a keyed peer's envelope"
    );
}

/// A8 of the O1a QA, the ingress node's listener: with no NATS (the holder's view of the disabled bus is `None`) the listener says
/// "NATS relay disabled (no client)" once and returns: no subscription, no task. Pinned on the OLD code (`None` was the old value) and
/// unchanged by O1b.
#[tokio::test]
async fn golden_the_listener_with_no_nats_logs_relay_disabled_and_subscribes_to_nothing() {
    let buffer = crate::auth_db_outage_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        run_nats_command_listener(
            None,
            hub,
            server,
            tokio_util::sync::CancellationToken::new(),
        ),
    )
    .await
    .expect("the listener returns at once with no client");
    let logged = buffer.text();
    assert!(
        logged.contains("NATS relay disabled (no client)"),
        "{logged}"
    );
    assert!(logged.contains(&server.to_string()), "{logged}");
}

/// A8, the hub's config relay: a business node with no NATS pushes nothing for an agent that is not on this node (`nats_for_config`
/// unset: the push goes nowhere and nothing is logged).
#[tokio::test]
async fn golden_a_config_push_with_no_nats_and_no_local_stream_goes_nowhere() {
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    // no stream, no bus: must return and not panic
    hub.push_collection_config(server).await;
}

// ---------------------------------------------------------------------------------------------
// the config subscriber
// ---------------------------------------------------------------------------------------------

async fn config_sub(
    stub: &NatsStub,
    nats: &seam::Nats,
    hub: &Arc<AgentHub>,
    server: Uuid,
) -> (
    tokio::task::JoinHandle<()>,
    tokio_util::sync::CancellationToken,
) {
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run_nats_config_sub(
        nats.clone(),
        hub.clone(),
        server,
        cancel.clone(),
    ));
    let subject = format!("vezha.config.{server}");
    wait_until("the config subscription", || {
        stub.subscriptions().contains(&subject)
    })
    .await;
    (task, cancel)
}

async fn cached_limit(hub: &AgentHub, server: Uuid) -> Option<i32> {
    hub.remote_on_demand
        .read()
        .await
        .get(&server)
        .map(|cached| cached.process_entry_limit)
}

#[tokio::test]
async fn golden_the_config_subscriber_of_an_unkeyed_node_takes_a_plain_push_and_drops_an_envelope()
{
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let hub = AgentHub::new();
    let server = Uuid::new_v4();
    let (task, cancel) = config_sub(&stub, &nats, &hub, server).await;
    let subject = format!("vezha.config.{server}");
    // a keyed peer's envelope is NOT handed on as a payload
    stub.inject(
        &subject,
        &peer().sign(
            &subject,
            br#"{"active_collectors":[1],"process_entry_limit":11}"#,
        ),
    );
    // a plain push is taken (the marker: it comes after the envelope on the same connection)
    stub.inject(
        &subject,
        br#"{"active_collectors":[1],"process_entry_limit":22}"#,
    );
    wait_for("the plain push", || async {
        cached_limit(&hub, server).await == Some(22)
    })
    .await;
    // a plain push that is not JSON changes nothing
    stub.inject(&subject, b"not json");
    stub.inject(
        &subject,
        br#"{"active_collectors":[1],"process_entry_limit":33}"#,
    );
    wait_for("the next plain push", || async {
        cached_limit(&hub, server).await == Some(33)
    })
    .await;
    cancel.cancel();
    let _ = task.await;
}

#[test]
fn golden_keyed_the_config_subscriber_drops_what_does_not_open_counts_each_once_and_takes_a_fresh_push()
 {
    run_child(
        "grpc_modes::nats_dispatch::o1b_golden_tests::child::config_subscriber_filtering",
        &[],
    );
}

mod child {
    use super::*;

    #[tokio::test]
    async fn config_subscriber_filtering() {
        if !child_prelude() {
            return;
        }
        let stub = NatsStub::start().await;
        let nats = seam::connect(&stub).await;
        let hub = AgentHub::new();
        let server = Uuid::new_v4();
        let (task, cancel) = config_sub(&stub, &nats, &hub, server).await;
        let subject = format!("vezha.config.{server}");
        let rejected = || crate::nats_auth::global().expect("keyed").rejected();
        let push = |limit: i32| {
            format!(r#"{{"active_collectors":[1],"process_entry_limit":{limit}}}"#).into_bytes()
        };

        // a fresh push is taken
        let first = peer().sign(&subject, &push(41));
        stub.inject(&subject, &first);
        wait_for("the first push", || async {
            cached_limit(&hub, server).await == Some(41)
        })
        .await;
        let before = rejected();

        // dropped, each counted once: the replay of the first push, an unsigned push, a push of another key, a truncated envelope (the
        // magic and nothing more), an envelope bound to another subject, a signed push whose payload was changed
        stub.inject(&subject, &first);
        stub.inject(&subject, &push(42));
        stub.inject(
            &subject,
            &crate::nats_auth::NatsAuth::new(vec![9u8; 32]).sign(&subject, &push(43)),
        );
        stub.inject(&subject, b"VZN1");
        stub.inject(&subject, &peer().sign("vezha.config.other", &push(44)));
        let mut tampered = peer().sign(&subject, &push(45));
        *tampered.last_mut().unwrap() ^= 1;
        stub.inject(&subject, &tampered);
        // the marker: a fresh push, delivered after the six on the same connection
        stub.inject(&subject, &peer().sign(&subject, &push(46)));
        wait_for("the marker push", || async {
            cached_limit(&hub, server).await == Some(46)
        })
        .await;
        assert_eq!(
            rejected() - before,
            6,
            "exactly the six messages that do not open are counted, once each (the replay included)"
        );
        cancel.cancel();
        let _ = task.await;
    }
}
