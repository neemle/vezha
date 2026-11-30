//! VEZHA-36 O1b, commit 1: the NATS behaviour of the backend's call sites of TODAY, frozen BEFORE any call site moves onto the
//! `EventBus` port (characterization, written against the code as it is and green on it).
//!
//! What this file pins, and where the rest of the golden lives (the table `CENSUS` at the end maps EVERY site of the production
//! source to a test that drives it; `golden_every_site_has_a_pinning_test_that_exists` fails when a named test is renamed or
//! removed, so a site cannot lose its pin silently):
//!
//! * the sites that need no hub and no database, driven through their real entry points against the in-process NATS stub
//!   (`nats_stub.rs`, the real `async_nats` client talks to it): the browser side's publishes (`handle_ws_to_nats`,
//!   `handle_ws_text_to_nats`, `AgentStopOnDrop::nats`), the rule-change announcement (`announce_rules_changed`), the presence beat
//!   (`spawn_presence_watch`): subject, reply subject, payload bytes, PLAIN or SEALED;
//! * the same sites in a process with a key (a child process, `nats_keyed_tests::run_child`): the sealed families carry a
//!   `VZN1` envelope that verifies for their subject, the plain families stay plain whatever the key;
//! * the connect of a process (`connect_nats_with_backoff`): how long it holds the caller against a refused port, a blackholed
//!   address and a server that accepts and never answers (virtual time, F1-style; the real-time numbers are in
//!   `rust-backend/TESTING.md`, `## VEZHA-36 O1b`);
//! * the other files of the golden: `grpc_modes/nats_dispatch/o1b_golden_tests.rs` (the hub's sites: the telemetry publish, the
//!   command and tunnel handlers, the config subscriber under a key: forged, replayed, truncated, bound to another subject,
//!   plain), `alert_eval/tests/o1b_golden.rs` (the
//!   incident publish), `nats_o1b_real_tests.rs` (the same sites against a REAL server, `#[ignore]`d, run by
//!   `scripts/ci/adapter-nats-tests.sh`) and the older suites named in the census.
//!
//! The SEAM of these tests is the first lines (`seam`): the type the call sites hold, how a test builds it and how it builds a
//! message. O1b changes only that module and every line marked `O1b DIFFERENCE`.

use std::time::Duration;

use axum::extract::ws::Message;
use uuid::Uuid;

use crate::alert_pipeline::wait_until;
use crate::nats_keyed_tests::{child_prelude, peer, run_child};
use crate::nats_stub::{NatsStub, Published};

/// What the call sites hold and how a test makes it (the seam of the golden).
pub(crate) mod seam {
    use crate::grpc_modes::AgentHub;
    use crate::nats_auth::NatsAuth;
    use crate::nats_stub::{NatsStub, message};
    use uuid::Uuid;

    /// The handle the call sites take: today the client itself.
    pub(crate) type Nats = async_nats::Client;

    /// A handle connected to the stub.
    pub(crate) async fn connect(stub: &NatsStub) -> Nats {
        connect_url(&stub.url()).await
    }

    /// A handle connected to the server at `url` (a stub, or the real server of the real-NATS tests).
    pub(crate) async fn connect_url(url: &str) -> Nats {
        async_nats::connect(url).await.expect("connect to the server")
    }

    /// The `Option` the listeners and the hub take.
    pub(crate) fn some(nats: &Nats) -> Option<Nats> {
        Some(nats.clone())
    }

    /// The command listener's handler fed ONE message as the wire gave it (`wire` is the payload bytes, an envelope or not),
    /// under the authentication `auth` (`None`: an unkeyed node).
    pub(crate) async fn drive_command(
        auth: Option<&NatsAuth>,
        hub: &AgentHub,
        server: Uuid,
        subject: &str,
        reply: Option<&str>,
        wire: Vec<u8>,
        nats: &Nats,
    ) {
        crate::grpc_modes::handle_nats_command_with(
            auth,
            hub,
            server,
            message(subject, reply, wire),
            nats,
        )
        .await;
    }

    /// The tunnel listener's handler fed ONE message as the wire gave it.
    pub(crate) async fn drive_tunnel(
        auth: Option<&NatsAuth>,
        hub: &AgentHub,
        server: Uuid,
        subject: &str,
        wire: Vec<u8>,
        nats: &Nats,
    ) {
        crate::grpc_modes::handle_nats_tunnel_with(auth, hub, server, message(subject, None, wire), nats)
            .await;
    }
}

fn resize_json() -> Vec<u8> {
    br#"{"action":"resize","cols":120,"rows":40}"#.to_vec()
}

fn only(stub: &NatsStub, prefix: &str) -> Published {
    let mut all = stub.published_on(prefix);
    assert_eq!(all.len(), 1, "exactly one message on {prefix}: {all:?}");
    all.remove(0)
}

async fn wait_published(stub: &NatsStub, prefix: &str, count: usize) {
    wait_until(&format!("{count} message(s) on {prefix}"), || {
        stub.published_on(prefix).len() >= count
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// the browser side (`http/ws.rs`, `http/ws_terminal.rs`): the frames to the agent, SEALED family `vezha.tunnel.<id>.to-agent.*`
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn golden_the_browser_side_publishes_its_frames_on_the_to_agent_subjects_unsealed_without_a_key() {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let server = Uuid::new_v4();
    let session = "5b0c1a3e-1111-4222-8333-444455556666";
    let base = format!("vezha.tunnel.{server}.to-agent.{session}");
    use crate::http::ws::{handle_ws_text_to_nats, handle_ws_to_nats};

    // a terminal's binary frame is terminal data, a resize document in a binary frame is a resize
    assert!(
        handle_ws_to_nats(
            &nats,
            server,
            session,
            "terminal",
            Some(Ok(Message::Binary(b"ls -l\n".to_vec().into())))
        )
        .await
    );
    assert!(
        handle_ws_to_nats(
            &nats,
            server,
            session,
            "terminal",
            Some(Ok(Message::Binary(resize_json().into())))
        )
        .await
    );
    // another kind (vnc) is published under its own name
    assert!(
        handle_ws_to_nats(
            &nats,
            server,
            session,
            "vnc",
            Some(Ok(Message::Binary(vec![1, 2, 3, 0, 255].into())))
        )
        .await
    );
    // a text frame: a terminal's resize document goes as a resize, any other terminal text publishes nothing, a text frame of
    // another kind is published under that kind
    assert!(handle_ws_text_to_nats(&nats, server, session, "terminal", &String::from_utf8(resize_json()).unwrap()).await);
    assert!(handle_ws_text_to_nats(&nats, server, session, "terminal", "echo hi").await);
    assert!(handle_ws_text_to_nats(&nats, server, session, "vnc", "{\"t\":1}").await);
    // control frames and an ended socket publish nothing; the answer says whether the loop goes on
    assert!(handle_ws_to_nats(&nats, server, session, "terminal", Some(Ok(Message::Ping(Vec::new().into())))).await);
    assert!(!handle_ws_to_nats(&nats, server, session, "terminal", Some(Ok(Message::Close(None)))).await);
    assert!(!handle_ws_to_nats(&nats, server, session, "terminal", None).await);

    wait_published(&stub, "vezha.tunnel.", 5).await;
    let got = stub.published_on("vezha.tunnel.");
    let rows: Vec<(String, Option<String>, Vec<u8>)> = got
        .iter()
        .map(|p| (p.subject.clone(), p.reply.clone(), p.payload.clone()))
        .collect();
    assert_eq!(
        rows,
        vec![
            (format!("{base}.terminal-data"), None, b"ls -l\n".to_vec()),
            (format!("{base}.terminal-resize"), None, resize_json()),
            (format!("{base}.vnc"), None, vec![1, 2, 3, 0, 255]),
            (format!("{base}.terminal-resize"), None, resize_json()),
            (format!("{base}.vnc"), None, b"{\"t\":1}".to_vec()),
        ],
        "subject, reply subject (none) and payload of every frame, in order; nothing else"
    );
}

#[tokio::test]
async fn golden_the_stop_guard_publishes_an_empty_message_on_its_subject_when_dropped_and_none_when_disarmed() {
    use crate::http::ws_terminal::AgentStopOnDrop;
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let server = Uuid::new_v4();
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-stop.stop-terminal");
    drop(AgentStopOnDrop::nats(&nats, subject.clone()));
    let mut disarmed = AgentStopOnDrop::nats(&nats, "vezha.tunnel.x.to-agent.sess-quiet.stop-terminal".to_string());
    disarmed.disarm();
    drop(disarmed);
    wait_published(&stub, "vezha.tunnel.", 1).await;
    // give a (wrong) second publish the time it would need
    tokio::time::sleep(Duration::from_millis(200)).await;
    let message = only(&stub, "vezha.tunnel.");
    assert_eq!(message.subject, subject);
    assert_eq!(message.reply, None);
    assert!(message.payload.is_empty(), "the stop message has no body");
}

// ---------------------------------------------------------------------------------------------
// PLAIN families: the rule-change announcement and the presence beat
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn golden_a_rule_change_is_announced_plain_as_the_cluster_id_text() {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let cluster = Uuid::new_v4();
    crate::alert_eval::announce_rules_changed(Some(&nats), cluster).await;
    wait_published(&stub, "vezha.alert_rules.changed", 1).await;
    let message = only(&stub, "vezha.alert_rules.changed");
    assert_eq!(message.subject, "vezha.alert_rules.changed");
    assert_eq!(message.reply, None);
    assert_eq!(message.payload, cluster.to_string().into_bytes());
    // no NATS (`None`): nothing is published and the call returns (the local invalidation only)
    crate::alert_eval::announce_rules_changed(None, cluster).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(stub.published_on("vezha.alert_rules.changed").len(), 1);
}

#[tokio::test]
async fn golden_the_presence_watch_subscribes_and_beats_plain_on_the_presence_subject() {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let _watch = crate::alert_window::presence_watch::spawn_presence_watch(nats);
    wait_until("the presence subscription", || {
        stub.subscriptions()
            .iter()
            .any(|s| s == "vezha.alert-evaluator.presence")
    })
    .await;
    // the first beat is immediate (the timer's first tick)
    wait_published(&stub, "vezha.alert-evaluator.presence", 1).await;
    let message = only(&stub, "vezha.alert-evaluator.presence");
    assert_eq!(message.reply, None);
    assert!(
        !message.payload.starts_with(b"VZN1"),
        "the presence beat is a PLAIN subject"
    );
    assert!(
        vezha_domain::alerting_window::parse_presence_beat(&message.payload).is_some(),
        "the beat is the evaluator's own beat text: {:?}",
        message.text()
    );
}

// ---------------------------------------------------------------------------------------------
// the same sites in a process WITH a key (a child process: the key is process-wide)
// ---------------------------------------------------------------------------------------------

#[test]
fn golden_keyed_the_browser_frames_are_sealed_and_the_plain_families_stay_plain() {
    run_child("nats_o1b_golden_tests::child::keyed_sites", &[]);
}

mod child {
    use super::*;
    use crate::http::ws::{handle_ws_text_to_nats, handle_ws_to_nats};

    /// With the key installed: the browser frames carry an envelope that verifies for their own subject (no reply subject), the
    /// rule-change announcement and the presence beat do NOT (plain families), and a stop guard's message is sealed (empty body).
    #[tokio::test]
    async fn keyed_sites() {
        if !child_prelude() {
            return;
        }
        let stub = NatsStub::start().await;
        let nats = seam::connect(&stub).await;
        let server = Uuid::new_v4();
        let session = "sess-keyed";
        let base = format!("vezha.tunnel.{server}.to-agent.{session}");

        assert!(
            handle_ws_to_nats(
                &nats,
                server,
                session,
                "terminal",
                Some(Ok(Message::Binary(b"whoami\n".to_vec().into())))
            )
            .await
        );
        assert!(handle_ws_text_to_nats(&nats, server, session, "terminal", &String::from_utf8(resize_json()).unwrap()).await);
        crate::http::ws_terminal::AgentStopOnDrop::nats(&nats, format!("{base}.stop-terminal"));
        wait_published(&stub, "vezha.tunnel.", 3).await;
        let sent = stub.published_on("vezha.tunnel.");
        let expect: [(&str, Vec<u8>); 3] = [
            ("terminal-data", b"whoami\n".to_vec()),
            ("terminal-resize", resize_json()),
            ("stop-terminal", Vec::new()),
        ];
        assert_eq!(sent.len(), 3, "{sent:?}");
        for (message, (suffix, payload)) in sent.iter().zip(expect) {
            assert_eq!(message.subject, format!("{base}.{suffix}"));
            assert_eq!(message.reply, None);
            assert!(
                message.payload.starts_with(crate::nats_auth::ENVELOPE_MAGIC),
                "{suffix}: sealed"
            );
            let opened = peer()
                .verify(&message.subject, &message.payload)
                .unwrap_or_else(|e| panic!("{suffix}: the envelope does not verify: {e:?}"));
            assert_eq!(opened, payload.as_slice(), "{suffix}: the payload under the envelope");
        }

        // plain families stay plain under a key
        let cluster = Uuid::new_v4();
        crate::alert_eval::announce_rules_changed(Some(&nats), cluster).await;
        wait_published(&stub, "vezha.alert_rules.changed", 1).await;
        assert_eq!(
            only(&stub, "vezha.alert_rules.changed").payload,
            cluster.to_string().into_bytes()
        );
        let _watch = crate::alert_window::presence_watch::spawn_presence_watch(nats.clone());
        wait_published(&stub, "vezha.alert-evaluator.presence", 1).await;
        assert!(
            !only(&stub, "vezha.alert-evaluator.presence")
                .payload
                .starts_with(crate::nats_auth::ENVELOPE_MAGIC)
        );
    }
}

// ---------------------------------------------------------------------------------------------
// the connect of a process, against what is at the other end (F1 of the Redis slice, for NATS)
// ---------------------------------------------------------------------------------------------

/// How long the CALLER is held by `connect_nats_with_backoff` with the production pauses, in VIRTUAL time (the pauses and the
/// client's own timeouts run on the tokio clock; the sockets are real): the old code does not return before the four attempts and
/// their pauses (1 + 2 + 5 + 10 s) are used up, whatever the other end does.
mod connect {
    use super::*;
    use crate::bootstrap::config::{NATS_CONNECT_BACKOFF_SECS, connect_nats_with_backoff};
    use crate::nats_auth::NatsSettings;
    use std::sync::{Arc, Mutex};
    use tokio::net::{TcpListener, TcpSocket};

    fn settings(url: String) -> NatsSettings {
        NatsSettings {
            url: Some(url),
            ..NatsSettings::default()
        }
    }

    async fn virtual_took(url: String) -> (bool, Duration) {
        let started = tokio::time::Instant::now();
        let connected = connect_nats_with_backoff(&settings(url), &NATS_CONNECT_BACKOFF_SECS)
            .await
            .is_some();
        (connected, started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn golden_a_refused_port_holds_the_start_for_all_the_pauses_and_ends_with_no_client() {
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let (connected, took) = virtual_took(format!("nats://127.0.0.1:{port}")).await;
        assert!(!connected);
        // O1b DIFFERENCE: the bus is bound by one attempt and connects in the background
        assert!(
            took >= Duration::from_secs(18),
            "refused: {took:?}: four attempts, then the pauses of 1, 2, 5 and 10 s"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn golden_a_server_that_accepts_and_never_answers_holds_the_start_for_the_attempts_and_the_pauses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let held = Arc::new(Mutex::new(Vec::new()));
        let keep = held.clone();
        let acceptor = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                keep.lock().unwrap().push(stream);
            }
        });
        let (connected, took) = virtual_took(format!("nats://{addr}")).await;
        acceptor.abort();
        assert!(!connected);
        // O1b DIFFERENCE: the bus is bound by one attempt and connects in the background
        assert!(
            took >= Duration::from_secs(18 + 4 * 5),
            "mute: {took:?}: four handshakes of 5 s each, then the pauses (38 s)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn golden_a_blackholed_address_holds_the_start_for_the_attempts_and_the_pauses() {
        // a listener whose accept queue is full: the next SYN is dropped (Linux)
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut fillers = Vec::new();
        for _ in 0..4 {
            let attempt = tokio::task::spawn_blocking(move || {
                std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300))
            })
            .await
            .unwrap();
            if let Ok(stream) = attempt {
                fillers.push(stream);
            }
        }
        let (connected, took) = virtual_took(format!("nats://{addr}")).await;
        drop(fillers);
        drop(listener);
        assert!(!connected);
        // O1b DIFFERENCE: the bus is bound by one attempt and connects in the background
        assert!(
            took >= Duration::from_secs(18),
            "blackholed: {took:?}: four attempts bounded by the client's 5 s, then the pauses"
        );
    }

    #[tokio::test]
    async fn golden_no_url_is_no_client_at_once_and_a_server_that_is_there_is_a_client() {
        let started = std::time::Instant::now();
        assert!(
            connect_nats_with_backoff(&NatsSettings::default(), &NATS_CONNECT_BACKOFF_SECS)
                .await
                .is_none(),
            "NATS_URL unset: no client"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        let stub = NatsStub::start().await;
        let started = std::time::Instant::now();
        let client = connect_nats_with_backoff(&settings(stub.url()), &NATS_CONNECT_BACKOFF_SECS).await;
        assert!(client.is_some(), "a server that is there: a client");
        assert!(started.elapsed() < Duration::from_secs(2), "no pause on a first-attempt success");
    }
}

// ---------------------------------------------------------------------------------------------
// the census: every site of the production source and the test that drives it
// ---------------------------------------------------------------------------------------------

/// `(site, kind, seal, the file that drives it, the test)`. The 24 publish sites (18 sealed, 6 plain; the request's publish is one
/// of them), the 14 subscribe sites plus the inbox subscribe of the request, and the request (`## VEZHA-36 O1a QA and TL review`,
/// the QA's count). A site with two tests names the one that pins the BYTES.
const CENSUS: &[(&str, &str, &str, &str, &str)] = &[
    ("server_ops upgrade: vezha.cmd.<id>, no reply", "publish", "sealed", "http_characterization_clusters_tests/keyed_upgrade.rs", "keyed_upgrade_over_nats_is_signed"),
    ("server_ops request: vezha.cmd.<id> + inbox", "publish+subscribe+request", "sealed", "nats_command_error_tests.rs", "a_request_nobody_listens_to_is_a_502_agent_not_connected_at_once"),
    ("nats_dispatch reply to a command (to the inbox)", "publish", "sealed", "grpc_modes/tunnel_closed_tests/keyed.rs", "handler_wrappers"),
    ("grpc_modes push_collection_config: vezha.config.<id>", "publish", "sealed", "grpc_modes/tunnel_closed_tests/keyed.rs", "config_push"),
    ("nats_dispatch relay_tunnel_to_nats: vezha.tunnel-out.<s>.<kind>.<id>", "publish", "sealed", "grpc_modes/tunnel_closed_tests/keyed.rs", "relay_and_closed"),
    ("grpc_modes publish_closed_batch: closed / ended markers", "publish", "sealed", "grpc_modes/tunnel_closed_tests/keyed.rs", "relay_and_closed"),
    ("agent_stream note_terminal_input_mode: vezha.tunnel-mode.<s>.<id>", "publish", "sealed", "grpc_modes/input_mode_tests.rs", "only_a_change_of_the_mode_is_published_on_the_mode_subject"),
    ("agent_stream republish_input_modes: vezha.tunnel-mode.<s>.<id>", "publish", "sealed", "grpc_modes/input_mode_tests.rs", "a_lost_mode_message_is_repaired_by_the_periodic_republish"),
    ("ws handle_ws_to_nats / handle_ws_text_to_nats: to-agent frames (4 sites)", "publish", "sealed", "nats_o1b_golden_tests.rs", "golden_the_browser_side_publishes_its_frames_on_the_to_agent_subjects_unsealed_without_a_key"),
    ("ws run_tunnel_via_nats: start, stop (2 sites)", "publish+subscribe", "sealed", "http_characterization_streaming_tests.rs", "tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing"),
    ("ws_terminal: start, data, resize, stop, AgentStopOnDrop (5 sites)", "publish+subscribe", "sealed", "nats_o1b_golden_tests.rs", "golden_the_stop_guard_publishes_an_empty_message_on_its_subject_when_dropped_and_none_when_disarmed"),
    ("nats_dispatch publish_telemetry_to_nats: vezha.telemetry.accepted", "publish", "plain", "grpc_modes/nats_dispatch/o1b_golden_tests.rs", "golden_the_telemetry_sample_is_published_plain_as_the_json_the_evaluator_reads"),
    ("alert_eval announce_rules_changed: vezha.alert_rules.changed", "publish", "plain", "nats_o1b_golden_tests.rs", "golden_a_rule_change_is_announced_plain_as_the_cluster_id_text"),
    ("alert_eval publish_incident_started: vezha.incident.started", "publish", "plain", "alert_eval/tests/o1b_golden.rs", "golden_an_incident_started_is_published_plain_as_the_json_the_notifier_reads"),
    ("alert_eval incident resolved: vezha.incident.resolved", "publish", "plain", "alert_eval/tests/qa133.rs", "vezha.incident.resolved"),
    ("alert_eval notification request: vezha.notification.request", "publish", "plain", "alert_eval/tests/dev111.rs", "vezha.notification.request"),
    ("presence_watch beat: vezha.alert-evaluator.presence", "publish+subscribe", "plain", "nats_o1b_golden_tests.rs", "golden_the_presence_watch_subscribes_and_beats_plain_on_the_presence_subject"),
    ("nats_dispatch run_nats_cmd_sub / run_nats_tunnel_sub / run_nats_config_sub (3 subscribes)", "subscribe", "sealed", "grpc_modes/nats_dispatch/o1b_golden_tests.rs", "golden_keyed_the_config_subscriber_drops_what_does_not_open_counts_each_once_and_takes_a_fresh_push"),
    ("alert_eval run: vezha.telemetry.accepted; watch_rule_changes: vezha.alert_rules.changed (2 subscribes)", "subscribe", "plain", "alert_pipeline.rs", "TELEMETRY_SUBJECT"),
    ("notify run_with_deps: vezha.notification.request (1 subscribe)", "subscribe", "plain", "notify/tests.rs", "run_with"),
];

#[test]
fn golden_every_site_has_a_pinning_test_that_exists() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for (site, _kind, _seal, file, needle) in CENSUS {
        let path = src.join(file);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{site}: the pinning file {file} cannot be read: {e}"));
        assert!(
            text.contains(needle),
            "{site}: the pinning file {file} no longer mentions {needle:?}"
        );
    }
}
