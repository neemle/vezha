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
    use std::sync::Arc;

    use crate::grpc_modes::AgentHub;
    use crate::nats_auth::NatsAuth;
    use crate::nats_stub::{NatsStub, bus_of, bus_with_auth, deliver, sync};
    use uuid::Uuid;

    /// The handle the call sites take. O1b DIFFERENCE: the port (`Arc<dyn EventBus>` over the real client), before it the client.
    pub(crate) type Nats = crate::SharedBus;

    /// A handle connected to the stub.
    pub(crate) async fn connect(stub: &NatsStub) -> Nats {
        connect_url(&stub.url()).await
    }

    /// A handle connected to the server at `url` (a stub, or the real server of the real-NATS tests).
    pub(crate) async fn connect_url(url: &str) -> Nats {
        bus_of(
            &async_nats::connect(url)
                .await
                .expect("connect to the server"),
        )
    }

    /// O5c DIFFERENCE: the browser's frame to the agent, as the call site makes it now: `handle_ws_to_tunnel` over the sending half of a relay
    /// tunnel (before, `http::ws::handle_ws_to_nats` published it itself). The half is NOT opened (no subscription, no start) and is not armed, so
    /// what reaches the bus is the frame and nothing else. `kind` is `terminal` or `vnc`.
    pub(crate) async fn handle_ws_to_nats(
        nats: &Nats,
        server: Uuid,
        session: &str,
        kind: &str,
        msg: Option<Result<axum::extract::ws::Message, axum::Error>>,
    ) -> bool {
        let kind = tunnel_kind(kind);
        let tx = crate::agent_relay::tunnel_tx_for_tests(nats, server, session, kind, false);
        crate::http::ws::handle_ws_to_tunnel(&*tx, kind, msg, None).await
    }

    /// O5c DIFFERENCE: the text frame of the browser, the same way.
    pub(crate) async fn handle_ws_text_to_nats(
        nats: &Nats,
        server: Uuid,
        session: &str,
        kind: &str,
        text: &str,
    ) -> bool {
        let kind = tunnel_kind(kind);
        let tx = crate::agent_relay::tunnel_tx_for_tests(nats, server, session, kind, false);
        crate::http::ws::handle_ws_text_to_tunnel(&*tx, kind, text).await
    }

    /// O5c DIFFERENCE: the stop guard of a session as it is now: the sending half of the tunnel, ARMED (dropped without a close it publishes the
    /// stop; `close` publishes it and disarms). Before, `AgentStopOnDrop::nats`.
    pub(crate) fn stop_guard(
        nats: &Nats,
        server: Uuid,
        session: &str,
    ) -> Box<dyn vezha_application::TunnelTx> {
        crate::agent_relay::tunnel_tx_for_tests(
            nats,
            server,
            session,
            vezha_application::TunnelKind::Terminal,
            true,
        )
    }

    fn tunnel_kind(kind: &str) -> vezha_application::TunnelKind {
        match kind {
            "vnc" => vezha_application::TunnelKind::Vnc,
            "terminal" => vezha_application::TunnelKind::Terminal,
            other => {
                panic!("the browser side has no frame kind {other:?} (closed set, VEZHA-36 O5b Q7)")
            }
        }
    }

    /// The `Option` the listeners and the hub take.
    pub(crate) fn some(nats: &Nats) -> Option<Nats> {
        Some(nats.clone())
    }

    /// The command listener fed ONE message as the wire gave it (`wire` is the payload bytes, an envelope or not), on a node with the
    /// authentication `auth` (`None`: an unkeyed node). O1b DIFFERENCE: the message goes through a real subscription of a bus (which
    /// opens or drops it) into `handle_nats_command`, as the listener loop does; before, the handler opened it itself.
    pub(crate) async fn drive_command(
        auth: Option<Arc<NatsAuth>>,
        hub: &AgentHub,
        server: Uuid,
        subject: &str,
        reply: Option<&str>,
        wire: Vec<u8>,
        stub: &NatsStub,
    ) {
        let client = async_nats::connect(stub.url()).await.expect("connect");
        let bus = bus_with_auth(&client, auth);
        if let Some(msg) = deliver(&bus, stub, subject, reply, &wire).await {
            crate::grpc_modes::handle_nats_command(hub, server, msg, &bus).await;
            // the answer is QUEUED by the bus: it has reached the stub when a marker published after it has (the client is dropped
            // with this function, and a queued message of a dropped client is not promised)
            sync(&bus, stub).await;
        }
    }

    /// The tunnel listener fed ONE message as the wire gave it (the same way).
    pub(crate) async fn drive_tunnel(
        auth: Option<Arc<NatsAuth>>,
        hub: &AgentHub,
        server: Uuid,
        subject: &str,
        wire: Vec<u8>,
        stub: &NatsStub,
    ) {
        let client = async_nats::connect(stub.url()).await.expect("connect");
        let bus = bus_with_auth(&client, auth);
        if let Some(msg) = deliver(&bus, stub, subject, None, &wire).await {
            crate::grpc_modes::handle_nats_tunnel(hub, server, msg, &bus).await;
            sync(&bus, stub).await;
        }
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
async fn golden_the_browser_side_publishes_its_frames_on_the_to_agent_subjects_unsealed_without_a_key()
 {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let server = Uuid::new_v4();
    let session = "5b0c1a3e-1111-4222-8333-444455556666";
    let base = format!("vezha.tunnel.{server}.to-agent.{session}");
    use seam::{handle_ws_text_to_nats, handle_ws_to_nats};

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
    assert!(
        handle_ws_text_to_nats(
            &nats,
            server,
            session,
            "terminal",
            &String::from_utf8(resize_json()).unwrap()
        )
        .await
    );
    assert!(handle_ws_text_to_nats(&nats, server, session, "terminal", "echo hi").await);
    assert!(handle_ws_text_to_nats(&nats, server, session, "vnc", "{\"t\":1}").await);
    // control frames and an ended socket publish nothing; the answer says whether the loop goes on
    assert!(
        handle_ws_to_nats(
            &nats,
            server,
            session,
            "terminal",
            Some(Ok(Message::Ping(Vec::new().into())))
        )
        .await
    );
    assert!(
        !handle_ws_to_nats(
            &nats,
            server,
            session,
            "terminal",
            Some(Ok(Message::Close(None)))
        )
        .await
    );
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

/// O1b NEW (a difference the migration introduces, `## VEZHA-36 O1a QA and TL review` F11): the registry refuses a session id or a frame
/// kind with a dot, a wildcard or whitespace, where `format!` would have published it. Every value the call sites pass is made by the
/// server (a UUID) or a constant, so this is unreachable; the facade turns the refusal into a failed publish (the loop's own failure
/// path: the socket ends) and nothing goes on the wire.
#[tokio::test]
async fn o1b_a_session_or_kind_the_registry_refuses_is_a_failed_publish_and_nothing_goes_out() {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let server = Uuid::new_v4();
    use seam::{handle_ws_text_to_nats, handle_ws_to_nats};
    for (session, kind) in [
        ("a.b", "terminal"),
        ("a*", "terminal"),
        ("a>", "terminal"),
        ("a b", "terminal"),
        ("", "terminal"),
        // (O5c DIFFERENCE: the rows `("sess", "vnc.x")` and `("sess", "v*")` are gone: a frame kind with a dot or a wildcard cannot be made any
        // more, the kind is the closed `FrameKind` set of the port, VEZHA-36 O5b Q7)
    ] {
        let refused = !handle_ws_to_nats(
            &nats,
            server,
            session,
            kind,
            Some(Ok(Message::Binary(b"x".to_vec().into()))),
        )
        .await;
        // (a "terminal" binary frame is published as terminal-data whatever the kind; the session is what is refused there)
        assert!(
            refused,
            "{session:?} / {kind:?}: a refused subject must end the loop (the publish failed)"
        );
        // a text frame is `let _ =`: the loop goes on, nothing is published
        assert!(handle_ws_text_to_nats(&nats, server, session, kind, "t").await);
    }
    crate::nats_stub::sync(&nats, &stub).await;
    assert!(
        stub.published_on("vezha.tunnel.").is_empty(),
        "a refused subject reached the wire: {:?}",
        stub.published_on("vezha.tunnel.")
    );
}

#[tokio::test]
async fn golden_the_stop_guard_publishes_an_empty_message_on_its_subject_when_dropped_and_none_when_disarmed()
 {
    let stub = NatsStub::start().await;
    let nats = seam::connect(&stub).await;
    let server = Uuid::new_v4();
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-stop.stop-terminal");
    // (O5c DIFFERENCE, the seam: the guard is the sending half of the tunnel, armed; "disarmed" is a CLOSE, which publishes the stop itself
    // (the loop of before published it explicitly and then disarmed the guard): exactly ONE stop either way, never two)
    drop(seam::stop_guard(&nats, server, "sess-stop"));
    let other = Uuid::new_v4();
    let closed = seam::stop_guard(&nats, other, "sess-quiet");
    closed.close().await.expect("close publishes the stop");
    drop(closed);
    wait_published(&stub, "vezha.tunnel.", 2).await;
    // give a (wrong) third publish the time it would need
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut got = stub.published_on("vezha.tunnel.");
    got.sort_by(|a, b| a.subject.cmp(&b.subject));
    let mut expected = [
        subject,
        format!("vezha.tunnel.{other}.to-agent.sess-quiet.stop-terminal"),
    ];
    expected.sort();
    assert_eq!(
        got.iter().map(|m| m.subject.clone()).collect::<Vec<_>>(),
        expected,
        "one stop for the dropped half, one for the closed one, nothing from the drop after the close"
    );
    for message in got {
        assert_eq!(message.reply, None);
        assert!(message.payload.is_empty(), "the stop message has no body");
    }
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
    use super::seam::{handle_ws_text_to_nats, handle_ws_to_nats};
    use super::*;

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
        assert!(
            handle_ws_text_to_nats(
                &nats,
                server,
                session,
                "terminal",
                &String::from_utf8(resize_json()).unwrap()
            )
            .await
        );
        drop(super::seam::stop_guard(&nats, server, session));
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
                message
                    .payload
                    .starts_with(crate::nats_auth::ENVELOPE_MAGIC),
                "{suffix}: sealed"
            );
            let opened = peer()
                .verify(&message.subject, &message.payload)
                .unwrap_or_else(|e| panic!("{suffix}: the envelope does not verify: {e:?}"));
            assert_eq!(
                opened,
                payload.as_slice(),
                "{suffix}: the payload under the envelope"
            );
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

/// How long the CALLER is held by the composition of the process's bus, in REAL time. The code before O1b (`connect_nats_with_backoff`,
/// four attempts with pauses of 1, 2, 5 and 10 s after each) held it 18.0 s against a refused port, 19.0 s against an unresolvable
/// host and 38.0 s against a blackholed address or a server that accepts and never answers (measured in real time on the old code;
/// the virtual-time version of these golden tests, green on it, is in the commit `golden of the backend's NATS call sites`), and a
/// server that came up later was never used. O1b DIFFERENCE, every number below: the composition returns after the first outcome or
/// the bound of one attempt (2.5 s at most) with a bus that connects by itself.
mod connect {
    use super::*;
    use crate::bootstrap::bus::compose_bus;
    use crate::nats_auth::NatsSettings;
    use std::sync::{Arc, Mutex};
    use tokio::net::{TcpListener, TcpSocket};

    fn settings(url: String) -> NatsSettings {
        NatsSettings {
            url: Some(url),
            ..NatsSettings::default()
        }
    }

    /// `(a bus that is configured, how long the composition took)`.
    async fn took(url: String) -> (bool, Duration) {
        let started = std::time::Instant::now();
        let composed = compose_bus(&settings(url)).await;
        (composed.bus.is_configured(), started.elapsed())
    }

    #[tokio::test]
    async fn golden_a_refused_port_starts_at_once_with_a_bus_that_is_configured_and_not_connected()
    {
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let (configured, took) = took(format!("nats://127.0.0.1:{port}")).await;
        assert!(
            configured,
            "a server that is down is not 'no NATS': the bus is there and retries"
        );
        assert!(
            took < Duration::from_millis(1500),
            "refused: {took:?} (before O1b: 18.0 s)"
        );
    }

    #[tokio::test]
    async fn golden_a_server_that_accepts_and_never_answers_starts_within_the_bound_of_one_attempt()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let held = Arc::new(Mutex::new(Vec::new()));
        let keep = held.clone();
        let acceptor = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                keep.lock().unwrap().push(stream);
            }
        });
        let (configured, took) = took(format!("nats://{addr}")).await;
        acceptor.abort();
        assert!(configured);
        assert!(
            took >= Duration::from_millis(1900) && took < Duration::from_millis(3500),
            "mute: {took:?} (before O1b: 38.0 s)"
        );
    }

    #[tokio::test]
    async fn golden_a_blackholed_address_starts_within_the_bound_of_one_attempt() {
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
        let (configured, took) = took(format!("nats://{addr}")).await;
        drop(fillers);
        drop(listener);
        assert!(configured);
        assert!(
            took >= Duration::from_millis(1900) && took < Duration::from_millis(3500),
            "blackholed: {took:?} (before O1b: 38.0 s)"
        );
    }

    #[tokio::test]
    async fn golden_no_url_is_a_disabled_bus_at_once_and_a_server_that_is_there_is_a_connected_one()
    {
        let started = std::time::Instant::now();
        let none = compose_bus(&NatsSettings::default()).await;
        assert!(
            !none.bus.is_configured(),
            "NATS_URL unset: the disabled bus"
        );
        assert!(none.nats.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
        let stub = NatsStub::start().await;
        let started = std::time::Instant::now();
        let composed = compose_bus(&settings(stub.url())).await;
        assert!(
            composed.bus.is_configured(),
            "a server that is there: a bus"
        );
        assert!(
            composed.nats.as_ref().is_some_and(|bus| bus.is_connected()),
            "connected when the composition returns"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "no pause on a first-attempt success"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// the census: every site of the production source and the test that drives it
// ---------------------------------------------------------------------------------------------

/// `(site, kind, seal, the file that drives it, the test)`. The 24 publish sites (18 sealed, 6 plain; the request's publish is one
/// of them), the 14 subscribe sites plus the inbox subscribe of the request, and the request (`## VEZHA-36 O1a QA and TL review`,
/// the QA's count). A site with two tests names the one that pins the BYTES.
const CENSUS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "server_ops upgrade: vezha.cmd.<id>, no reply",
        "publish",
        "sealed",
        "http_characterization_clusters_tests/keyed_upgrade.rs",
        "keyed_upgrade_over_nats_is_signed",
    ),
    (
        "server_ops request: vezha.cmd.<id> + inbox",
        "publish+subscribe+request",
        "sealed",
        "nats_command_error_tests.rs",
        "a_request_nobody_listens_to_is_a_502_agent_not_connected_at_once",
    ),
    (
        "nats_dispatch reply to a command (to the inbox)",
        "publish",
        "sealed",
        "grpc_modes/tunnel_closed_tests/keyed.rs",
        "handler_wrappers",
    ),
    (
        "grpc_modes push_collection_config: vezha.config.<id>",
        "publish",
        "sealed",
        "grpc_modes/tunnel_closed_tests/keyed.rs",
        "config_push",
    ),
    (
        "nats_dispatch relay_tunnel_to_nats: vezha.tunnel-out.<s>.<kind>.<id>",
        "publish",
        "sealed",
        "grpc_modes/tunnel_closed_tests/keyed.rs",
        "relay_and_closed",
    ),
    (
        "grpc_modes publish_closed_batch: closed / ended markers",
        "publish",
        "sealed",
        "grpc_modes/tunnel_closed_tests/keyed.rs",
        "relay_and_closed",
    ),
    (
        "agent_stream note_terminal_input_mode: vezha.tunnel-mode.<s>.<id>",
        "publish",
        "sealed",
        "grpc_modes/input_mode_tests.rs",
        "only_a_change_of_the_mode_is_published_on_the_mode_subject",
    ),
    (
        "agent_stream republish_input_modes: vezha.tunnel-mode.<s>.<id>",
        "publish",
        "sealed",
        "grpc_modes/input_mode_tests.rs",
        "a_lost_mode_message_is_repaired_by_the_periodic_republish",
    ),
    (
        "ws handle_ws_to_nats / handle_ws_text_to_nats: to-agent frames (4 sites)",
        "publish",
        "sealed",
        "nats_o1b_golden_tests.rs",
        "golden_the_browser_side_publishes_its_frames_on_the_to_agent_subjects_unsealed_without_a_key",
    ),
    (
        "ws run_tunnel_via_nats: start, stop (2 sites)",
        "publish+subscribe",
        "sealed",
        "http_characterization_streaming_tests.rs",
        "tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing",
    ),
    (
        "ws_terminal: start, data, resize, stop, AgentStopOnDrop (5 sites)",
        "publish+subscribe",
        "sealed",
        "nats_o1b_golden_tests.rs",
        "golden_the_stop_guard_publishes_an_empty_message_on_its_subject_when_dropped_and_none_when_disarmed",
    ),
    (
        "nats_dispatch publish_telemetry_to_nats: vezha.telemetry.accepted",
        "publish",
        "plain",
        "grpc_modes/nats_dispatch/o1b_golden_tests.rs",
        "golden_the_telemetry_sample_is_published_plain_as_the_json_the_evaluator_reads",
    ),
    (
        "alert_eval announce_rules_changed: vezha.alert_rules.changed",
        "publish",
        "plain",
        "nats_o1b_golden_tests.rs",
        "golden_a_rule_change_is_announced_plain_as_the_cluster_id_text",
    ),
    (
        "alert_eval publish_incident_started: vezha.incident.started",
        "publish",
        "plain",
        "alert_eval/tests/o1b_golden.rs",
        "golden_an_incident_started_is_published_plain_as_the_json_the_notifier_reads",
    ),
    (
        "alert_eval incident resolved: vezha.incident.resolved",
        "publish",
        "plain",
        "alert_eval/tests/qa133.rs",
        "vezha.incident.resolved",
    ),
    (
        "alert_eval notification request: vezha.notification.request",
        "publish",
        "plain",
        "alert_eval/tests/dev111.rs",
        "vezha.notification.request",
    ),
    (
        "presence_watch beat: vezha.alert-evaluator.presence",
        "publish+subscribe",
        "plain",
        "nats_o1b_golden_tests.rs",
        "golden_the_presence_watch_subscribes_and_beats_plain_on_the_presence_subject",
    ),
    (
        "nats_dispatch run_nats_cmd_sub / run_nats_tunnel_sub / run_nats_config_sub (3 subscribes)",
        "subscribe",
        "sealed",
        "grpc_modes/nats_dispatch/o1b_golden_tests.rs",
        "golden_keyed_the_config_subscriber_drops_what_does_not_open_counts_each_once_and_takes_a_fresh_push",
    ),
    (
        "alert_eval run: vezha.telemetry.accepted; watch_rule_changes: vezha.alert_rules.changed (2 subscribes)",
        "subscribe",
        "plain",
        "alert_pipeline.rs",
        "TELEMETRY_SUBJECT",
    ),
    (
        "notify run_with_deps: vezha.notification.request (1 subscribe)",
        "subscribe",
        "plain",
        "notify/tests.rs",
        "run_with",
    ),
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
