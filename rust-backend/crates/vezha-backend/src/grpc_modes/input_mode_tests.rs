//! VEZHA-205 slice 1: the echo mode of a terminal's PTY (`TerminalData.input_mode`) as the hub
//! records it and the NATS relay carries it.
//!
//! The mode is the AGENT's word and nothing else's: it is recorded only when the frame comes from
//! the server the session was opened for AND from the stream the session was started on (the checks
//! of the bytes of the session). It is never relayed as bytes (the browser must not see it as
//! terminal output), a mode-only frame (empty data) is the empty keepalive it always was, and it
//! travels between nodes on `vezha.tunnel-mode.<session>.<server id>`, NEVER under
//! `vezha.tunnel-out.*` (an older browser node relays everything there to the browser). An agent
//! that never reports a mode (every fielded agent) changes nothing and publishes nothing.
//!
//! No database: the frames go through `handle_agent_message`, as the stream loop calls it.

use super::*;
use crate::alert_pipeline::wait_until;
use crate::nats_stub::{NatsStub, Published};
use crate::terminal_audit_mode::{InputMode, mode_subject};

const ECHO: i32 = grpc::TerminalInputMode::Echo as i32;
const NO_ECHO: i32 = grpc::TerminalInputMode::NoEcho as i32;
const UNSPECIFIED: i32 = grpc::TerminalInputMode::Unspecified as i32;

type AgentRx = mpsc::Receiver<Result<grpc::ServerToAgent, Status>>;

struct Agent {
    id: Uuid,
    generation: StreamGeneration,
    _commands: AgentRx,
}

async fn connect(hub: &Arc<AgentHub>) -> Agent {
    let id = Uuid::new_v4();
    let (tx, commands) = mpsc::channel(64);
    let registration = hub.register(id, tx).await;
    Agent {
        id,
        generation: registration.generation,
        _commands: commands,
    }
}

fn frame(session: &str, data: &[u8], input_mode: i32) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::TerminalData(
            grpc::TerminalData {
                session_id: session.to_string(),
                data: data.to_vec(),
                action: grpc::TerminalAction::Data as i32,
                input_mode,
            },
        )),
    }
}

async fn send(
    hub: &AgentHub,
    from: (Uuid, StreamGeneration),
    nats: &Option<async_nats::Client>,
    message: grpc::AgentToServer,
) {
    handle_agent_message(
        hub,
        from.0,
        from.1,
        message,
        &crate::redis_stub::disabled_cache(),
        nats,
    )
    .await;
}

fn session() -> String {
    Uuid::new_v4().to_string()
}

// ---- a session whose browser socket is on THIS node ------------------------------------------

struct Local {
    hub: Arc<AgentHub>,
    agent: Agent,
    session: String,
    guard: TunnelGuard,
    rx: mpsc::Receiver<Vec<u8>>,
}

async fn local() -> Local {
    let hub = AgentHub::new();
    let agent = connect(&hub).await;
    let session = session();
    let (tx, rx) = mpsc::channel(64);
    let guard = hub
        .register_tunnel_with_stop(agent.id, session.clone(), tx, Some(9))
        .await;
    Local {
        hub,
        agent,
        session,
        guard,
        rx,
    }
}

impl Local {
    async fn frame(&self, data: &[u8], input_mode: i32) {
        send(
            &self.hub,
            (self.agent.id, self.agent.generation),
            &None,
            frame(&self.session, data, input_mode),
        )
        .await;
    }

    fn mode(&self) -> InputMode {
        InputMode::from_u8(self.guard.input_mode().load(Ordering::SeqCst))
    }
}

#[tokio::test]
async fn a_new_session_has_an_unknown_mode() {
    let t = local().await;
    assert_eq!(t.mode(), InputMode::Unknown);
}

#[tokio::test]
async fn the_mode_of_the_owning_stream_is_recorded_for_every_state_transition() {
    let t = local().await;
    t.frame(b"$ ", ECHO).await;
    assert_eq!(t.mode(), InputMode::Echo);
    t.frame(b"[sudo] password for u: ", NO_ECHO).await;
    assert_eq!(t.mode(), InputMode::NoEcho);
    t.frame(b"\r\n$ ", ECHO).await;
    assert_eq!(t.mode(), InputMode::Echo);
    // the agent says it cannot tell (a failed read): unknown, never a stale guess
    t.frame(b"", UNSPECIFIED).await;
    assert_eq!(t.mode(), InputMode::Unknown);
}

#[tokio::test]
async fn a_value_this_build_does_not_know_reads_as_unknown() {
    let t = local().await;
    t.frame(b"x", NO_ECHO).await;
    assert_eq!(t.mode(), InputMode::NoEcho);
    t.frame(b"x", 7).await;
    assert_eq!(t.mode(), InputMode::Unknown);
    t.frame(b"x", -1).await;
    assert_eq!(t.mode(), InputMode::Unknown);
}

#[tokio::test]
async fn the_field_never_reaches_the_browser_as_bytes_and_a_mode_only_frame_is_the_keepalive() {
    let mut t = local().await;
    t.frame(b"prompt: ", NO_ECHO).await;
    t.frame(b"", ECHO).await; // a mode-change frame: empty data
    t.frame(b"after", ECHO).await;
    let got: Vec<Vec<u8>> = vec![
        t.rx.recv().await.unwrap(),
        t.rx.recv().await.unwrap(),
        t.rx.recv().await.unwrap(),
    ];
    assert_eq!(
        got,
        vec![b"prompt: ".to_vec(), Vec::new(), b"after".to_vec()],
        "the data is relayed exactly, the empty frame still relays as the empty keepalive"
    );
    assert!(t.rx.try_recv().is_err(), "nothing else was sent");
}

#[tokio::test]
async fn a_frame_without_a_mode_changes_no_byte_of_the_relay_and_leaves_the_mode_unknown() {
    // an old agent: the field is absent on every frame
    let mut t = local().await;
    t.frame(b"ls\r\n", 0).await;
    t.frame(b"", 0).await;
    assert_eq!(t.rx.recv().await.unwrap(), b"ls\r\n");
    assert_eq!(t.rx.recv().await.unwrap(), Vec::<u8>::new());
    assert_eq!(t.mode(), InputMode::Unknown);
}

#[tokio::test]
async fn another_agents_frame_does_not_set_the_mode_of_a_session_it_does_not_own() {
    let t = local().await;
    let other = connect(&t.hub).await;
    t.frame(b"x", ECHO).await;
    send(
        &t.hub,
        (other.id, other.generation),
        &None,
        frame(&t.session, b"forged", NO_ECHO),
    )
    .await;
    assert_eq!(t.mode(), InputMode::Echo, "a foreign stream sets nothing");
    // and it cannot reset it either
    send(
        &t.hub,
        (other.id, other.generation),
        &None,
        frame(&t.session, b"forged", UNSPECIFIED),
    )
    .await;
    assert_eq!(t.mode(), InputMode::Echo);
}

#[tokio::test]
async fn a_stale_stream_of_the_same_server_does_not_set_the_mode() {
    // the flap breaker leaves the replaced stream open: it passes the server check
    let hub = AgentHub::new_with_flap_limit(0);
    let server = Uuid::new_v4();
    let (old_tx, _old_rx) = mpsc::channel(64);
    let (new_tx, _new_rx) = mpsc::channel(64);
    let old = hub.register(server, old_tx).await;
    let new = hub.register(server, new_tx).await;
    let session = session();
    let (tx, _rx) = mpsc::channel(64);
    let guard = hub
        .register_tunnel_with_stop(server, session.clone(), tx, Some(9))
        .await;
    assert_eq!(guard.generation(), Some(new.generation));
    send(
        &hub,
        (server, old.generation),
        &None,
        frame(&session, b"stale", NO_ECHO),
    )
    .await;
    assert_eq!(
        guard.input_mode().load(Ordering::SeqCst),
        0,
        "stale: unknown"
    );
    send(
        &hub,
        (server, new.generation),
        &None,
        frame(&session, b"owner", NO_ECHO),
    )
    .await;
    assert_eq!(
        guard.input_mode().load(Ordering::SeqCst),
        2,
        "the owner sets it"
    );
}

#[tokio::test]
async fn a_session_that_does_not_exist_records_nothing_and_a_browser_has_no_way_in() {
    // the only writers of the cell are `note_input_mode` (the agent's frames) and the NATS
    // consumer; the browser-to-agent direction (`send_terminal_data`) never touches it
    let t = local().await;
    t.frame(b"x", NO_ECHO).await;
    assert_eq!(t.mode(), InputMode::NoEcho);
    for data in [&b"\x1b[?25l"[..], b"\x00\x01\x02", b"input_mode", b"\x02"] {
        t.hub
            .send_terminal_data(t.agent.id, &t.session, data.to_vec(), 1)
            .await
            .unwrap();
    }
    assert_eq!(t.mode(), InputMode::NoEcho, "browser input leaves it alone");
    // a frame for an unknown session is dropped and counted, no mode is created
    send(
        &t.hub,
        (t.agent.id, t.agent.generation),
        &None,
        frame("nobody", b"x", ECHO),
    )
    .await;
    assert_eq!(t.mode(), InputMode::NoEcho);
}

// ---- a session whose browser socket is on ANOTHER node (NATS) --------------------------------

struct Rig {
    hub: Arc<AgentHub>,
    stub: NatsStub,
    nats: Option<async_nats::Client>,
    a: Agent,
    b: Agent,
}

async fn rig() -> Rig {
    let hub = AgentHub::new();
    let stub = NatsStub::start().await;
    let nats = async_nats::connect(stub.url()).await.expect("connect");
    let a = connect(&hub).await;
    let b = connect(&hub).await;
    Rig {
        hub,
        stub,
        nats: Some(nats),
        a,
        b,
    }
}

static MARKERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Rig {
    async fn start(&self, agent: &Agent, session: &str) {
        dispatch_tunnel_action(&self.hub, agent.id, session, "start-terminal", Vec::new()).await;
    }

    async fn frame(&self, from: &Agent, session: &str, data: &[u8], input_mode: i32) {
        send(
            &self.hub,
            (from.id, from.generation),
            &self.nats,
            frame(session, data, input_mode),
        )
        .await;
    }

    /// Everything published so far (a marker published after proves the earlier ones arrived).
    async fn published(&self) -> Vec<Published> {
        let nats = self.nats.as_ref().unwrap();
        let marker = format!(
            "vezha.marker.{}",
            MARKERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        );
        nats.publish(marker.clone(), "m".into()).await.unwrap();
        nats.flush().await.unwrap();
        wait_until("the marker to reach the stub", || {
            self.stub.published().iter().any(|p| p.subject == marker)
        })
        .await;
        self.stub.published()
    }

    async fn modes(&self) -> Vec<(String, Vec<u8>)> {
        self.published()
            .await
            .into_iter()
            .filter(|p| p.subject.starts_with("vezha.tunnel-mode."))
            .map(|p| (p.subject, p.payload))
            .collect()
    }

    async fn tunnel_out(&self) -> Vec<Published> {
        self.published()
            .await
            .into_iter()
            .filter(|p| p.subject.starts_with("vezha.tunnel-out."))
            .collect()
    }
}

#[tokio::test]
async fn only_a_change_of_the_mode_is_published_on_the_mode_subject() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    // ECHO, ECHO (no change), NO_ECHO, NO_ECHO (no change), ECHO
    for (data, mode) in [
        (&b"$ "[..], ECHO),
        (b"ls\r\n", ECHO),
        (b"password: ", NO_ECHO),
        (b"", NO_ECHO),
        (b"\r\n$ ", ECHO),
    ] {
        rig.frame(&rig.a, &s, data, mode).await;
    }
    let subject = mode_subject(&s, rig.a.id);
    assert_eq!(
        rig.modes().await,
        vec![
            (subject.clone(), vec![1]),
            (subject.clone(), vec![2]),
            (subject, vec![1]),
        ]
    );
}

#[tokio::test]
async fn an_agent_that_reports_no_mode_publishes_nothing_on_the_mode_subject() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    rig.frame(&rig.a, &s, b"old agent", 0).await;
    rig.frame(&rig.a, &s, b"", 0).await;
    assert_eq!(rig.modes().await, Vec::<(String, Vec<u8>)>::new());
    assert_eq!(rig.tunnel_out().await.len(), 2, "the bytes relay as before");
}

#[tokio::test]
async fn a_mode_message_is_never_a_tunnel_out_message_and_the_payload_stays_the_agents_bytes() {
    // an OLD browser node subscribes to `vezha.tunnel-out.<session>.>` and relays every message
    // there to the browser as terminal output: the mode must not be one of them
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    rig.frame(&rig.a, &s, b"Password: ", NO_ECHO).await;
    rig.frame(&rig.a, &s, b"", ECHO).await;
    let out = rig.tunnel_out().await;
    assert_eq!(
        out.iter()
            .map(|p| (p.subject.clone(), p.payload.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                format!("vezha.tunnel-out.{s}.terminal.{}", rig.a.id),
                b"Password: ".to_vec()
            ),
            (
                format!("vezha.tunnel-out.{s}.terminal.{}", rig.a.id),
                Vec::new()
            ),
        ],
        "the bytes of the agent, the empty keepalive, nothing else"
    );
    for (subject, _) in rig.modes().await {
        assert!(
            !subject.starts_with("vezha.tunnel-out."),
            "mode on tunnel-out: {subject}"
        );
        assert!(
            subject.starts_with(&format!("vezha.tunnel-mode.{s}.")),
            "{subject}"
        );
    }
}

#[tokio::test]
async fn another_agents_frame_publishes_no_mode_for_a_session_it_does_not_own() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.b, &s).await;
    rig.frame(&rig.a, &s, b"forged", NO_ECHO).await;
    assert_eq!(
        rig.modes().await.len(),
        0,
        "a foreign stream publishes nothing"
    );
    rig.frame(&rig.b, &s, b"real", ECHO).await;
    assert_eq!(
        rig.modes().await,
        vec![(mode_subject(&s, rig.b.id), vec![1])]
    );
}

#[tokio::test]
async fn a_session_nobody_started_publishes_no_mode() {
    let rig = rig().await;
    rig.frame(&rig.a, &session(), b"x", NO_ECHO).await;
    assert_eq!(rig.modes().await.len(), 0);
}

#[tokio::test]
async fn a_mode_whose_publish_was_dropped_is_published_again_by_the_next_frame() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    rig.frame(&rig.a, &s, b"p: ", NO_ECHO).await;
    assert_eq!(rig.modes().await.len(), 1);
    // the bounded publish gave up (simulated): the record forgets it
    rig.hub.forget_published_input_mode(&s, rig.a.id).await;
    rig.frame(&rig.a, &s, b"x", NO_ECHO).await;
    assert_eq!(
        rig.modes().await.len(),
        2,
        "re-published, though the value is the same"
    );
    rig.frame(&rig.a, &s, b"x", NO_ECHO).await;
    assert_eq!(rig.modes().await.len(), 2, "and quiet again");
}

// ---- VEZHA-205 F4: NATS is at-most-once, the CURRENT mode is re-published ----------------------

/// What the browser node does with what the ingress published, the way `run_terminal_nats_with_audit`
/// does (`apply_mode_message`), with a network that LOSES the messages at the given positions.
fn browser_node(
    published: &[(String, Vec<u8>)],
    session: &str,
    server: Uuid,
    lost: &[usize],
) -> InputMode {
    let cell = std::sync::atomic::AtomicU8::new(0);
    for (i, (subject, payload)) in published.iter().enumerate() {
        if lost.contains(&i) {
            continue;
        }
        crate::terminal_audit_mode::apply_mode_message(&cell, subject, session, server, payload)
            .expect("the ingress's own message is admitted");
    }
    InputMode::from_u8(cell.load(Ordering::SeqCst))
}

/// Runs the ticker of the re-publish for `every` until `at_least` mode messages are on the stub
/// (or the test gives up after 20 s).
async fn run_republisher_until(rig: &Rig, agent: &Agent, every: StdDuration, at_least: usize) {
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run_mode_republisher(
        rig.nats.clone().unwrap(),
        rig.hub.clone(),
        agent.id,
        every,
        cancel.clone(),
    ));
    let started = std::time::Instant::now();
    while rig.stub.published_on("vezha.tunnel-mode.").len() < at_least {
        assert!(
            started.elapsed() < StdDuration::from_secs(20),
            "the re-publish did not come"
        );
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    cancel.cancel();
    task.await.expect("the ticker ends with its cancel");
}

#[tokio::test]
async fn a_lost_mode_message_is_repaired_by_the_periodic_republish() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    // the agent reports NO_ECHO ONCE (a change, published once) ...
    rig.frame(&rig.a, &s, b"[sudo] password: ", NO_ECHO).await;
    let first = rig.modes().await;
    assert_eq!(first, vec![(mode_subject(&s, rig.a.id), vec![2])]);
    // ... and the network loses that one message: the browser node never learns it
    assert_eq!(
        browser_node(&first, &s, rig.a.id, &[0]),
        InputMode::Unknown,
        "without a re-publish the lost message is never repaired (the bug of F4)"
    );
    // the ticker re-publishes the CURRENT mode: the second message repairs it
    run_republisher_until(&rig, &rig.a, StdDuration::from_millis(60), 3).await;
    let all = rig.modes().await;
    assert!(all.len() >= 3, "the first message and at least two repeats");
    for (subject, payload) in &all {
        assert_eq!(subject, &mode_subject(&s, rig.a.id), "the same subject");
        assert_eq!(payload, &vec![2], "one byte, the current mode");
    }
    assert_eq!(
        browser_node(&all, &s, rig.a.id, &[0]),
        InputMode::NoEcho,
        "the first message was lost, the repeat arrived"
    );
}

#[tokio::test]
async fn the_republish_carries_the_current_mode_not_the_one_that_was_published_first() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    rig.frame(&rig.a, &s, b"p: ", NO_ECHO).await;
    rig.frame(&rig.a, &s, b"\r\n$ ", ECHO).await;
    // the ECHO message is lost: the browser node would stay on NO_ECHO (fails safe, but the
    // next command line would be redacted); the repeat carries ECHO
    assert_eq!(rig.hub.known_input_modes(rig.a.id).await.len(), 1);
    assert_eq!(rig.republish_once(&rig.a).await, 1);
    let all = rig.modes().await;
    assert_eq!(
        all.iter().map(|m| m.1.clone()).collect::<Vec<_>>(),
        vec![vec![2], vec![1], vec![1]]
    );
    assert_eq!(
        browser_node(&all, &s, rig.a.id, &[1]),
        InputMode::Echo,
        "the lost ECHO message is repaired as well"
    );
}

#[tokio::test]
async fn nothing_is_republished_while_the_mode_is_unknown() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.a, &s).await;
    // a session that never reported a mode (every fielded agent)
    rig.frame(&rig.a, &s, b"old agent", 0).await;
    assert_eq!(rig.hub.known_input_modes(rig.a.id).await, Vec::new());
    assert_eq!(rig.republish_once(&rig.a).await, 0);
    // a session whose agent reported a mode and then said it cannot tell
    rig.frame(&rig.a, &s, b"", NO_ECHO).await;
    rig.frame(&rig.a, &s, b"", UNSPECIFIED).await;
    assert_eq!(rig.republish_once(&rig.a).await, 0);
    // the ticker itself stays quiet for several ticks
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run_mode_republisher(
        rig.nats.clone().unwrap(),
        rig.hub.clone(),
        rig.a.id,
        StdDuration::from_millis(20),
        cancel.clone(),
    ));
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    cancel.cancel();
    task.await.unwrap();
    let modes = rig.modes().await;
    assert_eq!(
        modes.iter().map(|m| m.1.clone()).collect::<Vec<_>>(),
        vec![vec![2], vec![0]],
        "the two changes were published, no repeat of an unknown mode"
    );
}

#[tokio::test]
async fn the_republish_is_for_the_sessions_of_the_agent_whose_listener_runs_it() {
    let rig = rig().await;
    let (sa, sb) = (session(), session());
    rig.start(&rig.a, &sa).await;
    rig.start(&rig.b, &sb).await;
    rig.frame(&rig.a, &sa, b"x", NO_ECHO).await;
    rig.frame(&rig.b, &sb, b"x", ECHO).await;
    assert_eq!(rig.modes().await.len(), 2);
    assert_eq!(rig.republish_once(&rig.a).await, 1);
    let modes = rig.modes().await;
    assert_eq!(modes.len(), 3);
    assert_eq!(modes[2], (mode_subject(&sa, rig.a.id), vec![2]));
    // a session that is over is not repeated
    rig.hub.forget_nats_session(rig.a.id, &sa).await;
    assert_eq!(rig.republish_once(&rig.a).await, 0);
}

#[tokio::test]
async fn a_stream_that_does_not_own_the_session_cannot_make_the_ingress_repeat_a_mode() {
    let rig = rig().await;
    let s = session();
    rig.start(&rig.b, &s).await;
    rig.frame(&rig.a, &s, b"forged", NO_ECHO).await;
    assert_eq!(rig.republish_once(&rig.a).await, 0);
    assert_eq!(rig.republish_once(&rig.b).await, 0);
    assert_eq!(rig.modes().await.len(), 0);
}

#[tokio::test]
async fn the_browser_node_tolerates_duplicates_and_keeps_the_latest_value() {
    let server = Uuid::new_v4();
    let s = session();
    let subject = mode_subject(&s, server);
    let msgs = |bytes: &[u8]| -> Vec<(String, Vec<u8>)> {
        bytes.iter().map(|b| (subject.clone(), vec![*b])).collect()
    };
    assert_eq!(
        browser_node(&msgs(&[2, 2, 2, 2, 2]), &s, server, &[]),
        InputMode::NoEcho
    );
    assert_eq!(
        browser_node(&msgs(&[2, 2, 1, 1, 1]), &s, server, &[]),
        InputMode::Echo
    );
    assert_eq!(
        browser_node(&msgs(&[1, 2, 2, 2, 2, 2]), &s, server, &[0]),
        InputMode::NoEcho
    );
    // a duplicate does not make a refused message admitted
    let cell = std::sync::atomic::AtomicU8::new(2);
    let other = mode_subject(&s, Uuid::new_v4());
    for _ in 0..3 {
        assert!(
            crate::terminal_audit_mode::apply_mode_message(&cell, &other, &s, server, &[1])
                .is_err()
        );
    }
    assert_eq!(cell.load(Ordering::SeqCst), 2);
}

#[test]
fn the_interval_is_five_seconds_and_the_listener_of_an_agent_runs_the_ticker() {
    assert_eq!(INPUT_MODE_REPUBLISH_INTERVAL, StdDuration::from_secs(5));
    let source = crate::source_corpus::GRPC_MODES;
    let listener = source
        .split("async fn run_nats_command_listener")
        .nth(1)
        .and_then(|rest| rest.split("async fn run_nats_cmd_sub").next())
        .expect("the listener");
    assert!(listener.contains("run_mode_republisher("));
    assert!(listener.contains("INPUT_MODE_REPUBLISH_INTERVAL"));
}

impl Rig {
    /// One round of the re-publish of `agent`, and a flush so that `modes()` sees it.
    async fn republish_once(&self, agent: &Agent) -> usize {
        republish_input_modes(&self.hub, self.nats.as_ref().unwrap(), agent.id).await
    }
}
