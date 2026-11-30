//! QA tests for the NATS tunnel-out ownership check (VEZHA-174), added beside the developer's
//! `tunnel_out_ownership_tests`: ordering of the first frames against the start, a stream
//! that ends late after a newer one replaced it, an id reused by another agent, every start /
//! stop kind, the owner token's spellings, the switch's spellings, a flood of refused frames and
//! of starts, and the ingress node used by the two-node database-tier test
//! (`a_frame_an_agent_names_for_another_agents_session_never_reaches_that_agents_browser`).
//!
//! Nothing here assumes a duration: waits are `wait_until` on an observable condition.

use super::*;
use crate::alert_pipeline::wait_until;
use crate::nats_stub::{NatsStub, Published};
use std::time::Duration;

/// A registered agent stream of the node under test and the commands the hub sent to it.
pub(crate) struct Agent {
    pub(crate) id: Uuid,
    pub(crate) generation: StreamGeneration,
    pub(crate) commands: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
}

impl Agent {
    /// The command types received since the last call.
    pub(crate) fn commands_received(&mut self) -> Vec<i32> {
        let mut types = Vec::new();
        while let Ok(Ok(message)) = self.commands.try_recv() {
            if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
                types.push(command.command_type);
            }
        }
        types
    }

    /// Waits until the hub sent this agent a command of `command_type` (a start or a stop).
    pub(crate) async fn wait_command(&mut self, command_type: i32) {
        loop {
            match tokio::time::timeout(Duration::from_secs(20), self.commands.recv()).await {
                Ok(Some(Ok(message))) => {
                    if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload
                        && command.command_type == command_type
                    {
                        return;
                    }
                }
                other => panic!("no command {command_type} reached the agent: {other:?}"),
            }
        }
    }
}

fn terminal_frame(session: &str, data: &[u8]) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::TerminalData(
            grpc::TerminalData {
                session_id: session.to_string(),
                data: data.to_vec(),
                action: 1,
                ..Default::default()
            },
        )),
    }
}

fn vnc_frame(session: &str, data: &[u8]) -> grpc::AgentToServer {
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::VncData(grpc::VncData {
            session_id: session.to_string(),
            data: data.to_vec(),
            action: 1,
        })),
    }
}

/// The ingress node of a two-node test: a hub with agent streams, the relay subscriptions of
/// `run_nats_command_listener` per agent (as production starts them when an agent registers),
/// and `handle_agent_message`, the function the stream loop calls for every frame an agent sent.
/// It talks to the NATS (stub) that the browser node under test uses.
pub(crate) struct IngressNode {
    pub(crate) hub: Arc<AgentHub>,
    nats: async_nats::Client,
    cancel: tokio_util::sync::CancellationToken,
}

impl IngressNode {
    pub(crate) async fn start(nats_url: String) -> IngressNode {
        IngressNode {
            hub: AgentHub::new(),
            nats: async_nats::connect(nats_url).await.expect("ingress NATS"),
            cancel: tokio_util::sync::CancellationToken::new(),
        }
    }

    pub(crate) async fn connect_agent(&self, id: Uuid) -> Agent {
        let (tx, commands) = mpsc::channel(64);
        let registration = self
            .hub
            .register_relaying(id, tx, &Some(self.nats.clone()))
            .await;
        tokio::spawn(run_nats_command_listener(
            Some(self.nats.clone()),
            self.hub.clone(),
            id,
            self.cancel.child_token(),
        ));
        Agent {
            id,
            generation: registration.generation,
            commands,
        }
    }

    /// The stream of `agent` ends (VEZHA-240): the cleanup the stream task runs after its read loop.
    pub(crate) async fn end_agent(&self, agent: &Agent) {
        self.hub
            .deregister_relaying(agent.id, agent.generation, &Some(self.nats.clone()))
            .await;
    }

    /// The agent of `old` opens a NEWER stream (the same server id; the relay subscriptions of the
    /// first stream keep serving the server, as production's `ensure_nats_relay` does).
    pub(crate) async fn replace_agent(&self, old: &Agent) -> Agent {
        let (tx, commands) = mpsc::channel(64);
        let registration = self
            .hub
            .register_relaying(old.id, tx, &Some(self.nats.clone()))
            .await;
        Agent {
            id: old.id,
            generation: registration.generation,
            commands,
        }
    }

    /// Any frame of `from`, as the stream handler receives it (VEZHA-147: an exited frame).
    pub(crate) async fn message(&self, from: &Agent, message: grpc::AgentToServer) {
        handle_agent_message(
            &self.hub,
            from.id,
            from.generation,
            message,
            &crate::redis_stub::disabled_cache(),
            &Some(self.nats.clone()),
        )
        .await;
    }

    /// One TerminalData (or VncData) frame of `from`, as the stream handler receives it.
    pub(crate) async fn frame(&self, from: &Agent, session: &str, vnc: bool, data: &[u8]) {
        let message = if vnc {
            vnc_frame(session, data)
        } else {
            terminal_frame(session, data)
        };
        handle_agent_message(
            &self.hub,
            from.id,
            from.generation,
            message,
            &crate::redis_stub::disabled_cache(),
            &Some(self.nats.clone()),
        )
        .await;
    }
}

impl Drop for IngressNode {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

// ---- plain tests -----------------------------------------------------------------------

struct Rig {
    hub: Arc<AgentHub>,
    stub: NatsStub,
    nats: async_nats::Client,
    a: Agent,
    b: Agent,
}

async fn connect(hub: &Arc<AgentHub>) -> Agent {
    let id = Uuid::new_v4();
    let (tx, commands) = mpsc::channel(8192);
    let registration = hub.register(id, tx).await;
    Agent {
        id,
        generation: registration.generation,
        commands,
    }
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
        nats,
        a,
        b,
    }
}

fn session() -> String {
    Uuid::new_v4().to_string()
}

impl Rig {
    async fn ask(&self, agent: &Agent, session: &str, kind: &str, payload: &[u8]) {
        dispatch_tunnel_action(&self.hub, agent.id, session, kind, payload.to_vec()).await;
    }

    async fn frame(&self, from: &Agent, session: &str, data: &[u8]) {
        handle_agent_message(
            &self.hub,
            from.id,
            from.generation,
            terminal_frame(session, data),
            &crate::redis_stub::disabled_cache(),
            &Some(self.nats.clone()),
        )
        .await;
    }

    /// Everything published on `vezha.tunnel-out.*` once the messages before a marker arrived.
    async fn tunnel_out(&self) -> Vec<Published> {
        let marker = format!("vezha.marker.{}", Uuid::new_v4());
        self.nats.publish(marker.clone(), "m".into()).await.unwrap();
        self.nats.flush().await.unwrap();
        wait_until("the marker to reach the stub", || {
            self.stub.published().iter().any(|p| p.subject == marker)
        })
        .await;
        self.stub.published_on("vezha.tunnel-out.")
    }
}

#[tokio::test]
async fn first_frames_before_the_start_are_dropped_and_the_session_works_after_it() {
    // a frame that overtakes the start (a real agent has not been told to start yet) is refused,
    // not queued, and does not poison the session
    let rig = rig().await;
    let s = session();
    rig.frame(&rig.b, &s, b"early").await;
    rig.ask(&rig.b, &s, "start-terminal", b"").await;
    rig.frame(&rig.b, &s, b"first real frame").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"first real frame");
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!((stats.published, stats.refused_unknown), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_is_recorded_before_the_agent_can_answer_the_start() {
    // The agent answers every start with a frame at once, from another task. If the hub told the
    // agent before it recorded the session, some first frames would be refused.
    const SESSIONS: usize = 300;
    let rig = rig().await;
    let (hub, nats) = (rig.hub.clone(), rig.nats.clone());
    let Rig { mut b, .. } = rig;
    let (b_id, b_generation) = (b.id, b.generation);
    let answering = tokio::spawn(async move {
        let mut answered = 0usize;
        while answered < SESSIONS {
            let Some(Ok(message)) = b.commands.recv().await else {
                break;
            };
            let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload else {
                continue;
            };
            let session = command
                .params
                .get("session_id")
                .cloned()
                .unwrap_or_default();
            handle_agent_message(
                &hub,
                b_id,
                b_generation,
                terminal_frame(&session, b"hello"),
                &crate::redis_stub::disabled_cache(),
                &Some(nats.clone()),
            )
            .await;
            answered += 1;
        }
        answered
    });
    for _ in 0..SESSIONS {
        dispatch_tunnel_action(&rig.hub, b_id, &session(), "start-terminal", Vec::new()).await;
    }
    assert_eq!(answering.await.unwrap(), SESSIONS);
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(
        (
            stats.published,
            stats.refused_unknown,
            stats.refused_foreign
        ),
        (SESSIONS as u64, 0, 0),
        "a first frame was refused: the agent was told before the session was recorded"
    );
}

#[tokio::test]
async fn a_stream_that_ends_late_does_not_sweep_the_sessions_of_the_newer_one() {
    // B reconnects (generation 2 replaces 1) and opens a session on it; the end of the OLD
    // stream is noticed only afterwards (a half-open peer): it must not take the new one's
    // session with it
    let rig = rig().await;
    let old_generation = rig.b.generation;
    let (tx, rx) = mpsc::channel(64);
    let newer = rig.hub.register(rig.b.id, tx).await;
    assert!(newer.generation > old_generation);
    let b2 = Agent {
        id: rig.b.id,
        generation: newer.generation,
        commands: rx,
    };
    let s = session();
    rig.ask(&b2, &s, "start-terminal", b"").await;
    assert_eq!(rig.hub.nats_session_count().await, 1);

    assert!(
        !rig.hub
            .deregister_if_current(rig.b.id, old_generation)
            .await,
        "the old stream is not the current registration"
    );
    assert_eq!(rig.hub.nats_session_count().await, 1);
    rig.frame(&b2, &s, b"still flowing").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"still flowing");
}

#[tokio::test]
async fn an_id_reused_after_its_stop_belongs_to_the_next_agent_only() {
    let mut rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal", b"").await;
    rig.ask(&rig.b, &s, "stop-terminal", b"").await;
    assert_eq!(rig.hub.nats_session_count().await, 0);
    rig.ask(&rig.a, &s, "start-terminal", b"").await;
    assert_eq!(rig.a.commands_received(), vec![8]);
    assert_eq!(rig.hub.nats_session_count().await, 1);

    rig.frame(&rig.b, &s, b"b is not the owner any more").await;
    rig.frame(&rig.a, &s, b"a owns it").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(
        out[0].subject,
        format!("vezha.tunnel-out.{s}.terminal.{}", rig.a.id)
    );
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!((stats.published, stats.refused_foreign), (1, 1));
}

#[tokio::test]
async fn every_start_kind_records_every_stop_kind_forgets_and_nothing_else_records() {
    let mut rig = rig().await;
    for (start, stop, command, payload) in [
        ("start-terminal", "stop-terminal", 8, &b""[..]),
        ("start-vnc", "stop-vnc", 3, &b""[..]),
        ("start-docker-exec", "stop-docker-exec", 16, &b"web"[..]),
    ] {
        let s = session();
        rig.ask(&rig.b, &s, start, payload).await;
        assert_eq!(rig.b.commands_received(), vec![command], "{start}");
        assert_eq!(rig.hub.nats_session_count().await, 1, "{start} records");
        rig.ask(&rig.b, &s, stop, b"").await;
        assert_eq!(rig.hub.nats_session_count().await, 0, "{stop} forgets");
        // a stop for a session that is not recorded is harmless
        rig.ask(&rig.b, &s, stop, b"").await;
        assert_eq!(rig.hub.nats_session_count().await, 0);
        let _ = rig.b.commands_received();
    }

    // kinds that are no start record nothing: data actions, resize, unknown kinds
    for kind in [
        "start-rdp",
        "start-terminal2",
        "terminal-data",
        "terminal-resize",
        "vnc",
        "",
        "STOP-terminal",
    ] {
        rig.ask(&rig.b, &session(), kind, b"x").await;
    }
    assert_eq!(rig.hub.nats_session_count().await, 0);

    // a docker exec start whose container id is missing or invalid starts and records nothing
    for payload in [&b""[..], b"../etc", b"a b", &[0xff, 0xfe], b"web;id"] {
        rig.ask(&rig.b, &session(), "start-docker-exec", payload)
            .await;
    }
    assert_eq!(rig.hub.nats_session_count().await, 0);
    assert_eq!(rig.b.commands_received(), Vec::<i32>::new());
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(
        stats.start_refused, 0,
        "dropped before the record, not counted as ownership"
    );
}

#[tokio::test]
async fn a_vnc_frame_of_the_owner_is_published_with_the_vnc_kind_and_a_foreign_one_is_not() {
    let rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-vnc", b"").await;
    for (from, vnc, data) in [(&rig.a, true, &b"forged"[..]), (&rig.b, true, &b"real"[..])] {
        let message = if vnc {
            vnc_frame(&s, data)
        } else {
            terminal_frame(&s, data)
        };
        handle_agent_message(
            &rig.hub,
            from.id,
            from.generation,
            message,
            &crate::redis_stub::disabled_cache(),
            &Some(rig.nats.clone()),
        )
        .await;
    }
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(
        out[0].subject,
        format!("vezha.tunnel-out.{s}.vnc.{}", rig.b.id)
    );
}

#[test]
fn the_owner_token_is_a_server_id_in_any_spelling_of_one_and_nothing_else() {
    let hub = AgentHub::new();
    let mine = Uuid::new_v4();
    let s = "0b3d6f6e-1f3e-4a51-9a52-0a1d4c6c1c11";
    let admit =
        |tail: &str| hub.admit_tunnel_out(&format!("vezha.tunnel-out.{s}.{tail}"), s, mine, 1);

    // spellings of the SAME id (a UUID has no dot: the owner token never splits)
    assert!(admit(&format!("terminal.{}", mine.hyphenated())));
    assert!(admit(&format!("terminal.{}", mine.braced())));
    assert!(admit(&format!("terminal.{}", mine.urn())));

    // a token that is not exactly one server id
    for tail in [
        format!("terminal.{mine} "),
        format!("terminal. {mine}"),
        format!("terminal.{mine}\n"),
        "terminal.*".to_string(),
        "terminal.>".to_string(),
        "terminal.00000000-0000-0000-0000-000000000000".to_string(),
        format!("terminal..{mine}"),
        format!(".{mine}"),
        format!("..{mine}"),
        "terminal".to_string() + "." + &"f".repeat(4096),
    ] {
        assert!(!admit(&tail), "admitted: {tail:?}");
    }
    // the session in the subject must be the consumer's own, whole
    assert!(!hub.admit_tunnel_out(
        &format!("vezha.tunnel-out.{s}.terminal.{mine}"),
        "0b3d6f6e-1f3e-4a51-9a52-0a1d4c6c1c1",
        mine,
        1
    ));
    assert!(!hub.admit_tunnel_out(
        &format!("vezha.tunnel-out.{s}.terminal.{mine}"),
        "",
        mine,
        1
    ));
}

#[test]
fn only_one_and_true_switch_the_owner_requirement_on() {
    for on in ["1", "true", "TRUE", "True", " 1 ", "\ttrue\n"] {
        assert!(tunnel_out_requires_owner_from(Some(on)), "{on:?}");
    }
    // everything else, including the spellings an operator may expect, leaves it off
    for off in ["", "0", "false", "yes", "on", "2", "enabled", "t", "1 1"] {
        assert!(!tunnel_out_requires_owner_from(Some(off)), "{off:?}");
    }
    assert!(!tunnel_out_requires_owner_from(None), "unset is off");
}

#[tokio::test]
async fn a_flood_of_refused_frames_publishes_nothing_counts_each_and_leaves_the_owner_alone() {
    const FLOOD: u64 = 20_000;
    let rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal", b"").await;
    for _ in 0..FLOOD {
        rig.frame(&rig.a, &s, b"forged").await;
    }
    for _ in 0..FLOOD {
        rig.frame(&rig.a, &session(), b"invented").await;
    }
    // memory: nothing a refused frame names is remembered
    assert_eq!(rig.hub.nats_session_count().await, 1);
    rig.frame(&rig.b, &s, b"real").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"real");
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(
        (
            stats.refused_foreign,
            stats.refused_unknown,
            stats.published
        ),
        (FLOOD, FLOOD, 1)
    );
}

#[tokio::test]
async fn the_sessions_a_node_never_stops_are_held_up_to_the_cap_and_until_the_stream_ends() {
    // a browser node that crashes sends no stop: its sessions stay recorded for the agent's
    // stream, up to NATS_SESSIONS_PER_SERVER_MAX per server (VEZHA-174 TL), and go with the stream
    let starts = NATS_SESSIONS_PER_SERVER_MAX + 100;
    let mut rig = rig().await;
    for _ in 0..starts {
        rig.ask(&rig.b, &session(), "start-terminal", b"").await;
    }
    rig.ask(&rig.a, &session(), "start-terminal", b"").await;
    assert_eq!(
        rig.hub.nats_session_count().await,
        NATS_SESSIONS_PER_SERVER_MAX + 1,
        "B is held at the cap, A has its own"
    );
    // the refused starts were not forwarded to the agent
    let sent_to_b = rig.b.commands_received();
    assert_eq!(
        sent_to_b.len(),
        NATS_SESSIONS_PER_SERVER_MAX,
        "{sent_to_b:?}"
    );
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(stats.start_refused, 100);
    assert!(
        rig.hub
            .deregister_if_current(rig.b.id, rig.b.generation)
            .await
    );
    assert_eq!(
        rig.hub.nats_session_count().await,
        1,
        "only A's session is left"
    );
}

#[tokio::test]
async fn at_the_cap_a_stop_frees_a_slot_and_a_repeated_start_of_a_recorded_session_is_kept() {
    let mut rig = rig().await;
    let mut sessions = Vec::new();
    for _ in 0..NATS_SESSIONS_PER_SERVER_MAX {
        let s = session();
        rig.ask(&rig.b, &s, "start-terminal", b"").await;
        sessions.push(s);
    }
    rig.b.commands_received();
    // a new session is refused, nothing is sent to the agent, and its frames are not published
    let refused = session();
    rig.ask(&rig.b, &refused, "start-vnc", b"").await;
    assert!(rig.b.commands_received().is_empty());
    rig.frame(&rig.b, &refused, b"never").await;
    assert!(rig.tunnel_out().await.is_empty());
    // the same pair again is not a new session: still accepted and forwarded
    rig.ask(&rig.b, &sessions[0], "start-terminal", b"").await;
    assert_eq!(rig.b.commands_received().len(), 1);
    assert_eq!(
        rig.hub.nats_session_count().await,
        NATS_SESSIONS_PER_SERVER_MAX
    );
    // a stop frees one slot, which the next start takes
    rig.ask(&rig.b, &sessions[1], "stop-terminal", b"").await;
    rig.ask(&rig.b, &refused, "start-vnc", b"").await;
    rig.frame(&rig.b, &refused, b"now").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"now");
    assert_eq!(
        rig.hub.nats_session_count().await,
        NATS_SESSIONS_PER_SERVER_MAX
    );
}

#[test]
fn the_refusal_log_gate_lets_one_line_per_interval_through_and_counts_what_it_held_back() {
    // synthetic instants: no clock, no sleep
    let gate = RefusalLogGate::default();
    let t0 = gate.origin;
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    assert_eq!(gate.permit(at(0)), Some(0), "the first refusal is logged");
    for ms in [1, 10, 500, 999] {
        assert_eq!(gate.permit(at(ms)), None, "{ms} ms: inside the interval");
    }
    assert_eq!(
        gate.permit(at(1_000)),
        Some(4),
        "the line says it held 4 back"
    );
    assert_eq!(gate.permit(at(1_001)), None);
    assert_eq!(gate.permit(at(2_500)), Some(1));
    // a long quiet time does not bank lines: one passes, the next is held again
    assert_eq!(gate.permit(at(3_600_000)), Some(0));
    assert_eq!(gate.permit(at(3_600_001)), None);
    // an instant before the origin cannot panic or open the gate twice
    assert_eq!(gate.permit(t0), None);
}

#[tokio::test]
async fn a_flood_of_refusals_writes_a_bounded_number_of_log_lines() {
    // the gate sits on the hot path: 20 000 foreign frames pass it, almost all are held back
    // (the counters keep the exact total)
    let rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal", b"").await;
    for _ in 0..20_000 {
        rig.hub
            .route_agent_tunnel_frame(&s, rig.a.id, rig.a.generation, "terminal", 6)
            .await;
    }
    let held_back = rig.hub.tunnel_relay.log_foreign.gate.held_back();
    assert!(
        held_back >= 20_000 - 20,
        "a line was written per frame: only {held_back} of 20000 were held back"
    );
    assert_eq!(rig.hub.tunnel_relay_stats().refused_foreign, 20_000);
}
