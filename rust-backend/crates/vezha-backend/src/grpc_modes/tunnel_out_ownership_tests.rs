//! Who may feed a tunnel session over NATS (VEZHA-174).
//!
//! The agent-to-browser direction of a tunnel whose browser socket is on ANOTHER node rides
//! `vezha.tunnel-out.<session>.<kind>[.<server id>]`. The node that holds the agent's stream
//! publishes there (`relay_tunnel_to_nats`, called by `handle_agent_message`), the node that
//! holds the browser socket relays what it receives on `vezha.tunnel-out.<session>.>` to the
//! socket (`AgentHub::admit_tunnel_out`, called by both relay loops of `main.rs`). The hub path
//! of a session on the SAME node always checked that the frame comes from the agent the session
//! was opened for; the NATS path published whatever session id the agent named.
//!
//! These tests drive the real `handle_agent_message` and `dispatch_tunnel_action` against two
//! registered agent streams and the NATS stub (the real `async_nats` client talks to it), and
//! judge the consumer's decision on the subjects the publisher really produced. What they do
//! not cover is a publisher that is not this backend: NATS has no authentication (VEZHA-210),
//! so anything that can publish can name any owner (see `TESTING.md`). The relay loops'
//! wiring is covered end to end in the database tier
//! (`a_tunnel_out_message_naming_another_agent_is_not_relayed_to_the_browser`) and pinned here
//! by a source test.

use super::*;
use crate::alert_pipeline::wait_until;
use crate::nats_stub::{NatsStub, Published};
use std::sync::atomic::AtomicUsize;

struct Agent {
    id: Uuid,
    generation: StreamGeneration,
    commands: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
}

impl Agent {
    /// The command types the agent has been sent since the last call.
    fn commands_received(&mut self) -> Vec<i32> {
        let mut types = Vec::new();
        while let Ok(Ok(message)) = self.commands.try_recv() {
            if let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload {
                types.push(command.command_type);
            }
        }
        types
    }
}

struct Rig {
    hub: Arc<AgentHub>,
    stub: NatsStub,
    nats: Option<crate::SharedBus>,
    a: Agent,
    b: Agent,
}

async fn connect(hub: &Arc<AgentHub>) -> Agent {
    let id = Uuid::new_v4();
    let (tx, commands) = mpsc::channel(64);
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
    let nats = crate::nats_stub::connect_bus(&stub.url()).await;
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

fn session() -> String {
    Uuid::new_v4().to_string()
}

static MARKERS: AtomicUsize = AtomicUsize::new(0);

impl Rig {
    /// A browser node asks the ingress, over NATS, to start `kind` (`start-terminal`,
    /// `start-vnc`, `start-docker-exec` or the stops) of `session` on `agent`.
    async fn ask(&self, agent: &Agent, session: &str, kind: &str) {
        let payload = if kind == "start-docker-exec" {
            b"web".to_vec()
        } else {
            Vec::new()
        };
        dispatch_tunnel_action(&self.hub, agent.id, session, kind, payload).await;
    }

    /// The agent behind `from` sends one frame for `session`, as its stream handler receives it.
    async fn frame(&self, from: &Agent, session: &str, vnc: bool, data: &[u8]) {
        let payload = if vnc {
            grpc::agent_to_server::Payload::VncData(grpc::VncData {
                session_id: session.to_string(),
                data: data.to_vec(),
                action: 1,
            })
        } else {
            grpc::agent_to_server::Payload::TerminalData(grpc::TerminalData {
                session_id: session.to_string(),
                data: data.to_vec(),
                action: 1,
                ..Default::default()
            })
        };
        handle_agent_message(
            &self.hub,
            from.id,
            from.generation,
            grpc::AgentToServer {
                payload: Some(payload),
            },
            &crate::redis_stub::disabled_cache(),
            &self.nats,
        )
        .await;
    }

    /// Everything published on `vezha.tunnel-out.*` so far. The messages of one client reach the
    /// stub in order, so a marker published after them proves they have all arrived.
    async fn tunnel_out(&self) -> Vec<Published> {
        let nats = self.nats.as_ref().unwrap();
        let marker = format!("vezha.marker.{}", MARKERS.fetch_add(1, Ordering::SeqCst));
        crate::nats_stub::publish_marker(nats, &marker).await;
        wait_until("the marker to reach the stub", || {
            self.stub.published().iter().any(|p| p.subject == marker)
        })
        .await;
        self.stub.published_on("vezha.tunnel-out.")
    }
}

fn stats(hub: &AgentHub) -> TunnelRelayStats {
    hub.tunnel_relay_stats()
}

// ---- the publisher side ------------------------------------------------------------------

#[tokio::test]
async fn a_session_of_another_agent_named_by_an_agent_is_not_published() {
    let mut rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal").await;
    assert_eq!(rig.b.commands_received(), vec![8], "B was told to start");

    // A names B's session: nothing reaches NATS, and the counter says why
    rig.frame(&rig.a, &s, false, b"forged output").await;
    rig.frame(&rig.a, &s, true, b"forged pixels").await;
    assert_eq!(rig.tunnel_out().await.len(), 0);
    assert_eq!(
        stats(&rig.hub),
        TunnelRelayStats {
            refused_foreign: 2,
            ..Default::default()
        }
    );

    // B's own frame still goes out, with B named as the owner
    rig.frame(&rig.b, &s, false, b"real output").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(
        out[0].subject,
        format!("vezha.tunnel-out.{s}.terminal.{}", rig.b.id)
    );
    assert_eq!(out[0].payload, b"real output");
    assert_eq!(stats(&rig.hub).published, 1);
}

#[tokio::test]
async fn normal_relay_is_unchanged_for_every_tunnel_kind_and_for_two_agents_at_once() {
    let rig = rig().await;
    let (term_a, vnc_b, exec_b) = (session(), session(), session());
    rig.ask(&rig.a, &term_a, "start-terminal").await;
    rig.ask(&rig.b, &vnc_b, "start-vnc").await;
    rig.ask(&rig.b, &exec_b, "start-docker-exec").await;

    rig.frame(&rig.a, &term_a, false, b"a terminal").await;
    rig.frame(&rig.b, &vnc_b, true, &[9, 9, 9]).await;
    rig.frame(&rig.b, &exec_b, false, b"b exec").await;
    rig.frame(&rig.a, &term_a, false, b"a terminal again").await;

    let got: Vec<(String, Vec<u8>)> = rig
        .tunnel_out()
        .await
        .into_iter()
        .map(|p| (p.subject, p.payload))
        .collect();
    let expected = vec![
        (
            format!("vezha.tunnel-out.{term_a}.terminal.{}", rig.a.id),
            b"a terminal".to_vec(),
        ),
        (
            format!("vezha.tunnel-out.{vnc_b}.vnc.{}", rig.b.id),
            vec![9, 9, 9],
        ),
        (
            format!("vezha.tunnel-out.{exec_b}.terminal.{}", rig.b.id),
            b"b exec".to_vec(),
        ),
        (
            format!("vezha.tunnel-out.{term_a}.terminal.{}", rig.a.id),
            b"a terminal again".to_vec(),
        ),
    ];
    assert_eq!(got, expected);
    assert_eq!(
        stats(&rig.hub),
        TunnelRelayStats {
            published: 4,
            ..Default::default()
        }
    );
}

#[tokio::test]
async fn a_session_nobody_started_or_that_was_stopped_publishes_nothing() {
    let rig = rig().await;
    let s = session();
    // never started
    rig.frame(&rig.a, &s, false, b"x").await;
    // started, then stopped: a late frame of the agent is not published
    rig.ask(&rig.a, &s, "start-terminal").await;
    rig.frame(&rig.a, &s, false, b"live").await;
    rig.ask(&rig.a, &s, "stop-terminal").await;
    rig.frame(&rig.a, &s, false, b"late").await;
    // a stop of ANOTHER agent does not end A's session
    let t = session();
    rig.ask(&rig.a, &t, "start-vnc").await;
    rig.ask(&rig.b, &t, "stop-vnc").await;
    rig.frame(&rig.a, &t, true, b"still mine").await;

    let got: Vec<Vec<u8>> = rig
        .tunnel_out()
        .await
        .into_iter()
        .map(|p| p.payload)
        .collect();
    assert_eq!(got, vec![b"live".to_vec(), b"still mine".to_vec()]);
    assert_eq!(
        stats(&rig.hub),
        TunnelRelayStats {
            published: 2,
            refused_unknown: 2,
            ..Default::default()
        }
    );
}

#[tokio::test]
async fn a_session_id_that_is_a_subject_fragment_publishes_nothing() {
    // Before the check an agent could name `<B's session>.terminal.<B>` and have the frame
    // published on a subject of its own making; ids with dots, wildcards or spaces are no
    // session ids at all (the browser side uses UUIDs).
    let rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal").await;
    for hostile in [
        format!("{s}.terminal.{}", rig.b.id),
        format!("{s}.x"),
        "*".to_string(),
        ">".to_string(),
        "a b".to_string(),
        String::new(),
        "x".repeat(10_000),
    ] {
        rig.frame(&rig.a, &hostile, false, b"x").await;
    }
    assert_eq!(rig.tunnel_out().await.len(), 0);
    assert_eq!(stats(&rig.hub).refused_unknown, 7);
}

#[tokio::test]
async fn starts_that_cannot_be_recorded_start_nothing() {
    let mut rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal").await;
    assert_eq!(rig.b.commands_received(), vec![8]);

    // A cannot take B's session over by starting it: A is told nothing, B keeps it
    rig.ask(&rig.a, &s, "start-terminal").await;
    assert_eq!(rig.a.commands_received(), Vec::<i32>::new());
    rig.frame(&rig.a, &s, false, b"forged").await;
    rig.frame(&rig.b, &s, false, b"real").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"real");

    // ids that are not tokens a subject can carry start nothing
    for bad in ["", "a.b", "*", ">", "a b", &"x".repeat(129)] {
        rig.ask(&rig.a, bad, "start-terminal").await;
    }
    assert_eq!(rig.a.commands_received(), Vec::<i32>::new());
    assert_eq!(stats(&rig.hub).start_refused, 7);

    // B starting its own session again is fine (an idempotent start)
    rig.ask(&rig.b, &s, "start-terminal").await;
    assert_eq!(rig.b.commands_received(), vec![8]);
    assert_eq!(rig.hub.nats_session_count().await, 1);
}

#[tokio::test]
async fn a_start_for_an_agent_that_is_not_here_is_not_recorded() {
    // a relay that outlived its agent (or whose agent is on another node) records nothing
    let hub = AgentHub::new();
    let offline = Uuid::new_v4();
    dispatch_tunnel_action(&hub, offline, &session(), "start-terminal", Vec::new()).await;
    assert_eq!(hub.nats_session_count().await, 0);
    assert_eq!(stats(&hub), TunnelRelayStats::default());
}

#[tokio::test]
async fn the_sessions_of_a_stream_go_with_the_stream() {
    let mut rig = rig().await;
    let (sa, sb) = (session(), session());
    rig.ask(&rig.a, &sa, "start-terminal").await;
    rig.ask(&rig.b, &sb, "start-terminal").await;
    assert_eq!(rig.hub.nats_session_count().await, 2);

    // A's stream ends: A's sessions are gone, B's stay
    assert!(
        rig.hub
            .deregister_if_current(rig.a.id, rig.a.generation)
            .await
    );
    assert_eq!(rig.hub.nats_session_count().await, 1);
    rig.frame(&rig.a, &sa, false, b"after the end").await;
    rig.frame(&rig.b, &sb, false, b"b still here").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].payload, b"b still here");

    // B reconnects on a newer stream (the old one is replaced): its sessions were of the old one
    let (tx, _rx) = mpsc::channel(8);
    let newer = rig.hub.register(rig.b.id, tx).await;
    assert!(newer.generation > rig.b.generation);
    assert_eq!(rig.hub.nats_session_count().await, 0);
    rig.frame(&rig.b, &sb, false, b"from the old stream").await;
    assert_eq!(rig.tunnel_out().await.len(), 1, "nothing new was published");
    let _ = rig.b.commands_received();
}

#[tokio::test]
async fn a_session_of_the_hubs_own_browser_socket_is_the_hub_paths_business() {
    // the browser socket is on THIS node: the hub delivers (and checks the owner itself), and
    // nothing is published on NATS for it, as there is nobody on another node to read it
    let rig = rig().await;
    let s = session();
    let (tx, mut rx) = mpsc::channel(8);
    let _guard = rig
        .hub
        .register_tunnel_with_stop(rig.b.id, s.clone(), tx, Some(9))
        .await;
    rig.frame(&rig.b, &s, false, b"local").await;
    assert_eq!(rx.try_recv().unwrap(), b"local");
    // a frame of A for B's local session reaches nobody (the hub's own check)
    rig.frame(&rig.a, &s, false, b"forged").await;
    assert!(rx.try_recv().is_err());
    assert_eq!(rig.tunnel_out().await.len(), 0);
    assert_eq!(stats(&rig.hub), TunnelRelayStats::default());
}

#[tokio::test]
async fn with_no_nats_the_frames_cost_no_check_and_the_hub_path_is_unchanged() {
    let mut rig = rig().await;
    rig.nats = None;
    let s = session();
    let (tx, mut rx) = mpsc::channel(8);
    let _guard = rig
        .hub
        .register_tunnel_with_stop(rig.b.id, s.clone(), tx, Some(9))
        .await;
    rig.frame(&rig.b, &s, false, b"local").await;
    rig.frame(&rig.a, &s, false, b"forged").await;
    assert_eq!(rx.try_recv().unwrap(), b"local");
    assert!(rx.try_recv().is_err());
    assert_eq!(stats(&rig.hub), TunnelRelayStats::default());
}

// ---- the consumer side -------------------------------------------------------------------

const S: &str = "0b3d6f6e-1f3e-4a51-9a52-0a1d4c6c1c11";

fn admit(hub: &AgentHub, subject: &str, expected: Uuid) -> bool {
    hub.admit_tunnel_out(subject, S, expected, 5)
}

#[test]
fn the_consumer_relays_only_what_names_its_own_server() {
    let hub = AgentHub::new();
    let (mine, other) = (Uuid::new_v4(), Uuid::new_v4());
    let subject = |tail: &str| format!("vezha.tunnel-out.{S}.{tail}");

    // the owner it opened the session for, in the spellings a UUID has
    assert!(admit(&hub, &subject(&format!("terminal.{mine}")), mine));
    assert!(admit(&hub, &subject(&format!("vnc.{mine}")), mine));
    assert!(admit(
        &hub,
        &subject(&format!("terminal.{}", mine.to_string().to_uppercase())),
        mine
    ));
    assert!(admit(
        &hub,
        &subject(&format!("terminal.{}", mine.simple())),
        mine
    ));
    assert_eq!(hub.tunnel_relay_stats(), TunnelRelayStats::default());

    // another agent's frames: dropped and counted
    assert!(!admit(&hub, &subject(&format!("terminal.{other}")), mine));
    assert!(!admit(&hub, &subject(&format!("vnc.{other}")), mine));
    assert_eq!(hub.tunnel_relay_stats().out_wrong_owner, 2);

    // shapes that are neither `<kind>` nor `<kind>.<server id>`: dropped and counted
    for bad in [
        format!("vezha.tunnel-out.{S}.terminal.{mine}.extra"),
        format!("vezha.tunnel-out.{S}.terminal."),
        format!("vezha.tunnel-out.{S}."),
        format!("vezha.tunnel-out.{S}"),
        format!("vezha.tunnel-out.{S}.terminal.not-a-uuid"),
        format!("vezha.tunnel-out.{S}.terminal.{mine}x"),
        format!("vezha.tunnel-out.{S}x.terminal.{mine}"),
        format!("vezha.tunnel-out.other-session.terminal.{mine}"),
        format!("vezha.tunnel.{mine}.to-agent.{S}.terminal-data"),
    ] {
        assert!(!admit(&hub, &bad, mine), "{bad}");
    }
    assert_eq!(hub.tunnel_relay_stats().out_malformed, 9);
    assert_eq!(hub.tunnel_relay_stats().out_legacy_accepted, 0);
}

#[test]
fn a_subject_without_an_owner_is_relayed_for_a_rolling_upgrade_unless_owners_are_required() {
    let hub = AgentHub::new();
    let mine = Uuid::new_v4();
    let legacy = format!("vezha.tunnel-out.{S}.terminal");
    // an ingress node of the previous version publishes this
    assert!(admit(&hub, &legacy, mine));
    assert_eq!(hub.tunnel_relay_stats().out_legacy_accepted, 1);

    hub.set_tunnel_out_requires_owner(true);
    assert!(!admit(&hub, &legacy, mine));
    assert_eq!(hub.tunnel_relay_stats().out_unattributed_refused, 1);
    // an owner is still accepted, and still checked
    assert!(admit(&hub, &format!("{legacy}.{mine}"), mine));
    assert!(!admit(&hub, &format!("{legacy}.{}", Uuid::new_v4()), mine));

    hub.set_tunnel_out_requires_owner(false);
    assert!(admit(&hub, &legacy, mine));
    assert_eq!(hub.tunnel_relay_stats().out_legacy_accepted, 2);
}

#[tokio::test]
async fn what_the_publisher_sends_the_consumer_of_that_session_admits_and_no_other_does() {
    // the two ends agree on the subject: B's published frame is admitted by the browser node
    // that opened the session for B, and refused by a node that opened it for A
    let rig = rig().await;
    let s = session();
    rig.ask(&rig.b, &s, "start-terminal").await;
    rig.frame(&rig.b, &s, false, b"out").await;
    let out = rig.tunnel_out().await;
    assert_eq!(out.len(), 1);
    let consumer = AgentHub::new();
    assert!(consumer.admit_tunnel_out(&out[0].subject, &s, rig.b.id, 3));
    assert!(!consumer.admit_tunnel_out(&out[0].subject, &s, rig.a.id, 3));
    assert_eq!(consumer.tunnel_relay_stats().out_wrong_owner, 1);
}

// ---- the wiring --------------------------------------------------------------------------

/// The two relay loops of `main.rs` are the only code that hands a `vezha.tunnel-out.*` payload
/// to a browser socket, and each asks the gate first; the one publisher asks the registry
/// first. (The behaviour itself is tested above and in the database tier; this keeps a new loop
/// or a refactor from skipping the gate.)
#[test]
fn the_relay_loops_ask_the_gate_and_the_publisher_asks_the_registry() {
    // (VEZHA-36 O5c: the two NATS relay loops are the relay's ONE tunnel, `agent_relay/tunnel.rs`: its `recv` is the only code that hands a
    // `vezha.tunnel-out.*` payload on, and it asks the gate first; the session loop of `main.rs`'s corpus sends what `recv` returned, and a
    // payload that did not come from a tunnel to the socket is nowhere)
    let tunnel = include_str!("../agent_relay/tunnel.rs");
    let sites: Vec<usize> = tunnel
        .match_indices("return Ok(TunnelFrame { kind: self.kind, payload: msg.payload })")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        sites.len(),
        1,
        "the relay's recv is the only place that hands a NATS payload on"
    );
    for at in sites {
        // (VEZHA-240: the gate is `classify`, which runs the hub's `classify_tunnel_out`, so the payload is only handed on a `Payload` verdict)
        let before = &tunnel[at.saturating_sub(1200)..at];
        assert!(
            before.contains("self.gate.classify(") && before.contains("OutVerdict::Payload => {}"),
            "the relay hands a NATS payload to the browser without asking the gate: {before}"
        );
    }
    let main = crate::source_corpus::MAIN.replace("\r\n", "\n");
    assert!(
        !main.contains("subscribe_tunnel_out("),
        "a session loop outside the relay subscribes to tunnel-out and would bypass the gate"
    );

    let grpc = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
    let body = grpc
        .split("async fn relay_tunnel_to_nats(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("relay_tunnel_to_nats");
    let check = body.find("route_agent_tunnel_frame(").expect("the check");
    // (O1b: the publish is the registry's `tunnel_out` builder through `nats_calls`)
    let publish = body
        .find("nats_calls::publish_tunnel_out(")
        .expect("the publish");
    assert!(check < publish, "the publisher checks the session first");
    assert_eq!(body.matches("nats_calls::publish_tunnel_out(").count(), 1);
}
