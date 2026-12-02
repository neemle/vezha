//! The end of an agent's stream, told to the browser node of a NATS-relayed tunnel (VEZHA-240).
//!
//! The node that holds the agent's stream publishes `vezha.tunnel-out.<session>.closed.<server id>`
//! (an empty body) for each NATS-relayed session it recorded (VEZHA-174) when that stream ends or
//! is replaced; the browser node's relay loops end on it (`AgentHub::classify_tunnel_out`, called
//! by both loops of `main.rs`). These tests drive the real hub (`register_relaying`,
//! `deregister_relaying`, `dispatch_tunnel_action`, `handle_agent_message`) against the in-process
//! NATS stub the real `async_nats` client talks to, and judge the consumer's decision on the
//! subjects the publisher really produced. The relay loops and the browser socket are covered end to
//! end in the database tier (`a_relayed_tunnel_closes_when_the_agents_stream_on_the_other_node_ends`
//! and its neighbours in `http_characterization_streaming_tests`), and the production wiring of the
//! stream task in `grpc_ingress_tests`.
//!
//! Nothing here sleeps for a duration: waits are `wait_until` on an observable condition, bounded.

use super::*;
use crate::alert_pipeline::wait_until;
use crate::nats_stub::{NatsStub, Published};
use futures_util::StreamExt;
use std::time::{Duration, Instant};

/// The cases of the QA of VEZHA-240 (a child module: it uses this module's rig).
mod qa;

/// The bound of the NATS publishes of the agent loop (VEZHA-171 QA).
mod publish_bound;

/// The NATS message authentication at the relay, closed-message and config sites, with a key
/// (VEZHA-210 BERSERK stage 2).
mod keyed;

/// The drop of a stuck agent's stream tells the browser nodes of its relayed sessions (VEZHA-200 QA).
mod stuck_eviction;

/// How soon the `closed` messages must be on NATS after a stream's end.
const SHORT_BOUND: Duration = Duration::from_secs(3);

struct Agent {
    id: Uuid,
    generation: StreamGeneration,
    /// (kept so that the channel of the stream stays open; the commands are not inspected here)
    _commands: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
}

struct Rig {
    hub: Arc<AgentHub>,
    stub: NatsStub,
    nats: Option<crate::SharedBus>,
}

async fn rig() -> Rig {
    let stub = NatsStub::start().await;
    let nats = crate::nats_stub::connect_bus(&stub.url()).await;
    Rig {
        hub: AgentHub::new(),
        stub,
        nats: Some(nats),
    }
}

fn session() -> String {
    Uuid::new_v4().to_string()
}

impl Rig {
    /// A stream of agent `id` registers as the production stream task does (`register_relaying`).
    async fn connect_as(&self, id: Uuid) -> Agent {
        let (tx, commands) = mpsc::channel(8192);
        let registration = self.hub.register_relaying(id, tx, &self.nats).await;
        Agent {
            id,
            generation: registration.generation,
            _commands: commands,
        }
    }

    async fn connect(&self) -> Agent {
        self.connect_as(Uuid::new_v4()).await
    }

    /// The stream of `agent` ends: the cleanup the stream task runs after its read loop.
    async fn end(&self, agent: &Agent) -> bool {
        self.hub
            .deregister_relaying(agent.id, agent.generation, &self.nats)
            .await
    }

    /// A browser node asks the ingress, over NATS, to start or stop a tunnel session on `agent`.
    async fn ask(&self, agent: &Agent, session: &str, kind: &str) {
        let payload = if kind == "start-docker-exec" {
            b"web".to_vec()
        } else {
            Vec::new()
        };
        dispatch_tunnel_action(&self.hub, agent.id, session, kind, payload).await;
    }

    /// The agent sends one terminal frame for `session`, as its stream handler receives it.
    async fn frame(&self, from: &Agent, session: &str, data: &[u8]) {
        handle_agent_message(
            &self.hub,
            from.id,
            from.generation,
            grpc::AgentToServer {
                payload: Some(grpc::agent_to_server::Payload::TerminalData(
                    grpc::TerminalData {
                        session_id: session.to_string(),
                        data: data.to_vec(),
                        action: 1,
                        ..Default::default()
                    },
                )),
            },
            &crate::redis_stub::disabled_cache(),
            &self.nats,
        )
        .await;
    }

    /// Waits until the hub has no batch of `closed` messages left to publish (the batch of a swept
    /// stream is published by a detached task, so that the cleanup never waits for NATS), bounded.
    async fn settle(&self) {
        wait_until("the batches of closed messages to be published", || {
            self.hub.closed_batches_in_flight() == 0
        })
        .await;
    }

    /// The `closed` messages on NATS so far, as `(session, owner)` pairs plus their bodies, once
    /// every batch has been handed to the client ([`Rig::settle`]). A marker published after them
    /// proves that everything the hub published before has arrived (the messages of one client
    /// reach the stub in order).
    async fn closed(&self) -> Vec<Published> {
        self.settle().await;
        let nats = self.nats.as_ref().unwrap();
        let marker = format!("vezha.marker.{}", Uuid::new_v4());
        crate::nats_stub::publish_marker(nats, &marker).await;
        wait_until("the marker to reach the stub", || {
            self.stub.published().iter().any(|p| p.subject == marker)
        })
        .await;
        self.stub
            .published_on("vezha.tunnel-out.")
            .into_iter()
            .filter(|p| p.subject.contains(".closed."))
            .collect()
    }

    /// Waits until `count` `closed` messages are on NATS (bounded), then returns them.
    async fn wait_closed(&self, count: usize) -> Vec<Published> {
        wait_until("the closed messages to reach NATS", || {
            self.stub
                .published_on("vezha.tunnel-out.")
                .iter()
                .filter(|p| p.subject.contains(".closed."))
                .count()
                >= count
        })
        .await;
        self.closed().await
    }
}

fn closed_subject(session: &str, owner: Uuid) -> String {
    format!("vezha.tunnel-out.{session}.closed.{owner}")
}

fn subjects(published: &[Published]) -> Vec<String> {
    let mut all: Vec<String> = published.iter().map(|p| p.subject.clone()).collect();
    all.sort();
    all
}

// ---- the publisher side ------------------------------------------------------------------

#[tokio::test]
async fn the_end_of_a_stream_closes_each_relayed_session_of_it_within_a_short_bound() {
    let rig = rig().await;
    let (a, b) = (rig.connect().await, rig.connect().await);
    let (term, vnc, exec, other) = (session(), session(), session(), session());
    rig.ask(&a, &term, "start-terminal").await;
    rig.ask(&a, &vnc, "start-vnc").await;
    rig.ask(&a, &exec, "start-docker-exec").await;
    rig.ask(&b, &other, "start-terminal").await;
    assert_eq!(rig.hub.nats_session_count().await, 4);

    let ended = Instant::now();
    assert!(rig.end(&a).await, "A's stream owned the registration");
    let closed = rig.wait_closed(3).await;
    assert!(ended.elapsed() < SHORT_BOUND, "took {:?}", ended.elapsed());

    let mut expected = vec![
        closed_subject(&term, a.id),
        closed_subject(&vnc, a.id),
        closed_subject(&exec, a.id),
    ];
    expected.sort();
    assert_eq!(subjects(&closed), expected, "B's session is not closed");
    assert!(
        closed.iter().all(|p| p.payload.is_empty()),
        "a closed message has no body"
    );
    assert_eq!(rig.hub.nats_session_count().await, 1, "only B's is left");
    let stats = rig.hub.tunnel_relay_stats();
    assert_eq!(stats.closed_published, 3);

    // the end of B's stream closes B's session, once
    rig.end(&b).await;
    let closed = rig.wait_closed(4).await;
    assert_eq!(closed.len(), 4);
    assert!(
        closed
            .iter()
            .any(|p| p.subject == closed_subject(&other, b.id))
    );
    assert_eq!(rig.hub.nats_session_count().await, 0);
}

#[tokio::test]
async fn a_replaced_stream_closes_only_the_sessions_of_the_old_generation() {
    let rig = rig().await;
    let old = rig.connect().await;
    let (s1, s2) = (session(), session());
    rig.ask(&old, &s1, "start-terminal").await;
    rig.ask(&old, &s2, "start-vnc").await;

    // the agent opens a newer stream: the sessions of the old one are closed at once
    let newer = rig.connect_as(old.id).await;
    assert!(newer.generation > old.generation);
    let closed = rig.wait_closed(2).await;
    let mut expected = vec![closed_subject(&s1, old.id), closed_subject(&s2, old.id)];
    expected.sort();
    assert_eq!(subjects(&closed), expected);

    // a session of the NEW stream is recorded under the new generation ...
    let s3 = session();
    rig.ask(&newer, &s3, "start-terminal").await;
    // ... and the late end of the OLD stream (its cleanup runs after the replacement) closes
    // nothing of it: not the new session, and nothing is published twice
    assert!(
        !rig.end(&old).await,
        "the old stream no longer owns the server"
    );
    let closed = rig.closed().await;
    assert_eq!(closed.len(), 2, "{:?}", subjects(&closed));
    assert_eq!(rig.hub.nats_session_count().await, 1);
    // the new stream's session still carries data
    rig.frame(&newer, &s3, b"alive").await;
    rig.closed().await; // (a barrier: what was published before it has arrived)
    let out: Vec<Published> = rig
        .stub
        .published_on(&format!("vezha.tunnel-out.{s3}."))
        .into_iter()
        .collect();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload, b"alive");

    // when the new stream ends, its session is closed
    rig.end(&newer).await;
    let closed = rig.wait_closed(3).await;
    assert!(
        closed
            .iter()
            .any(|p| p.subject == closed_subject(&s3, newer.id))
    );
}

#[tokio::test]
async fn a_session_of_the_hub_path_gets_no_closed_message() {
    // a browser socket on THIS node (the hub path) ends through its relay's channel; nothing is
    // published for it, and the session is not a NATS session
    let rig = rig().await;
    let a = rig.connect().await;
    let (tx, _rx) = mpsc::channel::<Vec<u8>>(8);
    let hub_session = session();
    let guard = rig
        .hub
        .register_tunnel_with_stop(a.id, hub_session.clone(), tx, Some(9))
        .await;
    assert_eq!(rig.hub.nats_session_count().await, 0);
    rig.end(&a).await;
    assert!(guard.agent_stream_ended(), "the hub path closed the tunnel");
    assert!(rig.closed().await.is_empty());
    assert_eq!(rig.hub.tunnel_relay_stats().closed_published, 0);
}

#[tokio::test]
async fn a_stream_with_no_relayed_session_or_no_nats_client_publishes_nothing() {
    let rig = rig().await;
    let a = rig.connect().await;
    rig.end(&a).await;
    assert!(rig.closed().await.is_empty());

    // a node without NATS (single node): the sweep forgets the session, nothing can be published
    let hub = AgentHub::new();
    let (tx, _commands) = mpsc::channel(8);
    let id = Uuid::new_v4();
    let registration = hub.register(id, tx).await;
    let s = session();
    dispatch_tunnel_action(&hub, id, &s, "start-terminal", Vec::new()).await;
    assert_eq!(hub.nats_session_count().await, 1);
    hub.deregister_if_current(id, registration.generation).await;
    assert_eq!(hub.nats_session_count().await, 0);
    assert_eq!(hub.tunnel_relay_stats().closed_published, 0);
}

#[tokio::test]
async fn a_mass_end_publishes_at_most_the_cap() {
    let rig = rig().await;
    let a = rig.connect().await;
    // more starts than the cap: the surplus is refused and never recorded, so never closed
    for _ in 0..NATS_SESSIONS_PER_SERVER_MAX + 40 {
        rig.ask(&a, &session(), "start-terminal").await;
    }
    assert_eq!(
        rig.hub.nats_session_count().await,
        NATS_SESSIONS_PER_SERVER_MAX
    );
    let ended = Instant::now();
    rig.end(&a).await;
    let closed = rig.wait_closed(NATS_SESSIONS_PER_SERVER_MAX).await;
    assert!(
        ended.elapsed() < SHORT_BOUND * 3,
        "took {:?}",
        ended.elapsed()
    );
    assert_eq!(closed.len(), NATS_SESSIONS_PER_SERVER_MAX);
    assert_eq!(
        rig.hub.tunnel_relay_stats().closed_published,
        NATS_SESSIONS_PER_SERVER_MAX as u64
    );
    assert_eq!(rig.hub.nats_session_count().await, 0);
}

#[tokio::test]
async fn an_idle_live_stream_closes_nothing() {
    // the end of ANOTHER agent's stream, a flap of the registry or the passing of time does not
    // close a live session: it stays recorded, keeps publishing, and is told nothing
    let rig = rig().await;
    let (live, gone) = (rig.connect().await, rig.connect().await);
    let (s, t) = (session(), session());
    rig.ask(&live, &s, "start-terminal").await;
    rig.ask(&gone, &t, "start-terminal").await;
    rig.frame(&live, &s, b"heartbeat 1").await;
    rig.end(&gone).await;
    rig.frame(&live, &s, b"heartbeat 2").await;
    let closed = rig.wait_closed(1).await;
    assert_eq!(subjects(&closed), vec![closed_subject(&t, gone.id)]);
    assert_eq!(rig.hub.nats_session_count().await, 1);
    let data = rig.stub.published_on(&format!("vezha.tunnel-out.{s}."));
    assert_eq!(
        data.iter().map(Published::text).collect::<Vec<_>>(),
        vec!["heartbeat 1", "heartbeat 2"]
    );
}

#[tokio::test]
async fn a_browser_node_of_the_previous_version_gets_one_empty_frame() {
    // An old browser node subscribes to `vezha.tunnel-out.<session>.>` and forwards the payload of
    // every message it receives, unchecked by kind, to its socket as one binary frame. What it
    // would forward of the `closed` message is its body: EMPTY, which a terminal, a VNC client and
    // an exec client all take as nothing.
    let rig = rig().await;
    let a = rig.connect().await;
    let s = session();
    let old_node = async_nats::connect(rig.stub.url()).await.expect("old node");
    let mut sub = old_node
        .subscribe(format!("vezha.tunnel-out.{s}.>"))
        .await
        .expect("subscribe");
    old_node.flush().await.unwrap();
    rig.ask(&a, &s, "start-terminal").await;
    rig.end(&a).await;
    let message = tokio::time::timeout(SHORT_BOUND, sub.next())
        .await
        .expect("the old node's subscription receives the closed message")
        .expect("a message");
    assert_eq!(message.subject.as_str(), closed_subject(&s, a.id));
    assert!(
        message.payload.is_empty(),
        "the old node would forward {:?}",
        message.payload
    );
}

// ---- the consumer side -------------------------------------------------------------------

fn classify(hub: &AgentHub, subject: &str, session: &str, mine: Uuid) -> TunnelOutVerdict {
    hub.classify_tunnel_out(subject, session, mine, 0)
}

#[tokio::test]
async fn a_closed_message_of_the_sessions_owner_closes_and_is_never_a_payload() {
    let hub = AgentHub::new();
    let (s, mine) = (session(), Uuid::new_v4());
    assert_eq!(
        classify(&hub, &closed_subject(&s, mine), &s, mine),
        TunnelOutVerdict::Closed
    );
    // frames are still frames, with an owner and (an older ingress node) without
    let terminal = format!("vezha.tunnel-out.{s}.terminal.{mine}");
    assert_eq!(
        classify(&hub, &terminal, &s, mine),
        TunnelOutVerdict::Payload
    );
    let legacy = format!("vezha.tunnel-out.{s}.vnc");
    assert_eq!(classify(&hub, &legacy, &s, mine), TunnelOutVerdict::Payload);
    assert_eq!(hub.tunnel_relay_stats().out_legacy_accepted, 1);
}

#[tokio::test]
async fn a_closed_message_naming_another_server_is_refused_by_the_owner_gate() {
    let hub = AgentHub::new();
    let (s, mine) = (session(), Uuid::new_v4());
    let forged = closed_subject(&s, Uuid::new_v4());
    assert_eq!(classify(&hub, &forged, &s, mine), TunnelOutVerdict::Refused);
    assert_eq!(hub.tunnel_relay_stats().out_wrong_owner, 1);
    // an owner that is no server id, and a subject with more tokens, are malformed
    for malformed in [
        format!("vezha.tunnel-out.{s}.closed.not-an-id"),
        format!("vezha.tunnel-out.{s}.closed.{mine}.extra"),
        format!("vezha.tunnel-out.other-session.closed.{mine}"),
    ] {
        assert_eq!(
            classify(&hub, &malformed, &s, mine),
            TunnelOutVerdict::Refused,
            "{malformed}"
        );
    }
    assert_eq!(hub.tunnel_relay_stats().out_malformed, 3);
}

#[tokio::test]
async fn a_closed_message_without_an_owner_is_always_ignored() {
    // Closing is destructive: an owner-less frame is still relayed for the rolling upgrade (an
    // older ingress node publishes no owner), but an owner-less `closed` is never honoured, with
    // the switch off or on.
    let hub = AgentHub::new();
    let (s, mine) = (session(), Uuid::new_v4());
    let ownerless = format!("vezha.tunnel-out.{s}.closed");
    assert_eq!(
        classify(&hub, &ownerless, &s, mine),
        TunnelOutVerdict::Refused
    );
    hub.set_tunnel_out_requires_owner(true);
    assert_eq!(
        classify(&hub, &ownerless, &s, mine),
        TunnelOutVerdict::Refused
    );
    hub.set_tunnel_out_requires_owner(false);
    assert_eq!(
        classify(&hub, &ownerless, &s, mine),
        TunnelOutVerdict::Refused
    );
    let stats = hub.tunnel_relay_stats();
    assert_eq!(stats.out_closed_unattributed_ignored, 3);
    assert_eq!(
        (stats.out_legacy_accepted, stats.out_unattributed_refused),
        (0, 0),
        "an owner-less closed is neither a legacy frame nor a refusal of the switch"
    );
}

// ---- the wiring --------------------------------------------------------------------------

/// The stream task of the gRPC service is the one production caller of the sweep; it must hand
/// the NATS client to it (the plain `register` / `deregister_if_current` publish nothing), and both
/// relay loops must act on the verdict. (The behaviour is tested above and in the database tier;
/// this keeps a refactor from dropping the wiring.)
#[test]
fn the_stream_task_publishes_and_both_relay_loops_end_on_the_closed_verdict() {
    let grpc = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
    assert!(grpc.contains("hub.register_relaying(sid, tx.clone(), &nats)"));
    assert!(
        grpc.contains("StreamCleanup::new(hub.clone(), nats.clone(), sid, generation, permit)")
    );
    assert!(grpc.contains(".deregister_relaying(self.server_id, self.generation, &self.nats)"));
    // (VEZHA-36 O5c: the two relay loops are ONE tunnel, the relay's: its `recv` ends on the gate's `Closed` verdict, the hub's gate says
    // `Closed` for the `closed` marker, and the session loop tells the browser why)
    let tunnel = include_str!("../agent_relay/tunnel.rs");
    assert_eq!(
        tunnel
            .matches("OutVerdict::Closed => return Err(self.finish(TunnelEnd::AgentStreamEnded))")
            .count(),
        1,
        "the relay's tunnel ends on `closed`"
    );
    let hub = crate::source_corpus::grpc_modes_file("grpc_modes/local_tunnel.rs");
    assert!(
        hub.contains("TunnelOutVerdict::Closed => crate::agent_relay::OutVerdict::Closed,"),
        "the hub's gate hands the `closed` verdict to the relay"
    );
    let main = crate::source_corpus::MAIN.replace("\r\n", "\n");
    assert_eq!(
        main.matches("Some(TunnelEnd::AgentStreamEnded) => tell_browser_agent_gone(socket).await")
            .count(),
        1,
        "the session loop tells the browser that the agent's stream ended"
    );
}
