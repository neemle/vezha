//! VEZHA-36 O5a QA and TL review: lines the plants of the review found NOT pinned by the suites of the slice (each test below
//! is red on the plant named next to it and green on the tree; the plants are in `rust-backend/TESTING.md`,
//! `## VEZHA-36 O5a QA and TL review`).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{AgentEnd, InMemoryAgents, block_on};
use crate::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, InputMode,
    LiveSessionCounts, Route, RoutingGateway, SessionId, Tunnel, TunnelEnd, TunnelKind,
};

const ONLINE: Uuid = Uuid::from_u128(1);
const OFFLINE: Uuid = Uuid::from_u128(2);

const ROUTES: [Route; 3] = [Route::Local, Route::Relay, Route::Unrouted];

const KINDS: [GatewayErrorKind; 11] = [
    GatewayErrorKind::Offline,
    GatewayErrorKind::NoResponders,
    GatewayErrorKind::Timeout,
    GatewayErrorKind::SendFailed,
    GatewayErrorKind::ReplyLost,
    GatewayErrorKind::WaiterDropped,
    GatewayErrorKind::RelaySubscribeFailed,
    GatewayErrorKind::RelayFlushFailed,
    GatewayErrorKind::RelayPublishFailed,
    GatewayErrorKind::BadReply,
    GatewayErrorKind::Other,
];

fn command(kind: i32, key: &str, value: &str) -> Command {
    Command {
        kind,
        params: HashMap::from([(key.to_string(), value.to_string())]),
    }
}

fn session(text: &str) -> SessionId {
    SessionId(text.to_string())
}

fn connected() -> Arc<InMemoryAgents> {
    let agents = Arc::new(InMemoryAgents::new());
    agents.connect(ONLINE);
    agents
}

/// Plants E1, E2, E3 (the double turns a scripted `WaiterDropped` into `ReplyLost`, a `ReplyLost` into `WaiterDropped`, a route into
/// `Local`): the suite of the slice pinned one direction of one pair.
#[test]
fn a_scripted_failure_comes_out_of_the_double_exactly_as_scripted() {
    let agents = connected();
    block_on(async {
        for kind in KINDS {
            for route in ROUTES {
                let scripted = GatewayError {
                    kind,
                    route,
                    message: format!("{kind:?} on {route:?}"),
                };
                agents.script_reply(ONLINE, Err(scripted.clone()));
                let got = agents
                    .send_command(ONLINE, command(1, "k", "v"))
                    .await
                    .expect_err("a scripted failure");
                assert_eq!(got, scripted, "{kind:?} on {route:?}");
            }
        }
    });
}

/// Plants E4, E5 (`GatewayError::offline` ignores its route; `no_responders` builds an `Offline`).
#[test]
fn the_two_constructors_keep_the_route_and_the_text_and_make_their_own_kind() {
    for route in ROUTES {
        let offline = GatewayError::offline(route, "hub text");
        assert_eq!(offline.kind, GatewayErrorKind::Offline);
        assert_eq!(offline.route, route);
        assert_eq!(offline.message, "hub text");
        let nobody = GatewayError::no_responders(route, "nobody");
        assert_eq!(nobody.kind, GatewayErrorKind::NoResponders);
        assert_eq!(nobody.route, route);
        assert_eq!(nobody.message, "nobody");
    }
}

/// Plant E9 (the sum drops the relay's VNC sessions): every kind of the sum has its own value, so a dropped or crossed field shows.
#[test]
fn the_sum_of_two_counts_adds_every_kind_to_its_own_kind() {
    let local = LiveSessionCounts {
        terminals: 1,
        vnc: 2,
        docker_exec: 3,
    };
    let relayed = LiveSessionCounts {
        terminals: 10,
        vnc: 20,
        docker_exec: 30,
    };
    assert_eq!(
        local.plus(relayed),
        LiveSessionCounts {
            terminals: 11,
            vnc: 22,
            docker_exec: 33,
        }
    );
    assert_eq!(
        LiveSessionCounts::default().plus(relayed),
        relayed,
        "the empty count is the identity"
    );
}

/// Plant E11 (the recorded command loses its parameters): what `commands()` and `fired()` record is the command as sent, for an
/// agent that took it and for one that refused it.
#[test]
fn the_double_records_every_command_and_every_fire_as_sent_taken_or_refused() {
    let agents = connected();
    let (a, b) = (command(21, "path", "/tmp/a"), command(22, "path", "/tmp/b"));
    let (c, d) = (command(19, "url", "x"), command(20, "url", "y"));
    block_on(async {
        agents.send_command(ONLINE, a.clone()).await.expect("taken");
        agents
            .send_command(OFFLINE, b.clone())
            .await
            .expect_err("refused");
        agents.fire_command(ONLINE, c.clone()).await.expect("taken");
        agents
            .fire_command(OFFLINE, d.clone())
            .await
            .expect_err("refused");
    });
    assert_eq!(agents.commands(), vec![(ONLINE, a), (OFFLINE, b)]);
    assert_eq!(agents.fired(), vec![(ONLINE, c), (OFFLINE, d)]);
}

/// Plant F4 (a stall of a tunnel that already ended adds a stop) and the same rule for `lose`: the real hub's
/// `close_stalled_tunnel` does nothing for an entry that is gone, so a session that ended another way is stopped once at most.
#[test]
fn a_stall_or_a_loss_after_another_ending_adds_no_stop_and_keeps_the_first_reason() {
    let agents = connected();
    block_on(async {
        let mut closed = agents
            .open_tunnel(
                ONLINE,
                session("closed"),
                TunnelKind::Terminal,
                Bytes::new(),
            )
            .await
            .map_err(|e| e.to_string())
            .expect("open");
        closed.tx.close().await.expect("close");
        agents.stall(&session("closed"));
        agents.lose(&session("closed"));
        assert_eq!(agents.stops_sent(&session("closed")), 1);
        assert_eq!(closed.rx.recv().await, Err(TunnelEnd::Closed));

        let mut ended = agents
            .open_tunnel(ONLINE, session("ended"), TunnelKind::Terminal, Bytes::new())
            .await
            .map_err(|e| e.to_string())
            .expect("open");
        agents.end_from_agent(&session("ended"));
        agents.stall(&session("ended"));
        agents.lose(&session("ended"));
        assert_eq!(agents.stops_sent(&session("ended")), 0);
        assert_eq!(ended.rx.recv().await, Err(TunnelEnd::AgentEndedSession));
    });
}

/// Plant C5 (the echo mode is set for a session the agent never saw): a tunnel a relay opened for an agent nobody holds is open
/// and silent, so no mode can come from that agent.
#[test]
fn nothing_reports_an_echo_mode_for_a_tunnel_to_an_agent_nobody_holds() {
    let relay = InMemoryAgents::relay();
    block_on(async {
        let tunnel = relay
            .open_tunnel(OFFLINE, session("void"), TunnelKind::Terminal, Bytes::new())
            .await
            .map_err(|e| e.to_string())
            .expect("a relay opens it");
        relay
            .report_input_mode(&session("void"), InputMode::Echo)
            .await;
        assert_eq!(tunnel.watch.input_mode(), InputMode::Unknown);
    });
}

/// A local half that says "online" and then fails every call, the way a hub that lost the agent between the check and the call
/// does (`execute_agent_command` today: 502 `0x000D0012`, NO fall back to the relay).
struct LosesTheAgentInBetween;

impl LosesTheAgentInBetween {
    fn error() -> GatewayError {
        GatewayError::offline(Route::Local, "Agent not connected")
    }
}

#[async_trait]
impl AgentGateway for LosesTheAgentInBetween {
    async fn send_command(&self, _: Uuid, _: Command) -> Result<CommandReply, GatewayError> {
        Err(Self::error())
    }

    async fn fire_command(&self, _: Uuid, _: Command) -> Result<(), GatewayError> {
        Err(Self::error())
    }

    async fn open_tunnel(
        &self,
        _: Uuid,
        _: SessionId,
        _: TunnelKind,
        _: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        Err(Self::error())
    }

    async fn is_online(&self, _: Uuid) -> bool {
        true
    }

    async fn live_session_counts(&self, _: Option<Uuid>) -> LiveSessionCounts {
        LiveSessionCounts::default()
    }
}

/// Plants G1, G2, G3 (the routing gateway falls back to the relay when the local half failed a call): the check and the call are two
/// steps today and a hub that lost the agent in between answers `0x000D0012`; the relay is NOT asked (a command could run twice).
/// The "Risks" of the slice said `RoutingGateway` documents this; no test pinned it.
#[test]
fn the_routing_gateway_does_not_ask_the_relay_when_the_local_half_that_was_online_fails() {
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(ONLINE);
    let routing = RoutingGateway::new(Arc::new(LosesTheAgentInBetween), Some(relay.clone()));
    block_on(async {
        let sent = routing
            .send_command(ONLINE, command(1, "k", "v"))
            .await
            .expect_err("the local half failed");
        assert_eq!(sent, LosesTheAgentInBetween::error());
        let fired = routing
            .fire_command(ONLINE, command(19, "k", "v"))
            .await
            .expect_err("the local half failed");
        assert_eq!(fired, LosesTheAgentInBetween::error());
        let opened = routing
            .open_tunnel(ONLINE, session("s"), TunnelKind::Terminal, Bytes::new())
            .await
            .err()
            .expect("the local half failed");
        assert_eq!(opened, LosesTheAgentInBetween::error());
    });
    assert!(relay.commands().is_empty(), "no command went to the relay");
    assert!(relay.fired().is_empty(), "no fire went to the relay");
    assert!(
        relay.tunnel_start(&session("s")).is_none(),
        "no tunnel was opened through the relay"
    );
}
