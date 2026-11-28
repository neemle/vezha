use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{InMemoryAgents, block_on, join2, port_contract_agent_gateway};
use crate::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, Route, RoutingGateway,
    SessionId, TunnelFrame, TunnelKind,
};

const ONLINE: Uuid = Uuid::from_u128(1);
const OFFLINE: Uuid = Uuid::from_u128(2);

fn command(kind: i32) -> Command {
    Command {
        kind,
        params: HashMap::from([("k".to_string(), "v".to_string())]),
    }
}

fn session(text: &str) -> SessionId {
    SessionId(text.to_string())
}

fn frame(kind: &str, payload: &'static [u8]) -> TunnelFrame {
    TunnelFrame {
        kind: kind.to_string(),
        payload: Bytes::from_static(payload),
    }
}

fn agents() -> Arc<InMemoryAgents> {
    let agents = Arc::new(InMemoryAgents::new());
    agents.connect(ONLINE);
    agents
}

#[test]
fn the_double_passes_the_gateway_contract() {
    block_on(port_contract_agent_gateway(&*agents(), ONLINE, OFFLINE));
}

#[test]
fn the_routing_gateway_passes_the_gateway_contract_over_two_doubles() {
    let local = agents();
    let relay = Arc::new(InMemoryAgents::new());
    relay.connect(ONLINE);
    let routing = RoutingGateway::new(local, Some(relay));
    // OFFLINE is on neither side: the relay's double says Offline, like a relay whose bus has no responder
    block_on(port_contract_agent_gateway(&routing, ONLINE, OFFLINE));
}

#[test]
fn commands_are_answered_from_the_script_in_order() {
    let agents = agents();
    let reply = |n: &str| CommandReply {
        success: true,
        output: n.to_string(),
        error: String::new(),
    };
    agents.script_reply(ONLINE, Ok(reply("one")));
    agents.script_reply(
        ONLINE,
        Err(GatewayError {
            kind: GatewayErrorKind::Timeout,
            route: Route::Local,
            message: "Command timed out".to_string(),
        }),
    );
    block_on(async {
        assert_eq!(
            agents.send_command(ONLINE, command(5)).await.unwrap(),
            reply("one")
        );
        let err = agents.send_command(ONLINE, command(6)).await.unwrap_err();
        assert_eq!(
            (err.kind, err.route),
            (GatewayErrorKind::Timeout, Route::Local)
        );
        assert!(
            agents
                .send_command(ONLINE, command(7))
                .await
                .unwrap()
                .success,
            "an empty script succeeds"
        );
    });
    let kinds: Vec<i32> = agents.commands().iter().map(|(_, c)| c.kind).collect();
    assert_eq!(kinds, [5, 6, 7]);
}

#[test]
fn an_absent_agent_is_offline_with_the_hub_text_and_the_command_is_still_recorded() {
    let agents = agents();
    let err = block_on(agents.send_command(OFFLINE, command(1))).unwrap_err();
    assert_eq!(
        err,
        GatewayError::offline(Route::Local, "Agent not connected")
    );
    assert_eq!(agents.commands().len(), 1);
    agents.disconnect(ONLINE);
    assert!(block_on(agents.send_command(ONLINE, command(1))).is_err());
}

#[test]
fn a_tunnel_carries_frames_both_ways_and_is_counted_until_it_ends() {
    let agents = agents();
    block_on(async {
        let mut tunnel = agents
            .open_tunnel(
                ONLINE,
                session("s1"),
                TunnelKind::Vnc,
                Bytes::from_static(b"start"),
            )
            .await
            .unwrap();
        assert_eq!(
            agents.tunnel_start(&session("s1")),
            Some((ONLINE, TunnelKind::Vnc, Bytes::from_static(b"start")))
        );
        assert_eq!(agents.live_session_counts(None).await.vnc, 1);
        assert_eq!(
            agents.live_session_counts(Some(OFFLINE)).await.vnc,
            0,
            "counted per server"
        );

        tunnel.tx.send(frame("vnc", b"to-agent")).await.unwrap();
        assert_eq!(
            agents.frames_sent(&session("s1")),
            vec![frame("vnc", b"to-agent")]
        );

        assert!(agents.push_from_agent(&session("s1"), frame("vnc", b"to-browser")));
        assert_eq!(tunnel.rx.recv().await, Some(frame("vnc", b"to-browser")));

        agents.end_from_agent(&session("s1"));
        assert_eq!(tunnel.rx.recv().await, None, "the agent ended it");
        assert!(!agents.tunnel_is_open(&session("s1")));
        assert_eq!(agents.live_session_counts(None).await.vnc, 0);
        assert!(
            tunnel.tx.send(frame("vnc", b"late")).await.is_err(),
            "no send after the end"
        );
    });
}

#[test]
fn dropping_the_sending_half_ends_the_session_and_stops_the_counter() {
    let agents = agents();
    block_on(async {
        let tunnel = agents
            .open_tunnel(ONLINE, session("s1"), TunnelKind::DockerExec, Bytes::new())
            .await
            .unwrap();
        assert_eq!(
            agents.live_session_counts(Some(ONLINE)).await.docker_exec,
            1
        );
        drop(tunnel);
        assert_eq!(
            agents.live_session_counts(Some(ONLINE)).await.docker_exec,
            0
        );
        assert!(!agents.tunnel_is_open(&session("s1")));
    });
}

#[test]
fn an_agent_that_goes_away_ends_its_tunnels() {
    let agents = agents();
    block_on(async {
        let mut tunnel = agents
            .open_tunnel(ONLINE, session("s1"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        agents.disconnect(ONLINE);
        assert_eq!(tunnel.rx.recv().await, None);
        assert_eq!(agents.live_session_counts(None).await.terminals, 0);
    });
}

#[test]
fn a_session_id_cannot_be_opened_twice_while_open() {
    let agents = agents();
    block_on(async {
        let first = agents
            .open_tunnel(ONLINE, session("s"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        let err = agents
            .open_tunnel(ONLINE, session("s"), TunnelKind::Terminal, Bytes::new())
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind, GatewayErrorKind::Other);
        first.tx.close().await.unwrap();
        assert!(
            agents
                .open_tunnel(ONLINE, session("s"), TunnelKind::Terminal, Bytes::new())
                .await
                .is_ok(),
            "a closed session id can be reused"
        );
    });
}

#[test]
fn the_kinds_are_counted_separately_and_other_is_not_counted() {
    let agents = agents();
    block_on(async {
        let mut open = Vec::new();
        for (i, kind) in [
            TunnelKind::Terminal,
            TunnelKind::Terminal,
            TunnelKind::Vnc,
            TunnelKind::DockerExec,
            TunnelKind::Other,
        ]
        .into_iter()
        .enumerate()
        {
            open.push(
                agents
                    .open_tunnel(ONLINE, session(&format!("s{i}")), kind, Bytes::new())
                    .await
                    .unwrap(),
            );
        }
        let counts = agents.live_session_counts(None).await;
        assert_eq!(
            (counts.terminals, counts.vnc, counts.docker_exec),
            (2, 1, 1)
        );
    });
}

#[test]
fn routing_goes_local_first_then_to_the_relay_then_nowhere() {
    let local = agents();
    let relay = Arc::new(InMemoryAgents::new());
    relay.connect(OFFLINE);
    relay.connect(ONLINE);
    let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
    block_on(async {
        // connected here: local, and the relay is not asked
        routing.send_command(ONLINE, command(1)).await.unwrap();
        assert_eq!(local.commands().len(), 1);
        assert!(relay.commands().is_empty());

        // not here: the relay is asked
        routing.send_command(OFFLINE, command(2)).await.unwrap();
        assert_eq!(
            local.commands().len(),
            1,
            "the local gateway was only asked whether the agent is online"
        );
        assert_eq!(relay.commands().len(), 1);

        // it follows the agent: when it connects here, local wins
        local.connect(OFFLINE);
        routing.send_command(OFFLINE, command(3)).await.unwrap();
        assert_eq!(local.commands().len(), 2);
        assert_eq!(relay.commands().len(), 1);
    });
}

#[test]
fn with_no_relay_an_agent_that_is_not_here_is_not_connected() {
    let routing = RoutingGateway::new(agents(), None);
    block_on(async {
        let err = routing.send_command(OFFLINE, command(1)).await.unwrap_err();
        assert_eq!(
            err,
            GatewayError::offline(Route::Unrouted, "Agent not connected")
        );
        let err = routing
            .open_tunnel(OFFLINE, session("s"), TunnelKind::Terminal, Bytes::new())
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            GatewayError::offline(Route::Unrouted, "Agent not connected")
        );
        assert!(routing.is_online(ONLINE).await);
        assert!(
            !routing.is_online(OFFLINE).await,
            "online means: connected to THIS node"
        );
    });
}

#[test]
fn routing_opens_a_tunnel_through_the_relay_when_the_agent_is_elsewhere() {
    let local = agents();
    let relay = Arc::new(InMemoryAgents::new());
    relay.connect(OFFLINE);
    let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
    block_on(async {
        let tunnel = routing
            .open_tunnel(OFFLINE, session("r"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        assert!(relay.tunnel_is_open(&session("r")));
        assert!(!local.tunnel_is_open(&session("r")));
        // the local counters do not include a relayed session (the hub counts its own: `remote_sessions` is the
        // relay implementation's business)
        assert_eq!(routing.live_session_counts(None).await.terminals, 0);
        drop(tunnel);
    });
}

#[test]
fn two_tunnels_wait_for_their_own_frames() {
    let agents = agents();
    block_on(async {
        let mut a = agents
            .open_tunnel(ONLINE, session("a"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        let mut b = agents
            .open_tunnel(ONLINE, session("b"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        let feed = async {
            agents.push_from_agent(&session("b"), frame("terminal-data", b"for b"));
            agents.push_from_agent(&session("a"), frame("terminal-data", b"for a"));
        };
        let ((got_a, got_b), ()) =
            join2(async { (a.rx.recv().await, b.rx.recv().await) }, feed).await;
        assert_eq!(got_a, Some(frame("terminal-data", b"for a")));
        assert_eq!(got_b, Some(frame("terminal-data", b"for b")));
    });
}
