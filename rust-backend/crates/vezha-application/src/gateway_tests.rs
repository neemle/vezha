use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use uuid::Uuid;

use crate::testing::{
    AbsentAgent, AgentEnd, InMemoryAgents, block_on, is_pending, join2,
    port_contract_agent_gateway, port_contract_agent_gateway_absent,
    port_contract_agent_gateway_commands, port_contract_agent_gateway_session,
    port_contract_agent_gateway_tunnel,
};
use crate::{
    AgentGateway, Command, CommandReply, FrameKind, GatewayError, GatewayErrorKind, InputMode,
    Route, RoutingGateway, SessionId, TUNNEL_FRAME_MAX_BYTES, TunnelEnd, TunnelFrame, TunnelKind,
};

const ONLINE: Uuid = Uuid::from_u128(1);
const OFFLINE: Uuid = Uuid::from_u128(2);
const REMOTE: Uuid = Uuid::from_u128(3);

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
        kind: FrameKind::parse(kind).expect("a frame kind of the closed set"),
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
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(ONLINE);
    let routing = RoutingGateway::new(local, Some(relay));
    // OFFLINE is on neither side: the relay's double says NoResponders, like a relay whose bus has no responder
    block_on(port_contract_agent_gateway(&routing, ONLINE, OFFLINE));
    // ... and a fire and a tunnel to it are published into the void by the relay behind the routing gateway
    block_on(port_contract_agent_gateway_absent(
        &routing,
        OFFLINE,
        AbsentAgent::RelaysIntoTheVoid,
    ));
}

#[test]
fn the_absent_agent_contract_runs_on_every_shape_with_its_own_policy() {
    // a local link, and the routing gateway with no relay: refused, all three
    block_on(port_contract_agent_gateway_absent(
        &*agents(),
        OFFLINE,
        AbsentAgent::Refuses,
    ));
    block_on(port_contract_agent_gateway_absent(
        &RoutingGateway::new(agents(), None),
        OFFLINE,
        AbsentAgent::Refuses,
    ));
    // a relay: a command learns "no responders", a fire and a tunnel go into the void
    block_on(port_contract_agent_gateway_absent(
        &InMemoryAgents::relay(),
        OFFLINE,
        AbsentAgent::RelaysIntoTheVoid,
    ));
}

#[test]
fn the_command_contract_runs_on_the_local_double_and_through_the_routing_gateway() {
    let local = agents();
    block_on(port_contract_agent_gateway_commands(
        &*local, &*local, ONLINE,
    ));
    // the same through the routing gateway, once for an agent here and once for an agent behind the relay
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(REMOTE);
    let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
    block_on(port_contract_agent_gateway_commands(
        &routing, &*local, ONLINE,
    ));
    block_on(port_contract_agent_gateway_commands(
        &routing, &*relay, REMOTE,
    ));
    // and on a relay alone
    block_on(port_contract_agent_gateway_commands(
        &*relay, &*relay, REMOTE,
    ));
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
        assert_eq!(tunnel.rx.recv().await, Ok(frame("vnc", b"to-browser")));

        agents.end_from_agent(&session("s1"));
        assert_eq!(
            tunnel.rx.recv().await,
            Err(TunnelEnd::AgentEndedSession),
            "the agent ended it"
        );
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
        assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::AgentStreamEnded));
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
            GatewayError::no_responders(Route::Unrouted, "Agent not connected")
        );
        let err = routing
            .open_tunnel(OFFLINE, session("s"), TunnelKind::Terminal, Bytes::new())
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            GatewayError::no_responders(Route::Unrouted, "Agent not connected")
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
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(OFFLINE);
    let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
    block_on(async {
        let tunnel = routing
            .open_tunnel(OFFLINE, session("r"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        assert!(relay.tunnel_is_open(&session("r")));
        assert!(!local.tunnel_is_open(&session("r")));
        // QA F3: a relayed session IS counted. DIFFERENTIAL against the hub: `AgentHub::count_live_sessions`
        // (grpc_modes.rs) adds the sessions relayed over NATS whose browser socket is on this node (`remote_sessions`, filled
        // by `track_remote_session` at ws.rs 701 and ws_terminal.rs 649) to the tunnels of its registry, and the dashboard
        // counters (platform_admin_lists.rs 257 / 957) read that sum. The relay of the port cannot reach the hub's map, so
        // the relay counts the tunnels IT opened and the routing gateway adds them.
        assert_eq!(routing.live_session_counts(None).await.terminals, 1);
        assert_eq!(
            routing.live_session_counts(Some(OFFLINE)).await.terminals,
            1,
            "counted per server"
        );
        assert_eq!(routing.live_session_counts(Some(ONLINE)).await.terminals, 0);
        drop(tunnel);
        assert_eq!(
            routing.live_session_counts(None).await.terminals,
            0,
            "given back with the tunnel"
        );
    });
}

#[test]
fn routing_adds_the_tunnels_of_both_halves_kind_by_kind_and_counts_none_twice() {
    // the hub's own registry and its relayed sessions are two sets: `local` + `relay`, once each (grpc_modes.rs
    // `count_live_sessions`: "a session is in one of the two, so none is counted twice")
    let local = agents();
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(OFFLINE);
    let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
    block_on(async {
        let mut open = Vec::new();
        for (name, server, kind) in [
            ("l1", ONLINE, TunnelKind::Terminal),
            ("l2", ONLINE, TunnelKind::Vnc),
            ("r1", OFFLINE, TunnelKind::Terminal),
            ("r2", OFFLINE, TunnelKind::Terminal),
            ("r3", OFFLINE, TunnelKind::DockerExec),
            ("r4", OFFLINE, TunnelKind::Other),
        ] {
            open.push(
                routing
                    .open_tunnel(server, session(name), kind, Bytes::new())
                    .await
                    .unwrap(),
            );
        }
        let all = routing.live_session_counts(None).await;
        assert_eq!((all.terminals, all.vnc, all.docker_exec), (3, 1, 1));
        let relayed = routing.live_session_counts(Some(OFFLINE)).await;
        assert_eq!(
            (relayed.terminals, relayed.vnc, relayed.docker_exec),
            (2, 0, 1)
        );
        let here = routing.live_session_counts(Some(ONLINE)).await;
        assert_eq!((here.terminals, here.vnc, here.docker_exec), (1, 1, 0));
        // each half still reports only its own
        assert_eq!(local.live_session_counts(None).await.terminals, 1);
        assert_eq!(relay.live_session_counts(None).await.terminals, 2);
    });
    let none = RoutingGateway::new(local, None);
    assert_eq!(
        block_on(none.live_session_counts(None)).terminals,
        0,
        "no relay: the local registry alone (the tunnels above are dropped)"
    );
}

#[test]
fn a_relay_nobody_answers_for_is_no_responders_and_a_remote_hub_that_says_not_connected_is_offline()
{
    // QA F2: `0x000D0011` (nobody listens on `vezha.cmd.{id}`, `is_no_responders`) and `0x000D0012` (the remote hub's
    // `hub_error_answer(NotConnected, ..)`) carry the SAME text today and only the kind can tell them apart
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(REMOTE);
    let routing = RoutingGateway::new(agents(), Some(relay.clone()));
    block_on(async {
        // nobody holds the agent
        let none = routing.send_command(OFFLINE, command(1)).await.unwrap_err();
        assert_eq!(
            none,
            GatewayError::no_responders(Route::Relay, "Agent not connected")
        );
        // a node answers that its hub has no such connection
        relay.script_reply(
            REMOTE,
            Err(GatewayError::offline(Route::Relay, "Agent not connected")),
        );
        let remote = routing.send_command(REMOTE, command(1)).await.unwrap_err();
        assert_eq!(
            remote,
            GatewayError::offline(Route::Relay, "Agent not connected")
        );
        assert_eq!(none.message, remote.message, "the texts are the same");
        assert_ne!(
            none.kind, remote.kind,
            "only the kind tells the codes apart"
        );
        assert!(none.kind.is_not_connected() && remote.kind.is_not_connected());
        // tunnels: NOT the same answer. O5a finding G2: a relay cannot refuse a tunnel (`run_tunnel_via_nats` subscribes and
        // publishes the start, and a publish on a subject nobody listens on succeeds), so it opens, counted and silent; the O0
        // double said `NoResponders` here, which a real relay can never say
        let void = routing
            .open_tunnel(OFFLINE, session("t"), TunnelKind::Terminal, Bytes::new())
            .await
            .map_err(|e| e.to_string())
            .expect("a relay opens a tunnel to an agent nobody holds");
        assert_eq!(
            routing.live_session_counts(Some(OFFLINE)).await.terminals,
            1
        );
        drop(void);
        // no relay: no way to reach it is NoResponders as well (the facade's 0x000D0011)
        let alone = RoutingGateway::new(agents(), None);
        let err = alone.send_command(OFFLINE, command(1)).await.unwrap_err();
        assert_eq!(
            (err.kind, err.route),
            (GatewayErrorKind::NoResponders, Route::Unrouted)
        );
        // a local hub that says so is Offline via Local
        let local = agents();
        let err = local.send_command(OFFLINE, command(1)).await.unwrap_err();
        assert_eq!(
            (err.kind, err.route),
            (GatewayErrorKind::Offline, Route::Local)
        );
    });
}

#[test]
fn a_relay_never_knows_who_is_online_and_the_routing_gateway_asks_the_local_half() {
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(OFFLINE);
    let routing = RoutingGateway::new(agents(), Some(relay.clone()));
    block_on(async {
        assert!(!relay.is_online(OFFLINE).await, "a relay cannot know");
        assert!(!routing.is_online(OFFLINE).await);
        assert!(routing.is_online(ONLINE).await);
    });
}

#[test]
fn a_tunnel_ends_for_the_reason_it_ended_and_the_first_reason_wins() {
    // QA F4: the terminal loop of the backend tells four endings apart (ws_terminal.rs after the relay loop:
    // `closed_for_stall`, `agent_ended_session`, `agent_stream_ended`, a plain end)
    let agents = agents();
    block_on(async {
        for (name, end, want) in [
            ("a", 0, TunnelEnd::AgentEndedSession),
            ("b", 1, TunnelEnd::Stalled),
            ("c", 2, TunnelEnd::AgentStreamEnded),
            ("d", 3, TunnelEnd::Closed),
        ] {
            let mut tunnel = agents
                .open_tunnel(ONLINE, session(name), TunnelKind::Terminal, Bytes::new())
                .await
                .unwrap();
            agents.push_from_agent(&session(name), frame("terminal-data", b"queued"));
            match end {
                0 => agents.end_from_agent(&session(name)),
                1 => agents.stall(&session(name)),
                2 => agents.end_stream(&session(name)),
                _ => tunnel.tx.close().await.unwrap(),
            }
            assert_eq!(
                tunnel.rx.recv().await,
                Ok(frame("terminal-data", b"queued")),
                "{want:?}: the queued frame comes first"
            );
            assert_eq!(tunnel.rx.recv().await, Err(want));
            assert_eq!(tunnel.rx.recv().await, Err(want), "sticky");
            // a later ending of another kind does not rewrite it
            agents.end_from_agent(&session(name));
            agents.stall(&session(name));
            agents.disconnect(OFFLINE);
            assert_eq!(tunnel.rx.recv().await, Err(want), "the first reason wins");
        }
        // an agent that goes away ends its tunnels as a stream that ended
        agents.connect(OFFLINE);
        let mut tunnel = agents
            .open_tunnel(OFFLINE, session("e"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        agents.disconnect(OFFLINE);
        assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::AgentStreamEnded));
        // dropping the sending half is a plain end, too
        let mut tunnel = agents
            .open_tunnel(ONLINE, session("f"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        tunnel.tx.close().await.unwrap();
        assert_eq!(tunnel.rx.recv().await, Err(TunnelEnd::Closed));
    });
}

#[test]
fn the_tunnel_contract_runs_on_the_local_double_and_on_the_relay_double() {
    for (name, gateway) in [
        ("local", Arc::new(InMemoryAgents::new())),
        ("relay", Arc::new(InMemoryAgents::relay())),
    ] {
        gateway.connect(ONLINE);
        block_on(port_contract_agent_gateway_tunnel(
            &*gateway, &*gateway, ONLINE, name,
        ));
        block_on(port_contract_agent_gateway_session(
            &*gateway,
            &*gateway,
            ONLINE,
            &format!("{name}-session"),
        ));
    }
    // the same suites through the routing gateway (local first), with the relay behind it
    let local = agents();
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(ONLINE);
    let routing = RoutingGateway::new(local.clone(), Some(relay));
    block_on(port_contract_agent_gateway_tunnel(
        &routing, &*local, ONLINE, "routing",
    ));
    block_on(port_contract_agent_gateway_session(
        &routing,
        &*local,
        ONLINE,
        "routing-session",
    ));
}

#[test]
fn a_relay_has_no_stalled_ending_and_a_lost_one_and_says_so() {
    // (VEZHA-36 O5c, F-8 of the O5a QA: the relay's ending of its own is a line of the tunnel and session contracts now)
    assert_eq!(
        InMemoryAgents::relay().supported_ends(),
        [
            TunnelEnd::AgentEndedSession,
            TunnelEnd::AgentStreamEnded,
            TunnelEnd::Lost
        ]
    );
    assert_eq!(
        InMemoryAgents::new().supported_ends(),
        [
            TunnelEnd::AgentEndedSession,
            TunnelEnd::AgentStreamEnded,
            TunnelEnd::Stalled
        ]
    );
}

#[test]
fn fire_command_is_routed_like_the_upgrade_route_today() {
    // `if hub.is_online { hub.fire_command } else if let Some(nats) { publish_cmd } else { 0x000D0011 }` (server_ops.rs 1070)
    let local = agents();
    let relay = Arc::new(InMemoryAgents::relay());
    relay.connect(REMOTE);
    let routing = RoutingGateway::new(local.clone(), Some(relay.clone()));
    block_on(async {
        routing.fire_command(ONLINE, command(19)).await.unwrap();
        assert_eq!(local.fired().len(), 1);
        assert!(relay.fired().is_empty(), "here: the relay is not asked");

        routing.fire_command(REMOTE, command(19)).await.unwrap();
        assert_eq!(relay.fired().len(), 1);
        assert_eq!(local.fired().len(), 1);

        // nobody holds it: the publish still succeeds, the upgrade route answers 202 today
        routing.fire_command(OFFLINE, command(19)).await.unwrap();
        assert_eq!(relay.fired().len(), 2);
        assert!(
            relay.commands().is_empty() && local.commands().is_empty(),
            "a fire is not a command that waits"
        );

        let alone = RoutingGateway::new(local.clone(), None);
        let err = alone.fire_command(OFFLINE, command(19)).await.unwrap_err();
        assert_eq!(
            err,
            GatewayError::no_responders(Route::Unrouted, "Agent not connected"),
            "no relay and not here: the 0x000D0011 of the upgrade route"
        );
        // a local link refuses an agent that is not connected: the hub's own error, 0x000D0012
        let err = local.fire_command(OFFLINE, command(19)).await.unwrap_err();
        assert_eq!(
            err,
            GatewayError::offline(Route::Local, "Agent not connected")
        );
    });
}

#[test]
fn a_command_that_reached_the_agent_is_seen_by_it_whichever_call_sent_it() {
    let agents = agents();
    block_on(async {
        agents.send_command(ONLINE, command(1)).await.unwrap();
        agents.fire_command(ONLINE, command(2)).await.unwrap();
        assert!(agents.send_command(OFFLINE, command(3)).await.is_err());
        assert!(agents.fire_command(OFFLINE, command(4)).await.is_err());
        let kinds: Vec<i32> = agents
            .commands_received(ONLINE)
            .await
            .iter()
            .map(|c| c.kind)
            .collect();
        assert_eq!(kinds, [1, 2]);
        assert!(
            agents.commands_received(OFFLINE).await.is_empty(),
            "a refused command reached nobody"
        );
    });
}

#[test]
fn one_stop_for_a_session_this_side_ends_and_none_for_one_the_agent_ended() {
    let agents = agents();
    block_on(async {
        let open = |name: &'static str| {
            agents.open_tunnel(ONLINE, session(name), TunnelKind::Terminal, Bytes::new())
        };
        // closed: one, and not two
        let t = open("closed").await.unwrap();
        t.tx.close().await.unwrap();
        t.tx.close().await.unwrap();
        assert_eq!(agents.stops_sent(&session("closed")), 1);
        // dropped without a close: the `AgentStopOnDrop` of today, one
        let t = open("dropped").await.unwrap();
        drop(t);
        assert_eq!(agents.stops_sent(&session("dropped")), 1);
        // the agent's stream ended: none, even when the browser side then closes
        let t = open("stream").await.unwrap();
        agents.end_stream(&session("stream"));
        t.tx.close().await.unwrap();
        assert_eq!(agents.stops_sent(&session("stream")), 0);
        // the agent ended it: none
        let t = open("agent").await.unwrap();
        agents.end_from_agent(&session("agent"));
        drop(t);
        assert_eq!(agents.stops_sent(&session("agent")), 0);
        // the gateway cut a stalled consumer: its own stop, and the close adds none
        let t = open("stall").await.unwrap();
        agents.stall(&session("stall"));
        assert_eq!(agents.stops_sent(&session("stall")), 1);
        t.tx.close().await.unwrap();
        assert_eq!(agents.stops_sent(&session("stall")), 1);
        // the relay lost the way: its loop publishes the stop on the way out, once
        let t = open("lost").await.unwrap();
        agents.lose(&session("lost"));
        t.tx.close().await.unwrap();
        assert_eq!(agents.stops_sent(&session("lost")), 1);
    });
}

#[test]
fn a_lost_way_is_an_ending_of_its_own() {
    let relay = InMemoryAgents::relay();
    relay.connect(ONLINE);
    block_on(async {
        let mut t = relay
            .open_tunnel(ONLINE, session("l"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        relay.push_from_agent(&session("l"), frame("terminal-data", b"before"));
        relay.lose(&session("l"));
        assert_eq!(t.rx.recv().await, Ok(frame("terminal-data", b"before")));
        assert_eq!(t.rx.recv().await, Err(TunnelEnd::Lost));
        assert_eq!(t.rx.recv().await, Err(TunnelEnd::Lost));
        assert_eq!(relay.live_session_counts(None).await.terminals, 0);
    });
}

#[test]
fn a_tunnel_to_an_agent_nobody_holds_through_a_relay_is_silent_and_the_agent_never_sees_it() {
    let relay = InMemoryAgents::relay();
    block_on(async {
        let mut t = relay
            .open_tunnel(
                OFFLINE,
                session("v"),
                TunnelKind::DockerExec,
                Bytes::from_static(b"abcd"),
            )
            .await
            .unwrap();
        t.tx.send(frame("terminal-data", b"x")).await.unwrap();
        assert!(is_pending(t.rx.recv()));
        assert_eq!(relay.frames_received(&session("v")).await, []);
        assert_eq!(relay.tunnel_started(&session("v")).await, None);
        t.tx.close().await.unwrap();
        assert_eq!(
            relay.stops_received(&session("v")).await,
            0,
            "the agent was never reached: it was sent no stop"
        );
        // the agent connects later: a tunnel opened before does not become reached
        relay.connect(OFFLINE);
        assert_eq!(relay.tunnel_started(&session("v")).await, None);
    });
}

#[test]
fn the_input_mode_is_a_byte_of_the_audit_cell_and_any_other_value_is_unknown() {
    for (mode, byte) in [
        (InputMode::Unknown, 0u8),
        (InputMode::Echo, 1),
        (InputMode::NoEcho, 2),
    ] {
        assert_eq!(mode.as_byte(), byte);
        assert_eq!(InputMode::from_byte(byte), mode);
    }
    for byte in [3u8, 7, 255] {
        assert_eq!(InputMode::from_byte(byte), InputMode::Unknown);
    }
    assert_eq!(InputMode::default(), InputMode::Unknown);
}

#[test]
fn the_stall_wake_resolves_when_the_consumer_is_cut_and_wakes_a_task_that_waits_for_it() {
    let agents = agents();
    block_on(async {
        let tunnel = agents
            .open_tunnel(ONLINE, session("s"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        // the relay loop of the backend: a send to the browser that never finishes, raced against the wake
        let stuck_send = std::future::pending::<()>();
        let cut = async {
            agents.stall(&session("s"));
        };
        let watch = tunnel.watch.clone();
        let (outcome, ()) = join2(
            async {
                let mut stuck_send = std::pin::pin!(stuck_send);
                std::future::poll_fn(|cx| {
                    use std::future::Future;
                    if stuck_send.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready("sent");
                    }
                    let mut wake = std::pin::pin!(watch.stalled());
                    match wake.as_mut().poll(cx) {
                        std::task::Poll::Ready(()) => std::task::Poll::Ready("stalled"),
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                })
                .await
            },
            cut,
        )
        .await;
        assert_eq!(outcome, "stalled");
    });
}

#[test]
fn the_input_mode_is_the_agents_report_for_an_open_session_only() {
    let agents = agents();
    block_on(async {
        let t = agents
            .open_tunnel(ONLINE, session("m"), TunnelKind::Terminal, Bytes::new())
            .await
            .unwrap();
        agents
            .report_input_mode(&session("m"), InputMode::NoEcho)
            .await;
        assert_eq!(t.watch.input_mode(), InputMode::NoEcho);
        // a report for a session nobody opened is ignored, as the hub ignores one that no stream owns
        agents
            .report_input_mode(&session("nobody"), InputMode::Echo)
            .await;
        assert_eq!(agents.stops_sent(&session("nobody")), 0);
        t.tx.close().await.unwrap();
        agents
            .report_input_mode(&session("m"), InputMode::Echo)
            .await;
        assert_eq!(
            t.watch.input_mode(),
            InputMode::NoEcho,
            "a session that ended takes no further report"
        );
    });
}

#[test]
fn the_two_kinds_of_a_lost_answer_stay_apart() {
    // O5a finding G1: the hub's dropped waiter (0x000D0008, text `Command waiter dropped`) and the relay's lost reply
    // (0x000D0014, `Agent reply lost`) are two kinds; with one kind the facade had to read the text to choose a code
    assert_ne!(GatewayErrorKind::WaiterDropped, GatewayErrorKind::ReplyLost);
    assert!(!GatewayErrorKind::WaiterDropped.is_not_connected());
    assert!(!GatewayErrorKind::ReplyLost.is_not_connected());
    let agents = agents();
    agents.script_reply(
        ONLINE,
        Err(GatewayError {
            kind: GatewayErrorKind::WaiterDropped,
            route: Route::Local,
            message: "Command waiter dropped".to_string(),
        }),
    );
    let err = block_on(agents.send_command(ONLINE, command(1))).unwrap_err();
    assert_eq!(err.kind, GatewayErrorKind::WaiterDropped);
    assert_eq!(err.message, "Command waiter dropped");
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
        assert_eq!(got_a, Ok(frame("terminal-data", b"for a")));
        assert_eq!(got_b, Ok(frame("terminal-data", b"for b")));
    });
}

// ---- VEZHA-36 O5b: the closed frame kinds (Q7), the one frame-size limit (Q7) and the stop rule per shape (Q6) ----

#[test]
fn a_frame_kind_is_a_closed_set_whose_words_are_the_subject_suffixes() {
    for (kind, word) in [
        (FrameKind::TerminalData, "terminal-data"),
        (FrameKind::TerminalResize, "terminal-resize"),
        (FrameKind::Vnc, "vnc"),
    ] {
        assert_eq!(kind.as_str(), word);
        assert_eq!(FrameKind::parse(word), Some(kind));
    }
    // a start, a stop, a marker, another case and a padded word are not frames: on a relay they would be something else at the ingress node
    for word in [
        "start-terminal",
        "stop-terminal",
        "start-docker-exec",
        "closed",
        "ended",
        "Terminal-Data",
        "terminal-data ",
        "vnc.x",
        "",
    ] {
        assert_eq!(FrameKind::parse(word), None, "{word:?}");
    }
    assert_eq!(TUNNEL_FRAME_MAX_BYTES, 4 * 1024 * 1024 - 4 * 1024);
}

#[test]
fn a_frame_over_the_limit_is_refused_as_that_frame_on_both_shapes_and_the_tunnel_stays_open() {
    let local = agents();
    let relay = InMemoryAgents::relay();
    relay.connect(ONLINE);
    block_on(async {
        for (name, gateway, route) in [
            ("local", &*local as &dyn AgentGateway, Route::Local),
            ("relay", &relay as &dyn AgentGateway, Route::Relay),
        ] {
            let tunnel = gateway
                .open_tunnel(ONLINE, session(name), TunnelKind::Terminal, Bytes::new())
                .await
                .map_err(|e| e.to_string())
                .expect("open");
            let largest = TunnelFrame {
                kind: FrameKind::Vnc,
                payload: Bytes::from(vec![1u8; TUNNEL_FRAME_MAX_BYTES]),
            };
            tunnel
                .tx
                .send(largest)
                .await
                .expect("the largest frame is taken");
            let over = TunnelFrame {
                kind: FrameKind::Vnc,
                payload: Bytes::from(vec![1u8; TUNNEL_FRAME_MAX_BYTES + 1]),
            };
            let err = tunnel.tx.send(over).await.expect_err("one byte over");
            assert_eq!(err.kind, GatewayErrorKind::Other, "{name}");
            assert_eq!(err.route, route, "{name}");
            assert!(
                err.message.starts_with("Tunnel frame too large"),
                "{name}: {}",
                err.message
            );
            tunnel
                .tx
                .send(frame("vnc", b"next"))
                .await
                .expect("the tunnel stays open");
            tunnel.tx.close().await.unwrap();
        }
    });
}

#[test]
fn a_relay_sends_one_stop_after_every_end_and_a_local_link_only_after_the_ends_this_side_causes() {
    // the stop rule of `TunnelTx::close` (decision Q6 of O5b): the relay keeps publishing the stop after the markers of the agent's side
    let local = agents();
    let relay = InMemoryAgents::relay();
    relay.connect(ONLINE);
    block_on(async {
        for (name, gateway, agents_end, relay_shape) in [
            (
                "local",
                &*local as &dyn AgentGateway,
                &*local as &dyn AgentEnd,
                false,
            ),
            (
                "relay",
                &relay as &dyn AgentGateway,
                &relay as &dyn AgentEnd,
                true,
            ),
        ] {
            assert_eq!(
                agents_end.stop_follows_agent_side_end(),
                relay_shape,
                "{name}"
            );
            for reason in [TunnelEnd::AgentStreamEnded, TunnelEnd::AgentEndedSession] {
                let s = session(&format!("{name}-{reason:?}"));
                let tunnel = gateway
                    .open_tunnel(ONLINE, s.clone(), TunnelKind::Terminal, Bytes::new())
                    .await
                    .map_err(|e| e.to_string())
                    .expect("open");
                agents_end.end(&s, reason).await;
                tunnel.tx.close().await.unwrap();
                tunnel.tx.close().await.unwrap();
                assert_eq!(
                    agents_end.stops_received(&s).await,
                    usize::from(relay_shape),
                    "{name} {reason:?}"
                );
            }
        }
    });
}
