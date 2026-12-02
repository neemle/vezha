//! VEZHA-36 O5b: the RULES of the agent gateway that the O5a QA found only its unit tests of the double and of the routing gateway killed
//! (35 of the 70 killed plants: the first column of `## VEZHA-36 O5a QA and TL review`, section 3), restated here as tests of the REAL
//! adapters, because an adapter does not inherit a rule from the contract suites: the contract asks only `is_not_connected()` and counts
//! what a double counts.
//!
//! The rules that belong to COMMANDS and to the ROUTING (this slice) are here; the ones of the tunnel (the first end reason wins, a
//! duplicate session id, the closing of a dropped half, the stop of a lost relay, the echo mode) are the tunnel contract's and move with
//! O5c. Each test names the plants it kills in the double (`A1`, `E3`, ...: the table of the QA).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use uuid::Uuid;
use vezha_application as app;
use vezha_application::testing::InMemoryBus;
use vezha_application::{
    AgentGateway, EventBus, GatewayErrorKind, Route, SubjectPattern, Subjects,
};

use super::contract_tests::{HubAgents, serve_ingress};
use super::*;
use crate::agent_relay::RelayAgentLink;
use crate::http::agent_answer::gateway_error_answer;

fn command(kind: i32) -> app::Command {
    app::Command {
        kind,
        params: [("path".to_string(), "/tmp/\u{fc}ber \"q\"".to_string())].into(),
    }
}

fn seen() -> Arc<std::sync::Mutex<Vec<(Uuid, app::Command)>>> {
    Default::default()
}

fn hub_node() -> HubAgents {
    HubAgents::new(AgentHub::new(), seen())
}

fn gateway_over(hub: &Arc<AgentHub>, bus: Option<&Arc<InMemoryBus>>) -> Arc<dyn AgentGateway> {
    let bus: crate::SharedBus = match bus {
        Some(bus) => bus.clone(),
        None => Arc::new(vezha_adapter_nats::DisabledBus),
    };
    crate::app_state::agent_gateway(hub.clone(), &bus)
}

/// Plants D1, D3, D7, G-batch: with no relay and the agent not here the answer is `NoResponders` via `Unrouted`, 502 `0x000D0011`, for a
/// command and for a fire; it is NOT the hub's `Offline` (`0x000D0012`): the two codes are different answers.
#[tokio::test]
async fn the_unrouted_answer_is_no_responders_with_the_route_unrouted_and_is_not_the_hubs_offline()
{
    let node = hub_node();
    let gateway = gateway_over(&node.hub, None);
    let absent = Uuid::new_v4();
    let err = gateway.send_command(absent, command(7)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::NoResponders,
            Route::Unrouted,
            "Agent not connected"
        )
    );
    let answer = gateway_error_answer(&err);
    assert_eq!((answer.status.as_u16(), answer.code), (502, 0x000D0011));
    let err = gateway.fire_command(absent, command(19)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route),
        (GatewayErrorKind::NoResponders, Route::Unrouted)
    );
    assert!(!gateway.is_online(absent).await);
    // the hub alone says it the other way: Offline, its own route, 0x000D0012
    let local = LocalAgentLink::new(node.hub.clone());
    let err = local.send_command(absent, command(7)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route),
        (GatewayErrorKind::Offline, Route::Local)
    );
    assert_eq!(gateway_error_answer(&err).code, 0x000D0012);
    let err = local.fire_command(absent, command(19)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route),
        (GatewayErrorKind::Offline, Route::Local)
    );
}

/// Plants A1, E3, E5, F6: the relay's "nobody listens" is `NoResponders` with the RELAY route (the contract asks `is_not_connected()`
/// only), and a hub that says "not connected" through the relay (`transport_error`) is `Offline` with the relay route.
#[tokio::test]
async fn the_relay_says_no_responders_and_a_remote_hub_says_offline_each_with_the_relay_route() {
    let bus = Arc::new(InMemoryBus::new());
    let relay = RelayAgentLink::for_tests(bus.clone());
    let err = relay
        .send_command(Uuid::new_v4(), command(7))
        .await
        .unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::NoResponders,
            Route::Relay,
            "Agent not connected"
        )
    );
    assert_eq!(gateway_error_answer(&err).code, 0x000D0011);

    // an ingress node that listens for the server but whose hub does not hold the agent (it left in between)
    let ingress = hub_node();
    let server = Uuid::new_v4();
    let _listener = serve_ingress(bus.clone(), ingress.hub.clone(), server).await;
    let err = relay.send_command(server, command(7)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::Offline,
            Route::Relay,
            "Agent not connected"
        )
    );
    assert_eq!(gateway_error_answer(&err).code, 0x000D0012);
}

/// Plants G1, G2, G3 (the F-7 of the QA, and the rule of `execute_agent_command` today): a hub that says "online" and then fails the
/// call (it lost the agent between the check and the call: here the agent's stream is closed) is NOT retried on the relay, for a
/// command and for a fire; the relay is not asked at all (the bus saw nothing), and the answer is the hub's.
#[tokio::test]
async fn a_local_failure_of_an_agent_that_was_online_is_never_retried_on_the_relay() {
    let node = hub_node();
    let bus = Arc::new(InMemoryBus::new());
    let server = Uuid::new_v4();
    // an ingress node on the bus WOULD take it (and answer success)
    let remote = hub_node();
    remote.connect(server).await;
    let _listener = serve_ingress(bus.clone(), remote.hub.clone(), server).await;
    // the local hub holds the stream, whose receiving half is gone
    let (tx, rx) = mpsc::channel(4);
    let _registration = node.hub.register(server, tx).await;
    drop(rx);
    let gateway = gateway_over(&node.hub, Some(&bus));
    assert!(gateway.is_online(server).await);

    let err = gateway.send_command(server, command(7)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::SendFailed,
            Route::Local,
            "Send to agent failed"
        )
    );
    let err = gateway.fire_command(server, command(19)).await.unwrap_err();
    assert_eq!(
        (err.kind, err.route),
        (GatewayErrorKind::SendFailed, Route::Local)
    );
    assert!(
        bus.published().is_empty(),
        "the relay was not asked: {:?}",
        bus.published()
    );
    assert!(remote.commands_of(server).is_empty());
}

/// Plants D4, E8 (local first, for a command and for a fire) and D9 (`is_online` is the local one's): with the agent on THIS node a
/// command and a fire go to the hub and the bus sees nothing; with the agent on another node they go to the bus and the hub sees nothing.
#[tokio::test]
async fn the_agent_here_is_served_by_the_hub_and_the_agent_elsewhere_by_the_bus_and_online_means_here()
 {
    let here = hub_node();
    let there = hub_node();
    let bus = Arc::new(InMemoryBus::new());
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    here.connect(a).await;
    there.connect(b).await;
    let _listener = serve_ingress(bus.clone(), there.hub.clone(), b).await;
    let gateway = gateway_over(&here.hub, Some(&bus));

    assert!(gateway.is_online(a).await);
    assert!(
        !gateway.is_online(b).await,
        "a relay cannot know: an agent on another node is not 'online' to the routing gateway"
    );
    gateway.send_command(a, command(1)).await.unwrap();
    gateway.fire_command(a, command(2)).await.unwrap();
    assert!(
        bus.published().is_empty(),
        "the agent here never touches the bus"
    );

    gateway.send_command(b, command(3)).await.unwrap();
    gateway.fire_command(b, command(4)).await.unwrap();
    // (the fire is published and the ingress node's handler runs it: wait for the agent to have seen it)
    for _ in 0..200 {
        if there.commands_of(b).len() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        here.commands_of(a)
            .iter()
            .map(|c| c.kind)
            .collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(
        there
            .commands_of(b)
            .iter()
            .map(|c| c.kind)
            .collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(here.commands_of(b).is_empty() && there.commands_of(a).is_empty());
}

/// Plants E1, E2 and the G1 finding of O5a: the hub's dropped waiter (`Command waiter dropped`, 502 `0x000D0008`, `WaiterDropped`, its
/// route) and the relay's lost reply (`Agent reply lost`, 502 `0x000D0014`, `ReplyLost`) are two answers; and the hub's dropped waiter
/// reaching the business node through the relay (`transport_error: waiter_dropped`) is `WaiterDropped` with the relay route and the HUB's text.
#[tokio::test(flavor = "current_thread")]
async fn the_two_lost_answers_stay_apart_on_the_real_adapters() {
    // 1. the local hub: the agent never answers and its stream is replaced while the command waits
    let node = hub_node();
    let server = Uuid::new_v4();
    let generation = node.connect_with(server, false).await;
    let local = Arc::new(LocalAgentLink::new(node.hub.clone()));
    let asking = {
        let local = local.clone();
        tokio::spawn(async move { local.send_command(server, command(7)).await })
    };
    for _ in 0..500 {
        if !node.commands_of(server).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(node.hub.deregister_if_current(server, generation).await);
    let err = asking.await.unwrap().unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::WaiterDropped,
            Route::Local,
            "Command waiter dropped"
        )
    );
    let answer = gateway_error_answer(&err);
    assert_eq!((answer.status.as_u16(), answer.code), (502, 0x000D0008));

    // 2. the relay's own reply subscription closes after the publish
    let bus = Arc::new(InMemoryBus::new());
    let silent = Uuid::new_v4();
    let mut listener = bus
        .subscribe(&SubjectPattern::exact(&Subjects::cmd(silent)))
        .await
        .unwrap();
    let relay = Arc::new(RelayAgentLink::for_tests(bus.clone()));
    let asking = {
        let relay = relay.clone();
        tokio::spawn(async move { relay.send_command(silent, command(7)).await })
    };
    listener
        .next()
        .await
        .expect("the request reached the listener");
    bus.set_down(Some("the connection went away"));
    let err = asking.await.unwrap().unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::ReplyLost,
            Route::Relay,
            "Agent reply lost"
        )
    );
    let answer = gateway_error_answer(&err);
    assert_eq!((answer.status.as_u16(), answer.code), (502, 0x000D0014));

    // 3. the remote hub's dropped waiter, told through the relay
    let bus = Arc::new(InMemoryBus::new());
    let ingress = hub_node();
    let remote = Uuid::new_v4();
    let generation = ingress.connect_with(remote, false).await;
    let _listener = serve_ingress(bus.clone(), ingress.hub.clone(), remote).await;
    let relay = Arc::new(RelayAgentLink::for_tests(bus.clone()));
    let asking = {
        let relay = relay.clone();
        tokio::spawn(async move { relay.send_command(remote, command(7)).await })
    };
    for _ in 0..500 {
        if !ingress.commands_of(remote).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(ingress.hub.deregister_if_current(remote, generation).await);
    let err = asking.await.unwrap().unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (
            GatewayErrorKind::WaiterDropped,
            Route::Relay,
            "Command waiter dropped"
        )
    );
}

/// The two 30 s: the hub's wait for the result ends as `Timeout` via `Local` (504 `0x000D0013`) and the relay's own as `Timeout` via
/// `Relay` (504 `0x000D0015`); the relay asks the bus for exactly 30 s, ONE deadline (decision of O1b).
#[tokio::test(start_paused = true)]
async fn the_hubs_wait_and_the_relays_wait_end_as_two_timeouts_with_their_own_codes() {
    let node = hub_node();
    let server = Uuid::new_v4();
    node.connect_with(server, false).await;
    let started = tokio::time::Instant::now();
    let err = LocalAgentLink::new(node.hub.clone())
        .send_command(server, command(7))
        .await
        .unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (GatewayErrorKind::Timeout, Route::Local, "Command timed out")
    );
    assert!(started.elapsed() >= Duration::from_secs(30));
    let answer = gateway_error_answer(&err);
    assert_eq!((answer.status.as_u16(), answer.code), (504, 0x000D0013));

    let bus = Arc::new(InMemoryBus::new());
    let mut listener = bus
        .subscribe(&SubjectPattern::exact(&Subjects::cmd(server)))
        .await
        .unwrap();
    let relay = Arc::new(RelayAgentLink::for_tests(bus.clone()));
    let asking = {
        let relay = relay.clone();
        tokio::spawn(async move { relay.send_command(server, command(7)).await })
    };
    listener
        .next()
        .await
        .expect("the request reached the listener");
    assert_eq!(bus.request_timeouts(), [Duration::from_secs(30)]);
    assert_eq!(bus.expire_requests(), 1);
    let err = asking.await.unwrap().unwrap_err();
    assert_eq!(
        (err.kind, err.route, err.message.as_str()),
        (GatewayErrorKind::Timeout, Route::Relay, "Command timed out")
    );
    let answer = gateway_error_answer(&err);
    assert_eq!((answer.status.as_u16(), answer.code), (504, 0x000D0015));
}

/// Plants E11 and the parameters of every O5b test: a command arrives with its kind and its parameters, non-ASCII and quotes included, over
/// the hub and over the relay (the JSON wire); a fire is the SAME request on the SAME subject with no reply subject (O-1 of the QA).
#[tokio::test]
async fn a_command_arrives_with_its_kind_and_parameters_and_a_fire_is_the_same_request_without_a_reply_subject()
 {
    let bus = Arc::new(InMemoryBus::new());
    let relay = RelayAgentLink::for_tests(bus.clone());
    let server = Uuid::new_v4();
    let ingress = hub_node();
    ingress.connect(server).await;
    let _listener = serve_ingress(bus.clone(), ingress.hub.clone(), server).await;
    let mut sent = command(21);
    sent.params.insert("empty".into(), String::new());
    relay.send_command(server, sent.clone()).await.unwrap();
    relay.fire_command(server, sent.clone()).await.unwrap();
    for _ in 0..200 {
        if ingress.commands_of(server).len() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(ingress.commands_of(server), [sent.clone(), sent.clone()]);
    let on_the_wire = bus.published_on(&SubjectPattern::exact(&Subjects::cmd(server)));
    assert_eq!(on_the_wire.len(), 2);
    assert_eq!(
        on_the_wire[0].payload, on_the_wire[1].payload,
        "a fire publishes the request a command publishes"
    );
    assert!(on_the_wire[0].reply.is_some(), "a command has an inbox");
    assert!(on_the_wire[1].reply.is_none(), "a fire has none");
    assert_eq!(
        on_the_wire[0].payload,
        crate::agent_relay::wire::encode_request(&sent)
    );
}

/// Plants C6, C9, D5, E9 (the counts of the dashboard, VEZHA-149): the local link maps the hub's three counters to their own kinds, and the
/// routing gateway adds the relay's to them kind by kind. Since O5c the relay counts the sessions it opens (the hub's `track_remote_session` is
/// gone), so the sum is the hub's registry plus the relay's own, and nothing is counted twice.
#[tokio::test]
async fn the_live_session_counts_keep_every_kind_to_its_own_kind_and_the_sum_counts_nothing_twice()
{
    let node = hub_node();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    node.connect(a).await;
    node.connect(b).await;
    let mut guards = Vec::new();
    // a: one terminal, two vnc, three docker exec registered in the hub; b: one terminal
    for (server, session, stop) in [
        (a, "t1", grpc::CommandType::TerminalStop),
        (a, "v1", grpc::CommandType::VncStop),
        (a, "v2", grpc::CommandType::VncStop),
        (a, "d1", grpc::CommandType::DockerExecStop),
        (a, "d2", grpc::CommandType::DockerExecStop),
        (a, "d3", grpc::CommandType::DockerExecStop),
        (b, "t2", grpc::CommandType::TerminalStop),
    ] {
        let (tx, rx) = mpsc::channel(4);
        guards.push((
            node.hub
                .register_tunnel_with_stop(server, session.to_string(), tx, Some(stop as i32))
                .await,
            rx,
        ));
    }
    let local = LocalAgentLink::new(node.hub.clone());
    let counts = |terminals, vnc, docker_exec| app::LiveSessionCounts {
        terminals,
        vnc,
        docker_exec,
    };
    assert_eq!(local.live_session_counts(Some(a)).await, counts(1, 2, 3));
    assert_eq!(local.live_session_counts(Some(b)).await, counts(1, 0, 0));
    assert_eq!(local.live_session_counts(None).await, counts(2, 2, 3));
    assert_eq!(
        local.live_session_counts(Some(Uuid::new_v4())).await,
        counts(0, 0, 0)
    );

    // the routing gateway with a relay ADDS the relay's (VEZHA-36 O5c, F-1 of the O5b QA: the survivor G03, "the sum ignores the relay's
    // count", was equivalent while the relay counted 0 and is a rule of the backend now): the sessions the RELAY opened for a server whose
    // agent is on another node, kind by kind; the hub counts none of them, so no session is counted twice
    let bus = Arc::new(InMemoryBus::new());
    let gateway = gateway_over(&node.hub, Some(&bus));
    assert_eq!(gateway.live_session_counts(Some(a)).await, counts(1, 2, 3));
    assert_eq!(gateway.live_session_counts(None).await, counts(2, 2, 3));
    let elsewhere = Uuid::new_v4();
    let mut relayed = Vec::new();
    for (kind, how_many) in [
        (app::TunnelKind::Terminal, 1),
        (app::TunnelKind::Vnc, 2),
        (app::TunnelKind::DockerExec, 3),
    ] {
        for n in 0..how_many {
            relayed.push(
                gateway
                    .open_tunnel(
                        elsewhere,
                        app::SessionId(format!("relayed-{kind:?}-{n}")),
                        kind,
                        bytes::Bytes::new(),
                    )
                    .await
                    .map_err(|e| e.to_string())
                    .expect("a relayed tunnel opens"),
            );
        }
    }
    assert_eq!(
        gateway.live_session_counts(Some(elsewhere)).await,
        counts(1, 2, 3)
    );
    assert_eq!(
        gateway.live_session_counts(None).await,
        counts(3, 4, 6),
        "the sum is the hub's registry plus the relay's own sessions, kind by kind"
    );
    assert_eq!(
        gateway.live_session_counts(Some(a)).await,
        counts(1, 2, 3),
        "a server's own count is its own"
    );
    // the hub does not see the relayed sessions: counting them there too would count each twice
    assert_eq!(local.live_session_counts(None).await, counts(2, 2, 3));
    drop(relayed);
    assert_eq!(gateway.live_session_counts(None).await, counts(2, 2, 3));
    drop(guards);
    assert_eq!(local.live_session_counts(None).await, counts(0, 0, 0));
}

/// Plant `SwallowsTheFire` and its opposite (F1): a fire is handed to the agent's stream and does NOT wait for an answer, on the hub and on
/// the relay: an agent that never answers does not hold it (and no waiter is left in the hub).
#[tokio::test]
async fn a_fire_is_handed_over_and_does_not_wait_for_an_answer_on_either_implementation() {
    let node = hub_node();
    let server = Uuid::new_v4();
    node.connect_with(server, false).await;
    let local = LocalAgentLink::new(node.hub.clone());
    tokio::time::timeout(
        Duration::from_secs(5),
        local.fire_command(server, command(19)),
    )
    .await
    .expect("a fire does not wait")
    .expect("handed to the stream");
    for _ in 0..200 {
        if !node.commands_of(server).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(node.commands_of(server), [command(19)]);
    assert_eq!(node.hub.command_waiters.read().await.len(), 0);

    // the relay: a listener that never answers
    let bus = Arc::new(InMemoryBus::new());
    let _silent = bus
        .subscribe(&SubjectPattern::exact(&Subjects::cmd(server)))
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        RelayAgentLink::for_tests(bus.clone()).fire_command(server, command(19)),
    )
    .await
    .expect("a fire does not wait")
    .expect("published");
    assert_eq!(
        bus.pending_requests(),
        0,
        "a fire is a publish, not a request"
    );
}

/// A caller that drops the future (the MCP tools wait 25 s for a hub that waits 30 s, a REST client that hangs up) leaves no waiter
/// behind: the link adds nothing to the hub's guard (`CommandWaiterGuard`, TL-V25-03).
#[tokio::test]
async fn a_send_command_dropped_by_its_caller_leaves_no_waiter_in_the_hub() {
    let node = hub_node();
    let server = Uuid::new_v4();
    node.connect_with(server, false).await;
    let local = LocalAgentLink::new(node.hub.clone());
    let mut asking = Box::pin(local.send_command(server, command(7)));
    // poll it until the command left, then drop it
    for _ in 0..200 {
        if tokio::time::timeout(Duration::from_millis(1), asking.as_mut())
            .await
            .is_ok()
        {
            panic!("the silent agent answered");
        }
        if !node.commands_of(server).is_empty() {
            break;
        }
    }
    assert_eq!(node.commands_of(server).len(), 1);
    assert_eq!(node.hub.command_waiters.read().await.len(), 1);
    drop(asking);
    // (a busy lock hands the removal to a task: it goes within a scheduling round)
    for _ in 0..50 {
        if node.hub.command_waiters.read().await.is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(node.hub.command_waiters.read().await.len(), 0);
}

/// The request the relay sends is the JSON of before O5b, and the ingress node's handler reads it back: the bytes a rolling upgrade
/// depends on (`agent_gateway_golden_tests` pins them against the old code; this is the codec's own round trip, with the hostile cases).
#[test]
fn the_request_round_trips_and_only_a_request_decodes() {
    use crate::agent_relay::wire::{decode_request, encode_request};
    for params in [
        vec![],
        vec![("k", "v")],
        vec![("path", "/tmp/\u{fc}ber \"q\" &?#"), ("empty", "")],
    ] {
        let sent = app::Command {
            kind: -3,
            params: params
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        assert_eq!(decode_request(&encode_request(&sent)), Some(sent));
    }
    // a request without `params` is a request with none; anything else gets no answer at all
    assert_eq!(
        decode_request(br#"{"command_type":5}"#),
        Some(app::Command {
            kind: 5,
            params: Default::default()
        })
    );
    for body in [
        &b""[..],
        b"null",
        b"[]",
        b"{}",
        b"{\"command_type\":\"5\"}",
        b"{\"command_type\":5,\"params\":{\"a\":1}}",
        b"{\"command_type\":99999999999}",
        b"not json",
    ] {
        assert_eq!(
            decode_request(body),
            None,
            "{:?}",
            String::from_utf8_lossy(body)
        );
    }
}
