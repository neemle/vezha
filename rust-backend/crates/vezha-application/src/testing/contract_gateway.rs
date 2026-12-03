//! VEZHA-36 O5a: the parts of the agent gateway contract that `port_contract_agent_gateway` (contract.rs) and
//! `port_contract_agent_gateway_tunnel` (contract_scenarios.rs) leave out, found by the inventory of the real call sites
//! (`rust-backend/TESTING.md`, `## VEZHA-36 O5a`):
//!
//! * [`port_contract_agent_gateway_absent`]: what the three operations do for an agent NOBODY holds. A command always learns
//!   it ("not connected"); a fire and a tunnel do on a local link and do NOT on a relay (a publish on a subject nobody listens
//!   on succeeds), which is the policy the caller states ([`AbsentAgent`]);
//! * [`port_contract_agent_gateway_commands`]: a command reaches the agent intact (kind and parameters, whatever the text), in
//!   order, whether it was sent with `send_command` or with `fire_command`;
//! * [`port_contract_agent_gateway_session`]: the agent is started with the kind and the payload the tunnel was opened with,
//!   ONE stop reaches it for a session the browser side ends, and for one the agent's side ended none from a local link and ONE
//!   from a relay ([`AgentEnd::stop_follows_agent_side_end`]: the stop rule of `TunnelTx::close`, decision Q6 of VEZHA-36 O5b; the
//!   stop of a stalled consumer is the gateway's own, one), the echo mode of a terminal's PTY is the agent's report only, and
//!   [`crate::TunnelWatch::stalled`] resolves for a cut consumer and for nothing else.
//!
//! An implementation that has no tunnels yet (VEZHA-36 O5b: the real local link and relay before O5c) runs the COMMAND halves,
//! [`port_contract_agent_gateway_absent_commands`] and [`port_contract_agent_gateway_commands`] (with
//! [`crate::testing::port_contract_agent_gateway_online`]); only [`AgentEnd::commands_received`] of its harness is called.
//!
//! Like the other suites they are `async fn`s that panic with the line of the contract, use no timer and no runtime, and run
//! unchanged on the double and on an adapter behind a harness that implements [`AgentEnd`]. The harness answers the questions of
//! `AgentEnd` after the traffic so far has reached its agent (a harness over a real stream waits for its stub to drain).

use std::collections::HashMap;

use bytes::Bytes;
use uuid::Uuid;

use super::exec::is_pending;
use super::gateway::AgentEnd;
use crate::gateway::{
    AgentGateway, Command, FrameKind, InputMode, SessionId, TunnelEnd, TunnelFrame, TunnelKind,
};

/// What a gateway does for an agent nobody holds, for [`port_contract_agent_gateway_absent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbsentAgent {
    /// It says so: a fire and a tunnel fail with "not connected" (a local link, and the routing gateway with no relay behind it).
    Refuses,
    /// It cannot know: a fire succeeds (published into the void) and a tunnel opens, counted and silent (a relay, and the routing
    /// gateway with a relay behind it). A COMMAND still learns it, from the bus ("no responders").
    RelaysIntoTheVoid,
}

fn frame(kind: &str, payload: &'static [u8]) -> TunnelFrame {
    TunnelFrame {
        kind: FrameKind::parse(kind).expect("the contract names a frame kind of the closed set"),
        payload: Bytes::from_static(payload),
    }
}

/// The COMMAND half of [`port_contract_agent_gateway_absent`] (VEZHA-36 O5b: an implementation that has no tunnels yet runs this
/// one): an agent nobody holds is not online, a command always learns it, and a fire is refused ([`AbsentAgent::Refuses`]) or
/// published into the void ([`AbsentAgent::RelaysIntoTheVoid`]).
pub async fn port_contract_agent_gateway_absent_commands(
    gateway: &dyn AgentGateway,
    absent: Uuid,
    policy: AbsentAgent,
) {
    assert!(
        !gateway.is_online(absent).await,
        "gateway: an agent nobody holds is not online"
    );
    let command = Command {
        kind: 1,
        params: HashMap::new(),
    };
    let err = gateway
        .send_command(absent, command.clone())
        .await
        .expect_err("gateway: a command to an agent nobody holds");
    assert!(
        err.kind.is_not_connected(),
        "gateway: a command to an agent nobody holds is Offline or NoResponders, got {:?}",
        err.kind
    );
    match policy {
        AbsentAgent::Refuses => {
            let err = gateway
                .fire_command(absent, command)
                .await
                .expect_err("gateway: a fire to an agent nobody holds is refused");
            assert!(
                err.kind.is_not_connected(),
                "gateway: a fire to an agent nobody holds is Offline or NoResponders, got {:?}",
                err.kind
            );
        }
        AbsentAgent::RelaysIntoTheVoid => {
            gateway.fire_command(absent, command).await.expect(
                "gateway: a fire through a relay succeeds whether or not a node holds the agent (a publish cannot know)",
            );
        }
    }
    // (VEZHA-36 O6) whether a request for it has a way to go is the same two shapes as the fire and the tunnel: a gateway that only
    // holds connections has none, a relay hands it to the bus and cannot know that nobody listens
    assert_eq!(
        gateway.reachable(absent).await,
        policy == AbsentAgent::RelaysIntoTheVoid,
        "gateway: an agent nobody holds is reachable exactly when a relay stands behind the gateway"
    );
}

/// An agent nobody holds. `absent` is a server the harness has NOT connected.
pub async fn port_contract_agent_gateway_absent(
    gateway: &dyn AgentGateway,
    absent: Uuid,
    policy: AbsentAgent,
) {
    port_contract_agent_gateway_absent_commands(gateway, absent, policy).await;
    let session = SessionId("contract-absent".to_string());
    match policy {
        AbsentAgent::Refuses => {
            let err = gateway
                .open_tunnel(absent, session, TunnelKind::Terminal, Bytes::new())
                .await
                .err()
                .expect("gateway: a tunnel to an agent nobody holds is refused");
            assert!(
                err.kind.is_not_connected(),
                "gateway: a tunnel to an agent nobody holds is Offline or NoResponders, got {:?}",
                err.kind
            );
        }
        AbsentAgent::RelaysIntoTheVoid => {
            let before = gateway.live_session_counts(Some(absent)).await;
            let mut tunnel = gateway
                .open_tunnel(absent, session, TunnelKind::Terminal, Bytes::new())
                .await
                .map_err(|e| e.to_string())
                .expect(
                    "gateway: a tunnel through a relay opens whether or not a node holds the agent",
                );
            assert_eq!(
                gateway.live_session_counts(Some(absent)).await.terminals,
                before.terminals + 1,
                "gateway: such a tunnel is counted until it is closed"
            );
            tunnel
                .tx
                .send(frame("terminal-data", b"into the void"))
                .await
                .expect("gateway: the browser's frames are accepted (published)");
            assert!(
                is_pending(tunnel.rx.recv()),
                "gateway: nothing comes back from an agent nobody holds"
            );
            tunnel.tx.close().await.expect("gateway: close the tunnel");
            assert_eq!(
                gateway.live_session_counts(Some(absent)).await.terminals,
                before.terminals,
                "gateway: and is not counted once closed"
            );
        }
    }
}

/// A command reaches the agent as sent. `online` is a server the harness has connected, whose agent answers any command with
/// success. The three commands carry parameters a transport could mangle (non-ASCII text, an empty value, characters a URL and
/// a JSON text escape); they must arrive equal, in the order of the calls, whichever of the two calls sent them.
pub async fn port_contract_agent_gateway_commands(
    gateway: &dyn AgentGateway,
    agent: &dyn AgentEnd,
    online: Uuid,
) {
    let a = Command {
        kind: 21,
        params: HashMap::from([
            ("path".to_string(), "/tmp/\u{fc}ber \"quoted\"".to_string()),
            ("empty".to_string(), String::new()),
            ("k".to_string(), "v".to_string()),
        ]),
    };
    let b = Command {
        kind: 19,
        params: HashMap::from([("url".to_string(), "x/y z?b=c&d=e#f".to_string())]),
    };
    let c = Command {
        kind: 7,
        params: HashMap::new(),
    };
    let before = agent.commands_received(online).await.len();
    let reply = gateway
        .send_command(online, a.clone())
        .await
        .expect("gateway: a command to a connected agent");
    assert!(
        reply.success,
        "gateway: the agent's answer comes back as it was"
    );
    gateway
        .fire_command(online, b.clone())
        .await
        .expect("gateway: a fire to a connected agent");
    gateway
        .send_command(online, c.clone())
        .await
        .expect("gateway: a command to a connected agent");
    let got = agent.commands_received(online).await;
    assert_eq!(
        got[before..],
        [a, b, c],
        "gateway: the commands reach the agent intact, once each, in the order of the calls, whichever call sent them"
    );
}

/// The session of a tunnel: start, stop, echo mode and the stall wake. `online` is a server the harness has connected;
/// `prefix` makes the session ids unique.
pub async fn port_contract_agent_gateway_session(
    gateway: &dyn AgentGateway,
    agent: &dyn AgentEnd,
    online: Uuid,
    prefix: &str,
) {
    let session = |name: &str| SessionId(format!("{prefix}-{name}"));
    let open = |name: &str, kind: TunnelKind, start: &'static [u8]| {
        gateway.open_tunnel(online, session(name), kind, Bytes::from_static(start))
    };

    // the agent is started as the tunnel was opened, and ONE stop reaches it when this side ends the session
    for (name, kind, start) in [
        ("terminal", TunnelKind::Terminal, &b""[..]),
        ("vnc", TunnelKind::Vnc, &b""[..]),
        ("exec", TunnelKind::DockerExec, &b"0123abcd"[..]),
    ] {
        let tunnel = open(name, kind, start)
            .await
            .map_err(|e| e.to_string())
            .expect("gateway: a tunnel to a connected agent");
        assert_eq!(
            agent.tunnel_started(&session(name)).await,
            Some((kind, Bytes::copy_from_slice(start))),
            "gateway: the agent is started with the kind and the payload the tunnel was opened with ({kind:?})"
        );
        assert_eq!(
            agent.stops_received(&session(name)).await,
            0,
            "gateway: no stop while the tunnel is open ({kind:?})"
        );
        tunnel.tx.close().await.expect("gateway: close the tunnel");
        assert_eq!(
            agent.stops_received(&session(name)).await,
            1,
            "gateway: closing a tunnel sends the agent ONE stop ({kind:?})"
        );
        tunnel
            .tx
            .close()
            .await
            .expect("gateway: a second close is not an error");
        assert_eq!(
            agent.stops_received(&session(name)).await,
            1,
            "gateway: a second close sends no second stop ({kind:?})"
        );
    }

    // a session the agent's side ended needs no stop of this side: the stream's end took the agent's sessions with it (a stop now
    // would reach a newer stream), the agent ended its own, and a stalled consumer was stopped by the gateway itself, once
    for reason in agent.supported_ends() {
        let name = format!("ended-{reason:?}");
        let mut tunnel = open(&name, TunnelKind::Terminal, b"")
            .await
            .map_err(|e| e.to_string())
            .expect("gateway: open a tunnel");
        agent.end(&session(&name), reason).await;
        assert_eq!(tunnel.rx.recv().await, Err(reason));
        tunnel
            .tx
            .close()
            .await
            .expect("gateway: closing a tunnel that already ended is not an error");
        // ONE stop in all for an ending this side caused or the gateway's own cut of a stalled consumer; for the endings of the
        // agent's side none from a local link (the stream's end took the sessions with it) and ONE from a relay, whose loop
        // publishes a stop after every end (decision Q6 of VEZHA-36 O5b: the behaviour of today is kept)
        let stops =
            usize::from(reason == TunnelEnd::Stalled || agent.stop_follows_agent_side_end());
        assert_eq!(
            agent.stops_received(&session(&name)).await,
            stops,
            "gateway: a session that ended for {reason:?} is sent {stops} stop in all (the gateway's own for a cut consumer, one from a relay after any end, none from a local link for an end of the agent's side)"
        );
    }

    // the echo mode is the agent's report, per session, and nothing the browser does changes it
    let typing = open("mode", TunnelKind::Terminal, b"")
        .await
        .map_err(|e| e.to_string())
        .expect("gateway: open a tunnel");
    let other = open("mode-other", TunnelKind::Terminal, b"")
        .await
        .map_err(|e| e.to_string())
        .expect("gateway: open a tunnel");
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::Unknown,
        "gateway: nothing reported yet is Unknown"
    );
    agent
        .report_input_mode(&session("mode"), InputMode::Echo)
        .await;
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::Echo,
        "gateway: the agent's report is the mode"
    );
    agent
        .report_input_mode(&session("mode"), InputMode::NoEcho)
        .await;
    typing
        .tx
        .send(frame("terminal-data", b"hunter2\r"))
        .await
        .expect("gateway: send a frame");
    typing
        .tx
        .send(frame("terminal-resize", b"{\"action\":\"resize\"}"))
        .await
        .expect("gateway: send a frame");
    assert_eq!(
        typing.watch.input_mode(),
        InputMode::NoEcho,
        "gateway: what the browser sends does not change the mode"
    );
    assert_eq!(
        other.watch.input_mode(),
        InputMode::Unknown,
        "gateway: the mode is per session"
    );

    // the stall wake: pending while the consumer reads and for every other ending, resolved (and kept) for a cut consumer
    assert!(
        is_pending(typing.watch.stalled()),
        "gateway: a consumer that reads is not stalled"
    );
    agent
        .end(&session("mode"), TunnelEnd::AgentEndedSession)
        .await;
    assert!(
        is_pending(typing.watch.stalled()),
        "gateway: a session the agent ended is not a stall"
    );
    if agent.supported_ends().contains(&TunnelEnd::Stalled) {
        agent.end(&session("mode-other"), TunnelEnd::Stalled).await;
        assert!(
            !is_pending(other.watch.stalled()),
            "gateway: a consumer the gateway cut for not reading is stalled"
        );
        assert!(
            !is_pending(other.watch.stalled()),
            "gateway: and stays stalled (the wake is kept)"
        );
    }
}
