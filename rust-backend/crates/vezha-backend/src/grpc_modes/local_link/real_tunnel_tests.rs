//! VEZHA-36 O5c: the relay's tunnel against a REAL NATS server (`nats:2-alpine`): the contract suites of the agent gateway port, tunnel halves, run
//! through the real client and adapter, the real sealer, the real ingress listener and a second hub that holds the agent. Every test is `#[ignore]`d
//! (the plain tier has no server and no `VEZHA_TEST_*` variable) and has `real_nats` in its name, so `scripts/ci/adapter-nats-tests.sh` runs exactly
//! these with the other real-NATS tests of the backend:
//!
//! ```text
//! VEZHA_TEST_NATS_URL=nats://<host>:4222 VEZHA_TEST_NATS_MONITOR=<host>:8222 bash scripts/ci/adapter-nats-tests.sh
//! ```
//!
//! What the in-memory bus cannot show and a real server does: a subscription of one connection is not visible to ANOTHER connection the moment
//! `subscribe` returns (`## VEZHA-36 O1a QA and TL review`, F13), so the harness waits for the start to arrive before the suite goes on; the frames of
//! the tunnel go through the server's own ordering, the sealed families (`vezha.tunnel.*`, `tunnel-out`, `tunnel-mode`) through the adapter's
//! sealer, and the stop through the real unsubscribe. The `Lost` ending is NOT run here (the silence watchdog takes about three minutes of real time:
//! it is the contract's on the paused clock, `contract_tests`). The tunnel suite's size line (the largest frame is taken) needs a server whose
//! `max_payload` is at least 8 MiB (the default is 1 MiB, below the port's limit: `server_takes_the_largest_frame`); on a default server that
//! suite is skipped with a message and the rest runs. Start such a server with
//! `docker run --rm --entrypoint sh nats:2-alpine -c 'echo "max_payload: 8388608" > /tmp/n.conf; exec nats-server -c /tmp/n.conf -m 8222'`.

use std::time::Duration;

use uuid::Uuid;
use vezha_application::testing::{
    AbsentAgent, port_contract_agent_gateway_absent, port_contract_agent_gateway_session,
    port_contract_agent_gateway_tunnel, port_contract_agent_gateway_tunnel_count,
};
use vezha_application::{AgentGateway, SessionId, TunnelKind};

use super::contract_tests::HubAgents;
use super::*;
use crate::agent_relay::RelayAgentLink;
use crate::nats_o1b_golden_tests::seam;

const NEEDS: &str =
    "needs VEZHA_TEST_NATS_URL (a disposable NATS server, see rust-backend/TESTING.md)";

fn url() -> String {
    std::env::var("VEZHA_TEST_NATS_URL").expect(NEEDS)
}

/// The two nodes of a relayed shape over one real server: the ingress node (a hub with its agent, the real listener, its own connection) and the
/// browser node's relay (its own connection). The agent's listener subscribes asynchronously, so the harness opens a throw-away tunnel until the
/// start arrives: the real server does not promise that a subscription is visible to another connection at once.
async fn rig() -> (HubAgents, RelayAgentLink, Uuid) {
    let ingress_bus = seam::connect_url(&url()).await;
    let browser_bus = seam::connect_url(&url()).await;
    let ingress = HubAgents::relaying(AgentHub::new(), Default::default(), ingress_bus, None)
        .over_a_real_server(Duration::from_millis(250));
    let server = Uuid::new_v4();
    ingress.connect(server).await;
    let relay = RelayAgentLink::new(browser_bus, AgentHub::new());
    let mut ready = false;
    for attempt in 0..40 {
        let probe = SessionId(format!("real-ready-{attempt}"));
        let tunnel = relay
            .open_tunnel(
                server,
                probe.clone(),
                TunnelKind::Terminal,
                bytes::Bytes::new(),
            )
            .await
            .map_err(|e| e.to_string())
            .expect("the relay opens a tunnel on a real server");
        tokio::time::sleep(Duration::from_millis(250)).await;
        let started = vezha_application::testing::AgentEnd::tunnel_started(&ingress, &probe).await;
        tunnel.tx.close().await.expect("close the probe");
        if started.is_some() {
            ready = true;
            break;
        }
    }
    assert!(
        ready,
        "the real server never delivered a start to the ingress node's listener"
    );
    (ingress, relay, server)
}

/// Whether the server takes a message of the size of the port's largest tunnel frame. A NATS server takes 1 MiB by default (`max_payload`) and
/// the port's limit is the hub's (about 4 MiB), so on a default server a relayed frame between the two is refused by the SERVER
/// (`RelayPublishFailed`, "max payload size exceeded"), as it was before the tunnels moved behind the port: the relay's limit is the smaller of
/// the two. The line of the tunnel contract that sends the largest frame needs a server started with a `max_payload` of at least 8 MiB.
async fn server_takes_the_largest_frame() -> bool {
    let bus = seam::connect_url(&url()).await;
    let probe = vezha_application::Subjects::cmd(Uuid::new_v4());
    bus.publish(
        &probe,
        bytes::Bytes::from(vec![0u8; vezha_application::TUNNEL_FRAME_MAX_BYTES]),
    )
    .await
    .is_ok()
}

#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL): scripts/ci/adapter-nats-tests.sh"]
async fn real_nats_the_relayed_tunnel_keeps_the_tunnel_and_session_contracts_through_a_real_server()
{
    let (ingress, relay, server) = rig().await;
    port_contract_agent_gateway_tunnel_count(&relay, server).await;
    if server_takes_the_largest_frame().await {
        port_contract_agent_gateway_tunnel(&relay, &ingress, server, "real-tunnel").await;
    } else {
        eprintln!(
            "real_tunnel_tests: the server's max_payload is below the port's largest tunnel frame: the tunnel suite (its size line) is NOT run; start the server with `max_payload: 8388608` to run it"
        );
    }
    port_contract_agent_gateway_session(&relay, &ingress, server, "real-session").await;
}

#[tokio::test]
#[ignore = "needs a real NATS server (VEZHA_TEST_NATS_URL): scripts/ci/adapter-nats-tests.sh"]
async fn real_nats_a_tunnel_to_an_agent_nobody_holds_opens_through_a_real_server_and_stays_silent()
{
    let browser_bus = seam::connect_url(&url()).await;
    let relay = RelayAgentLink::new(browser_bus, AgentHub::new());
    port_contract_agent_gateway_absent(&relay, Uuid::new_v4(), AbsentAgent::RelaysIntoTheVoid)
        .await;
}
