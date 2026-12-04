//! VEZHA-36 O6 (written FIRST, on the code of before O6): the two routes whose answer is decided by what the handlers read of the agent
//! hub and that the suite did not drive through the real router.
//!
//! * the `vezha_connected_agents` gauge of `GET /metrics` is the number of agents the hub holds at the scrape (`connected_count`);
//! * the VNC and docker-exec sockets of a deployment WITH a bus and NO agent on this node: the upgrade succeeds, the session rides the
//!   relay and its open and close rows are written (`remote_session_has_agent`: the agent is here, or another node can relay to it).
//!   The two other quadrants are pinned by `vnc_and_docker_exec_sessions_leave_an_open_and_a_close_row_without_what_is_typed` (the agent
//!   is here) and `vnc_and_docker_exec_with_no_agent_to_reach_write_no_audit_row` (no agent, no bus).

use super::*;
use crate::characterization::{TestDirs, build_unseeded_database_app};
use crate::http_harness::{TestRequest, next_client_ip};
use crate::oidc_stub::TokenSpec;
use tokio::sync::mpsc;

/// The value of the `vezha_connected_agents` gauge in the exposition.
fn gauge(exposition: &str) -> i64 {
    exposition
        .lines()
        .find_map(|line| line.strip_prefix("vezha_connected_agents "))
        .unwrap_or_else(|| panic!("the gauge is not in the exposition:\n{exposition}"))
        .trim()
        .parse()
        .expect("a number")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_connected_agents_gauge_is_the_number_of_agents_the_hub_holds_at_the_scrape() {
    let built = build_unseeded_database_app(Env::Plain, &TestDirs::create()).await;
    let app = &built.app;
    let admin = app.stub.mint(&TokenSpec::user("root@vezha.test").admin());
    let scrape = || async {
        let response = app
            .fetch(
                TestRequest::new("GET", "/metrics")
                    .client_ip(&next_client_ip())
                    .bearer(&admin),
            )
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        gauge(&response.text())
    };
    assert_eq!(scrape().await, 0, "no agent");

    let mut keep = Vec::new();
    let mut registrations = Vec::new();
    let servers: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    for server in &servers {
        let (tx, rx) = mpsc::channel(4);
        keep.push(rx);
        registrations.push(app.state.agent_hub.register(*server, tx).await);
    }
    assert_eq!(scrape().await, 3, "three agents");

    // a second stream of one server REPLACES the first: still three
    let (tx, rx) = mpsc::channel(4);
    keep.push(rx);
    let newer = app.state.agent_hub.register(servers[0], tx).await;
    assert_eq!(scrape().await, 3, "a replacement is not a fourth agent");

    // the replaced stream's end does not remove the newer registration; the newer stream's end does
    assert!(
        !app.state
            .agent_hub
            .deregister_if_current(servers[0], registrations[0].generation)
            .await
    );
    assert_eq!(scrape().await, 3);
    assert!(
        app.state
            .agent_hub
            .deregister_if_current(servers[0], newer.generation)
            .await
    );
    assert_eq!(scrape().await, 2, "an agent that left");
    for (server, registration) in servers.iter().zip(&registrations).skip(1) {
        assert!(
            app.state
                .agent_hub
                .deregister_if_current(*server, registration.generation)
                .await
        );
    }
    assert_eq!(scrape().await, 0, "everybody left");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn vnc_and_docker_exec_through_the_relay_leave_an_open_and_a_close_row() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(crate::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    // (no agent is connected to the hub of this node: the bus is the only way to the agent)
    let server = built.fixture.as_ref().unwrap().id("server_id");
    assert!(!built.app.state.agent_hub.is_online(server).await);

    let (mut vnc, _session, _start) = open_nats_tunnel(&built, VNC, "start-vnc").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'VncOpen'",
        "1",
    )
    .await;
    vnc.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'VncClose'",
        "1",
    )
    .await;
    assert_eq!(
        audit_metadata(&built, "VncOpen").await,
        vec![serde_json::json!({})]
    );

    let (mut exec, _session, _start) =
        open_nats_tunnel(&built, CONTAINER_EXEC, "start-docker-exec").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'DockerExecOpen'",
        "1",
    )
    .await;
    exec.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'DockerExecClose'",
        "1",
    )
    .await;
    for action in ["DockerExecOpen", "DockerExecClose"] {
        assert_eq!(
            audit_metadata(&built, action).await,
            vec![serde_json::json!({ "container_id": "c0ffee0123" })],
            "{action}"
        );
    }
}
