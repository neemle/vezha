//! QA of VEZHA-200: the drop of a STUCK stream (`AgentHub::evict_stuck_stream`) tells the browser
//! node of each NATS-relayed session of that stream that it closed (VEZHA-240), exactly once, in
//! the way the production nodes are wired.
//!
//! The hub's `nats_for_config` is set in business-api mode only (`run_business_api`); the ingress
//! node, which holds the agents' streams, never sets it, so the NATS client the drop publishes
//! with must be the one the stream's task registered with (`register_relaying`). A child module of
//! `tunnel_closed_tests`: it uses that module's rig.

use super::*;

/// A stream with a small channel that the test can fill, and a relayed session on it.
async fn stuck_relayed(
    rig: &Rig,
    term: &str,
) -> (Agent, mpsc::Sender<Result<grpc::ServerToAgent, Status>>) {
    let id = Uuid::new_v4();
    let (tx, commands) = mpsc::channel(4);
    let held = tx.clone();
    let registration = rig.hub.register_relaying(id, tx, &rig.nats).await;
    let agent = Agent {
        id,
        generation: registration.generation,
        _commands: commands,
    };
    rig.ask(&agent, term, "start-terminal").await;
    // the agent stops reading: fill what is left of the channel
    while held
        .try_send(Ok(grpc::ServerToAgent { payload: None }))
        .is_ok()
    {}
    (agent, held)
}

#[tokio::test]
async fn a_stuck_stream_dropped_on_an_ingress_node_closes_its_relayed_sessions_once() {
    // NO `set_nats_for_config`: this is the ingress node's hub
    let rig = rig().await;
    rig.hub.set_agent_send_timeout(Duration::from_millis(150));
    let term = session();
    let (agent, _held) = stuck_relayed(&rig, &term).await;
    assert_eq!(rig.hub.nats_session_count().await, 1);

    let error = rig
        .hub
        .fire_command(agent.id, 9, HashMap::new())
        .await
        .expect_err("a stuck agent fails the call");
    assert_eq!(error, AGENT_STUCK_ERROR);
    assert!(!rig.hub.is_online(agent.id).await);
    assert_eq!(rig.hub.nats_session_count().await, 0);

    // the browser node is told, on the client of the stream's task
    let closed = rig.wait_closed(1).await;
    assert_eq!(subjects(&closed), vec![closed_subject(&term, agent.id)]);

    // the stream's own cleanup (it runs after the drop, twice here) tells nobody again
    assert!(!rig.end(&agent).await);
    assert!(!rig.end(&agent).await);
    assert_eq!(rig.closed().await.len(), 1, "closed twice");
    assert_eq!(rig.hub.tunnel_relay_stats().closed_published, 1);
}

#[tokio::test]
async fn a_stuck_stream_dropped_on_a_node_with_a_config_client_closes_its_sessions_once() {
    // business-api mode: the hub also has `nats_for_config`
    let rig = rig().await;
    rig.hub
        .set_nats_for_config(rig.nats.clone().expect("client"))
        .await;
    rig.hub.set_agent_send_timeout(Duration::from_millis(150));
    let term = session();
    let (agent, _held) = stuck_relayed(&rig, &term).await;
    rig.hub
        .fire_command(agent.id, 9, HashMap::new())
        .await
        .expect_err("a stuck agent fails the call");
    let closed = rig.wait_closed(1).await;
    assert_eq!(subjects(&closed), vec![closed_subject(&term, agent.id)]);
    assert!(!rig.end(&agent).await);
    assert_eq!(rig.closed().await.len(), 1, "closed twice");
}
