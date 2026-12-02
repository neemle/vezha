//! VEZHA-36 O5b: a command sent and received END TO END through the REAL `Ports` of the process (`business_ports`, as `assemble_app_state`
//! builds them), once with the agent on the hub of the process and once on ANOTHER node behind a real NATS server (the in-process stub,
//! the real client and adapter, the real ingress half `run_nats_command_listener`, a second hub with a stub agent). The facade the HTTP
//! routes call (`execute_agent_command`) is the entry, and what the agent received is what is asserted.

use std::collections::HashMap;
use std::time::Duration;

use uuid::Uuid;
use vezha_application::GatewayErrorKind;

use super::contract_tests::HubAgents;
use super::*;
use crate::alert_pipeline::wait_until;
use crate::http_harness::TestApp;
use crate::nats_stub::NatsStub;

fn params() -> HashMap<String, String> {
    HashMap::from([("path".to_string(), "/tmp/\u{fc}ber \"q\" &?#".to_string())])
}

#[tokio::test]
async fn a_command_through_the_real_ports_reaches_the_agent_on_the_hub_of_the_process_and_answers()
{
    let app = TestApp::unconnected().await;
    let agent = HubAgents::new(app.state.agent_hub.clone(), Default::default());
    let server = Uuid::new_v4();
    agent.connect(server).await;
    assert!(app.state.ports.agents.is_online(server).await);

    let axum::Json(result) = crate::execute_agent_command(&app.state, server, 10, params())
        .await
        .expect("the command is answered");
    assert!(result.success);
    assert_eq!(result.output.as_deref(), Some("ran 10"));
    assert_eq!(result.error, None);
    // a fire (the upgrade of an agent) is sent too, and nobody waits for it
    app.state
        .ports
        .agents
        .fire_command(
            server,
            vezha_application::Command {
                kind: 19,
                params: params(),
            },
        )
        .await
        .expect("the fire is handed to the stream");
    wait_until("the agent to see the fire", || {
        agent.commands_of(server).len() == 2
    })
    .await;
    let seen = agent.commands_of(server);
    assert_eq!(seen.iter().map(|c| c.kind).collect::<Vec<_>>(), [10, 19]);
    assert!(seen.iter().all(|c| c.params == params()), "{seen:?}");
}

#[tokio::test]
async fn a_command_through_the_real_ports_reaches_an_agent_on_another_node_through_the_bus_and_answers()
 {
    let stub = NatsStub::start().await;
    stub.answer_no_responders();
    let app = TestApp::builder()
        .config_value("NATS_URL", &stub.url())
        .build()
        .await;

    // the OTHER node: its own client, a second hub with the agent, and the real ingress half of the relay
    let ingress_bus = crate::nats_stub::connect_bus(&stub.url()).await;
    let ingress = HubAgents::new(AgentHub::new(), Default::default());
    let server = Uuid::new_v4();
    ingress.connect(server).await;
    let cancel = tokio_util::sync::CancellationToken::new();
    let listener = tokio::spawn(crate::grpc_modes::run_nats_command_listener(
        Some(ingress_bus),
        ingress.hub.clone(),
        server,
        cancel.clone(),
    ));
    let subject = format!("vezha.cmd.{server}");
    wait_until("the ingress node to listen for the agent", || {
        stub.subscriptions().contains(&subject)
    })
    .await;

    // this node's hub does not hold the agent: the routing gateway goes to the bus
    assert!(!app.state.ports.agents.is_online(server).await);
    let axum::Json(result) = tokio::time::timeout(
        Duration::from_secs(20),
        crate::execute_agent_command(&app.state, server, 10, params()),
    )
    .await
    .expect("prompt")
    .expect("the command is answered through the relay");
    assert!(result.success);
    assert_eq!(result.output.as_deref(), Some("ran 10"));
    assert_eq!(ingress.commands_of(server).len(), 1);
    assert_eq!(ingress.commands_of(server)[0].params, params());
    let requests = stub.published_on("vezha.cmd.");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].reply.is_some());

    // a fire goes over the same subject with no reply subject
    app.state
        .ports
        .agents
        .fire_command(
            server,
            vezha_application::Command {
                kind: 19,
                params: params(),
            },
        )
        .await
        .expect("the publish succeeds");
    wait_until("the ingress node to run the fire", || {
        ingress.commands_of(server).len() == 2
    })
    .await;
    assert_eq!(ingress.commands_of(server)[1].kind, 19);

    // an agent nobody holds: the server's own 503 ("no responders") answers at once, as `Agent not connected`
    let nobody = Uuid::new_v4();
    let err = app
        .state
        .ports
        .agents
        .send_command(
            nobody,
            vezha_application::Command {
                kind: 10,
                params: params(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, GatewayErrorKind::NoResponders);
    assert_eq!(err.route, vezha_application::Route::Relay);

    // an agent that is on THIS node never touches the bus
    let here = HubAgents::new(app.state.agent_hub.clone(), Default::default());
    let local = Uuid::new_v4();
    here.connect(local).await;
    let before = stub.published().len();
    let _ = crate::execute_agent_command(&app.state, local, 11, params())
        .await
        .expect("answered by the hub of the process");
    assert_eq!(stub.published().len(), before, "the bus saw nothing");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), listener).await;
}
