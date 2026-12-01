//! VEZHA-36 O5b: the contract suites of the agent gateway port (`vezha_application::testing`, the ones O5a wrote against its double) run
//! against the REAL implementations, line by line:
//!
//! * the local link ([`LocalAgentLink`]) over a real [`AgentHub`] with a stub agent that reads its stream and answers the commands;
//! * the relay ([`RelayAgentLink`]) over a bus, with the ingress node's half of the relay (`handle_nats_command`, the real handler) in
//!   front of a SECOND hub that holds the agent, so the request, the hub, the reply and the reply's decoding are all real;
//! * the routing gateway over the two, as the composition root builds it ([`crate::app_state::agent_gateway`]), with and without a relay.
//!
//! Only the COMMAND halves run (`port_contract_agent_gateway_online`, `..._absent_commands`, `..._commands`): the tunnels move in O5c, and
//! both implementations answer `NotWired` for them until then (`the_tunnels_are_not_wired_...`). The harness [`HubAgents`] implements
//! [`AgentEnd`] over the stub agent; only `commands_received` is ever asked of it by these suites.
//!
//! The same suites run on the double (`vezha_application` `gateway_tests`); a rule that holds there and not here is a difference of
//! behaviour of the real code, which is what this file is for.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vezha_application as app;
use vezha_application::testing::{
    AbsentAgent, AgentEnd, InMemoryBus, port_contract_agent_gateway_absent_commands,
    port_contract_agent_gateway_commands, port_contract_agent_gateway_online,
};
use vezha_application::{
    AgentGateway, EventBus, InputMode, SessionId, SubjectPattern, Subjects, TunnelEnd, TunnelFrame,
    TunnelKind,
};

use super::*;
use crate::agent_relay::RelayAgentLink;
use crate::grpc_modes::{StreamRegistration, handle_nats_command};

/// What a stub agent was sent, shared by every harness of one test (the server ids tell the agents apart).
type Seen = Arc<Mutex<Vec<(Uuid, app::Command)>>>;

/// The agent side of a hub: it connects stream registrations that read the commands, record them and answer each with success.
pub(crate) struct HubAgents {
    pub(crate) hub: Arc<AgentHub>,
    seen: Seen,
    held: Mutex<Vec<(StreamRegistration, JoinHandle<()>)>>,
}

impl HubAgents {
    pub(crate) fn new(hub: Arc<AgentHub>, seen: Seen) -> Self {
        HubAgents {
            hub,
            seen,
            held: Mutex::new(Vec::new()),
        }
    }

    /// The agent of `server` connects: its stream is registered on the hub, and a task answers every command it is sent.
    pub(crate) async fn connect(&self, server: Uuid) {
        self.connect_with(server, true).await;
    }

    /// [`HubAgents::connect`], and the agent may be SILENT (`answers` false: it reads and records every command and never answers one).
    /// Returns the generation of the registration.
    pub(crate) async fn connect_with(&self, server: Uuid, answers: bool) -> u64 {
        let (tx, mut rx) = mpsc::channel(64);
        let registration = self.hub.register(server, tx).await;
        let generation = registration.generation;
        let hub = self.hub.clone();
        let seen = self.seen.clone();
        let task = tokio::spawn(async move {
            while let Some(Ok(message)) = rx.recv().await {
                let Some(grpc::server_to_agent::Payload::Command(command)) = message.payload else {
                    continue;
                };
                seen.lock().unwrap_or_else(PoisonError::into_inner).push((
                    server,
                    app::Command {
                        kind: command.command_type,
                        params: command.params.clone(),
                    },
                ));
                if !answers {
                    continue;
                }
                // (a fire has no waiter: the delivery finds none and does nothing)
                hub.deliver_command_result(
                    &command.command_id,
                    grpc::CommandResult {
                        command_id: command.command_id.clone(),
                        success: true,
                        output: format!("ran {}", command.command_type),
                        error: String::new(),
                        exit_code: 0,
                    },
                    server,
                )
                .await;
            }
        });
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((registration, task));
        generation
    }
}

impl HubAgents {
    /// What the agent of `server` has been sent so far (the synchronous form of `AgentEnd::commands_received`).
    pub(crate) fn commands_of(&self, server: Uuid) -> Vec<app::Command> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(s, _)| *s == server)
            .map(|(_, c)| c.clone())
            .collect()
    }
}

impl Drop for HubAgents {
    fn drop(&mut self) {
        for (_, task) in self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
    }
}

#[async_trait]
impl AgentEnd for HubAgents {
    async fn frames_received(&self, _session: &SessionId) -> Vec<TunnelFrame> {
        unimplemented!("the tunnels move in O5c")
    }
    async fn send_to_browser(&self, _session: &SessionId, _frame: TunnelFrame) {
        unimplemented!("the tunnels move in O5c")
    }
    async fn end(&self, _session: &SessionId, _reason: TunnelEnd) {
        unimplemented!("the tunnels move in O5c")
    }
    async fn commands_received(&self, server: Uuid) -> Vec<app::Command> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(s, _)| *s == server)
            .map(|(_, c)| c.clone())
            .collect()
    }
    async fn stops_received(&self, _session: &SessionId) -> usize {
        unimplemented!("the tunnels move in O5c")
    }
    async fn tunnel_started(&self, _session: &SessionId) -> Option<(TunnelKind, Bytes)> {
        unimplemented!("the tunnels move in O5c")
    }
    async fn report_input_mode(&self, _session: &SessionId, _mode: InputMode) {
        unimplemented!("the tunnels move in O5c")
    }
    fn supported_ends(&self) -> Vec<TunnelEnd> {
        Vec::new()
    }
    fn stop_follows_agent_side_end(&self) -> bool {
        false
    }
}

/// The ingress node's half of the relay: a task that takes every request on `vezha.cmd.<server>` and hands it to the REAL handler
/// (`handle_nats_command`) of the hub that holds the agent. The subscription is made before this returns (the request must find a
/// listener, as `ensure_nats_relay` makes it before the agent is routable).
pub(crate) async fn serve_ingress(
    bus: Arc<InMemoryBus>,
    hub: Arc<AgentHub>,
    server: Uuid,
) -> JoinHandle<()> {
    let mut sub = bus
        .subscribe(&SubjectPattern::exact(&Subjects::cmd(server)))
        .await
        .expect("subscribe to the command subject");
    tokio::spawn(async move {
        while let Some(message) = sub.next().await {
            let shared: crate::SharedBus = bus.clone();
            handle_nats_command(&hub, server, message, &shared).await;
        }
    })
}

/// A node: the hub and its stub agents.
fn node(seen: &Seen) -> HubAgents {
    HubAgents::new(AgentHub::new(), seen.clone())
}

fn seen() -> Seen {
    Seen::default()
}

#[tokio::test]
async fn the_local_link_keeps_the_command_halves_of_the_contract() {
    let seen = seen();
    let here = node(&seen);
    let local = LocalAgentLink::new(here.hub.clone());
    let online = Uuid::new_v4();
    here.connect(online).await;
    port_contract_agent_gateway_online(&local, online, Uuid::new_v4()).await;
    port_contract_agent_gateway_absent_commands(&local, Uuid::new_v4(), AbsentAgent::Refuses).await;
    port_contract_agent_gateway_commands(&local, &here, online).await;
}

#[tokio::test]
async fn the_relay_keeps_the_command_halves_of_the_contract_in_front_of_a_real_ingress_handler() {
    let seen = seen();
    let ingress = node(&seen);
    let bus = Arc::new(InMemoryBus::new());
    let online = Uuid::new_v4();
    ingress.connect(online).await;
    let _listener = serve_ingress(bus.clone(), ingress.hub.clone(), online).await;
    let relay = RelayAgentLink::new(bus.clone());
    // (a relay cannot know who is connected: `is_online` is false for every server, so `port_contract_agent_gateway_online` is the
    // routing gateway's and the local link's line, not the relay's)
    assert!(!relay.is_online(online).await);
    port_contract_agent_gateway_absent_commands(
        &relay,
        Uuid::new_v4(),
        AbsentAgent::RelaysIntoTheVoid,
    )
    .await;
    port_contract_agent_gateway_commands(&relay, &ingress, online).await;
}

/// The routing gateway as the composition root builds it, over a hub that holds `online` and, behind a bus, the ingress node that holds
/// `remote`.
struct Rig {
    seen: Seen,
    here: HubAgents,
    ingress: HubAgents,
    bus: Arc<InMemoryBus>,
    _listener: JoinHandle<()>,
    online: Uuid,
    remote: Uuid,
}

impl Rig {
    async fn new() -> Rig {
        let seen = seen();
        let here = node(&seen);
        let ingress = node(&seen);
        let bus = Arc::new(InMemoryBus::new());
        let (online, remote) = (Uuid::new_v4(), Uuid::new_v4());
        here.connect(online).await;
        ingress.connect(remote).await;
        let listener = serve_ingress(bus.clone(), ingress.hub.clone(), remote).await;
        Rig {
            seen,
            here,
            ingress,
            bus,
            _listener: listener,
            online,
            remote,
        }
    }

    fn gateway(&self) -> Arc<dyn AgentGateway> {
        let bus: crate::SharedBus = self.bus.clone();
        crate::app_state::agent_gateway(self.here.hub.clone(), &bus)
    }
}

#[tokio::test]
async fn the_routing_gateway_with_a_relay_keeps_the_command_halves_for_both_nodes() {
    let rig = Rig::new().await;
    let gateway = rig.gateway();
    port_contract_agent_gateway_online(&*gateway, rig.online, Uuid::new_v4()).await;
    port_contract_agent_gateway_absent_commands(
        &*gateway,
        Uuid::new_v4(),
        AbsentAgent::RelaysIntoTheVoid,
    )
    .await;
    // the agent on THIS node: the hub, whose answers come back as sent
    port_contract_agent_gateway_commands(&*gateway, &rig.here, rig.online).await;
    // the agent on ANOTHER node: through the relay, the real ingress handler and the second hub
    port_contract_agent_gateway_commands(&*gateway, &rig.ingress, rig.remote).await;
    assert!(!rig.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_routing_gateway_without_a_bus_keeps_the_command_halves_and_refuses_what_is_not_here() {
    let seen = seen();
    let here = node(&seen);
    let online = Uuid::new_v4();
    here.connect(online).await;
    let bus: crate::SharedBus = Arc::new(vezha_adapter_nats::DisabledBus);
    let gateway = crate::app_state::agent_gateway(here.hub.clone(), &bus);
    port_contract_agent_gateway_online(&*gateway, online, Uuid::new_v4()).await;
    port_contract_agent_gateway_absent_commands(&*gateway, Uuid::new_v4(), AbsentAgent::Refuses)
        .await;
    port_contract_agent_gateway_commands(&*gateway, &here, online).await;
}

#[tokio::test]
async fn the_tunnels_are_not_wired_on_either_implementation_until_the_slice_that_moves_them() {
    let seen = seen();
    let here = node(&seen);
    let server = Uuid::new_v4();
    here.connect(server).await;
    let local = LocalAgentLink::new(here.hub.clone());
    let relay = RelayAgentLink::new(Arc::new(InMemoryBus::new()));
    for (gateway, route) in [
        (&local as &dyn AgentGateway, app::Route::Local),
        (&relay as &dyn AgentGateway, app::Route::Relay),
    ] {
        let err = gateway
            .open_tunnel(
                server,
                SessionId("s".into()),
                TunnelKind::Terminal,
                Bytes::new(),
            )
            .await
            .err()
            .expect("a tunnel is not wired yet");
        assert_eq!(
            err.kind,
            app::GatewayErrorKind::NotWired(app::NotWired {
                port: "agent_gateway",
                operation: "open_tunnel"
            })
        );
        assert_eq!(err.route, route);
    }
    // nothing was registered by the refusal
    assert_eq!(local.live_session_counts(None).await, Default::default());
}
