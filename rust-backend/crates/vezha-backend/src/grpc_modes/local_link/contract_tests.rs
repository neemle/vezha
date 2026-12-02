//! VEZHA-36 O5b / O5c: the contract suites of the agent gateway port (`vezha_application::testing`, the ones O5a wrote against its double) run
//! against the REAL implementations, line by line:
//!
//! * the local link ([`LocalAgentLink`]) over a real [`AgentHub`] with a stub agent that reads its stream and answers the commands;
//! * the relay ([`RelayAgentLink`]) over a bus, with the ingress node's half of the relay in front of a SECOND hub that holds the agent: the
//!   real listener (`run_nats_command_listener`: the commands and the tunnels), the real hub, the real frames of the agent through
//!   `handle_agent_message`, so the request, the start, the frames both ways, the markers, the echo mode, the stop and the reply are all real;
//! * the routing gateway over the two, as the composition root builds it ([`crate::app_state::agent_gateway`]), with and without a relay.
//!
//! O5b ran the COMMAND halves (`port_contract_agent_gateway_online`, `..._absent_commands`, `..._commands`); O5c runs the whole suites
//! (`port_contract_agent_gateway`, `..._absent`, `..._tunnel`, `..._session`) now that both implementations open tunnels. The harness
//! [`HubAgents`] implements [`AgentEnd`] over the stub agent of a hub: what it received (commands, the start of a session, its frames, its stops),
//! and the ways it ends a session (the agent ends it, its stream ends, the hub cuts a consumer that does not read, the way over the bus is lost).
//!
//! The same suites run on the double (`vezha_application` `gateway_tests`); a rule that holds there and not here is a difference of
//! behaviour of the real code, which is what this file is for.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vezha_application as app;
use vezha_application::testing::{
    AbsentAgent, AgentEnd, InMemoryBus, port_contract_agent_gateway,
    port_contract_agent_gateway_absent, port_contract_agent_gateway_absent_commands,
    port_contract_agent_gateway_commands, port_contract_agent_gateway_online,
    port_contract_agent_gateway_session, port_contract_agent_gateway_tunnel,
    port_contract_agent_gateway_tunnel_count,
};
use vezha_application::{
    AgentGateway, BusError, BusMessage, EventBus, InputMode, SessionId, Subject, SubjectPattern,
    Subjects, Subscription, TunnelEnd, TunnelFrame, TunnelKind,
};

use super::*;
use crate::agent_relay::RelayAgentLink;
use crate::grpc_modes::{StreamRegistration, handle_nats_command};

/// What a stub agent was sent, shared by every harness of one test (the server ids tell the agents apart).
pub(crate) type Seen = Arc<Mutex<Vec<(Uuid, app::Command)>>>;

/// What the stub agent of a node saw of the TUNNELS: the start of each session (its server, kind and payload), its stops, its frames.
#[derive(Default)]
struct TunnelLog {
    started: HashMap<String, (Uuid, TunnelKind, Bytes)>,
    stops: HashMap<String, usize>,
    frames: HashMap<String, Vec<TunnelFrame>>,
}

/// The kind of session a start command (by the wire's number) starts.
fn kind_of_start(command_type: i32) -> Option<TunnelKind> {
    match command_type {
        8 => Some(TunnelKind::Terminal),
        3 => Some(TunnelKind::Vnc),
        16 => Some(TunnelKind::DockerExec),
        _ => None,
    }
}

fn is_stop(command_type: i32) -> bool {
    matches!(command_type, 9 | 4 | 17)
}

/// Which shape of the port a harness stands behind: what its agent's side can end and whether a stop follows an end of the agent's side.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Local,
    Relay,
}

/// A bus that can lose the way for the node that holds it (the browser node's relay): every subscription it made ends (after the messages
/// already queued) and the next few attempts to subscribe are refused, which is what a relay that is cut off from the bus sees.
pub(crate) struct FlakyBus {
    inner: Arc<InMemoryBus>,
    refuse_next: AtomicU32,
    subs: Mutex<Vec<Arc<SubControl>>>,
}

struct SubControl {
    ended: AtomicBool,
    wake: Notify,
}

struct FlakySub {
    inner: Box<dyn Subscription>,
    control: Arc<SubControl>,
}

#[async_trait]
impl Subscription for FlakySub {
    async fn next(&mut self) -> Option<BusMessage> {
        loop {
            if self.control.ended.load(Ordering::SeqCst) {
                // what was queued before the way was lost is still delivered
                return futures_util::FutureExt::now_or_never(self.inner.next()).flatten();
            }
            tokio::select! {
                message = self.inner.next() => return message,
                () = self.control.wake.notified() => {}
            }
        }
    }

    async fn unsubscribe(&mut self) -> Result<(), BusError> {
        self.inner.unsubscribe().await
    }
}

impl FlakyBus {
    pub(crate) fn new(inner: Arc<InMemoryBus>) -> Arc<FlakyBus> {
        Arc::new(FlakyBus {
            inner,
            refuse_next: AtomicU32::new(0),
            subs: Mutex::new(Vec::new()),
        })
    }

    /// The way to the bus is lost for good as far as a tunnel's attempts go: every subscription ends, and the six attempts a relay makes
    /// (`RESUB_MAX_ATTEMPTS`) to take it again are refused.
    pub(crate) fn lose_the_way(&self) {
        self.refuse_next.store(6, Ordering::SeqCst);
        for control in self
            .subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            control.ended.store(true, Ordering::SeqCst);
            control.wake.notify_one();
        }
    }
}

#[async_trait]
impl EventBus for FlakyBus {
    async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
        self.inner.publish(subject, payload).await
    }

    async fn request(
        &self,
        subject: &Subject,
        payload: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, BusError> {
        self.inner.request(subject, payload, timeout).await
    }

    async fn subscribe(&self, pattern: &SubjectPattern) -> Result<Box<dyn Subscription>, BusError> {
        let refused = self
            .refuse_next
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if refused {
            return Err(BusError::SubscribeFailed("the way is lost".to_string()));
        }
        let control = Arc::new(SubControl {
            ended: AtomicBool::new(false),
            wake: Notify::new(),
        });
        self.subs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(control.clone());
        Ok(Box::new(FlakySub {
            inner: self.inner.subscribe(pattern).await?,
            control,
        }))
    }
}

/// The agent side of a hub: it connects stream registrations that read the commands, record them and answer each with success, and record the
/// tunnels (the start of a session, its frames, its stops).
pub(crate) struct HubAgents {
    pub(crate) hub: Arc<AgentHub>,
    seen: Seen,
    held: Mutex<Vec<(StreamRegistration, JoinHandle<()>)>>,
    shape: Shape,
    /// The bus of a node that serves the relay (the ingress node of a relayed shape): its streams are registered RELAYING, the listener of the
    /// commands and the tunnels runs for each agent, and the frames of the agent are published on it.
    nats: Option<crate::SharedBus>,
    /// The browser node's bus, which a relayed shape's agent can cut off for [`TunnelEnd::Lost`].
    flaky: Option<Arc<FlakyBus>>,
    tunnels: Arc<Mutex<TunnelLog>>,
    generations: Mutex<HashMap<Uuid, u64>>,
    listening: Mutex<HashSet<Uuid>>,
    cancel: tokio_util::sync::CancellationToken,
    /// How long the harness waits for what it sent to reach its stub agent: a message through a bus and a listener takes a few turns of the
    /// runtime (or, over a REAL server, a few milliseconds of the network).
    settle_for: Duration,
    /// The harness cannot end a session by `Lost` (a real server: the silence watchdog takes three minutes of REAL time).
    without_lost: bool,
}

impl HubAgents {
    pub(crate) fn new(hub: Arc<AgentHub>, seen: Seen) -> Self {
        HubAgents {
            hub,
            seen,
            held: Mutex::new(Vec::new()),
            shape: Shape::Local,
            nats: None,
            flaky: None,
            tunnels: Arc::default(),
            generations: Mutex::default(),
            listening: Mutex::default(),
            cancel: tokio_util::sync::CancellationToken::new(),
            settle_for: Duration::from_millis(2),
            without_lost: false,
        }
    }

    /// The ingress node of a relayed shape: a hub whose agents are served over `bus`; `flaky` is the browser node's bus.
    pub(crate) fn relaying(
        hub: Arc<AgentHub>,
        seen: Seen,
        bus: crate::SharedBus,
        flaky: Option<Arc<FlakyBus>>,
    ) -> Self {
        let mut agents = HubAgents::new(hub, seen);
        agents.shape = Shape::Relay;
        agents.nats = Some(bus);
        agents.flaky = flaky;
        agents
    }

    /// The harness of a REAL server: it waits `settle_for` for what it sent to arrive and does not make the `Lost` ending.
    pub(crate) fn over_a_real_server(mut self, settle_for: Duration) -> Self {
        self.settle_for = settle_for;
        self.without_lost = true;
        self
    }

    /// The agent of `server` connects: its stream is registered on the hub, and a task answers every command it is sent.
    pub(crate) async fn connect(&self, server: Uuid) {
        self.connect_with(server, true).await;
    }

    /// [`HubAgents::connect`], and the agent may be SILENT (`answers` false: it reads and records every command and never answers one).
    /// Returns the generation of the registration.
    pub(crate) async fn connect_with(&self, server: Uuid, answers: bool) -> u64 {
        let (tx, mut rx) = mpsc::channel(64);
        let registration = match &self.nats {
            Some(bus) => {
                self.hub
                    .register_relaying(server, tx, &Some(bus.clone()))
                    .await
            }
            None => self.hub.register(server, tx).await,
        };
        let generation = registration.generation;
        self.generations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(server, generation);
        if let Some(bus) = &self.nats
            && self
                .listening
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(server)
        {
            tokio::spawn(run_nats_command_listener(
                Some(bus.clone()),
                self.hub.clone(),
                server,
                self.cancel.child_token(),
            ));
            // the listener subscribes in its own task: a request published before it has run would find nobody (as on a real server)
            self.settle().await;
        }
        let hub = self.hub.clone();
        let seen = self.seen.clone();
        let tunnels = self.tunnels.clone();
        let task = tokio::spawn(async move {
            while let Some(Ok(message)) = rx.recv().await {
                match message.payload {
                    Some(grpc::server_to_agent::Payload::Command(command)) => {
                        let session = command.params.get("session_id").cloned();
                        if let (Some(kind), Some(session)) =
                            (kind_of_start(command.command_type), &session)
                        {
                            let start = command
                                .params
                                .get("container_id")
                                .map_or_else(Bytes::new, |id| Bytes::from(id.clone().into_bytes()));
                            tunnels
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .started
                                .insert(session.clone(), (server, kind, start));
                            continue;
                        }
                        if let (true, Some(session)) = (is_stop(command.command_type), &session) {
                            *tunnels
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .stops
                                .entry(session.clone())
                                .or_default() += 1;
                            continue;
                        }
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
                    Some(grpc::server_to_agent::Payload::TerminalData(data)) => {
                        let kind = if data.action == 2 {
                            app::FrameKind::TerminalResize
                        } else {
                            app::FrameKind::TerminalData
                        };
                        tunnels
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .frames
                            .entry(data.session_id)
                            .or_default()
                            .push(TunnelFrame {
                                kind,
                                payload: Bytes::from(data.data),
                            });
                    }
                    Some(grpc::server_to_agent::Payload::VncData(data)) => {
                        tunnels
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .frames
                            .entry(data.session_id)
                            .or_default()
                            .push(TunnelFrame {
                                kind: app::FrameKind::Vnc,
                                payload: Bytes::from(data.data),
                            });
                    }
                    _ => {}
                }
            }
        });
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((registration, task));
        generation
    }

    /// The server, the kind and the generation of the stream a session of this node's agent runs on.
    fn session_of(&self, session: &SessionId) -> (Uuid, TunnelKind, u64) {
        let (server, kind, _) = self
            .tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .started
            .get(&session.0)
            .cloned()
            .expect("the agent has seen the start of this session");
        let generation = *self
            .generations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&server)
            .expect("a connected agent");
        (server, kind, generation)
    }

    /// One message of the agent for `session`, as the stream handler receives it (`handle_agent_message`, the function the stream loop calls
    /// for every frame): a frame of the session's kind with `data`, `action` and the echo mode the agent reports.
    async fn agent_sends(&self, session: &SessionId, data: &[u8], action: i32, input_mode: i32) {
        let (server, kind, generation) = self.session_of(session);
        let payload = if kind == TunnelKind::Vnc {
            grpc::agent_to_server::Payload::VncData(grpc::VncData {
                session_id: session.0.clone(),
                data: data.to_vec(),
                action,
            })
        } else {
            grpc::agent_to_server::Payload::TerminalData(grpc::TerminalData {
                session_id: session.0.clone(),
                data: data.to_vec(),
                action,
                input_mode,
            })
        };
        handle_agent_message(
            &self.hub,
            server,
            generation,
            grpc::AgentToServer {
                payload: Some(payload),
            },
            &crate::redis_stub::disabled_cache(),
            &self.nats,
        )
        .await;
    }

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

    /// Lets what was sent reach the stub agent's task (a message through a bus and a listener takes a few turns of the runtime; on a paused
    /// clock the sleep is what lets it go idle).
    async fn settle(&self) {
        for _ in 0..30 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(self.settle_for).await;
    }
}

impl Drop for HubAgents {
    fn drop(&mut self) {
        self.cancel.cancel();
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
    async fn frames_received(&self, session: &SessionId) -> Vec<TunnelFrame> {
        self.settle().await;
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .frames
            .get(&session.0)
            .cloned()
            .unwrap_or_default()
    }

    async fn send_to_browser(&self, session: &SessionId, frame: TunnelFrame) {
        self.settle().await;
        self.agent_sends(session, &frame.payload, 1, 0).await;
    }

    async fn end(&self, session: &SessionId, reason: TunnelEnd) {
        self.settle().await;
        match reason {
            // the agent reports the session over (`Exited` of a terminal or a docker exec, `Stopped` of a VNC capture: both 4)
            TunnelEnd::AgentEndedSession => self.agent_sends(session, b"", 4, 0).await,
            // the agent's stream ends (nothing replaces it, so the hub sends the agent no stop of its own), and the agent connects again: the
            // server stays online for the rest of the suite
            TunnelEnd::AgentStreamEnded => {
                let (server, _, generation) = self.session_of(session);
                match &self.nats {
                    Some(bus) => {
                        self.hub
                            .deregister_relaying(server, generation, &Some(bus.clone()))
                            .await;
                    }
                    None => {
                        assert!(self.hub.deregister_if_current(server, generation).await);
                    }
                }
                self.connect_with(server, true).await;
            }
            // the hub cuts the consumer that does not read (it queues the stop of the session itself)
            TunnelEnd::Stalled => {
                let (server, _, _) = self.session_of(session);
                self.hub.cut_stalled_tunnel(server, &session.0).await;
            }
            // the way over the bus is lost for the browser node's relay; a harness with no way to cut the bus does NOTHING: the agent just never
            // says another word, and the relay's silence watchdog (25 s without a frame, six re-subscribes) is what ends the tunnel
            TunnelEnd::Lost => {
                if let Some(flaky) = &self.flaky {
                    flaky.lose_the_way();
                }
            }
            TunnelEnd::Closed => panic!("a close is made from the browser side"),
        }
    }

    async fn commands_received(&self, server: Uuid) -> Vec<app::Command> {
        self.settle().await;
        self.commands_of(server)
    }

    async fn stops_received(&self, session: &SessionId) -> usize {
        self.settle().await;
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stops
            .get(&session.0)
            .copied()
            .unwrap_or(0)
    }

    async fn tunnel_started(&self, session: &SessionId) -> Option<(TunnelKind, Bytes)> {
        self.settle().await;
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .started
            .get(&session.0)
            .map(|(_, kind, start)| (*kind, start.clone()))
    }

    async fn report_input_mode(&self, session: &SessionId, mode: InputMode) {
        self.settle().await;
        let wire = match mode {
            InputMode::Unknown => 0,
            InputMode::Echo => 1,
            InputMode::NoEcho => 2,
        };
        self.agent_sends(session, b"", 1, wire).await;
        // the mode is read on demand (`TunnelWatch::input_mode` polls, it does not wait): over a real server the report needs its time to arrive
        self.settle().await;
    }

    fn supported_ends(&self) -> Vec<TunnelEnd> {
        match self.shape {
            Shape::Local => vec![
                TunnelEnd::AgentEndedSession,
                TunnelEnd::AgentStreamEnded,
                TunnelEnd::Stalled,
            ],
            Shape::Relay => {
                let mut ends = vec![TunnelEnd::AgentEndedSession, TunnelEnd::AgentStreamEnded];
                if !self.without_lost {
                    ends.push(TunnelEnd::Lost);
                }
                ends
            }
        }
    }

    fn stop_follows_agent_side_end(&self) -> bool {
        self.shape == Shape::Relay
    }
}

/// The ingress node's half of the relay for the COMMANDS only: a task that takes every request on `vezha.cmd.<server>` and hands it to the REAL
/// handler (`handle_nats_command`) of the hub that holds the agent. The subscription is made before this returns (the request must find a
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
async fn the_local_link_keeps_the_whole_contract() {
    let seen = seen();
    let here = node(&seen);
    let local = LocalAgentLink::new(here.hub.clone());
    let online = Uuid::new_v4();
    here.connect(online).await;
    port_contract_agent_gateway(&local, online, Uuid::new_v4()).await;
    port_contract_agent_gateway_absent(&local, Uuid::new_v4(), AbsentAgent::Refuses).await;
    port_contract_agent_gateway_commands(&local, &here, online).await;
    port_contract_agent_gateway_tunnel(&local, &here, online, "local-tunnel").await;
    port_contract_agent_gateway_session(&local, &here, online, "local-session").await;
}

/// The ingress node of a relayed shape: the agent is on another hub, behind a bus whose listener is the real one; the browser node's bus can
/// lose the way. Paused clock: the six attempts of a lost relay (0 / 250 ms / 500 ms / 1 s / 2 s / 4 s) are virtual seconds.
struct RelayRig {
    ingress: HubAgents,
    browser_hub: Arc<AgentHub>,
    inner: Arc<InMemoryBus>,
    flaky: Option<Arc<FlakyBus>>,
    online: Uuid,
}

impl RelayRig {
    /// `cut_the_bus`: the agent can cut the browser node off from the bus (the lost way of the contract's `Lost` ending); without it the
    /// harness has no way to make the relay lose its agent but to say nothing, and the SILENCE WATCHDOG is what ends the tunnel (F-8 of the O5a
    /// QA: a contract case that triggers it).
    async fn new(seen: &Seen, cut_the_bus: bool) -> RelayRig {
        let inner = Arc::new(InMemoryBus::new());
        let flaky = cut_the_bus.then(|| FlakyBus::new(inner.clone()));
        let ingress_bus: crate::SharedBus = inner.clone();
        let ingress =
            HubAgents::relaying(AgentHub::new(), seen.clone(), ingress_bus, flaky.clone());
        let online = Uuid::new_v4();
        ingress.connect(online).await;
        RelayRig {
            ingress,
            browser_hub: AgentHub::new(),
            inner,
            flaky,
            online,
        }
    }

    fn browser_bus(&self) -> crate::SharedBus {
        match &self.flaky {
            Some(flaky) => flaky.clone(),
            None => self.inner.clone(),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_relay_keeps_the_whole_contract_in_front_of_a_real_ingress_hub() {
    let seen = seen();
    let rig = RelayRig::new(&seen, true).await;
    let relay = RelayAgentLink::new(rig.browser_bus(), rig.browser_hub.clone());
    // (a relay cannot know who is connected: `is_online` is false for every server, so `port_contract_agent_gateway_online` is the
    // routing gateway's and the local link's line, not the relay's)
    assert!(!relay.is_online(rig.online).await);
    port_contract_agent_gateway_tunnel_count(&relay, rig.online).await;
    port_contract_agent_gateway_absent(&relay, Uuid::new_v4(), AbsentAgent::RelaysIntoTheVoid)
        .await;
    port_contract_agent_gateway_commands(&relay, &rig.ingress, rig.online).await;
    port_contract_agent_gateway_tunnel(&relay, &rig.ingress, rig.online, "relay-tunnel").await;
    port_contract_agent_gateway_session(&relay, &rig.ingress, rig.online, "relay-session").await;
}

/// F-8 of the O5a QA: the `Lost` ending of the relay as a contract line the SILENCE WATCHDOG answers. The harness cannot cut the bus; the agent
/// just says nothing after the queued frame, and the relay's own watchdog (25 s without a frame, a re-subscribe each time, six of them, about 210
/// virtual seconds) ends the tunnel `Lost`, with the stop still sent, once.
#[tokio::test(start_paused = true)]
async fn the_relay_whose_agent_goes_silent_ends_lost_by_its_own_watchdog_in_the_contract() {
    let seen = seen();
    let rig = RelayRig::new(&seen, false).await;
    let relay = RelayAgentLink::new(rig.browser_bus(), rig.browser_hub.clone());
    port_contract_agent_gateway_tunnel(&relay, &rig.ingress, rig.online, "silent-tunnel").await;
    port_contract_agent_gateway_session(&relay, &rig.ingress, rig.online, "silent-session").await;
}

/// The routing gateway as the composition root builds it, over a hub that holds `online` and, behind a bus, the ingress node that holds
/// `remote`.
struct Rig {
    seen: Seen,
    here: HubAgents,
    ingress: HubAgents,
    flaky: Arc<FlakyBus>,
    online: Uuid,
    remote: Uuid,
}

impl Rig {
    async fn new() -> Rig {
        let seen = seen();
        let here = node(&seen);
        let inner = Arc::new(InMemoryBus::new());
        let flaky = FlakyBus::new(inner.clone());
        let ingress_bus: crate::SharedBus = inner;
        let ingress = HubAgents::relaying(
            AgentHub::new(),
            seen.clone(),
            ingress_bus,
            Some(flaky.clone()),
        );
        let (online, remote) = (Uuid::new_v4(), Uuid::new_v4());
        here.connect(online).await;
        ingress.connect(remote).await;
        Rig {
            seen,
            here,
            ingress,
            flaky,
            online,
            remote,
        }
    }

    fn gateway(&self) -> Arc<dyn AgentGateway> {
        let bus: crate::SharedBus = self.flaky.clone();
        crate::app_state::agent_gateway(self.here.hub.clone(), &bus)
    }
}

#[tokio::test(start_paused = true)]
async fn the_routing_gateway_with_a_relay_keeps_the_whole_contract_for_both_nodes() {
    let rig = Rig::new().await;
    let gateway = rig.gateway();
    port_contract_agent_gateway_online(&*gateway, rig.online, Uuid::new_v4()).await;
    port_contract_agent_gateway_absent(&*gateway, Uuid::new_v4(), AbsentAgent::RelaysIntoTheVoid)
        .await;
    // the agent on THIS node: the hub, whose answers come back as sent
    port_contract_agent_gateway_commands(&*gateway, &rig.here, rig.online).await;
    port_contract_agent_gateway_tunnel_count(&*gateway, rig.online).await;
    port_contract_agent_gateway_tunnel(&*gateway, &rig.here, rig.online, "routed-local").await;
    port_contract_agent_gateway_session(&*gateway, &rig.here, rig.online, "routed-local-s").await;
    // the agent on ANOTHER node: through the relay, the real ingress listener and the second hub
    port_contract_agent_gateway_commands(&*gateway, &rig.ingress, rig.remote).await;
    port_contract_agent_gateway_tunnel_count(&*gateway, rig.remote).await;
    port_contract_agent_gateway_tunnel(&*gateway, &rig.ingress, rig.remote, "routed-relay").await;
    port_contract_agent_gateway_session(&*gateway, &rig.ingress, rig.remote, "routed-relay-s")
        .await;
    assert!(!rig.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_routing_gateway_without_a_bus_keeps_the_whole_contract_and_refuses_what_is_not_here() {
    let seen = seen();
    let here = node(&seen);
    let online = Uuid::new_v4();
    here.connect(online).await;
    let bus: crate::SharedBus = Arc::new(vezha_adapter_nats::DisabledBus);
    let gateway = crate::app_state::agent_gateway(here.hub.clone(), &bus);
    port_contract_agent_gateway(&*gateway, online, Uuid::new_v4()).await;
    port_contract_agent_gateway_absent(&*gateway, Uuid::new_v4(), AbsentAgent::Refuses).await;
    port_contract_agent_gateway_commands(&*gateway, &here, online).await;
    port_contract_agent_gateway_tunnel(&*gateway, &here, online, "single-node").await;
    port_contract_agent_gateway_session(&*gateway, &here, online, "single-node-s").await;
}

/// O5b's relay-in-front-of-the-command-handler test, kept: the COMMAND halves through `serve_ingress` (the handler alone, no tunnel listener).
#[tokio::test]
async fn the_relay_keeps_the_command_halves_of_the_contract_in_front_of_the_command_handler() {
    let seen = seen();
    let ingress = node(&seen);
    let bus = Arc::new(InMemoryBus::new());
    let online = Uuid::new_v4();
    ingress.connect(online).await;
    let _listener = serve_ingress(bus.clone(), ingress.hub.clone(), online).await;
    let relay = RelayAgentLink::for_tests(bus.clone());
    port_contract_agent_gateway_absent_commands(
        &relay,
        Uuid::new_v4(),
        AbsentAgent::RelaysIntoTheVoid,
    )
    .await;
    port_contract_agent_gateway_commands(&relay, &ingress, online).await;
}

// The tunnel rules of the O5a QA's unit-only kills that an adapter does not inherit from the contract (the first end reason wins, a duplicate
// session id, the closing of a dropped half, the stop of a lost relay, the echo mode per session and only for an open session, the stall wake
// for the cut consumer only, and the rest) are `tunnel_rules_tests.rs`; the relay's own timers and the owner gate are `agent_relay/tunnel_tests.rs`.
