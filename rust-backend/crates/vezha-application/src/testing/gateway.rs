//! The agent gateway double: agents that are online or not, commands answered from a script, tunnels that record what the
//! browser sends and feed what a test says the agent sent. No timer (the 30 s wait belongs to the real implementations): a
//! test scripts a `Timeout` error where it wants one.
//!
//! Two shapes of the same double: [`InMemoryAgents::new`] is a LOCAL link (the hub: the agents are connected to this node,
//! `is_online` tells, an absent agent is `Offline` via `Route::Local`) and [`InMemoryAgents::relay`] is a RELAY (the bus: it
//! cannot know who is connected, `is_online` is always false, an agent nobody holds is `NoResponders` via `Route::Relay`, its
//! tunnels are the relayed sessions `live_session_counts` reports for this node). [`crate::RoutingGateway`] over the two is the
//! policy of `execute_agent_command`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use super::queue::Queue;
use crate::gateway::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, LiveSessionCounts, Route,
    SessionId, Tunnel, TunnelEnd, TunnelFrame, TunnelKind, TunnelRx, TunnelTx,
};

/// Why a tunnel ended, set once: the first reason wins (a later close or disconnect does not rewrite it).
type EndCell = Arc<Mutex<Option<TunnelEnd>>>;

struct TunnelRecord {
    server: Uuid,
    kind: TunnelKind,
    start: Bytes,
    sent: Vec<TunnelFrame>,
    to_browser: Arc<Queue<TunnelFrame>>,
    end: EndCell,
    open: bool,
}

impl TunnelRecord {
    /// Ends the tunnel for `reason` (the first reason stays); the browser side reads what is queued and then the reason.
    fn finish(&mut self, reason: TunnelEnd) {
        self.end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(reason);
        self.open = false;
        self.to_browser.close();
    }
}

#[derive(Default)]
struct State {
    online: HashSet<Uuid>,
    replies: HashMap<Uuid, VecDeque<Result<CommandReply, GatewayError>>>,
    commands: Vec<(Uuid, Command)>,
    tunnels: HashMap<SessionId, TunnelRecord>,
}

type Shared = Arc<Mutex<State>>;

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The in-memory agents.
pub struct InMemoryAgents {
    shared: Shared,
    route: Route,
}

impl Default for InMemoryAgents {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAgents {
    /// A local link (the hub): no agent is connected.
    pub fn new() -> Self {
        InMemoryAgents {
            shared: Shared::default(),
            route: Route::Local,
        }
    }

    /// A relay (the bus): `connect` means "some node holds this agent"; the relay itself never knows (`is_online` is always
    /// false), an agent nobody holds is `NoResponders` via `Route::Relay`, and the tunnels it opened are the sessions it counts.
    pub fn relay() -> Self {
        InMemoryAgents {
            shared: Shared::default(),
            route: Route::Relay,
        }
    }

    fn absent(&self) -> GatewayError {
        match self.route {
            Route::Relay => GatewayError::no_responders(Route::Relay, "Agent not connected"),
            route => GatewayError::offline(route, "Agent not connected"),
        }
    }

    /// The agent of `server` connects.
    pub fn connect(&self, server: Uuid) {
        lock(&self.shared).online.insert(server);
    }

    /// The agent of `server` goes away: its tunnels end ([`TunnelEnd::AgentStreamEnded`]).
    pub fn disconnect(&self, server: Uuid) {
        let mut state = lock(&self.shared);
        state.online.remove(&server);
        for tunnel in state
            .tunnels
            .values_mut()
            .filter(|t| t.server == server && t.open)
        {
            tunnel.finish(TunnelEnd::AgentStreamEnded);
        }
    }

    /// Queues the answer to the next command for `server` (first in first out). With nothing queued a command succeeds with
    /// empty output.
    pub fn script_reply(&self, server: Uuid, reply: Result<CommandReply, GatewayError>) {
        lock(&self.shared)
            .replies
            .entry(server)
            .or_default()
            .push_back(reply);
    }

    /// Every command that reached an online agent or was refused, in order.
    pub fn commands(&self) -> Vec<(Uuid, Command)> {
        lock(&self.shared).commands.clone()
    }

    /// What the browser side of `session` sent so far.
    pub fn frames_sent(&self, session: &SessionId) -> Vec<TunnelFrame> {
        lock(&self.shared)
            .tunnels
            .get(session)
            .map(|t| t.sent.clone())
            .unwrap_or_default()
    }

    /// The server, kind and start payload `session` was opened with.
    pub fn tunnel_start(&self, session: &SessionId) -> Option<(Uuid, TunnelKind, Bytes)> {
        lock(&self.shared)
            .tunnels
            .get(session)
            .map(|t| (t.server, t.kind, t.start.clone()))
    }

    /// Whether `session` is open (not closed from either side).
    pub fn tunnel_is_open(&self, session: &SessionId) -> bool {
        lock(&self.shared)
            .tunnels
            .get(session)
            .is_some_and(|t| t.open)
    }

    /// The agent sends `frame` into `session`; `false` when there is no such open tunnel.
    pub fn push_from_agent(&self, session: &SessionId, frame: TunnelFrame) -> bool {
        lock(&self.shared)
            .tunnels
            .get(session)
            .is_some_and(|t| t.open && t.to_browser.push(frame))
    }

    /// The agent ends `session` itself: the browser side reads what is queued, then
    /// `Err(`[`TunnelEnd::AgentEndedSession`]`)`.
    pub fn end_from_agent(&self, session: &SessionId) {
        self.end_with(session, TunnelEnd::AgentEndedSession);
    }

    /// The gateway cuts `session` because its consumer stopped reading: the browser side reads what is queued, then
    /// `Err(`[`TunnelEnd::Stalled`]`)`.
    pub fn stall(&self, session: &SessionId) {
        self.end_with(session, TunnelEnd::Stalled);
    }

    /// The agent's stream of `session` ends (or is replaced), the agent itself stays connected: the browser side reads what is
    /// queued, then `Err(`[`TunnelEnd::AgentStreamEnded`]`)`.
    pub fn end_stream(&self, session: &SessionId) {
        self.end_with(session, TunnelEnd::AgentStreamEnded);
    }

    fn end_with(&self, session: &SessionId, reason: TunnelEnd) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(session) {
            tunnel.finish(reason);
        }
    }
}

/// The agent's side of a tunnel, as a contract suite plays it. [`InMemoryAgents`] implements it directly; the harness of an
/// adapter implements it over its stub agent (the node that holds the agent's stream).
#[async_trait]
pub trait AgentEnd: Send + Sync {
    /// The frames `session`'s agent has received from the browser so far, in order.
    async fn frames_received(&self, session: &SessionId) -> Vec<TunnelFrame>;
    /// The agent sends `frame` towards the browser of `session`.
    async fn send_to_browser(&self, session: &SessionId, frame: TunnelFrame);
    /// Ends `session` from the agent's side for `reason`: [`TunnelEnd::AgentEndedSession`] (the agent reports the session over),
    /// [`TunnelEnd::AgentStreamEnded`] (its stream goes away) or [`TunnelEnd::Stalled`] (the gateway cuts a consumer that does
    /// not read). [`TunnelEnd::Closed`] is made from the browser side, by `TunnelTx::close`.
    async fn end(&self, session: &SessionId, reason: TunnelEnd);
}

#[async_trait]
impl AgentEnd for InMemoryAgents {
    async fn frames_received(&self, session: &SessionId) -> Vec<TunnelFrame> {
        self.frames_sent(session)
    }

    async fn send_to_browser(&self, session: &SessionId, frame: TunnelFrame) {
        assert!(
            self.push_from_agent(session, frame),
            "the double has no such open tunnel"
        );
    }

    async fn end(&self, session: &SessionId, reason: TunnelEnd) {
        self.end_with(session, reason);
    }
}

struct DoubleTx {
    shared: Shared,
    session: SessionId,
    route: Route,
}

impl DoubleTx {
    fn closed_tunnel(&self) -> GatewayError {
        GatewayError {
            kind: GatewayErrorKind::SendFailed,
            route: self.route,
            message: "tunnel closed".to_string(),
        }
    }

    fn end(&self) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(&self.session)
            && tunnel.open
        {
            tunnel.finish(TunnelEnd::Closed);
        }
    }
}

#[async_trait]
impl TunnelTx for DoubleTx {
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError> {
        let mut state = lock(&self.shared);
        match state.tunnels.get_mut(&self.session) {
            Some(tunnel) if tunnel.open => {
                tunnel.sent.push(frame);
                Ok(())
            }
            _ => Err(self.closed_tunnel()),
        }
    }

    async fn close(&self) -> Result<(), GatewayError> {
        self.end();
        Ok(())
    }
}

impl Drop for DoubleTx {
    fn drop(&mut self) {
        self.end();
    }
}

struct DoubleRx {
    queue: Arc<Queue<TunnelFrame>>,
    end: EndCell,
}

#[async_trait]
impl TunnelRx for DoubleRx {
    async fn recv(&mut self) -> Result<TunnelFrame, TunnelEnd> {
        match self.queue.pop().await {
            Some(frame) => Ok(frame),
            None => Err(self
                .end
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .unwrap_or(TunnelEnd::Closed)),
        }
    }
}

#[async_trait]
impl AgentGateway for InMemoryAgents {
    async fn send_command(
        &self,
        server: Uuid,
        command: Command,
    ) -> Result<CommandReply, GatewayError> {
        let mut state = lock(&self.shared);
        state.commands.push((server, command));
        if !state.online.contains(&server) {
            return Err(self.absent());
        }
        state
            .replies
            .get_mut(&server)
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| {
                Ok(CommandReply {
                    success: true,
                    output: String::new(),
                    error: String::new(),
                })
            })
    }

    async fn open_tunnel(
        &self,
        server: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        let mut state = lock(&self.shared);
        if !state.online.contains(&server) {
            return Err(self.absent());
        }
        if state.tunnels.get(&session).is_some_and(|t| t.open) {
            return Err(GatewayError {
                kind: GatewayErrorKind::Other,
                route: self.route,
                message: "session id already in use".to_string(),
            });
        }
        let queue = Arc::new(Queue::default());
        let end = EndCell::default();
        state.tunnels.insert(
            session.clone(),
            TunnelRecord {
                server,
                kind,
                start,
                sent: Vec::new(),
                to_browser: queue.clone(),
                end: end.clone(),
                open: true,
            },
        );
        Ok(Tunnel {
            session: session.clone(),
            tx: Box::new(DoubleTx {
                shared: self.shared.clone(),
                session,
                route: self.route,
            }),
            rx: Box::new(DoubleRx { queue, end }),
        })
    }

    async fn is_online(&self, server: Uuid) -> bool {
        self.route != Route::Relay && lock(&self.shared).online.contains(&server)
    }

    async fn live_session_counts(&self, server: Option<Uuid>) -> LiveSessionCounts {
        let state = lock(&self.shared);
        let mut counts = LiveSessionCounts::default();
        for tunnel in state.tunnels.values().filter(|t| t.open) {
            if server.is_some_and(|s| s != tunnel.server) {
                continue;
            }
            match tunnel.kind {
                TunnelKind::Terminal => counts.terminals += 1,
                TunnelKind::Vnc => counts.vnc += 1,
                TunnelKind::DockerExec => counts.docker_exec += 1,
                TunnelKind::Other => {}
            }
        }
        counts
    }
}
