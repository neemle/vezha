//! The agent gateway double: agents that are online or not, commands answered from a script, tunnels that record what the
//! browser sends and feed what a test says the agent sent. No timer (the 30 s wait belongs to the real implementations): a
//! test scripts a `Timeout` error where it wants one.
//!
//! Two shapes of the same double: [`InMemoryAgents::new`] is a LOCAL link (the hub: the agents are connected to this node,
//! `is_online` tells, an absent agent is `Offline` via `Route::Local` for a command, a fire and a tunnel alike) and
//! [`InMemoryAgents::relay`] is a RELAY (the bus: it cannot know who is connected, `is_online` is always false; a COMMAND to
//! an agent nobody holds is `NoResponders` via `Route::Relay`, because a request learns of "no responders", but a FIRE and a
//! TUNNEL to it succeed: a publish on a subject nobody listens on does, and the tunnel then never carries a frame; its tunnels
//! are the relayed sessions `live_session_counts` reports for this node). [`crate::RoutingGateway`] over the two is the policy
//! of `execute_agent_command`.
//!
//! The agent's side of the double (what it received, the stops it was sent, what it ends a session with) is [`AgentEnd`], the
//! trait a contract suite plays the agent through: an adapter's harness implements it over its stub agent.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use super::queue::Queue;
use crate::gateway::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, InputMode,
    LiveSessionCounts, Route, SessionId, TUNNEL_FRAME_MAX_BYTES, Tunnel, TunnelEnd, TunnelFrame,
    TunnelKind, TunnelRx, TunnelTx, TunnelWatch,
};

/// Why a tunnel ended, set once: the first reason wins (a later close or disconnect does not rewrite it).
type EndCell = Arc<Mutex<Option<TunnelEnd>>>;

struct TunnelRecord {
    server: Uuid,
    /// Which shape opened it: a relay publishes a stop after every end (VEZHA-36 O5b, Q6), a local link only for the ends this
    /// side causes.
    route: Route,
    kind: TunnelKind,
    start: Bytes,
    /// Whether the agent was held by this gateway's side when the tunnel was opened: a relay tunnel to an agent nobody holds is
    /// open, counted and silent, and the agent never saw its start, its frames or its stop.
    reached: bool,
    sent: Vec<TunnelFrame>,
    to_browser: Arc<Queue<TunnelFrame>>,
    end: EndCell,
    open: bool,
    /// The stop messages the agent was sent for the session.
    stops: usize,
    mode: InputMode,
    stall_wakers: Vec<Waker>,
}

impl TunnelRecord {
    /// Ends the tunnel for `reason` (the first reason stays); the browser side reads what is queued and then the reason. ONE stop
    /// goes to the agent, at the first ending, by the stop rule of the port (`TunnelTx::close`): for an ending this side causes
    /// (`Closed`, the gateway's own cut of a stalled consumer `Stalled`) on every shape, for the endings the agent's side causes
    /// (`AgentStreamEnded`, `AgentEndedSession`, `Lost`) on a RELAY only (its loop publishes the stop after every end: the
    /// behaviour of today, kept by decision Q6) and on a local link only for `Lost`, which a local link never makes. An agent the
    /// tunnel never reached sees none.
    fn finish(&mut self, reason: TunnelEnd) {
        if self.open && self.reached {
            let stop = match reason {
                TunnelEnd::Closed | TunnelEnd::Stalled | TunnelEnd::Lost => true,
                TunnelEnd::AgentStreamEnded | TunnelEnd::AgentEndedSession => {
                    self.route == Route::Relay
                }
            };
            if stop {
                self.stops += 1;
            }
        }
        self.end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(reason);
        self.open = false;
        self.to_browser.close();
        for waker in self.stall_wakers.drain(..) {
            waker.wake();
        }
    }

    fn ended_for_stall(&self) -> bool {
        matches!(
            *self.end.lock().unwrap_or_else(PoisonError::into_inner),
            Some(TunnelEnd::Stalled)
        )
    }
}

#[derive(Default)]
struct State {
    online: HashSet<Uuid>,
    replies: HashMap<Uuid, VecDeque<Result<CommandReply, GatewayError>>>,
    /// Every `send_command`, in order, whether it reached an agent or was refused.
    commands: Vec<(Uuid, Command)>,
    /// Every `fire_command`, in order, whether it reached an agent or was refused.
    fired: Vec<(Uuid, Command)>,
    /// What reached an ONLINE agent, from either call, in order.
    delivered: Vec<(Uuid, Command)>,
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
    /// false), a command to an agent nobody holds is `NoResponders` via `Route::Relay`, a fire and a tunnel to it succeed
    /// into the void, and the tunnels it opened are the sessions it counts.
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

    /// Every `send_command` that reached an online agent or was refused, in order.
    pub fn commands(&self) -> Vec<(Uuid, Command)> {
        lock(&self.shared).commands.clone()
    }

    /// Every `fire_command` that reached an online agent, was refused or (on a relay) was published into the void, in order.
    pub fn fired(&self) -> Vec<(Uuid, Command)> {
        lock(&self.shared).fired.clone()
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

    /// How many stop messages the agent was sent for `session`.
    pub fn stops_sent(&self, session: &SessionId) -> usize {
        lock(&self.shared)
            .tunnels
            .get(session)
            .map_or(0, |t| t.stops)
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
    /// `Err(`[`TunnelEnd::Stalled`]`)`, [`TunnelWatch::stalled`] resolves, and the agent is sent the stop of the session (the
    /// gateway queues it itself, `close_stalled_tunnel`). Only a local link does this: a relay never cuts a consumer.
    pub fn stall(&self, session: &SessionId) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(session) {
            tunnel.finish(TunnelEnd::Stalled);
        }
    }

    /// The agent's stream of `session` ends (or is replaced), the agent itself stays connected: the browser side reads what is
    /// queued, then `Err(`[`TunnelEnd::AgentStreamEnded`]`)`.
    pub fn end_stream(&self, session: &SessionId) {
        self.end_with(session, TunnelEnd::AgentStreamEnded);
    }

    /// A relay loses the way to the agent for good (its re-subscribe failed or was given up): the browser side reads what is
    /// queued, then `Err(`[`TunnelEnd::Lost`]`)`, and the relay publishes its stop on the way out.
    pub fn lose(&self, session: &SessionId) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(session) {
            tunnel.finish(TunnelEnd::Lost);
        }
    }

    fn end_with(&self, session: &SessionId, reason: TunnelEnd) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(session) {
            tunnel.finish(reason);
        }
    }
}

/// The agent's side of a tunnel (and of the commands), as a contract suite plays it. [`InMemoryAgents`] implements it directly;
/// the harness of an adapter implements it over its stub agent (the node that holds the agent's stream).
#[async_trait]
pub trait AgentEnd: Send + Sync {
    /// The frames `session`'s agent has received from the browser so far, in order.
    async fn frames_received(&self, session: &SessionId) -> Vec<TunnelFrame>;
    /// The agent sends `frame` towards the browser of `session`.
    async fn send_to_browser(&self, session: &SessionId, frame: TunnelFrame);
    /// Ends `session` from the agent's side for `reason`: [`TunnelEnd::AgentEndedSession`] (the agent reports the session over),
    /// [`TunnelEnd::AgentStreamEnded`] (its stream goes away), [`TunnelEnd::Stalled`] (the gateway cuts a consumer that does
    /// not read) or, for a relay, [`TunnelEnd::Lost`] (the way to the agent is gone for good: the harness ends the subscription
    /// and refuses the next ones; the tunnel reads what was queued and then ends after its attempts, which a harness over a real
    /// relay runs on a paused clock). [`TunnelEnd::Closed`] is made from the browser side, by `TunnelTx::close`.
    async fn end(&self, session: &SessionId, reason: TunnelEnd);
    /// The commands `server`'s agent has received so far, in order, whichever call sent them (`send_command` or
    /// `fire_command`: the agent cannot tell them apart on the wire). The start and stop of a session are NOT in it.
    async fn commands_received(&self, server: Uuid) -> Vec<Command>;
    /// How many stop messages `session`'s agent has received.
    async fn stops_received(&self, session: &SessionId) -> usize;
    /// The kind and the start payload `session`'s agent was started with (`None` when it never saw a start).
    async fn tunnel_started(&self, session: &SessionId) -> Option<(TunnelKind, Bytes)>;
    /// The agent reports the echo mode of `session`'s PTY.
    async fn report_input_mode(&self, session: &SessionId, mode: InputMode);
    /// The endings this implementation can produce from the agent's side, for [`AgentEnd::end`]: a local link has all three; a
    /// relay has no [`TunnelEnd::Stalled`] (it never cuts a consumer). A contract line runs for each of these only.
    fn supported_ends(&self) -> Vec<TunnelEnd>;
    /// Whether this implementation sends the agent a stop for a session that ended on the AGENT's side
    /// ([`TunnelEnd::AgentStreamEnded`], [`TunnelEnd::AgentEndedSession`]) once the browser side lets go of it: a RELAY does (its
    /// loop publishes the stop after every end, VEZHA-36 O5b decision Q6: the behaviour of today is kept), a local link does not
    /// (the stream's end took the agent's sessions with it, and a stop now would reach a newer stream).
    fn stop_follows_agent_side_end(&self) -> bool;
}

#[async_trait]
impl AgentEnd for InMemoryAgents {
    async fn frames_received(&self, session: &SessionId) -> Vec<TunnelFrame> {
        lock(&self.shared)
            .tunnels
            .get(session)
            .filter(|t| t.reached)
            .map(|t| t.sent.clone())
            .unwrap_or_default()
    }

    async fn send_to_browser(&self, session: &SessionId, frame: TunnelFrame) {
        assert!(
            self.push_from_agent(session, frame),
            "the double has no such open tunnel"
        );
    }

    async fn end(&self, session: &SessionId, reason: TunnelEnd) {
        match reason {
            TunnelEnd::Stalled => self.stall(session),
            reason => self.end_with(session, reason),
        }
    }

    async fn commands_received(&self, server: Uuid) -> Vec<Command> {
        lock(&self.shared)
            .delivered
            .iter()
            .filter(|(s, _)| *s == server)
            .map(|(_, c)| c.clone())
            .collect()
    }

    async fn stops_received(&self, session: &SessionId) -> usize {
        self.stops_sent(session)
    }

    async fn tunnel_started(&self, session: &SessionId) -> Option<(TunnelKind, Bytes)> {
        lock(&self.shared)
            .tunnels
            .get(session)
            .filter(|t| t.reached)
            .map(|t| (t.kind, t.start.clone()))
    }

    async fn report_input_mode(&self, session: &SessionId, mode: InputMode) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(session)
            && tunnel.open
            && tunnel.reached
        {
            tunnel.mode = mode;
        }
    }

    fn supported_ends(&self) -> Vec<TunnelEnd> {
        let mut ends = vec![TunnelEnd::AgentEndedSession, TunnelEnd::AgentStreamEnded];
        if self.route == Route::Relay {
            // a relay loses the way to its agent (VEZHA-36 O5c, the O5a QA's F-8: the way to make one is a harness's business)
            ends.push(TunnelEnd::Lost);
        } else {
            ends.push(TunnelEnd::Stalled);
        }
        ends
    }

    fn stop_follows_agent_side_end(&self) -> bool {
        self.route == Route::Relay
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

    /// This side ends the tunnel: `finish(Closed)` sends ONE stop, and only for a session still open (a session the agent's side
    /// ended was stopped, or not, by the rule of `finish`; one the gateway cut for a stall was stopped by the gateway).
    fn end(&self) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(&self.session) {
            tunnel.finish(TunnelEnd::Closed);
        }
    }
}

#[async_trait]
impl TunnelTx for DoubleTx {
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError> {
        // one limit on every shape (VEZHA-36 O5b, Q7); the tunnel stays open: the refusal is of this frame
        if frame.payload.len() > TUNNEL_FRAME_MAX_BYTES {
            return Err(GatewayError {
                kind: GatewayErrorKind::Other,
                route: self.route,
                message: format!(
                    "Tunnel frame too large: {} bytes, at most {TUNNEL_FRAME_MAX_BYTES}",
                    frame.payload.len()
                ),
            });
        }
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

struct DoubleWatch {
    shared: Shared,
    session: SessionId,
}

#[async_trait]
impl TunnelWatch for DoubleWatch {
    async fn stalled(&self) {
        std::future::poll_fn(|cx| {
            let mut state = lock(&self.shared);
            match state.tunnels.get_mut(&self.session) {
                Some(tunnel) if tunnel.ended_for_stall() => Poll::Ready(()),
                Some(tunnel) => {
                    if !tunnel.stall_wakers.iter().any(|w| w.will_wake(cx.waker())) {
                        tunnel.stall_wakers.push(cx.waker().clone());
                    }
                    Poll::Pending
                }
                None => Poll::Pending,
            }
        })
        .await;
    }

    fn input_mode(&self) -> InputMode {
        lock(&self.shared)
            .tunnels
            .get(&self.session)
            .map(|t| t.mode)
            .unwrap_or_default()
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
        state.commands.push((server, command.clone()));
        if !state.online.contains(&server) {
            return Err(self.absent());
        }
        state.delivered.push((server, command));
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

    async fn fire_command(&self, server: Uuid, command: Command) -> Result<(), GatewayError> {
        let mut state = lock(&self.shared);
        state.fired.push((server, command.clone()));
        if state.online.contains(&server) {
            state.delivered.push((server, command));
            Ok(())
        } else if self.route == Route::Relay {
            // published on a subject nobody listens on: the publish succeeds
            Ok(())
        } else {
            Err(self.absent())
        }
    }

    async fn open_tunnel(
        &self,
        server: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        let mut state = lock(&self.shared);
        let reached = state.online.contains(&server);
        if !reached && self.route != Route::Relay {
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
                route: self.route,
                kind,
                start,
                reached,
                sent: Vec::new(),
                to_browser: queue.clone(),
                end: end.clone(),
                open: true,
                stops: 0,
                mode: InputMode::Unknown,
                stall_wakers: Vec::new(),
            },
        );
        Ok(Tunnel {
            session: session.clone(),
            tx: Box::new(DoubleTx {
                shared: self.shared.clone(),
                session: session.clone(),
                route: self.route,
            }),
            rx: Box::new(DoubleRx { queue, end }),
            watch: Arc::new(DoubleWatch {
                shared: self.shared.clone(),
                session,
            }),
        })
    }

    async fn is_online(&self, server: Uuid) -> bool {
        self.route != Route::Relay && lock(&self.shared).online.contains(&server)
    }

    /// A local link has a way to the agents it holds; a relay has a way to every server (a publish on the bus goes, whether or not a
    /// node listens): the two terms of the handlers' `is_online || a bus is configured`, one per shape.
    async fn reachable(&self, server: Uuid) -> bool {
        match self.route {
            Route::Relay => true,
            _ => lock(&self.shared).online.contains(&server),
        }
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
