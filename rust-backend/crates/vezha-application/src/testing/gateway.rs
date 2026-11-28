//! The agent gateway double: agents that are online or not, commands answered from a script, tunnels that record what the
//! browser sends and feed what a test says the agent sent. No timer (the 30 s wait belongs to the real implementations): a
//! test scripts a `Timeout` error where it wants one.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use super::queue::Queue;
use crate::gateway::{
    AgentGateway, Command, CommandReply, GatewayError, GatewayErrorKind, LiveSessionCounts, Route,
    SessionId, Tunnel, TunnelFrame, TunnelKind, TunnelRx, TunnelTx,
};

struct TunnelRecord {
    server: Uuid,
    kind: TunnelKind,
    start: Bytes,
    sent: Vec<TunnelFrame>,
    to_browser: Arc<Queue<TunnelFrame>>,
    open: bool,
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
#[derive(Default)]
pub struct InMemoryAgents {
    shared: Shared,
}

impl InMemoryAgents {
    /// No agent is connected.
    pub fn new() -> Self {
        Self::default()
    }

    /// The agent of `server` connects.
    pub fn connect(&self, server: Uuid) {
        lock(&self.shared).online.insert(server);
    }

    /// The agent of `server` goes away: its tunnels end.
    pub fn disconnect(&self, server: Uuid) {
        let mut state = lock(&self.shared);
        state.online.remove(&server);
        for tunnel in state.tunnels.values_mut().filter(|t| t.server == server) {
            tunnel.open = false;
            tunnel.to_browser.close();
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

    /// The agent ends `session`: the browser side reads `None`.
    pub fn end_from_agent(&self, session: &SessionId) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(session) {
            tunnel.open = false;
            tunnel.to_browser.close();
        }
    }
}

struct DoubleTx {
    shared: Shared,
    session: SessionId,
}

fn closed_tunnel() -> GatewayError {
    GatewayError {
        kind: GatewayErrorKind::SendFailed,
        route: Route::Local,
        message: "tunnel closed".to_string(),
    }
}

impl DoubleTx {
    fn end(&self) {
        if let Some(tunnel) = lock(&self.shared).tunnels.get_mut(&self.session) {
            tunnel.open = false;
            tunnel.to_browser.close();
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
            _ => Err(closed_tunnel()),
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
}

#[async_trait]
impl TunnelRx for DoubleRx {
    async fn recv(&mut self) -> Option<TunnelFrame> {
        self.queue.pop().await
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
            return Err(GatewayError::offline(Route::Local, "Agent not connected"));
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
            return Err(GatewayError::offline(Route::Local, "Agent not connected"));
        }
        if state.tunnels.get(&session).is_some_and(|t| t.open) {
            return Err(GatewayError {
                kind: GatewayErrorKind::Other,
                route: Route::Local,
                message: "session id already in use".to_string(),
            });
        }
        let queue = Arc::new(Queue::default());
        state.tunnels.insert(
            session.clone(),
            TunnelRecord {
                server,
                kind,
                start,
                sent: Vec::new(),
                to_browser: queue.clone(),
                open: true,
            },
        );
        Ok(Tunnel {
            session: session.clone(),
            tx: Box::new(DoubleTx {
                shared: self.shared.clone(),
                session,
            }),
            rx: Box::new(DoubleRx { queue }),
        })
    }

    async fn is_online(&self, server: Uuid) -> bool {
        lock(&self.shared).online.contains(&server)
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
