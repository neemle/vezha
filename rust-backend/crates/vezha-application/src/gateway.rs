//! The agent gateway port: how a command or a browser tunnel reaches the agent of a managed server, wherever that agent's
//! connection lives. Today `execute_agent_command` (http/server_ops.rs): "the hub if the agent is connected to THIS node,
//! else the NATS relay", plus the tunnel code of `http/ws*.rs` and the session counters of the hub.
//!
//! Two implementations (O5 / O6): `LocalAgentLink` (the `AgentHub` of the gRPC inbound adapter, which keeps owning the
//! agent connections) and the relay over the event bus (`vezha-adapter-nats`). [`RoutingGateway`] holds the policy that
//! chooses between them and is the one piece of logic that lives here.
//!
//! The 30 s wait for a command result lives INSIDE each implementation (the paused-time tests of the hub rely on the
//! timer staying in the same task structure); it is not a parameter of the port.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use uuid::Uuid;

use crate::error::NotWired;

/// A command for an agent: the wire `command_type` and its string parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    /// The protobuf `CommandType` number.
    pub kind: i32,
    /// The parameters.
    pub params: HashMap<String, String>,
}

/// What the agent answered: the three fields of `CommandResult` (empty text is empty, the caller maps it to `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandReply {
    /// Whether the command succeeded on the agent.
    pub success: bool,
    /// Its output.
    pub output: String,
    /// Its error text.
    pub error: String,
}

/// Which way a failed call was going: the answers differ (the relay's own wait has its own code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// The agent's connection is on this node (the hub).
    Local,
    /// Through the event bus to the node that holds it.
    Relay,
    /// Neither: the agent is not here and there is no relay (single node).
    Unrouted,
}

/// What went wrong with a command or a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayErrorKind {
    /// The agent is not connected (the hub says so, the bus has no responder, or there is no way to reach it).
    Offline,
    /// The wait for the result ended.
    Timeout,
    /// The command never left: the agent's channel is closed.
    SendFailed,
    /// The command left and the way back was lost (the hub dropped the waiter, or the relay's reply subscription closed).
    ReplyLost,
    /// The relay could not make its reply subscription.
    RelaySubscribeFailed,
    /// The relay could not flush it.
    RelayFlushFailed,
    /// The relay could not publish the command.
    RelayPublishFailed,
    /// The reply of the relay is not a valid reply.
    BadReply,
    /// A failure the hub reports in a text it does not classify.
    Other,
    /// No adapter is wired ([`crate::Ports::unwired`]).
    NotWired(NotWired),
}

/// A failed command or tunnel. `message` is the implementation's text, UNTOUCHED: the outcome classifier of the
/// backend (`unknown_outcome_reason`, VEZHA-211) reads code and text, so a facade must not rewrite it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayError {
    /// What.
    pub kind: GatewayErrorKind,
    /// Which way the call went.
    pub route: Route,
    /// The text.
    pub message: String,
}

impl GatewayError {
    /// The agent of `message`'s server is not reachable by `route`.
    pub fn offline(route: Route, message: impl Into<String>) -> Self {
        GatewayError {
            kind: GatewayErrorKind::Offline,
            route,
            message: message.into(),
        }
    }
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            GatewayErrorKind::NotWired(e) => fmt::Display::fmt(&e, f),
            kind => write!(f, "{kind:?} via {:?}: {}", self.route, self.message),
        }
    }
}

impl std::error::Error for GatewayError {}

/// The kind of a browser session through a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TunnelKind {
    /// A terminal.
    Terminal,
    /// A VNC / remote desktop session.
    Vnc,
    /// `docker exec`.
    DockerExec,
    /// Anything else (not counted).
    Other,
}

/// The id of a browser session (a UUID text today, minted by the node that holds the browser socket).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub String);

/// One frame of a tunnel. `kind` is the suffix of the subject it travels on today (`terminal-data`, `terminal-resize`,
/// `vnc`, ...), opaque here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelFrame {
    /// The frame kind.
    pub kind: String,
    /// The bytes.
    pub payload: Bytes,
}

/// The browser-to-agent half of an open tunnel.
#[async_trait]
pub trait TunnelTx: Send + Sync {
    /// Sends a frame towards the agent.
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError>;
    /// Tells the agent to stop the session (the `stop-*` message) and ends the tunnel; later sends fail. Dropping the half
    /// without calling this ends the session as well (the `AgentStopOnDrop` guard of today).
    async fn close(&self) -> Result<(), GatewayError>;
}

/// The agent-to-browser half of an open tunnel.
#[async_trait]
pub trait TunnelRx: Send {
    /// The next frame from the agent; `None` when the tunnel has ended.
    async fn recv(&mut self) -> Option<TunnelFrame>;
}

/// An open tunnel: the session is counted ([`AgentGateway::live_session_counts`]) from its opening until `tx` is closed
/// or dropped.
pub struct Tunnel {
    /// The session.
    pub session: SessionId,
    /// Towards the agent.
    pub tx: Box<dyn TunnelTx>,
    /// From the agent.
    pub rx: Box<dyn TunnelRx>,
}

/// The live browser sessions of one server, or of every server, by kind (VEZHA-149): never negative.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveSessionCounts {
    /// Terminals.
    pub terminals: i64,
    /// VNC / RDP sessions.
    pub vnc: i64,
    /// `docker exec` sessions.
    pub docker_exec: i64,
}

/// The way to the agents.
#[async_trait]
pub trait AgentGateway: Send + Sync {
    /// Sends `command` to the agent of `server` and waits for its result (30 s inside the implementation). A command the
    /// agent ran and failed is `Ok` with `success: false`; an `Err` is a failure of the way to the agent.
    async fn send_command(
        &self,
        server: Uuid,
        command: Command,
    ) -> Result<CommandReply, GatewayError>;

    /// Opens a browser tunnel to the agent of `server`: sends the start message (`start` is its payload) and returns the
    /// two halves. `Err(Offline)` when the agent cannot be reached.
    async fn open_tunnel(
        &self,
        server: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError>;

    /// Whether this implementation holds a live connection to the agent of `server`. The relay cannot know (it answers
    /// `false`); [`RoutingGateway`] asks the local one.
    async fn is_online(&self, server: Uuid) -> bool;

    /// The live sessions of one server, or of every server for `None`.
    async fn live_session_counts(&self, server: Option<Uuid>) -> LiveSessionCounts;
}

/// "Local first, else the bus": the policy of `execute_agent_command` today (`if hub.is_online(..) { local } else if
/// let Some(nats) { relay } else { Agent not connected }`), as a gateway over two gateways.
pub struct RoutingGateway {
    local: Arc<dyn AgentGateway>,
    relay: Option<Arc<dyn AgentGateway>>,
}

impl RoutingGateway {
    /// `local` serves the agents connected to this node; `relay` (when the deployment has a bus) reaches the others.
    pub fn new(local: Arc<dyn AgentGateway>, relay: Option<Arc<dyn AgentGateway>>) -> Self {
        RoutingGateway { local, relay }
    }

    fn unreachable() -> GatewayError {
        GatewayError::offline(Route::Unrouted, "Agent not connected")
    }
}

#[async_trait]
impl AgentGateway for RoutingGateway {
    async fn send_command(
        &self,
        server: Uuid,
        command: Command,
    ) -> Result<CommandReply, GatewayError> {
        if self.local.is_online(server).await {
            return self.local.send_command(server, command).await;
        }
        match &self.relay {
            Some(relay) => relay.send_command(server, command).await,
            None => Err(Self::unreachable()),
        }
    }

    async fn open_tunnel(
        &self,
        server: Uuid,
        session: SessionId,
        kind: TunnelKind,
        start: Bytes,
    ) -> Result<Tunnel, GatewayError> {
        if self.local.is_online(server).await {
            return self.local.open_tunnel(server, session, kind, start).await;
        }
        match &self.relay {
            Some(relay) => relay.open_tunnel(server, session, kind, start).await,
            None => Err(Self::unreachable()),
        }
    }

    async fn is_online(&self, server: Uuid) -> bool {
        self.local.is_online(server).await
    }

    async fn live_session_counts(&self, server: Option<Uuid>) -> LiveSessionCounts {
        self.local.live_session_counts(server).await
    }
}
