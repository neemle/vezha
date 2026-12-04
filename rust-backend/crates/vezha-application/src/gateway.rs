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
//!
//! What the port is, operation by operation (the inventory of the call sites and the error table are in
//! `rust-backend/TESTING.md`, `## VEZHA-36 O5a`):
//!
//! | operation | today | local link (the hub) | relay (the bus) |
//! |---|---|---|---|
//! | [`AgentGateway::send_command`] | `execute_agent_command` | send on the agent's channel, wait 30 s for the result | one request on the command subject, 30 s over subscribe, flush, publish and the wait; a server with nobody listening answers at once |
//! | [`AgentGateway::fire_command`] | the agent upgrade, the stop of a session | send on the agent's channel, no wait | one publish on the command subject: it says nothing about who holds the agent |
//! | [`AgentGateway::open_tunnel`] | `run_*_local` / `run_tunnel_via_nats` | register the session, send the start on the stream it was recorded on | subscribe to the session's subjects, publish the start: it cannot know that nobody holds the agent |
//! | [`AgentGateway::is_online`] | `AgentHub::is_online` | a stream is registered | never known: `false` |
//! | [`AgentGateway::reachable`] | `remote_session_has_agent` (`is_online \|\| a bus is configured`) | a stream is registered | `true` for every server: it cannot know, it can publish |
//! | [`AgentGateway::live_session_counts`] | `AgentHub::count_live_sessions` | the registry's tunnels | the sessions this node's browsers hold through the bus |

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
    /// A hub says the agent is not connected: the local hub ([`Route::Local`]) or, over the relay, the hub of the node the
    /// request reached ([`Route::Relay`]: `parse_nats_command_reply` -> `hub_error_answer(NotConnected, ..)`). The backend
    /// answers `0x000D0012`.
    Offline,
    /// Nobody could be asked: no subscriber on the agent's command subject ([`Route::Relay`]: the server's 503 status,
    /// `is_no_responders`) or no way to reach the agent at all ([`Route::Unrouted`]: not on this node and no relay). The
    /// backend answers `0x000D0011`. Both carry the same text as [`GatewayErrorKind::Offline`] ("Agent not connected"):
    /// the KIND is what tells the two codes apart (VEZHA-36 O0 QA F2).
    NoResponders,
    /// The wait for the result ended.
    Timeout,
    /// The command never left: the agent's channel is closed.
    SendFailed,
    /// The command left and the RELAY's own way back was lost: its reply subscription closed after the publish (the command
    /// may have run). The backend answers `0x000D0014` ("Agent reply lost"). Not the hub's dropped waiter, which is
    /// [`GatewayErrorKind::WaiterDropped`]: the two have different codes and texts (VEZHA-36 O5a, finding G1).
    ReplyLost,
    /// The command left and a HUB dropped the waiter before the answer came (the agent's stream ended or was replaced:
    /// the local hub, or a remote hub through the relay's `transport_error: waiter_dropped`). The backend answers `0x000D0008`
    /// and the text is the hub's, `Command waiter dropped`, which the outcome classifier of VEZHA-211 reads (`reply_lost`).
    WaiterDropped,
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
    /// A hub reports the agent as not connected (see [`GatewayErrorKind::Offline`]).
    pub fn offline(route: Route, message: impl Into<String>) -> Self {
        GatewayError {
            kind: GatewayErrorKind::Offline,
            route,
            message: message.into(),
        }
    }

    /// Nobody could be asked to reach the agent (see [`GatewayErrorKind::NoResponders`]).
    pub fn no_responders(route: Route, message: impl Into<String>) -> Self {
        GatewayError {
            kind: GatewayErrorKind::NoResponders,
            route,
            message: message.into(),
        }
    }
}

impl GatewayErrorKind {
    /// Either way of saying "the agent is not connected": [`GatewayErrorKind::Offline`] or
    /// [`GatewayErrorKind::NoResponders`]. A contract line that does not care which of the two a given implementation
    /// answers (a local link says `Offline`, a relay with no subscriber says `NoResponders`) asks this.
    pub fn is_not_connected(self) -> bool {
        matches!(self, Self::Offline | Self::NoResponders)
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

/// The kinds of frame a browser and an agent exchange through a tunnel: a CLOSED set (VEZHA-36 O5b, decision Q7; before it the
/// kind was an open string). The words are the suffixes of the subjects the frames travel on over the bus
/// ([`FrameKind::as_str`]): a relay publishes them as they are, a local link maps them to the hub's calls. The start and the stop
/// of a session are NOT frames (they are the port's: [`AgentGateway::open_tunnel`], [`TunnelTx::close`]), so a kind that spells
/// `start-terminal` or `stop-terminal` cannot be made, which an open string allowed (a frame of such a kind was not a frame at the
/// ingress dispatcher but a start or a stop: O5a QA, F-5a).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameKind {
    /// What a terminal (or `docker exec`) session reads and writes: bytes of the PTY.
    TerminalData,
    /// The browser tells the PTY its new size (JSON text).
    TerminalResize,
    /// The VNC / remote-desktop traffic.
    Vnc,
}

impl FrameKind {
    /// The subject suffix of today (`terminal-data`, `terminal-resize`, `vnc`).
    pub fn as_str(self) -> &'static str {
        match self {
            FrameKind::TerminalData => "terminal-data",
            FrameKind::TerminalResize => "terminal-resize",
            FrameKind::Vnc => "vnc",
        }
    }

    /// The kind a subject suffix names; any other word (a start, a stop, a marker, a typo, another case) is `None`.
    pub fn parse(word: &str) -> Option<FrameKind> {
        match word {
            "terminal-data" => Some(FrameKind::TerminalData),
            "terminal-resize" => Some(FrameKind::TerminalResize),
            "vnc" => Some(FrameKind::Vnc),
            _ => None,
        }
    }
}

/// The largest payload of a frame, on every implementation: 4 MiB less 4 KiB, which is what the agent can decode (it reads
/// messages of 4 MiB; the hub's `TUNNEL_FRAME_MAX_BYTES` is this very number and a test of the backend pins that they are equal).
/// [`TunnelTx::send`] refuses a larger one (VEZHA-36 O5b, decision Q7: one rule on both shapes; before it a local link refused
/// it and a relay published it, and the ingress node dropped it silently).
pub const TUNNEL_FRAME_MAX_BYTES: usize = 4 * 1024 * 1024 - 4 * 1024;

/// One frame of a tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelFrame {
    /// The frame kind.
    pub kind: FrameKind,
    /// The bytes (at most [`TUNNEL_FRAME_MAX_BYTES`] when sent towards the agent).
    pub payload: Bytes,
}

/// The browser-to-agent half of an open tunnel.
#[async_trait]
pub trait TunnelTx: Send + Sync {
    /// Sends a frame towards the agent. A payload over [`TUNNEL_FRAME_MAX_BYTES`] is refused on EVERY implementation, as
    /// [`GatewayErrorKind::Other`] with the text `Tunnel frame too large: ...`, and the refusal is of that frame (the tunnel
    /// stays open; the caller ends the session on a refused DATA frame and ignores a refused resize, as today). VEZHA-36 O5b,
    /// decision Q7: before it only a local link refused it, a relay published it and the ingress node dropped an oversized one
    /// silently (O5a QA, F-5b), so the same frame ended a data session on one shape and was ignored on the other. Besides that the
    /// bounds of today are the implementation's: a LOCAL link waits up to 30 s for room in the agent's channel like any send; a
    /// RELAY's frame over the bus's payload limit is [`GatewayErrorKind::RelayPublishFailed`]. The kind of a frame is one of the
    /// closed [`FrameKind`] set, so the port cannot be asked to send a start or a stop as a frame.
    async fn send(&self, frame: TunnelFrame) -> Result<(), GatewayError>;
    /// Tells the agent to stop the session (the `stop-*` message) and ends the tunnel; later sends fail. Dropping the half
    /// without calling this ends the session as well (the `AgentStopOnDrop` guard of today).
    ///
    /// The STOP RULE, which differs by shape on purpose (VEZHA-36 O5b, decision Q6; the O5a QA marked it open as F-1): the
    /// behaviour of today is KEPT on both.
    ///
    /// * A LOCAL link: EXACTLY ONE stop reaches the agent for a session this side ends ([`TunnelEnd::Closed`]); NONE for a
    ///   session that already ended on the agent's side ([`TunnelEnd::AgentStreamEnded`]: the agent stopped its sessions with
    ///   the stream, and a stop sent now goes to whichever stream is registered NOW, which never ran this one;
    ///   [`TunnelEnd::AgentEndedSession`]: it ended itself), and none ADDED to the one the gateway queued itself when it cut a
    ///   stalled consumer ([`TunnelEnd::Stalled`], `close_stalled_tunnel`). `agent_stream_ended()` gates it today.
    /// * A RELAY: the loop of today (`run_terminal_nats_with_audit`, `run_tunnel_via_nats`) publishes the stop after EVERY end,
    ///   also after the `closed` (the agent's stream ended) and `ended` (the agent ended it) markers and after the end of the
    ///   re-subscribe ([`TunnelEnd::Lost`]); the ingress node hands it to whichever stream is registered NOW
    ///   (`dispatch_tunnel_command`). The agent ignores a stop for a session it does not run (`stop_session` of the terminal and
    ///   the VNC managers), and the ids are fresh UUIDs, so it is harmless, and it is kept: ONE stop per tunnel on every end.
    ///
    /// On both a second `close` is a no-op.
    async fn close(&self) -> Result<(), GatewayError>;
}

/// Why a tunnel ended: the four answers the terminal loop of the backend tells apart today (`ws_terminal.rs`, after the
/// relay loop: `closed_for_stall`, `agent_ended_session`, `agent_stream_ended`) and the browser is told different things for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelEnd {
    /// A plain end: this side closed the tunnel ([`TunnelTx::close`], or the sending half was dropped). Nothing is
    /// reported to the browser beyond the close.
    Closed,
    /// The consumer stopped reading and the gateway cut the tunnel (VEZHA-241, `closed_for_stall`): the output still
    /// queued for it was not taken; the browser is told so.
    Stalled,
    /// The agent's STREAM ended or was replaced (VEZHA-199, `agent_stream_ended`): the agent stopped its sessions with it
    /// and no `stop` is sent now (it would reach a newer stream); the browser may reconnect.
    AgentStreamEnded,
    /// The AGENT ended the session itself (VEZHA-147, `agent_ended_session`: an exited terminal or `docker exec`, a stopped
    /// VNC capture): the browser is told "session over", no reconnect.
    AgentEndedSession,
    /// A RELAY lost the way to the agent and could not get it back (`relay_nats_loop`: the re-subscribe after 25 s of silence
    /// failed or was given up after six tries, the subscription ended for good): the loop of today just stops, the browser is
    /// told nothing beyond the close, and the stop is still published. A local link never ends a tunnel this way.
    Lost,
}

/// The echo mode of the PTY of a terminal session as its AGENT last reported it (VEZHA-205: the audit of the typed command
/// lines must not record what the PTY does not echo, a password). Today a byte (`terminal_audit_mode::InputMode`: 0 unknown,
/// 1 echo, 2 no echo) in a cell the hub's tunnel entry owns (local) or the browser node keeps from the mode subject (relay).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InputMode {
    /// Nothing reported yet, or the source of the reports is gone (a mode subscription that ended): treated as the safe
    /// reading, as the audit does today.
    #[default]
    Unknown,
    /// The PTY echoes what is typed.
    Echo,
    /// The PTY does not echo (a password prompt).
    NoEcho,
}

impl InputMode {
    /// The byte of today's cell.
    pub fn as_byte(self) -> u8 {
        match self {
            InputMode::Unknown => 0,
            InputMode::Echo => 1,
            InputMode::NoEcho => 2,
        }
    }

    /// The mode of a byte of today's cell; any other value is [`InputMode::Unknown`].
    pub fn from_byte(byte: u8) -> InputMode {
        match byte {
            1 => InputMode::Echo,
            2 => InputMode::NoEcho,
            _ => InputMode::Unknown,
        }
    }
}

/// What a consumer of a tunnel watches besides its frames. It is a handle of its own (not a method of [`TunnelRx`]) because the
/// consumer holds it while it is blocked elsewhere: the relay loop of the backend races its `socket.send` to the browser
/// against [`TunnelWatch::stalled`] (VEZHA-241: a browser that stopped reading holds that send for ever, and the QA saw no exit
/// for 70 s), and the audit of the terminal reads the echo mode on every typed frame, from another task than the one that
/// receives.
#[async_trait]
pub trait TunnelWatch: Send + Sync {
    /// Resolves when the gateway cuts the tunnel because its consumer stopped reading ([`TunnelEnd::Stalled`]), at once if it
    /// already has, and on EVERY later call (the wake is kept: the contract polls it twice after the cut). The hub's own
    /// `TunnelGuard::stalled` is a single-use permit (`Notify::notify_one`: the first call that completes takes it, a second
    /// would wait for ever), so a local link implements this over the `closed` flag the hub sets BEFORE it signals, not over the
    /// permit alone (VEZHA-36 O5a QA, F-2). It NEVER resolves for another ending: the other four are read from
    /// [`TunnelRx::recv`] and need no wake. A relay never cuts a consumer, so its `stalled` stays pending for ever.
    async fn stalled(&self);

    /// The echo mode of the session's PTY ([`InputMode`]); a session that is not a terminal stays [`InputMode::Unknown`]. Only
    /// the agent the session was opened for can change it: not the frames of the browser, not a stream that does not own the
    /// session.
    fn input_mode(&self) -> InputMode;
}

/// The agent-to-browser half of an open tunnel.
#[async_trait]
pub trait TunnelRx: Send {
    /// The next frame from the agent, or the reason the tunnel ended. The frames queued before the end are delivered
    /// first, then every further call returns the same `Err(reason)` (the first reason that ended the tunnel wins).
    ///
    /// Cancel-safe: the call sites `select!` on it, so a dropped call loses no frame (it is dropped before it took one).
    async fn recv(&mut self) -> Result<TunnelFrame, TunnelEnd>;
}

/// An open tunnel: the session is counted ([`AgentGateway::live_session_counts`]) from its opening until it ends, from either
/// side: `tx` closed or dropped, or the agent's side ended it (the local hub removes the entry of a session whose stream ended
/// or that the agent ended, while the browser's `tx` is still held; the double does the same: VEZHA-36 O5a QA, F-6).
pub struct Tunnel {
    /// The session.
    pub session: SessionId,
    /// Towards the agent.
    pub tx: Box<dyn TunnelTx>,
    /// From the agent.
    pub rx: Box<dyn TunnelRx>,
    /// The stall wake and the echo mode (see [`TunnelWatch`]); shared, so the audit may keep a clone.
    pub watch: Arc<dyn TunnelWatch>,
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

impl LiveSessionCounts {
    /// The counts of `self` and `other` added kind by kind (the hub's tunnel registry plus its relayed sessions).
    pub fn plus(self, other: LiveSessionCounts) -> LiveSessionCounts {
        LiveSessionCounts {
            terminals: self.terminals + other.terminals,
            vnc: self.vnc + other.vnc,
            docker_exec: self.docker_exec + other.docker_exec,
        }
    }
}

/// The way to the agents.
#[async_trait]
pub trait AgentGateway: Send + Sync {
    /// Sends `command` to the agent of `server` and waits for its result (30 s inside the implementation). A command the
    /// agent ran and failed is `Ok` with `success: false`; an `Err` is a failure of the way to the agent.
    ///
    /// The bounds are the implementation's: a relay has ONE 30 s deadline over subscribe, flush, publish and the wait; a local
    /// link waits up to 30 s for room in a full channel of the agent FIRST (then the stuck-agent error and the stream's
    /// eviction) and 30 s for the result after, so its worst case is 60 s FOR AN AGENT THAT TAKES NOTHING. The wait for room
    /// starts again while other callers' sends get in (`send_bounded`: the agent IS reading, only slower than this caller's
    /// place in the queue allows), so with many callers on one slow agent it can be longer; only the 30 s for the result is a
    /// hard bound (VEZHA-36 O5a QA, F-3).
    ///
    /// CANCEL-SAFE: a caller that drops the future (the MCP tools wait 25 s for a hub that waits 30 s, a REST client that
    /// hangs up) leaves no waiter behind (TL-V25-03, `CommandWaiterGuard`).
    async fn send_command(
        &self,
        server: Uuid,
        command: Command,
    ) -> Result<CommandReply, GatewayError>;

    /// Sends `command` to the agent of `server` and does NOT wait for an answer (the agent upgrade: it exits and reconnects; the
    /// stop of a session). `Ok` means the message was handed over: for a local link it is in the agent's outbound channel
    /// (it waits for room for at most the stuck-agent bound, then fails and drops the registration); for a relay it was
    /// PUBLISHED, which says nothing about whether any node holds the agent (the upgrade route answers 202 on it today, and
    /// that is kept). `Err`: a local link refuses an agent that is not connected ([`GatewayErrorKind::Offline`], also for the
    /// stuck-agent text) and a closed channel ([`GatewayErrorKind::SendFailed`]); a relay that cannot publish says
    /// [`GatewayErrorKind::RelayPublishFailed`]; [`RoutingGateway`] with no relay and the agent not here says
    /// [`GatewayErrorKind::NoResponders`] via [`Route::Unrouted`].
    async fn fire_command(&self, server: Uuid, command: Command) -> Result<(), GatewayError>;

    /// Opens a browser tunnel to the agent of `server`: sends the start message (`start` is its payload: the container id of
    /// a `docker exec`, empty for the others) and returns the two halves.
    ///
    /// A LOCAL link answers `Err(Offline)` when no stream is registered, and it can fail in the two other ways the start of a
    /// local session fails today (`fire_command_on_tunnel`): the registration moved to a newer stream since the tunnel was
    /// recorded (text "The agent stream that owns the tunnel has ended": [`GatewayErrorKind::Other`], it does not start with
    /// "Agent not connected") and the send itself (`send_bounded`: it waits up to 30 s for room in the agent's channel, then
    /// the stuck-agent error, which is [`GatewayErrorKind::Offline`] by its text, or [`GatewayErrorKind::SendFailed`] for a
    /// closed channel). Every caller of today ends the session on any of them (VEZHA-36 O5a QA, F-4). A RELAY cannot refuse: it
    /// subscribes to the session's
    /// subjects and publishes the start, and a publish on a subject nobody listens on succeeds (today the browser's socket
    /// stays open until the relay's silence watchdog gives up and the tunnel ends [`TunnelEnd::Lost`]). So `Err(NoResponders)`
    /// is [`RoutingGateway`]'s answer when it has NO relay and the agent is not here, and a relay's own errors are
    /// [`GatewayErrorKind::RelaySubscribeFailed`] and [`GatewayErrorKind::RelayPublishFailed`] (VEZHA-36 O5a, finding G2: the
    /// O0 double and contract said a relay refuses an absent agent; a real one cannot).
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

    /// Whether a command or a tunnel for `server` has a WAY to go: this gateway holds the agent's connection ([`Self::is_online`]) or
    /// can hand the request to a node that may (a relay over the bus). It is NOT "the agent is connected somewhere": a relay cannot
    /// know that, so it answers `true` for every server (VEZHA-36 O6; the question the audit of a VNC or docker-exec session asks:
    /// "will `open_tunnel` start a session, or is the socket closed at once?", which was `is_online || a bus is configured` in the
    /// handlers, O5a decision Q5). The default is the answer of a gateway that holds connections and relays nothing (a local link);
    /// a relay and the routing gateway over one say their own.
    async fn reachable(&self, server: Uuid) -> bool {
        self.is_online(server).await
    }

    /// The live browser sessions THIS gateway holds, of one server or of every server for `None`: a local link counts the
    /// tunnels of its registry (the agent's stream is on this node), a relay counts the tunnels it opened for browsers of
    /// this node towards agents on other nodes (VEZHA-36 O5c: its own counter, from the open until the tunnel ends on either
    /// side; before it the hub counted them through `AgentHub::track_remote_session`, which is gone). A tunnel is opened by
    /// exactly one of the two, so none is counted twice; [`RoutingGateway`] returns the SUM, which is what the dashboard
    /// counters show.
    async fn live_session_counts(&self, server: Option<Uuid>) -> LiveSessionCounts;
}

/// "Local first, else the bus": the policy of `execute_agent_command` today (`if hub.is_online(..) { local } else if
/// let Some(nats) { relay } else { Agent not connected }`), as a gateway over two gateways.
///
/// The check and the call are two steps, as today: a local half that says "online" and then fails the call (the hub lost the agent
/// in between: `Offline`, `0x000D0012`) is NOT retried on the relay: the hub's answer is the answer (kept; a failure after the
/// command left, `WaiterDropped` or `Timeout`, must never be retried at all, and a retry of the `Offline` case would be a behaviour
/// change). Pinned by `the_routing_gateway_does_not_ask_the_relay_when_the_local_half_that_was_online_fails` (VEZHA-36 O5a QA).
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
        GatewayError::no_responders(Route::Unrouted, "Agent not connected")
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

    /// The upgrade route today: `if hub.is_online { hub.fire_command } else if let Some(nats) { publish_cmd } else { 0x000D0011 }`.
    async fn fire_command(&self, server: Uuid, command: Command) -> Result<(), GatewayError> {
        if self.local.is_online(server).await {
            return self.local.fire_command(server, command).await;
        }
        match &self.relay {
            Some(relay) => relay.fire_command(server, command).await,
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

    /// The two terms of `remote_session_has_agent` of before O6, as the policy of this gateway: the agent is here, OR there is a relay
    /// that can hand the request to the node that holds it. Not "the relay says online": a relay never does.
    async fn reachable(&self, server: Uuid) -> bool {
        if self.local.reachable(server).await {
            return true;
        }
        match &self.relay {
            Some(relay) => relay.reachable(server).await,
            None => false,
        }
    }

    /// The tunnels of the local registry PLUS the sessions the relay opened for this node's browsers (the rule of the
    /// dashboard counters: the hub's `tunnel_senders` plus, before O5c, its `remote_sessions`, now the relay's own count). A
    /// session is in one of the two, so the sum counts each once. A local-only answer would leave every relayed session
    /// counted by nobody (QA F3), and a hub that still counted them would count each twice (the O5b QA's F-1: pinned by the
    /// backend's `the_live_session_counts_keep_every_kind_to_its_own_kind_and_the_sum_counts_nothing_twice`).
    async fn live_session_counts(&self, server: Option<Uuid>) -> LiveSessionCounts {
        let local = self.local.live_session_counts(server).await;
        match &self.relay {
            Some(relay) => local.plus(relay.live_session_counts(server).await),
            None => local,
        }
    }
}
