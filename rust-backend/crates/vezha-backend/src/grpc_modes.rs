use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use futures_util::{Stream, StreamExt};
use tokio::sync::{Notify, RwLock, mpsc, oneshot};
use tokio_postgres::Client;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::{
    GeoDecision, GeoLookup, GeoPlace, GeoRule, GeoRuleSet, GeoUndecided, IgnoreReason, IngestMode,
    IpMismatchPolicy, LicenceFacts, LicenceOfServer, PolicyFacts, decide_licence, decide_policy,
};

use crate::datetime::{self, Day, Timestamp};
pub(crate) use crate::enrolment_guard::{EnrolmentGuard, EnrolmentLimits};
use crate::fixed_status::fixed;
use crate::hello_text::{
    AGENT_VERSION_MAX_BYTES, HOSTNAME_MAX_BYTES, OTHER_TEXT_MAX_BYTES, sanitize_hello_text,
    stored_hello_text,
};
use crate::ingest_gate::IngestGate;
use crate::ingress_guard::StreamPermit;
pub(crate) use crate::ingress_guard::{IngressGuard, IngressLimits};
use crate::proto::v1 as grpc;
#[cfg(test)]
use crate::telemetry_ingest::TelemetryIngestStats;
use crate::telemetry_ingest::{Admission, StreamIngest, TelemetryIngestCounters};

mod agent_frames;
pub(crate) mod identity_rotation;
#[cfg(test)]
pub(crate) use agent_frames::AgentFrameStats;
use agent_frames::{AgentFrameCounters, LastSeenRefresher, UnconsumedFrame};

type AgentTx = mpsc::Sender<Result<grpc::ServerToAgent, Status>>;

/// Per-server viewer counts for on-demand collection features.
pub struct ViewerCounts {
    pub processes: AtomicU32,
    pub containers: AtomicU32,
    pub services: AtomicU32,
    /// Viewers of the web collectors: `includeWebStats` and `includeStreamWeb` of the
    /// live-telemetry route both register here (VEZHA-155), because the agent runs the
    /// access-log tailer and the Stream Web collector behind its one `WebStats` switch.
    pub web_stats: AtomicU32,
}

impl ViewerCounts {
    fn new() -> Self {
        Self {
            processes: AtomicU32::new(0),
            containers: AtomicU32::new(0),
            services: AtomicU32::new(0),
            web_stats: AtomicU32::new(0),
        }
    }
}

/// Identifies one agent stream's registration in the hub (VEZHA-153). Handed out
/// by [`AgentHub::register`], unique for the life of the hub and increasing: a
/// later registration always has a higher value than an earlier one.
pub type StreamGeneration = u64;

/// What [`AgentHub::register`] hands the stream that registered (VEZHA-175).
pub struct StreamRegistration {
    /// The generation of the registration.
    pub generation: StreamGeneration,
    /// Cancelled by the hub when a newer stream replaces this registration and EVICTS it (it
    /// was sent `SessionEvicted` first): the stream's read loop then ends, so it can no longer
    /// store telemetry, publish or deliver tunnel bytes. Its cleanup still runs.
    pub cancel: tokio_util::sync::CancellationToken,
}

/// FLAP BREAKER (VEZHA-175). Replacing a live registration evicts the old stream, but the REAL
/// agent answers `SessionEvicted` by ending its stream and reconnecting after a FIXED 5 s
/// (`agent/src/grpc/stream.rs`, `run_agent_loop`), and fielded agents cannot be changed: two live
/// processes with one server id (a cloned machine, a server without an identity secret) would
/// evict each other every ~5 s for ever. So the hub evicts at most this many streams of one
/// server within [`EVICTION_FLAP_WINDOW`]; a replacement beyond that is not an eviction (the newer
/// registration still owns the hub entry, the older stream is not told and not cancelled, its
/// telemetry is refused by the generation guard) and logs a warning.
pub(crate) const EVICTION_FLAP_MAX: usize = 3;
/// The window of [`EVICTION_FLAP_MAX`]: an eviction counts for this long, so a server that has
/// been quiet for a window has all its allowance back (the breaker resets, sliding).
pub(crate) const EVICTION_FLAP_WINDOW: StdDuration = StdDuration::from_secs(60);
/// How long a message for a replaced stream (the stops of its sessions, the notice) waits for
/// room in its full channel before it is dropped: the registration never waits for it.
pub(crate) const EVICTION_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(5);
/// How long a tunnel frame from an agent waits for room in the full channel of its browser
/// consumer before that tunnel is closed (VEZHA-241). The wait is on the agent's own stream
/// task, which also carries its telemetry, command results and the cleanup at the end of its
/// stream.
///
/// THE POLICY: a consumer that is slow but READING keeps its tunnel, however long a flood lasts
/// (the 8 MiB channel absorbs bursts and then the agent is held back, which is the backpressure
/// a `cat bigfile` needs); only a consumer that STOPS reading is closed. "Stops reading" is
/// measured as: the channel is full and no frame was taken out of it for this long. The relay
/// takes a frame out as soon as its socket has taken the previous one, and with
/// `TCP_NOTSENT_LOWAT` on the browser sockets (`browser_socket.rs`) that is about one frame after
/// the network took one, plus whatever the reader's own TCP stack holds back (it opens its window
/// in chunks). MEASURED on the real stack (release binaries, loopback, a client that reads 64 KiB
/// pieces, this bound, lowat 32 KiB): readers of 30, 50, 70, 100 and 150 frames/s of 4 KiB (85 to
/// 355 KB/s as the client counted them) kept their tunnel for 60 s each, one at 20 frames/s (72 KB/s)
/// for 45 s, one at 15 frames/s (30 KB/s) was cut off at 35.7 s, one at 10 and one at 5 frames/s
/// (28 and 18 KB/s) at 10.2 s and 5.4 s: the floor is some tens of KB/s under a SUSTAINED flood
/// (about the client's chunk divided by the bound) and below it a reader is cut off. (Without the option the kernel reports a socket writable again only
/// after half of its 4 MiB send buffer drained, and the same bound cut off readers of a few
/// hundred KB/s: VEZHA-241 QA, defect D1.) A dead browser is found when its buffers are full
/// (the channel's 8 MiB plus the kernel's) plus one bound.
///
/// A working policy of the orchestrator of VEZHA-241 (the owner may change the value); tests
/// lower it per hub (`AgentHub::set_tunnel_send_timeout`).
pub(crate) const TUNNEL_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(5);
/// How long a message for a STUCK agent (an HTTP command, a keystroke or a VNC event, a config or
/// policy push) waits for room in the agent's full outbound channel before the call fails and the
/// registration of that stream is dropped (VEZHA-200). The channel holds 2048 messages and the
/// agent's h2 stream drains it as the agent reads, so room appears as soon as the agent reads a
/// message: a slow agent that is READING keeps its stream however long a flood lasts, and only an
/// agent that has not taken one message for this long (it answers the h2 pings, which the
/// transport does on its own, and has stopped reading its stream) is cut off.
///
/// GENEROUS ON PURPOSE (a working policy of the VEZHA-200 developer, the owner may change it):
/// the wait is for ONE free slot, not for the backlog, so a healthy agent never comes near it;
/// 30 s is three times the agent's own h2 keep-alive timeout (10 s), the same as the wait for a
/// command's result (`await_result`), and six times the bound of a tunnel consumer
/// ([`TUNNEL_SEND_TIMEOUT`]; that one waits on a browser, this one on the agent itself, and a
/// wrongly evicted agent costs its sessions and a reconnect). A caller of a stuck agent is held
/// for at most this, once: the first caller to time out drops the registration, and every later
/// caller finds nobody registered and fails at once. Tests lower it per hub
/// (`AgentHub::set_agent_send_timeout`).
pub(crate) const AGENT_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(30);
/// The error of a send that found the agent's channel full for the whole [`AGENT_SEND_TIMEOUT`].
/// It says "not connected" on purpose: the callers map that text to the existing 502 "agent
/// unreachable" answer (`execute_agent_command_local`: `0x000D0012`; the other callers answer 502
/// with the message), because that is what the server is now: dropped from the hub.
pub(crate) const AGENT_STUCK_ERROR: &str =
    "Agent not connected: it stopped reading its stream and the stream was dropped";
/// The longest ONE publish to NATS may hold an agent's inbound loop (VEZHA-171): the loop awaits
/// `nats.publish` for the telemetry it accepted and for the tunnel frames of a NATS-relayed
/// session, and the client's command queue (2048 slots) is full when the connection is wedged or
/// down for long, so an unbounded publish would stop every agent's telemetry, command results and
/// stream-end cleanup behind it, not one tunnel's. A publish that does not finish within this is
/// dropped (counted, one warn) and the loops then publish nothing to NATS (dropped and counted, no
/// wait) for a pause, after which ONE publish probes the connection: it resumes the publishing if
/// the probe goes through, and each probe that times out doubles the pause (1, 2, 4 bounds, then
/// [`PUBLISH_PAUSE_MAX_FACTOR`] bounds): without the pause every message would cost the loop one
/// bound in turn, and a short blip costs the telemetry of one bound only. Lowered per hub by
/// tests (`AgentHub::set_nats_publish_bound`).
pub(crate) const NATS_PUBLISH_BOUND: StdDuration = StdDuration::from_secs(2);
/// The same bound for the `SET` of the telemetry sample into Redis, which the agent's loop awaits
/// right before the NATS publish (VEZHA-171): the connection manager has no response timeout, so a
/// Redis that accepted the command and never answers would hold the loop for good. Lowered per
/// hub by tests (`AgentHub::set_redis_publish_bound`); it has the same pause as the NATS one.
pub(crate) const REDIS_PUBLISH_BOUND: StdDuration = StdDuration::from_secs(2);
/// The longest pause, in bounds, after publishes timed out one after the other (a fully wedged
/// server costs a loop at most one bound in five).
const PUBLISH_PAUSE_MAX_FACTOR: u32 = 4;
/// The text of the hub error for a command whose waiter was dropped AFTER the command was sent
/// (`AgentHub::await_result`). The backend maps it, like `Send to agent failed` (the command
/// never left), to 500 `0x000D0008`; the audit of the integrity writes (VEZHA-211 QA) tells the
/// two apart by this text, so both sides use the constant.
pub(crate) const COMMAND_WAITER_DROPPED: &str = "Command waiter dropped";
/// The text of the hub error for a command that found no registered agent (the caller of the hub
/// maps it, see [`HubErrorKind`]). The stuck-agent error [`AGENT_STUCK_ERROR`] starts with it.
pub(crate) const HUB_NOT_CONNECTED: &str = "Agent not connected";
/// The text of the hub error for a send that failed: the agent's channel is closed.
pub(crate) const HUB_SEND_FAILED: &str = "Send to agent failed";
/// The text of the hub error for a command whose 30 s wait ended.
pub(crate) const HUB_COMMAND_TIMED_OUT: &str = "Command timed out";

/// What a hub error (`AgentHub::send_command`) says, as a kind (VEZHA-151 fix batch): the one place
/// that reads the texts above, shared by the local answer (`hub_command_error`) and by the NATS
/// relay, where the ingress node tells the business node the kind in the reply
/// (`transport_error`, see [`HubErrorKind::wire`]) so a hub failure is not mistaken for a command
/// the agent ran and failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HubErrorKind {
    /// No agent is registered, or it stopped reading and was dropped ([`AGENT_STUCK_ERROR`]).
    NotConnected,
    /// The 30 s wait for the result ended.
    TimedOut,
    /// The command never left: the agent's channel is closed.
    SendFailed,
    /// The command left and the way back was lost: [`COMMAND_WAITER_DROPPED`].
    WaiterDropped,
    /// A text the hub does not say today.
    Other,
}

impl HubErrorKind {
    pub(crate) fn classify(error: &str) -> Self {
        if error.starts_with(HUB_NOT_CONNECTED) {
            Self::NotConnected
        } else if error == HUB_COMMAND_TIMED_OUT {
            Self::TimedOut
        } else if error == HUB_SEND_FAILED {
            Self::SendFailed
        } else if error == COMMAND_WAITER_DROPPED {
            Self::WaiterDropped
        } else {
            Self::Other
        }
    }

    /// The word the relay reply carries in `transport_error`. An unknown hub text travels as
    /// `send_failed` (the local answer of that text is the same 502 `0x000D0008`).
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::NotConnected => "not_connected",
            Self::TimedOut => "timeout",
            Self::SendFailed | Self::Other => "send_failed",
            Self::WaiterDropped => "waiter_dropped",
        }
    }

    /// The kind a `transport_error` word names; a word this version does not know is [`Self::Other`]
    /// (still a transport failure: the sender said so).
    pub(crate) fn from_wire(word: &str) -> Self {
        match word {
            "not_connected" => Self::NotConnected,
            "timeout" => Self::TimedOut,
            "send_failed" => Self::SendFailed,
            "waiter_dropped" => Self::WaiterDropped,
            _ => Self::Other,
        }
    }
}
/// One in-flight command: the server it was sent to, the generation of the stream it went to
/// (VEZHA-248) and the sender its result is delivered through.
type CommandWaiter = (Uuid, StreamGeneration, oneshot::Sender<grpc::CommandResult>);
/// The `reason` of the `SessionEvicted` message sent to a replaced stream (static: no ids).
pub(crate) const SESSION_EVICTED_REASON: &str =
    "replaced by a newer connection with the same server identity";
/// The `reason` of the notice sent to a stream the flap breaker did not evict when the stream that
/// owns its server ends (VEZHA-175 TL review: the stream would otherwise stay connected, refused
/// and unroutable, with nobody registered). Static, no ids.
pub(crate) const SESSION_EVICTED_OWNER_ENDED_REASON: &str =
    "the connection that held this server identity ended: reconnect to take it over";

/// The live registration of a server: the stream that owns it and its outbound channel.
struct Registration {
    generation: StreamGeneration,
    tx: AgentTx,
    /// Cancelled when a newer stream evicts this one (see [`StreamRegistration::cancel`]).
    cancel: tokio_util::sync::CancellationToken,
    /// How many sends have been let into the channel after they had to WAIT for room (VEZHA-200):
    /// a slot only frees when the agent's stream takes a message, so a send that waited and got
    /// in is proof that the agent is reading. A send that times out looks at it
    /// ([`AgentHub::send_bounded`]): the channel has "stayed full for the whole bound" only when
    /// no send got in during it.
    progress: Arc<AtomicU64>,
    /// The NATS client the stream's own task was registered with (`register_relaying`), so that
    /// the drop of a stuck stream ([`AgentHub::evict_stuck_stream`]) tells the browser nodes of
    /// its relayed sessions on the SAME client as the stream's own cleanup would. The hub's
    /// `nats_for_config` is set in business-api mode only: in ingress mode (the node that holds
    /// the agents' streams) it is empty, and the `closed` messages of the swept sessions would
    /// be lost (the cleanup that runs after finds nothing left to tell).
    nats: Option<async_nats::Client>,
}

/// One browser tunnel (a terminal, VNC or docker-exec session) as the hub keeps it (VEZHA-199).
struct TunnelEntry {
    /// The server the session was opened for (TASK-039-B: only this agent may feed it).
    server_id: Uuid,
    /// The generation of the agent stream that owned `server_id` when the tunnel was
    /// registered: the stream the session was started on. The real agent stops every
    /// session when ITS stream ends, so this is the stream whose end ends the tunnel.
    generation: StreamGeneration,
    /// Where the agent's bytes for this session go; dropping it ends the relay loop.
    tx: mpsc::Sender<Vec<u8>>,
    /// Set just before the hub drops `tx` because the stream ended (see [`TunnelGuard`]).
    stream_ended: Arc<AtomicBool>,
    /// Set (and the relay woken) when the hub closes the tunnel because its consumer stopped
    /// reading (VEZHA-241): the relay may be blocked in `socket.send` to that consumer, which
    /// the dropped sender cannot interrupt.
    stall: Arc<StallSignal>,
    /// The command type that stops the agent-side session (VEZHA-175): when a newer stream
    /// replaces the stream that runs the session, the hub sends it to the OLD stream before it
    /// lets the old stream's channel go (the replaced live agent would keep the shell otherwise).
    stop_cmd: Option<i32>,
    /// What the session is (derived from `stop_cmd`, VEZHA-149): the dashboard counts the live
    /// sessions per kind from this registry, so a session is counted exactly while its entry is
    /// here (a close removes only its own entry, a sweep removes the entries it closes).
    kind: TunnelKind,
    /// The echo mode of the session's PTY as its AGENT last reported it (VEZHA-205,
    /// `terminal_audit_mode::InputMode` as a byte: 0 unknown, 1 echo, 2 no echo). Written only by
    /// [`AgentHub::note_input_mode`], which applies the same server and stream-generation checks
    /// as the bytes of the session; read by the relay's audit parser.
    input_mode: Arc<AtomicU8>,
}

/// The kind of a browser tunnel session, as far as the dashboard counters tell them apart
/// (VEZHA-149).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunnelKind {
    /// A terminal (the stop command `TerminalStop`): counted as `activeTerminalSessions`.
    Terminal,
    /// A VNC session (`VncStop`): counted as `activeVncSessions`.
    Vnc,
    /// A docker-exec session (`DockerExecStop`): a shell in a container, counted by neither
    /// dashboard field (it never was).
    DockerExec,
    /// Registered without a stop command (the tests that do not look at stops): not counted.
    Other,
}

impl TunnelKind {
    /// The kind of the session the command `stop_cmd` stops.
    pub(crate) fn from_stop_cmd(stop_cmd: Option<i32>) -> Self {
        match stop_cmd {
            Some(cmd) if cmd == grpc::CommandType::TerminalStop as i32 => Self::Terminal,
            Some(cmd) if cmd == grpc::CommandType::VncStop as i32 => Self::Vnc,
            Some(cmd) if cmd == grpc::CommandType::DockerExecStop as i32 => Self::DockerExec,
            _ => Self::Other,
        }
    }

    /// The kind of the session a NATS `stop-*` message (`stop-terminal`, `stop-vnc`,
    /// `stop-docker-exec`) stops.
    pub(crate) fn from_nats_stop_kind(stop_kind: &str) -> Self {
        match stop_kind {
            "stop-terminal" => Self::Terminal,
            "stop-vnc" => Self::Vnc,
            "stop-docker-exec" => Self::DockerExec,
            _ => Self::Other,
        }
    }
}

/// The live browser sessions of one server, or of every server, by kind (VEZHA-149). Each is the
/// number of registry entries of that kind, so it is never negative and is 0 when nothing is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveSessionCounts {
    pub(crate) terminals: i64,
    pub(crate) vnc: i64,
    pub(crate) docker_exec: i64,
}

impl LiveSessionCounts {
    fn add(&mut self, kind: TunnelKind) {
        match kind {
            TunnelKind::Terminal => self.terminals += 1,
            TunnelKind::Vnc => self.vnc += 1,
            TunnelKind::DockerExec => self.docker_exec += 1,
            TunnelKind::Other => {}
        }
    }
}

/// One session whose browser socket is on this node while the agent's stream is on another
/// (relayed over NATS), as [`AgentHub::track_remote_session`] records it (VEZHA-149).
struct RemoteSession {
    server_id: Uuid,
    kind: TunnelKind,
}

/// RAII record of a NATS-relayed browser session (VEZHA-149): the session is counted from
/// [`AgentHub::track_remote_session`] until this is dropped, whichever way the relay ends
/// (a close, an error, a panic, the `closed` message of an ended stream, the watchdog dropping
/// the future).
pub(crate) struct RemoteSessionGuard {
    sessions: Arc<std::sync::Mutex<HashMap<u64, RemoteSession>>>,
    id: u64,
}

impl Drop for RemoteSessionGuard {
    fn drop(&mut self) {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// One tunnel session a browser on another node opened over NATS for an agent connected to this
/// node (VEZHA-174), as [`AgentHub::nats_sessions`] keeps it.
struct NatsSession {
    /// The server the start message named: only this agent may feed the session.
    server_id: Uuid,
    /// The generation of the stream the session was started on (swept with it).
    generation: StreamGeneration,
    /// The echo mode of the session's PTY last reported by that agent (VEZHA-205,
    /// `terminal_audit_mode::InputMode` as a byte): the last value published on
    /// `vezha.tunnel-mode.*`, so that only a CHANGE is published.
    input_mode: AtomicU8,
    /// The mode the agent reported LAST (0 unknown), whatever was published: what the periodic
    /// re-publish sends ([`AgentHub::known_input_modes`], VEZHA-205 F4).
    reported_mode: AtomicU8,
}

/// The value of [`NatsSession::input_mode`] after a publish that was dropped: no mode byte equals
/// it, so the next reported mode is a change and is published.
const INPUT_MODE_UNPUBLISHED: u8 = u8::MAX;

/// How often the node that holds an agent's stream re-publishes the CURRENT mode of every NATS
/// session of that agent whose mode is known (VEZHA-205 F4): NATS is at-most-once and the mode is
/// published on a change only, so a lost `NO_ECHO` message would otherwise stand until the next
/// change. One byte per session per interval, nothing for a session whose mode is unknown.
const INPUT_MODE_REPUBLISH_INTERVAL: StdDuration = StdDuration::from_secs(5);

/// What [`AgentHub::record_nats_session`] decided about a start message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatsSessionRecord {
    /// The session is recorded for the server (a repeated start of the same pair is too).
    Recorded,
    /// No stream is registered for the server: there is nothing to run the session on.
    Offline,
    /// The session id is already recorded for ANOTHER server: it is not taken over.
    Conflict,
    /// The session id is not a token a subject can carry (empty, long, or other characters than
    /// `[A-Za-z0-9_-]`): the browser side uses UUIDs.
    Invalid,
    /// The server already has [`NATS_SESSIONS_PER_SERVER_MAX`] sessions recorded (stale ones of a
    /// browser node that crashed without a stop, or a start flood): no further one is recorded
    /// until one is stopped or the stream ends.
    LimitReached,
}

/// What the agent-to-NATS direction does with one tunnel frame an agent sent
/// ([`AgentHub::route_agent_tunnel_frame`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelFrameRoute {
    /// A session a browser on another node opened for THIS agent: publish it on NATS.
    Publish,
    /// A session of this node's own hub (its browser socket is here): the hub path decides
    /// (it checks the owner itself) and nothing is published.
    HubOnly,
    /// The frame names a session that is not this agent's, or no session at all: dropped.
    Refused,
}

/// The longest session id a NATS tunnel start is recorded for (a UUID is 36).
const NATS_SESSION_ID_MAX: usize = 128;

/// The most NATS tunnel sessions recorded for one server at a time (VEZHA-174 TL). The record
/// lives until the session's stop or the stream's end, so a browser node that crashes without a
/// stop (or a hostile NATS publisher, VEZHA-210) would otherwise grow it for as long as the
/// agent's stream lives. A person opens a handful of terminals / VNC / exec sessions per server;
/// this is far above that, and small enough that a flood holds some tens of KiB per agent.
const NATS_SESSIONS_PER_SERVER_MAX: usize = 512;

/// The `<kind>` token of the message that tells the browser node of a NATS tunnel session that the
/// agent's stream ended (VEZHA-240): `vezha.tunnel-out.<session>.closed.<server id>`, with an EMPTY
/// body. Only the node that holds the agent's stream publishes it, once per session it recorded.
/// The browser node's `vezha.tunnel-out.<session>.>` subscription receives it with the data
/// frames; a browser node of the previous version forwards it as one empty binary frame (a no-op
/// for a terminal, VNC and exec client) and keeps its old behaviour (the silence watchdog gives up
/// after about 209 s). Closing is destructive, so the consumer honours it ONLY with the owner token
/// of the session's server ([`AgentHub::classify_tunnel_out`]): a `closed` without an owner is
/// ignored whatever `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` says.
pub(crate) const TUNNEL_OUT_CLOSED_KIND: &str = "closed";

/// The subject kind of the message that says the agent reported the SESSION over (VEZHA-147: an
/// exited terminal or docker exec, a stopped VNC capture), as opposed to `closed` (the agent's
/// stream ended): `vezha.tunnel-out.<session>.ended.<server id>`, an EMPTY body, published by the
/// node that holds the agent's stream, after the final payload. The browser ends the relay with
/// the close reason [`SESSION_ENDED_CLOSE_REASON`] instead of the stream-end one, and the
/// frontend does NOT reconnect on it (a shell that exited must not respawn in a loop), while it
/// does on any other close. A browser node of the previous version has no kind of that name: it
/// forwards the message as one empty binary frame (a no-op for a terminal, VNC and exec client)
/// and keeps its old behaviour for this case (the silence watchdog ends the relay after about
/// 209 s). Like `closed`, honoured ONLY with the owner token of the session's server.
pub(crate) const TUNNEL_OUT_ENDED_KIND: &str = "ended";

/// The reason of the close frame of a session the agent reported over (VEZHA-147). The frontend
/// matches it (`SESSION_ENDED_CLOSE_REASON` in `websocket.service.ts`): change both together.
pub(crate) const SESSION_ENDED_CLOSE_REASON: &str = "the session ended";

/// The longest the publishing of the `closed` messages of one swept stream may take altogether
/// (VEZHA-240): a wedged NATS connection (a full client buffer) must not hold a task for good. The
/// batch is published by a detached task, so this bounds that task, not the stream's cleanup or a
/// replacing registration (neither waits for NATS at all).
const TUNNEL_CLOSED_PUBLISH_BOUND: StdDuration = StdDuration::from_secs(2);

/// The least time between two warn lines of one kind of refusal (VEZHA-174 QA).
const REFUSAL_LOG_INTERVAL_MS: u64 = 1_000;

/// Lets one warn line per [`REFUSAL_LOG_INTERVAL_MS`] through for a kind of refusal: a hostile
/// agent (or NATS publisher) that sends a refused frame per packet would otherwise write a log
/// line per packet. The counters still count every refusal; the line says how many lines the
/// gate held back since the previous one.
struct RefusalLogGate {
    origin: std::time::Instant,
    gate: crate::log_gate::AtomicGate,
}

impl Default for RefusalLogGate {
    fn default() -> Self {
        RefusalLogGate {
            origin: std::time::Instant::now(),
            gate: crate::log_gate::AtomicGate::new(),
        }
    }
}

impl RefusalLogGate {
    /// `Some(lines held back since the last line)` when a line may be written now, else `None`.
    fn permit(&self, now: std::time::Instant) -> Option<u64> {
        // the gate reads 0 as "no line yet" and the first instant after `origin` is 0 ms: add 1
        let now_ms = now.saturating_duration_since(self.origin).as_millis() as u64 + 1;
        self.gate.admit(now_ms, REFUSAL_LOG_INTERVAL_MS)
    }
}

/// Counters of the NATS tunnel ownership checks (VEZHA-174). Process-lifetime, per hub.
#[derive(Default)]
struct TunnelRelayCounters {
    /// Gates of the warn lines: frames naming another server's session, refused starts, and the
    /// consumer's refusals.
    log_foreign: RefusalLogGate,
    log_start: RefusalLogGate,
    log_out: RefusalLogGate,
    published: AtomicU64,
    refused_foreign: AtomicU64,
    refused_unknown: AtomicU64,
    start_refused: AtomicU64,
    out_wrong_owner: AtomicU64,
    out_malformed: AtomicU64,
    out_unattributed_refused: AtomicU64,
    out_legacy_accepted: AtomicU64,
    /// `closed` messages published when a stream ended or was replaced (VEZHA-240). Shared with
    /// the detached task that publishes a batch ([`AgentHub::publish_closed`]).
    closed_published: Arc<AtomicU64>,
    /// How many of those batches are still being published (a detached task each).
    closed_batches_in_flight: Arc<AtomicU64>,
    /// `closed` messages the consumer dropped for naming no owner.
    out_closed_unattributed_ignored: AtomicU64,
    /// Tunnels the hub closed because their consumer stopped reading for the whole bound of
    /// [`TUNNEL_SEND_TIMEOUT`] (VEZHA-241, counted by VEZHA-171). One per tunnel actually
    /// removed: a late timeout that finds its entry gone or replaced counts nothing.
    stalled_closed: AtomicU64,
    /// NATS publishes of the agents' inbound loops that were given up (VEZHA-171): the one that
    /// waited the whole [`NATS_PUBLISH_BOUND`] and the ones skipped while the publishes are paused.
    nats_publish_dropped: AtomicU64,
    /// The same for the telemetry `SET` into Redis (VEZHA-171), see [`REDIS_PUBLISH_BOUND`].
    redis_publish_dropped: AtomicU64,
}

/// What a [`PublishGate`] remembers between publishes.
#[derive(Default)]
struct PublishPause {
    /// Until when the publishes are skipped (set by a timeout, and by a probe for its own run).
    until: Option<tokio::time::Instant>,
    /// How many publishes timed out one after the other; 0 means the server is believed healthy.
    streak: u32,
}

/// The bound and the pause of one kind of publish of the agents' inbound loops (VEZHA-171): NATS
/// and the Redis `SET` of the telemetry each have one, shared by every agent loop of the hub.
struct PublishGate {
    /// The bound of one publish, in milliseconds (lowered by tests only).
    bound_ms: AtomicU64,
    pause: Mutex<PublishPause>,
}

impl PublishGate {
    fn new(bound: StdDuration) -> Self {
        Self {
            bound_ms: AtomicU64::new(u64::try_from(bound.as_millis()).unwrap_or(u64::MAX)),
            pause: Mutex::new(PublishPause::default()),
        }
    }

    /// Runs one publish under the bound; `publish` resolves to whether the server took the
    /// message. A publish that does not finish within the bound is cancelled (the message is not
    /// sent), counted in `dropped` and logged with the running total, and the publishes of every
    /// loop are skipped (counted, no wait) for a pause of one bound, which doubles with each
    /// timeout in a row up to [`PUBLISH_PAUSE_MAX_FACTOR`] bounds. The first publish after a pause
    /// is the probe (the others stay skipped for as long as it may take, one bound): a probe the
    /// server takes ends the pause streak, so a server that recovered loses the messages of one
    /// pause, not of the longest one. Returns whether the message was published.
    async fn run(
        &self,
        dropped: &AtomicU64,
        what: &'static str,
        publish: impl Future<Output = bool>,
    ) -> bool {
        let bound = StdDuration::from_millis(self.bound_ms.load(Ordering::Relaxed));
        let mut probing = false;
        {
            let mut pause = self.pause.lock().unwrap_or_else(PoisonError::into_inner);
            let now = tokio::time::Instant::now();
            if pause.until.is_some_and(|until| now < until) {
                dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            if pause.streak > 0 {
                pause.until = Some(now + bound);
                probing = true;
            }
        }
        if let Ok(published) = tokio::time::timeout(bound, publish).await {
            if published && probing {
                *self.pause.lock().unwrap_or_else(PoisonError::into_inner) =
                    PublishPause::default();
            }
            return published;
        }
        let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;
        let pause_for = {
            let mut pause = self.pause.lock().unwrap_or_else(PoisonError::into_inner);
            pause.streak = pause.streak.saturating_add(1);
            let factor = (1u32 << (pause.streak - 1).min(8)).min(PUBLISH_PAUSE_MAX_FACTOR);
            let pause_for = bound.saturating_mul(factor);
            pause.until = Some(tokio::time::Instant::now() + pause_for);
            pause_for
        };
        warn!(
            what,
            total,
            bound_ms = bound.as_millis() as u64,
            pause_ms = pause_for.as_millis() as u64,
            "a publish held the agent stream for the whole bound (the server is wedged or down); \
             it is dropped and these publishes of the agent streams pause",
        );
        false
    }
}

/// A reading of [`TunnelRelayCounters`] (TEST ONLY: in production the running total is in the
/// log line of every refusal).
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TunnelRelayStats {
    /// Frames published on `vezha.tunnel-out.*` (the sessions this agent owns).
    pub published: u64,
    /// Frames dropped before NATS: the session is recorded for another server.
    pub refused_foreign: u64,
    /// Frames dropped before NATS: no node session and no hub tunnel of that id (a session that
    /// never existed, one that was just stopped, or an id that is no session id at all).
    pub refused_unknown: u64,
    /// Start messages not acted on: the session id belongs to another server, is no valid id, or
    /// the server is at its cap of recorded sessions.
    pub start_refused: u64,
    /// Messages the consumer dropped: they name an owner other than the session's server.
    pub out_wrong_owner: u64,
    /// Messages the consumer dropped: a subject that is not `<kind>` or `<kind>.<server id>`.
    pub out_malformed: u64,
    /// Messages the consumer dropped: no owner named, and the switch that requires one is on.
    pub out_unattributed_refused: u64,
    /// Messages the consumer relayed although they named no owner (an older ingress node).
    pub out_legacy_accepted: u64,
    /// `closed` messages published at a stream's end or replacement (VEZHA-240).
    pub closed_published: u64,
    /// `closed` messages the consumer ignored: they named no owner (VEZHA-240).
    pub out_closed_unattributed_ignored: u64,
    /// Tunnels closed because their consumer stopped reading for the whole send bound
    /// (VEZHA-171).
    pub stalled_closed: u64,
    /// NATS publishes of the agent loops given up: timed out, or skipped while paused
    /// (VEZHA-171).
    pub nats_publish_dropped: u64,
    /// Telemetry `SET`s into Redis given up the same way (VEZHA-171).
    pub redis_publish_dropped: u64,
}

/// `VEZHA_TUNNEL_OUT_REQUIRE_OWNER=1` (or `true`): refuse `vezha.tunnel-out.*` messages that name
/// no owner. Off by default so that a rolling upgrade, in which an older ingress node still
/// publishes `vezha.tunnel-out.<session>.<kind>`, keeps working; switch it on when every ingress
/// node is upgraded.
fn tunnel_out_requires_owner_from_env() -> bool {
    tunnel_out_requires_owner_from(
        std::env::var("VEZHA_TUNNEL_OUT_REQUIRE_OWNER")
            .ok()
            .as_deref(),
    )
}

/// The value of the switch (see [`tunnel_out_requires_owner_from_env`]): only `1` and `true`
/// (any case, surrounding blanks ignored) switch it on.
fn tunnel_out_requires_owner_from(value: Option<&str>) -> bool {
    value.is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// Splits a `vezha.tunnel-out.<session>.<kind>[.<owner>]` subject into its kind and its owner
/// token (the rest after the kind, whatever it holds). A subject of another shape yields an empty
/// kind (and no owner), which [`AgentHub::admit_tunnel_out`] counts as malformed.
fn split_tunnel_out_subject<'a>(subject: &'a str, session_id: &str) -> (&'a str, Option<&'a str>) {
    let rest = subject
        .strip_prefix("vezha.tunnel-out.")
        .and_then(|rest| rest.strip_prefix(session_id))
        .and_then(|rest| rest.strip_prefix('.'));
    match rest.map(|rest| rest.split_once('.')) {
        Some(Some((kind, owner))) => (kind, Some(owner)),
        Some(None) => (rest.unwrap_or_default(), None),
        None => ("", None),
    }
}

/// The most of a session id a log line shows (an agent names it: it is bounded and quoted).
fn log_session_id(session_id: &str) -> String {
    session_id.chars().take(64).collect()
}

/// How the hub tells the relay of a tunnel that it closed the tunnel because the browser stopped
/// reading (VEZHA-241). The sender of the channel is dropped as well, but the relay can be inside
/// `socket.send` to the stalled browser, where nothing but this wakes it: it then ends the socket
/// (a close frame if the socket still takes one) instead of staying until the browser reads.
#[derive(Default)]
struct StallSignal {
    closed: AtomicBool,
    wake: Notify,
    /// VEZHA-147: set by [`AgentHub::end_session_of_agent`], just before the entry's sender goes,
    /// when the agent reported the SESSION over (as opposed to its stream ending): the relay then
    /// closes the browser's socket with [`SESSION_ENDED_CLOSE_REASON`], which the frontend does
    /// not reconnect on. Carried here because every holder of the entry already shares this
    /// struct; nothing but the relay reads it.
    session_over: AtomicBool,
}

impl StallSignal {
    /// The hub: the flag first, then the wake (a permit is kept when nobody waits yet).
    fn signal(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }
}

/// A tunnel the hub closed because the stream that owned it was replaced or ended.
struct ClosedTunnel {
    session_id: String,
    generation: StreamGeneration,
    stop_cmd: Option<i32>,
}

/// What a sweep of a stream's sessions removed ([`AgentHub::close_tunnels_where`]).
struct SweptTunnels {
    /// The tunnels whose browser socket is on this node (their relay loops end).
    closed: Vec<ClosedTunnel>,
    /// The NATS-relayed sessions (VEZHA-174 record) of the same streams: the browser node of each
    /// is told with a `closed` message ([`AgentHub::publish_closed`]). At most
    /// [`NATS_SESSIONS_PER_SERVER_MAX`] of one server.
    nats_sessions: Vec<String>,
}

/// What a consumer of `vezha.tunnel-out.*` does with one message ([`AgentHub::classify_tunnel_out`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelOutVerdict {
    /// Not the session's agent's (wrong or malformed owner), or an owner-less `closed`: dropped.
    Refused,
    /// A payload frame of the agent: relay it to the browser.
    Payload,
    /// The agent's stream ended (VEZHA-240), said by the node that held it: end the relay.
    Closed,
    /// The agent reported the session over (VEZHA-147): end the relay, with the reason that tells
    /// the browser not to reconnect.
    Ended,
}

/// Counts one batch of `closed` messages as in flight until the task that publishes it ends (or is
/// dropped unstarted with the runtime).
struct ClosedBatchInFlight(Arc<AtomicU64>);

impl ClosedBatchInFlight {
    fn start(counter: &Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter.clone())
    }
}

impl Drop for ClosedBatchInFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The body of the task [`AgentHub::publish_closed`] spawns: publishes the `closed` message of each
/// session, at most [`NATS_SESSIONS_PER_SERVER_MAX`], all within [`TUNNEL_CLOSED_PUBLISH_BOUND`].
async fn publish_closed_batch(
    nats: &async_nats::Client,
    published: &AtomicU64,
    server_id: Uuid,
    sessions: Vec<String>,
    kind: &'static str,
) {
    let outcome = tokio::time::timeout(TUNNEL_CLOSED_PUBLISH_BOUND, async {
        for session_id in sessions.iter().take(NATS_SESSIONS_PER_SERVER_MAX) {
            let subject = format!("vezha.tunnel-out.{session_id}.{kind}.{server_id}");
            if crate::nats_auth::publish(nats, subject, Vec::new())
                .await
                .is_err()
            {
                return false;
            }
            published.fetch_add(1, Ordering::Relaxed);
        }
        true
    })
    .await;
    match outcome {
        Ok(true) => {}
        // (VEZHA-240 QA: a failed publish was silent; the other way to lose messages is logged)
        Ok(false) => warn!(
            %server_id, sessions = sessions.len(),
            "publishing the closed messages of an ended agent stream failed (NATS connection \
             closed); the browser nodes of the rest give up on their own",
        ),
        Err(_) => warn!(
            %server_id, sessions = sessions.len(),
            bound_secs = TUNNEL_CLOSED_PUBLISH_BOUND.as_secs(),
            "publishing the closed messages of an ended agent stream took too long; the \
             browser nodes of the rest give up on their own",
        ),
    }
}

/// Eviction times of the flap breaker: per server, the times of its evictions inside the window.
/// Memory is bounded: at most [`EVICTION_FLAP_MAX`] times per server, and a server is forgotten
/// once all its times have expired (swept at most once per window, on a registration).
struct EvictionLog {
    /// How many evictions of one server fit in a window (`usize::MAX`: the breaker is off, TEST).
    max: usize,
    by_server: HashMap<Uuid, VecDeque<tokio::time::Instant>>,
    /// The live streams the breaker did NOT evict, per server (VEZHA-175 TL review): told when
    /// the stream that owns the server ends. Held weakly (the stream's own sender clones keep it
    /// reachable while it runs and are all that is needed), removed by the stream's own cleanup,
    /// and pruned of dead streams on every refusal and sweep: at most one entry per open stream.
    refused: HashMap<Uuid, Vec<RefusedStream>>,
    last_sweep: tokio::time::Instant,
}

/// A replaced stream that is still open because the flap breaker refused to evict it.
struct RefusedStream {
    generation: StreamGeneration,
    tx: mpsc::WeakSender<Result<grpc::ServerToAgent, Status>>,
    cancel: tokio_util::sync::CancellationToken,
}

impl RefusedStream {
    /// False once every sender of the stream is gone: its loop and its policy task have ended.
    fn is_open(&self) -> bool {
        self.tx.upgrade().is_some()
    }
}

impl EvictionLog {
    fn new(max: usize) -> Self {
        Self {
            max,
            by_server: HashMap::new(),
            refused: HashMap::new(),
            last_sweep: tokio::time::Instant::now(),
        }
    }

    /// Forgets the times older than the window of one server.
    fn prune(times: &mut VecDeque<tokio::time::Instant>, now: tokio::time::Instant) {
        while times
            .front()
            .is_some_and(|at| now.duration_since(*at) >= EVICTION_FLAP_WINDOW)
        {
            times.pop_front();
        }
    }

    /// Drops every server whose times have all expired; runs at most once per window.
    fn sweep(&mut self, now: tokio::time::Instant) {
        if now.duration_since(self.last_sweep) < EVICTION_FLAP_WINDOW {
            return;
        }
        self.last_sweep = now;
        self.by_server.retain(|_, times| {
            Self::prune(times, now);
            !times.is_empty()
        });
        self.refused.retain(|_, streams| {
            streams.retain(RefusedStream::is_open);
            !streams.is_empty()
        });
    }

    /// Remembers that `stream` of `server_id` was replaced and not evicted (it is still open).
    fn remember_refused(&mut self, server_id: Uuid, stream: RefusedStream) {
        let streams = self.refused.entry(server_id).or_default();
        streams.retain(RefusedStream::is_open);
        streams.push(stream);
    }

    /// The stream `generation` of `server_id` has ended: forget it. When it was the OWNER of the
    /// server (`owner_ended`), hands back every stream that was refused for this server, to be
    /// told; otherwise nothing.
    fn settle_refused(
        &mut self,
        server_id: Uuid,
        generation: StreamGeneration,
        owner_ended: bool,
    ) -> Vec<RefusedStream> {
        let Some(streams) = self.refused.get_mut(&server_id) else {
            return Vec::new();
        };
        streams.retain(|stream| stream.generation != generation);
        if owner_ended || streams.is_empty() {
            return self.refused.remove(&server_id).unwrap_or_default();
        }
        Vec::new()
    }

    /// Asks to evict a stream of `server_id` now. `Ok(())`: allowed, and recorded. `Err(n)`: the
    /// server already had `n` evictions inside the window; nothing is recorded (a refusal does
    /// not extend the breaker, so a quiet window resets it).
    fn admit(&mut self, server_id: Uuid, now: tokio::time::Instant) -> Result<(), usize> {
        if self.max == usize::MAX {
            return Ok(());
        }
        let times = self.by_server.entry(server_id).or_default();
        Self::prune(times, now);
        if times.len() >= self.max {
            let seen = times.len();
            if times.is_empty() {
                self.by_server.remove(&server_id);
            }
            return Err(seen);
        }
        times.push_back(now);
        Ok(())
    }
}

/// What the flap breaker decided for one registration.
enum FlapVerdict {
    /// Nothing live was replaced (a first registration, or after the previous stream ended).
    NoIncumbent,
    /// A live stream was replaced and may be evicted (and the eviction is recorded).
    Evict,
    /// A live stream was replaced, but the server already had `evictions` evictions inside the
    /// window: it is not evicted.
    Refuse { evictions: usize },
}

/// The `SessionEvicted` message (BR-022) with `reason`.
fn session_evicted_message(reason: &str) -> grpc::ServerToAgent {
    grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::SessionEvicted(
            grpc::SessionEvicted {
                reason: reason.to_string(),
            },
        )),
    }
}

/// The command that stops one agent-side session (`stop_cmd` is the stop command of its kind:
/// terminal, VNC or docker exec; every one names its session in `session_id`).
fn stop_message(stop_cmd: i32, session_id: &str) -> grpc::ServerToAgent {
    grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: Uuid::new_v4().to_string(),
            command_type: stop_cmd,
            params: HashMap::from([("session_id".to_string(), session_id.to_string())]),
        })),
    }
}

/// Shared registry for connected agents, telemetry, and command routing.
pub struct AgentHub {
    /// One registration per server: the NEWEST stream. An older stream for the same
    /// server is replaced and no longer routed to (and, unless the flap breaker refuses, evicted:
    /// told `SessionEvicted` and cancelled, VEZHA-175), but it can still end later; only
    /// the stream whose generation is stored here may remove the entry
    /// ([`AgentHub::deregister_if_current`]) or store telemetry ([`AgentHub::store_telemetry`]).
    /// The lock is held only for map operations, never across a send to an agent (see
    /// `AgentHub::sender_of`).
    connections: RwLock<HashMap<Uuid, Registration>>,
    /// Source of [`StreamGeneration`] values; read and advanced only while the
    /// `connections` write lock is held, so generations follow registration order.
    next_generation: AtomicU64,
    latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,
    /// command_id → (server_id_the_command_was_sent_to, generation_of_the_stream_it_went_to,
    /// oneshot::Sender) (TASK-039-B). The server_id is captured at send time and verified
    /// when a CommandResult comes back: deliver only if the inbound
    /// agent's authenticated server_id matches. Without scope-keying,
    /// any agent that observed or guessed another server's
    /// (random-UUIDv4) command_id could poison its result.
    ///
    /// The generation (VEZHA-248) is what ends the wait with the stream: a command can only be
    /// answered by the stream it was sent to, so the end of that stream, its eviction and its
    /// replacement ([`AgentHub::deregister_relaying`], [`AgentHub::register_relaying`]) drop the
    /// senders of ITS generation and the caller is told [`COMMAND_WAITER_DROPPED`] at once
    /// instead of waiting for its 30 s. A waiter of a newer generation of the same server is
    /// never touched (generation compare, not server id). The entry is inserted under the
    /// `connections` READ lock that the generation is read from (`connections` ->
    /// `command_waiters`; nothing takes them the other way round), so a registration that
    /// replaces the stream either finds the entry in its sweep, which runs after `connections`
    /// is released, or is seen by the sender as the newer generation.
    command_waiters: RwLock<HashMap<String, CommandWaiter>>,
    /// session_id → [`TunnelEntry`] (the server the session was opened for, the generation
    /// of the stream that owns it, the sender). Same scope-key rationale as
    /// `command_waiters`. Wrapped in `Arc` so a `TunnelGuard` can clear the entry on Drop
    /// even if the streaming handler panicked.
    ///
    /// The end of an agent stream removes the entries of ITS generation
    /// ([`AgentHub::deregister_if_current`]): dropping the sender is what tells the relay
    /// loop of the browser WebSocket that the session is over (VEZHA-199).
    ///
    /// LOCK ORDER of the hub (VEZHA-199, VEZHA-175): `tunnel_senders` -> `connections` ->
    /// `latest_telemetry`, and no lock is taken against that order. Only
    /// [`AgentHub::register_tunnel_guarded`] holds two of the first pair at once
    /// (`tunnel_senders` write, then `connections` read, so that reading the generation and
    /// inserting the entry are one step as seen by a stream's end); only
    /// [`AgentHub::deregister_if_current`] and [`AgentHub::store_telemetry`] take `connections`
    /// and then `latest_telemetry` (the store holds the `connections` READ lock across its
    /// insert, so a registration replacing the stream cannot slip between the generation check
    /// and the write). The sweep of a generation's tunnels runs AFTER `connections` is released,
    /// never inside it (that would be `connections` -> `tunnel_senders`, the inverted order).
    /// `command_waiters` comes after `connections` ([`AgentHub::send_command`] inserts its waiter
    /// under the `connections` read lock) and is dropped from only after `connections` is
    /// released ([`AgentHub::fail_command_waiters`]); it is never held with `tunnel_senders`.
    /// The flap breaker (`eviction_log`) is a plain `std::sync::Mutex`, a LEAF: nothing is
    /// awaited and no other lock is taken while it is held. NO lock is held while a message is
    /// sent to a replaced stream (`AgentHub::notify_replaced_stream`: `try_send`, and a spawned
    /// bounded send when the channel is full).
    tunnel_senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,
    /// The tunnel sessions a browser on ANOTHER node opened for an agent connected here, over
    /// NATS (VEZHA-174): session_id -> [`NatsSession`] (the server the `vezha.tunnel.*.start-*`
    /// message named, and the generation of the stream the start went to). It is what the
    /// agent-to-NATS direction checks before it publishes on `vezha.tunnel-out.*`
    /// ([`AgentHub::route_agent_tunnel_frame`]); `tunnel_senders` only knows the sessions whose
    /// browser socket is on THIS node.
    ///
    /// Recorded when the consumer of `vezha.tunnel.<server>.>` handles a start, removed by the
    /// matching stop, and swept with the stream's tunnels when the stream ends or is replaced
    /// ([`AgentHub::close_tunnels_where`]). Same lock level as `tunnel_senders`: never held
    /// together with it; `connections` is read under it only to take the generation (the order
    /// of `tunnel_senders` -> `connections`).
    nats_sessions: RwLock<HashMap<String, NatsSession>>,
    /// The sessions whose browser socket is on THIS node while the agent's stream is on another,
    /// relayed over NATS (VEZHA-149): they have no entry in `tunnel_senders` (the node forwards
    /// bytes), so the dashboard counters would miss every session of a deployment that splits the
    /// browser node from the ingress node. A plain `std::sync::Mutex`, a LEAF: nothing is awaited
    /// and no other lock is taken while it is held ([`RemoteSessionGuard`] removes its own entry).
    remote_sessions: Arc<std::sync::Mutex<HashMap<u64, RemoteSession>>>,
    /// The ids of the entries of `remote_sessions`.
    next_remote_session: AtomicU64,
    /// What the NATS tunnel ownership checks did (VEZHA-174), for tests and operators.
    tunnel_relay: TunnelRelayCounters,
    /// What the ingress validation of agent telemetry dropped (VEZHA-172), process-lifetime.
    telemetry_ingest: TelemetryIngestCounters,
    /// The telemetry samples dropped because their stream was not Active (VEZHA-160), shared with
    /// the `/metrics` registry of the process.
    ingest_mode_drops: crate::metrics::IngestModeDrops,
    /// The recorded ingest mode of the stream that owns each server (VEZHA-160). A server with no
    /// entry, or an entry of another generation, is Active (the streams the hub tests register
    /// by hand). Held only for a lookup, never across an await.
    ingest_gates: std::sync::Mutex<HashMap<Uuid, (StreamGeneration, Arc<IngestGate>)>>,
    /// The frames of the agent streams that nothing consumes, the `last_seen_at` refreshes and
    /// the streams ended by an unreadable message (VEZHA-173), process-lifetime. An `Arc`: the
    /// refresh of a stream is a detached task that counts its own outcome.
    agent_frames: Arc<AgentFrameCounters>,
    /// Whether the consumer of `vezha.tunnel-out.*` refuses messages that name no owner (the
    /// subject of an older ingress node): see [`AgentHub::admit_tunnel_out`].
    tunnel_out_requires_owner: AtomicBool,
    /// Tracks which servers have an active NATS relay.
    nats_relays: RwLock<HashMap<Uuid, tokio_util::sync::CancellationToken>>,
    /// Cached license days-until-expiry per server (updated by policy loop).
    license_days: RwLock<HashMap<Uuid, f64>>,
    /// Per-server viewer counts for on-demand collection features.
    viewer_counts: RwLock<HashMap<Uuid, Arc<ViewerCounts>>>,
    /// Debounce timers for stopping collectors (cancel if viewer reconnects within 5s).
    stop_debounce: RwLock<HashMap<(Uuid, &'static str), tokio_util::sync::CancellationToken>>,
    /// Optional NATS client for config relay in business-api mode.
    nats_for_config: RwLock<Option<async_nats::Client>>,
    /// Per-server cluster-level enabled collectors (updated by policy loop).
    cluster_collectors: RwLock<HashMap<Uuid, Vec<String>>>,
    /// Per-server on-demand config received from business-api via NATS.
    /// Merged into push_collection_config output on the ingress side.
    remote_on_demand: RwLock<HashMap<Uuid, RemoteOnDemand>>,
    /// The flap breaker's memory: when each server's streams were last evicted (VEZHA-175).
    /// Bounded: at most [`EVICTION_FLAP_MAX`] times per server, expired servers swept.
    eviction_log: Mutex<EvictionLog>,
    /// The bound of the wait for room in a tunnel's channel, in milliseconds (VEZHA-241):
    /// [`TUNNEL_SEND_TIMEOUT`], lowered by tests only.
    tunnel_send_timeout_ms: AtomicU64,
    /// The bound of the wait for room in an AGENT's channel, in milliseconds (VEZHA-200):
    /// [`AGENT_SEND_TIMEOUT`], lowered by tests only.
    agent_send_timeout_ms: AtomicU64,
    /// The bound and the pause of the NATS publishes of the agents' inbound loops (VEZHA-171):
    /// [`NATS_PUBLISH_BOUND`], lowered by tests only.
    nats_publish_gate: PublishGate,
    /// The same for the telemetry `SET` into Redis: [`REDIS_PUBLISH_BOUND`].
    redis_publish_gate: PublishGate,
    /// TEST ONLY (VEZHA-153): how many agent streams have finished their cleanup.
    #[cfg(test)]
    stream_cleanups: AtomicU64,
    /// TEST ONLY (VEZHA-200): when set, the stream task of an agent panics while it handles the
    /// next telemetry sample (the stream-task panic that must still run the cleanup).
    #[cfg(test)]
    panic_on_telemetry: AtomicBool,
    /// TEST ONLY (VEZHA-175): when set, every `store_telemetry` that passed its generation check
    /// parks here until the test notifies it (see [`AgentHub::gate_stores`]).
    #[cfg(test)]
    store_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// TEST ONLY (VEZHA-247): the armed gates of the tunnel steps ([`AgentHub::gate_tunnel_step`]).
    #[cfg(test)]
    tunnel_gates: Mutex<Vec<(TunnelStep, Arc<TunnelGate>)>>,
}

/// TEST ONLY (VEZHA-247): the await points of a tunnel's life where a test can park the hub to
/// run the steps of a race one at a time ([`AgentHub::gate_tunnel_step`]).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelStep {
    /// `register_tunnel_with_stop`: the `tunnel_senders` write lock is held, the generation is
    /// not read yet.
    BeforeGenerationRead,
    /// `register_tunnel_with_stop`: the generation is read (`connections` released), the entry
    /// is not inserted yet.
    AfterGenerationRead,
    /// `fire_command_on_tunnel`: the generation matched and the sender is taken, nothing is
    /// sent yet (no lock is held).
    BeforeStartSend,
}

/// TEST ONLY (VEZHA-247): a one-shot gate. The hub parks at the armed step until `release`;
/// `reached` completes once it is parked (both are permits, so the order of the calls is free).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TunnelGate {
    reached: Notify,
    release: Notify,
}

#[cfg(test)]
impl TunnelGate {
    /// Completes when the hub is parked at the gate.
    pub(crate) async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Lets the parked hub (or the next one to arrive) go on.
    pub(crate) fn release(&self) {
        self.release.notify_one();
    }
}

/// On-demand collection settings received from business-api via NATS.
#[derive(Clone, Default)]
struct RemoteOnDemand {
    process_entry_limit: i32,
    active_features: Vec<i32>,
}

impl AgentHub {
    pub fn new() -> Arc<Self> {
        Self::with_flap_limit(EVICTION_FLAP_MAX)
    }

    /// A hub whose flap breaker allows `max_evictions` evictions per server per window.
    fn with_flap_limit(max_evictions: usize) -> Arc<Self> {
        Arc::new(Self {
            connections: RwLock::new(HashMap::new()),
            next_generation: AtomicU64::new(0),
            latest_telemetry: RwLock::new(HashMap::new()),
            command_waiters: RwLock::new(HashMap::new()),
            tunnel_senders: Arc::new(RwLock::new(HashMap::new())),
            nats_sessions: RwLock::new(HashMap::new()),
            remote_sessions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_remote_session: AtomicU64::new(0),
            tunnel_relay: TunnelRelayCounters::default(),
            telemetry_ingest: TelemetryIngestCounters::default(),
            ingest_mode_drops: Default::default(),
            ingest_gates: std::sync::Mutex::new(HashMap::new()),
            agent_frames: Arc::new(AgentFrameCounters::default()),
            tunnel_out_requires_owner: AtomicBool::new(tunnel_out_requires_owner_from_env()),
            nats_relays: RwLock::new(HashMap::new()),
            license_days: RwLock::new(HashMap::new()),
            viewer_counts: RwLock::new(HashMap::new()),
            stop_debounce: RwLock::new(HashMap::new()),
            nats_for_config: RwLock::new(None),
            cluster_collectors: RwLock::new(HashMap::new()),
            remote_on_demand: RwLock::new(HashMap::new()),
            eviction_log: Mutex::new(EvictionLog::new(max_evictions)),
            tunnel_send_timeout_ms: AtomicU64::new(
                u64::try_from(TUNNEL_SEND_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            agent_send_timeout_ms: AtomicU64::new(
                u64::try_from(AGENT_SEND_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            nats_publish_gate: PublishGate::new(NATS_PUBLISH_BOUND),
            redis_publish_gate: PublishGate::new(REDIS_PUBLISH_BOUND),
            #[cfg(test)]
            stream_cleanups: AtomicU64::new(0),
            #[cfg(test)]
            panic_on_telemetry: AtomicBool::new(false),
            #[cfg(test)]
            store_gate: Mutex::new(None),
            #[cfg(test)]
            tunnel_gates: Mutex::new(Vec::new()),
        })
    }

    /// Get or create viewer counts for a server.
    async fn get_viewer_counts(&self, server_id: Uuid) -> Arc<ViewerCounts> {
        {
            let map = self.viewer_counts.read().await;
            if let Some(counts) = map.get(&server_id) {
                return counts.clone();
            }
        }
        let mut map = self.viewer_counts.write().await;
        map.entry(server_id)
            .or_insert_with(|| Arc::new(ViewerCounts::new()))
            .clone()
    }

    /// Increment viewer count for a feature (`processes`, `containers`, `services` or
    /// `web_stats`; any other name registers nothing and returns 0). Returns the new count.
    pub async fn increment_viewers(
        self: &Arc<Self>,
        server_id: Uuid,
        feature: &'static str,
    ) -> u32 {
        let counts = self.get_viewer_counts(server_id).await;
        let counter = match feature {
            "processes" => &counts.processes,
            "containers" => &counts.containers,
            "services" => &counts.services,
            "web_stats" => &counts.web_stats,
            _ => return 0,
        };
        let new_val = counter.fetch_add(1, Ordering::Relaxed) + 1;

        // Cancel any pending stop debounce for this feature
        {
            let mut debounce = self.stop_debounce.write().await;
            if let Some(token) = debounce.remove(&(server_id, feature)) {
                token.cancel();
            }
        }

        // If this is the first viewer (0→1), send ConfigUpdate immediately
        if new_val == 1 {
            self.push_collection_config(server_id).await;
        }
        new_val
    }

    /// Decrement viewer count for a feature. If count reaches 0,
    /// debounce for 5 seconds before sending ConfigUpdate to stop collector.
    pub async fn decrement_viewers(self: &Arc<Self>, server_id: Uuid, feature: &'static str) {
        let counts = self.get_viewer_counts(server_id).await;
        let counter = match feature {
            "processes" => &counts.processes,
            "containers" => &counts.containers,
            "services" => &counts.services,
            "web_stats" => &counts.web_stats,
            _ => return,
        };
        let prev = counter.fetch_sub(1, Ordering::Relaxed);
        if prev <= 1 {
            // Went to 0 — debounce before stopping
            counter.store(0, Ordering::Relaxed); // clamp to 0
            let hub = self.clone();
            let cancel = tokio_util::sync::CancellationToken::new();
            {
                let mut debounce = self.stop_debounce.write().await;
                if let Some(old) = debounce.insert((server_id, feature), cancel.clone()) {
                    old.cancel();
                }
            }
            let cancel_clone = cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(StdDuration::from_secs(5)) => {
                        // No new viewer in 5s — send config update to stop collector
                        hub.push_collection_config(server_id).await;
                        hub.stop_debounce.write().await.remove(&(server_id, feature));
                    }
                    _ = cancel_clone.cancelled() => {
                        // Cancelled — a new viewer connected, don't stop
                    }
                }
            });
        }
    }

    /// Build and send a ConfigUpdate to the agent with current active collectors
    /// based on cluster config + viewer counts.
    async fn push_collection_config(&self, server_id: Uuid) {
        let counts = self.get_viewer_counts(server_id).await;

        // Start with cluster-level enabled system metrics
        // (cloned out: the read guard must NOT live to the send at the end of this function, which
        // waits for room for up to the bound of `send_bounded` when the agent is stuck, and a
        // waiting writer (`set_cluster_collectors`, run by every server's policy loop) would hold
        // up every later reader behind it: VEZHA-200 QA)
        let cluster_collectors = self
            .cluster_collectors
            .read()
            .await
            .get(&server_id)
            .cloned();

        let mut active: Vec<i32> = Vec::new();

        // Map string collector names to proto enum values
        let name_to_feature = |name: &str| -> Option<i32> {
            match name {
                "cpu" => Some(grpc::CollectionFeature::Cpu as i32),
                "memory" => Some(grpc::CollectionFeature::Memory as i32),
                "disk_io" => Some(grpc::CollectionFeature::DiskIo as i32),
                "network" => Some(grpc::CollectionFeature::Network as i32),
                "filesystem" => Some(grpc::CollectionFeature::Filesystem as i32),
                "ssl" => Some(grpc::CollectionFeature::Ssl as i32),
                "web_stats" => Some(grpc::CollectionFeature::WebStats as i32),
                _ => None,
            }
        };

        if let Some(collectors) = cluster_collectors.filter(|c| !c.is_empty()) {
            // Use cluster-configured metrics only
            for name in collectors {
                if let Some(f) = name_to_feature(&name) {
                    active.push(f);
                }
            }
        } else {
            // No cluster config = enable all system metrics
            active.push(grpc::CollectionFeature::Cpu as i32);
            active.push(grpc::CollectionFeature::Memory as i32);
            active.push(grpc::CollectionFeature::DiskIo as i32);
            active.push(grpc::CollectionFeature::Network as i32);
            active.push(grpc::CollectionFeature::Filesystem as i32);
            active.push(grpc::CollectionFeature::Ssl as i32);
            active.push(grpc::CollectionFeature::WebStats as i32);
        }

        // On-demand features: merge local viewer presence + remote (NATS) on-demand
        let remote = self.remote_on_demand.read().await;
        let remote_cfg = remote.get(&server_id).cloned().unwrap_or_default();
        drop(remote);

        if counts.processes.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Processes as i32))
        {
            active.push(grpc::CollectionFeature::Processes as i32);
        }
        if counts.containers.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Containers as i32))
        {
            active.push(grpc::CollectionFeature::Containers as i32);
        }
        if counts.services.load(Ordering::Relaxed) > 0
            || remote_cfg
                .active_features
                .contains(&(grpc::CollectionFeature::Services as i32))
        {
            active.push(grpc::CollectionFeature::Services as i32);
        }
        // The web collectors (access-log tailer + Stream Web) are a system collector the cluster
        // policy may list, and also follow the viewers of `includeWebStats` / `includeStreamWeb`
        // (VEZHA-155): on while a viewer holds them, off after the last one, unless the cluster
        // runs them anyway (then they are already in the list: never twice).
        let web_stats = grpc::CollectionFeature::WebStats as i32;
        let web_viewers = counts.web_stats.load(Ordering::Relaxed) > 0
            || remote_cfg.active_features.contains(&web_stats);
        if web_viewers && !active.contains(&web_stats) {
            active.push(web_stats);
        }

        let local_proc = counts.processes.load(Ordering::Relaxed) > 0;
        let proc_limit = if local_proc {
            200
        } else {
            remote_cfg.process_entry_limit
        };
        let config_update = grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::ConfigUpdate(
                grpc::ConfigUpdate {
                    metric_config: Some(grpc::MetricConfig {
                        active_collectors: active.clone(),
                        process_entry_limit: proc_limit,
                        ..Default::default()
                    }),
                },
            )),
        };

        // Send via direct gRPC connection (ingress mode)
        // (the sender is cloned out of the lock first: see `sender_of`)
        // (the wait for room is bounded: a stuck agent loses its registration, VEZHA-200; the
        // error is the caller's to ignore, as it always was: the agent gets the next push)
        if let Some((generation, tx)) = self.sender_of(server_id).await {
            let _ = self
                .send_bounded(server_id, generation, &tx, Ok(config_update))
                .await;
        } else {
            // No direct connection — relay via NATS (business-api mode)
            let nats_guard = self.nats_for_config.read().await;
            if let Some(ref nats) = *nats_guard {
                // The ingress node ignores the system collectors of this message (it has the
                // cluster policy itself) and reads only the on-demand ones. This node has no
                // cluster policy, so its default list always names the web collectors: they
                // travel in a field of their own, true only while a viewer of THIS node holds
                // them (VEZHA-155). A node without the field (an older one) reads as no viewer.
                let payload = serde_json::json!({
                    "active_collectors": active,
                    "web_stats_viewers": counts.web_stats.load(Ordering::Relaxed) > 0,
                    "process_entry_limit": proc_limit,
                });
                let subject = format!("vezha.config.{server_id}");
                let _ = crate::nats_auth::publish(
                    nats,
                    subject,
                    serde_json::to_vec(&payload).unwrap_or_default(),
                )
                .await;
            }
        }
    }

    /// Store cluster-level enabled collectors for a server.
    pub async fn set_cluster_collectors(&self, server_id: Uuid, collectors: Vec<String>) {
        self.cluster_collectors
            .write()
            .await
            .insert(server_id, collectors);
    }

    /// Set the NATS client for config relay (called during init).
    pub async fn set_nats_for_config(&self, nats: async_nats::Client) {
        *self.nats_for_config.write().await = Some(nats);
    }

    pub async fn set_license_days(&self, server_id: Uuid, days: f64) {
        self.license_days.write().await.insert(server_id, days);
    }

    pub async fn get_license_days(&self, server_id: Uuid) -> Option<f64> {
        self.license_days.read().await.get(&server_id).copied()
    }

    /// Start a NATS relay for this server if one isn't already running.
    pub async fn ensure_nats_relay(
        self: &Arc<Self>,
        server_id: Uuid,
        nats: Option<async_nats::Client>,
    ) {
        let mut relays = self.nats_relays.write().await;
        if relays.contains_key(&server_id) {
            return; // already running
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        relays.insert(server_id, cancel.clone());
        drop(relays);

        let hub = self.clone();
        tokio::spawn(async move {
            run_nats_command_listener(nats, hub.clone(), server_id, cancel).await;
            hub.nats_relays.write().await.remove(&server_id);
            info!(%server_id, "NATS relay fully removed");
        });
    }

    /// Stop the NATS relay for a server (only when truly removing).
    #[allow(dead_code)] // kept for future server-delete cleanup path
    pub async fn stop_nats_relay(&self, server_id: Uuid) {
        if let Some(cancel) = self.nats_relays.write().await.remove(&server_id) {
            cancel.cancel();
        }
    }

    /// Registers `tx` as the stream the hub routes to for `server_id` and returns the
    /// generation of this registration and the token that ends the stream's read loop when it
    /// is evicted. An existing registration of the same server is REPLACED (the newest stream
    /// wins) and the old stream is EVICTED (VEZHA-175, spec BR-022):
    ///
    /// 1. the stop command of every session of the tunnels this registration closes (below) goes
    ///    to the OLD stream first, then `SessionEvicted` with a static reason, and only then its
    ///    sender is dropped, so the old agent's channel ends after the notice (the old live
    ///    agent would otherwise keep its shells until its own stream ends);
    /// 2. the old stream's cancel token fires, so its read loop ends and it can no longer store
    ///    telemetry, publish or deliver tunnel bytes; its cleanup still runs and, holding the old
    ///    generation, leaves this registration alone ([`AgentHub::deregister_if_current`]).
    ///
    /// Nothing is awaited under a hub lock and nothing waits for the old stream: the messages are
    /// queued with `try_send`, and when its channel is full (an agent that stopped reading) a
    /// spawned task tries for [`EVICTION_SEND_TIMEOUT`] and gives up; the loop is cancelled
    /// either way. The NEW stream is told nothing.
    ///
    /// FLAP BREAKER: more than [`EVICTION_FLAP_MAX`] evictions of one server within
    /// [`EVICTION_FLAP_WINDOW`] are not performed (two live processes with one server id would
    /// otherwise evict each other every ~5 s: the real agent reconnects after a fixed 5 s). The
    /// replacement then behaves as before VEZHA-175: the newer registration owns the entry, the
    /// older stream is neither told nor cancelled (its sessions are still stopped, because their
    /// tunnels are closed), its sender is dropped, and its telemetry is refused by the
    /// generation guard. A warning names the server and the counts. The refused stream is
    /// remembered (weakly) and told to reconnect when the stream that owns the server ends
    /// ([`AgentHub::deregister_if_current`]), so the server is not left offline with a live agent.
    ///
    /// The tunnels of the streams this registration replaces are closed here, not when those
    /// streams are noticed to be dead (VEZHA-199, see [`AgentHub::close_tunnels_where`]): a
    /// replaced stream is superseded, nothing can reach its sessions any more. This takes
    /// the `tunnel_senders` write lock after `connections` is released (lock order).
    ///
    /// (Without a NATS client: tests only; the stream task of the service calls
    /// [`AgentHub::register_relaying`] with the node's client, VEZHA-240.)
    #[cfg(test)]
    pub async fn register(&self, server_id: Uuid, tx: AgentTx) -> StreamRegistration {
        self.register_relaying(server_id, tx, &None).await
    }

    /// [`AgentHub::register`] for a node with a NATS client (VEZHA-240): the NATS-relayed sessions
    /// of the streams this registration replaces are swept with their tunnels, and the browser node
    /// of each is told with a `closed` message ([`AgentHub::publish_closed`]), after every lock is
    /// released. Only the sessions of OLDER generations: the new stream's are never closed.
    pub(crate) async fn register_relaying(
        &self,
        server_id: Uuid,
        tx: AgentTx,
        nats: &Option<async_nats::Client>,
    ) -> StreamRegistration {
        let cancel = tokio_util::sync::CancellationToken::new();
        let (generation, replaced) = {
            let mut conns = self.connections.write().await;
            // under the write lock: generations are handed out in registration order
            let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
            let replaced = conns.insert(
                server_id,
                Registration {
                    generation,
                    tx,
                    cancel: cancel.clone(),
                    progress: Arc::new(AtomicU64::new(0)),
                    nats: nats.clone(),
                },
            );
            (generation, replaced)
        };
        // The commands in flight on the stream just replaced can no longer be answered the way
        // the caller expects (VEZHA-248): fail them now (a newer generation's are not touched).
        if let Some(old) = &replaced {
            self.fail_command_waiters(server_id, old.generation).await;
        }
        // `connections` is released: the flap breaker is a leaf `std` mutex (nothing awaited or
        // locked inside), and the sweep takes `tunnel_senders` (lock order). The stream this
        // registration replaced is superseded: the agent opened a newer one, so it stopped the
        // sessions of the old one, commands and keystrokes route to the newer stream from now
        // on, and nothing can reach those tunnels again. Close them now instead of when the old
        // stream is finally noticed to be dead (a half-open peer: the h2 keep-alive, about
        // 35 s). Only generations OLDER than this one: a tunnel recorded with this generation
        // (opened after the insert above, before this sweep) or a newer one stays. A tunnel
        // recorded with an older generation before the insert is found here, and one recorded
        // after it read this generation (it reads under the registry's write lock, this sweep
        // needs the same lock).
        let verdict = self.flap_verdict(server_id, replaced.is_some());
        let SweptTunnels {
            closed,
            nats_sessions: relayed,
        } = self
            .close_tunnels_where(server_id, |recorded| recorded < generation)
            .await;
        let closed_tunnels = closed.len();
        match &verdict {
            FlapVerdict::NoIncumbent | FlapVerdict::Evict => {}
            FlapVerdict::Refuse { evictions } => warn!(
                %server_id, generation, evictions_in_window = *evictions,
                window_secs = EVICTION_FLAP_WINDOW.as_secs(),
                "agent stream replaced a live one again within the flap window: NOT evicting it \
                 (two live processes with one server id?); the newer registration owns the \
                 server, the older stream stays open and its telemetry is refused",
            ),
        }
        let replaced_generation = replaced.as_ref().map(|old| old.generation);
        if let Some(old) = replaced {
            let evict = matches!(verdict, FlapVerdict::Evict);
            // the messages for the OLD stream, in the order it must see them: the stop of each
            // session it ran (the tunnels just closed), and last the notice. The notice goes
            // after every stop: the real agent stops everything at it and returns.
            let mut messages: Vec<Result<grpc::ServerToAgent, Status>> = closed
                .iter()
                .filter(|tunnel| tunnel.generation == old.generation)
                .filter_map(|tunnel| {
                    tunnel
                        .stop_cmd
                        .map(|cmd| Ok(stop_message(cmd, &tunnel.session_id)))
                })
                .collect();
            if evict {
                messages.push(Ok(session_evicted_message(SESSION_EVICTED_REASON)));
            }
            Self::notify_replaced_stream(server_id, old.generation, old.tx.clone(), messages);
            if evict {
                // the notice is queued (or being delivered by the bounded task): now the loop
                old.cancel.cancel();
            } else {
                // still open and routable to nobody: told when the stream that owns the server
                // ends (`deregister_if_current`), so the server is not left half-down
                self.eviction_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remember_refused(
                        server_id,
                        RefusedStream {
                            generation: old.generation,
                            tx: old.tx.downgrade(),
                            cancel: old.cancel.clone(),
                        },
                    );
            }
            // `old` (and the hub's sender of the replaced stream) is dropped here
        }
        match replaced_generation {
            Some(old) => info!(
                %server_id, generation, replaced_generation = old, closed_tunnels,
                evicted = matches!(verdict, FlapVerdict::Evict),
                "agent registered in hub, replacing an older stream",
            ),
            None => info!(%server_id, generation, closed_tunnels, "agent registered in hub"),
        }
        // the browser nodes of the replaced stream's NATS sessions (no hub lock is held here)
        self.publish_closed(nats, server_id, relayed);
        StreamRegistration { generation, cancel }
    }

    /// The flap breaker's decision for a registration (VEZHA-175). Also sweeps the memory of
    /// servers that have been quiet for a window. A plain mutex taken for a few map operations.
    fn flap_verdict(&self, server_id: Uuid, replaced_a_live_stream: bool) -> FlapVerdict {
        let now = tokio::time::Instant::now();
        let mut log = self
            .eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        log.sweep(now);
        if !replaced_a_live_stream {
            return FlapVerdict::NoIncumbent;
        }
        match log.admit(server_id, now) {
            Ok(()) => FlapVerdict::Evict,
            Err(evictions) => FlapVerdict::Refuse { evictions },
        }
    }

    /// Queues `messages` for a stream that was just replaced, WITHOUT waiting and without any
    /// hub lock: `try_send` in order; at the first message the channel has no room for (the
    /// agent stopped reading) the rest is handed to a spawned task that waits for room for at most
    /// [`EVICTION_SEND_TIMEOUT`] altogether and then drops them (and with them its clone of the
    /// sender, so the stream's channel is released). A channel whose receiver is gone takes
    /// nothing and costs nothing.
    fn notify_replaced_stream(
        server_id: Uuid,
        generation: StreamGeneration,
        tx: AgentTx,
        messages: Vec<Result<grpc::ServerToAgent, Status>>,
    ) {
        let mut messages = messages.into_iter();
        while let Some(message) = messages.next() {
            match tx.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(message)) => {
                    let rest: Vec<_> = std::iter::once(message).chain(messages).collect();
                    tokio::spawn(async move {
                        let delivered = tokio::time::timeout(EVICTION_SEND_TIMEOUT, async {
                            for message in rest {
                                if tx.send(message).await.is_err() {
                                    return;
                                }
                            }
                        })
                        .await;
                        if delivered.is_err() {
                            warn!(
                                %server_id, generation,
                                timeout_secs = EVICTION_SEND_TIMEOUT.as_secs(),
                                "the stream's channel stayed full: the messages queued for it (the \
                                 stops of its sessions, the eviction notice) were dropped",
                            );
                        }
                    });
                    return;
                }
            }
        }
    }

    /// Ends the registration made as `generation` and the telemetry sample that goes
    /// with it, but only if that registration is still the current one of
    /// `server_id`. A stream that was replaced by a newer one finds another
    /// generation here, changes nothing and gets `false`: the end of an old stream
    /// must never take a healthy new one offline (VEZHA-153). The check and the
    /// removal happen under the same write lock as [`AgentHub::register`].
    ///
    /// The tunnels of THIS generation end with the stream, whether or not it still owned the
    /// registration (VEZHA-199): the real agent stops all its sessions when its stream ends,
    /// so a browser terminal / VNC / docker-exec tunnel opened on it would stay open and dead
    /// (the newer stream ignores its session id). Their senders are dropped, which ends each
    /// relay loop and closes its WebSocket ([`AgentHub::close_tunnels_of`]). Tunnels opened on
    /// a newer generation are not touched, and no stop command is sent to anyone: the agent
    /// already stopped the sessions.
    ///
    /// Everything else the hub keeps per server (license days, cluster collectors,
    /// remote on-demand config, viewer counts and the NATS relay) is not removed at stream end,
    /// with or without this check. The command waiters of THIS generation are: each caller is
    /// told [`COMMAND_WAITER_DROPPED`] at once (VEZHA-248).
    ///
    /// (Without a NATS client: tests only; the stream task of the service calls
    /// [`AgentHub::deregister_relaying`] with the node's client, VEZHA-240.)
    #[cfg(test)]
    pub async fn deregister_if_current(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
    ) -> bool {
        self.deregister_relaying(server_id, generation, &None).await
    }

    /// [`AgentHub::deregister_if_current`] for a node with a NATS client (VEZHA-240): the
    /// NATS-relayed sessions of THIS generation end with the stream, and the browser node of each
    /// is told with a `closed` message ([`AgentHub::publish_closed`]), after every lock is
    /// released, whether or not the stream still owned the registration.
    pub(crate) async fn deregister_relaying(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        nats: &Option<async_nats::Client>,
    ) -> bool {
        let removed = self.end_registration(server_id, generation, nats).await;
        #[cfg(test)]
        self.stream_cleanups.fetch_add(1, Ordering::SeqCst);
        removed
    }

    /// The whole of [`AgentHub::deregister_relaying`] except the test counter of finished
    /// stream cleanups: the stream's own cleanup and the drop of a stuck stream by a caller
    /// (VEZHA-200, [`AgentHub::evict_stuck_stream`]) both end a registration this way, and either
    /// may run first or twice (generation-checked, so a second run changes nothing the first did
    /// not already change: the sweeps find nothing, the refused streams were settled).
    async fn end_registration(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        nats: &Option<async_nats::Client>,
    ) -> bool {
        let removed = {
            let mut conns = self.connections.write().await;
            if conns
                .get(&server_id)
                .is_some_and(|current| current.generation == generation)
            {
                conns.remove(&server_id);
                // lock order: `connections`, then `latest_telemetry` (nothing takes
                // them the other way round); the sample leaves with the registration
                self.latest_telemetry.write().await.remove(&server_id);
                true
            } else {
                false
            }
        };
        // The commands in flight on THIS stream end with it, whether or not it still owned the
        // registration (VEZHA-248): its callers are told at once, not after 30 s.
        self.fail_command_waiters(server_id, generation).await;
        // `connections` is released here: the sweep takes `tunnel_senders` (lock order). No stop
        // is sent for the sessions of these tunnels: the stream that ran them has ended (and a
        // replaced stream's were stopped by the registration that replaced it).
        let swept = self.close_tunnels_of(server_id, generation).await;
        let closed_tunnels = swept.closed.len();
        self.publish_closed(nats, server_id, swept.nats_sessions);
        // The streams the flap breaker refused to evict are still open and routable to nobody.
        // When the stream that OWNED the server ends there is nobody left to own it: tell them,
        // so each reconnects as a first registration (the real agent: after its fixed 5 s) and
        // the server is not left offline until a process restarts. Nothing is held while sending
        // (VEZHA-175 TL review). The ended stream itself is forgotten whatever it was.
        let orphans = self
            .eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .settle_refused(server_id, generation, removed);
        if !orphans.is_empty() {
            info!(
                %server_id, generation, streams = orphans.len(),
                "the stream that owned the server ended: telling the streams the flap breaker \
                 refused to evict to reconnect",
            );
        }
        for orphan in orphans {
            // a stream with no sender left has ended already: nothing to tell, nothing to cancel
            // (the notice and the cancel go together, as for an eviction)
            if let Some(tx) = orphan.tx.upgrade() {
                Self::notify_replaced_stream(
                    server_id,
                    orphan.generation,
                    tx,
                    vec![Ok(session_evicted_message(
                        SESSION_EVICTED_OWNER_ENDED_REASON,
                    ))],
                );
                orphan.cancel.cancel();
            }
        }
        if removed {
            info!(%server_id, generation, closed_tunnels, "agent deregistered from hub");
        } else {
            info!(
                %server_id, generation, closed_tunnels,
                "agent stream ended after a newer stream replaced it (or after it was removed); the hub keeps the current registration",
            );
        }
        removed
    }

    /// Closes the tunnels that were registered on stream `generation` of `server_id`:
    /// each entry is removed and its sender dropped, so the relay loop of the browser
    /// socket sees its channel closed (after the bytes already queued) and ends. Tunnels
    /// of other generations and of other servers stay. Returns the tunnels that were closed.
    ///
    /// Takes the `tunnel_senders` write lock, then (after releasing it) the `nats_sessions` write
    /// lock to sweep the NATS sessions of the same streams (VEZHA-174); the caller must not hold
    /// `connections` or `latest_telemetry` (lock order, see `tunnel_senders`).
    async fn close_tunnels_of(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
    ) -> SweptTunnels {
        self.close_tunnels_where(server_id, |recorded| recorded == generation)
            .await
    }

    /// Closes the tunnels of `server_id` whose recorded generation satisfies `closes`
    /// (see [`AgentHub::close_tunnels_of`], which this is the general form of). Returns what was
    /// closed, with the stop command of each session, for the caller that stops them on the
    /// replaced stream ([`AgentHub::register`]).
    async fn close_tunnels_where(
        &self,
        server_id: Uuid,
        closes: impl Fn(StreamGeneration) -> bool,
    ) -> SweptTunnels {
        let mut closed = Vec::new();
        self.tunnel_senders
            .write()
            .await
            .retain(|session_id, tunnel| {
                if tunnel.server_id == server_id && closes(tunnel.generation) {
                    // before the sender goes: the relay must find the flag set when its
                    // channel reads closed (it then sends no stop to the agent)
                    tunnel.stream_ended.store(true, Ordering::SeqCst);
                    closed.push(ClosedTunnel {
                        session_id: session_id.clone(),
                        generation: tunnel.generation,
                        stop_cmd: tunnel.stop_cmd,
                    });
                    false
                } else {
                    true
                }
            });
        // The NATS sessions of the same streams go with them (VEZHA-174): the agent stopped
        // those sessions when its stream ended (or was replaced), so frames that still name
        // them are not its own any more. Not part of `closed`: no browser socket of this node
        // waits on them, and nothing is sent to the agent for them. Their ids are returned so
        // that the caller tells each browser node, over NATS, that the stream is gone
        // (VEZHA-240), after every lock is released.
        let mut nats_sessions = Vec::new();
        self.nats_sessions
            .write()
            .await
            .retain(|session_id, session| {
                if session.server_id == server_id && closes(session.generation) {
                    nats_sessions.push(session_id.clone());
                    false
                } else {
                    true
                }
            });
        SweptTunnels {
            closed,
            nats_sessions,
        }
    }

    /// Tells the browser node of each NATS-relayed session in `sessions` (swept at the end or the
    /// replacement of `server_id`'s stream) that the agent's stream is gone (VEZHA-240): one empty
    /// message on `vezha.tunnel-out.<session>.closed.<server id>` per session, so that its relay
    /// ends at once instead of after the silence watchdog gave up (about 209 s). Best effort and
    /// bounded: called with NO hub lock held and AFTER the sweep forgot the sessions, it hands the
    /// batch to a detached task and returns at once, so neither the stream's cleanup nor a
    /// registration that replaces a stream (and so the agent's Welcome) ever waits for NATS. The
    /// task publishes at most [`NATS_SESSIONS_PER_SERVER_MAX`] messages (the cap of the record)
    /// within [`TUNNEL_CLOSED_PUBLISH_BOUND`]; a publish that fails stops the batch (the
    /// connection is down: the browser node resubscribes and gives up as before); a batch given up
    /// is logged. Without a NATS client nothing is published (a single-node deployment has no
    /// relayed sessions). Must run inside the tokio runtime.
    fn publish_closed(
        &self,
        nats: &Option<async_nats::Client>,
        server_id: Uuid,
        sessions: Vec<String>,
    ) {
        self.publish_end_message(nats, server_id, sessions, TUNNEL_OUT_CLOSED_KIND);
    }

    /// [`AgentHub::publish_closed`] with the message kind named: `closed` (the stream ended) or
    /// `ended` (the agent reported the session over, VEZHA-147; the same record, count, bound and
    /// batch accounting).
    fn publish_end_message(
        &self,
        nats: &Option<async_nats::Client>,
        server_id: Uuid,
        sessions: Vec<String>,
        kind: &'static str,
    ) {
        let Some(nats) = nats else { return };
        if sessions.is_empty() {
            return;
        }
        let nats = nats.clone();
        let published = self.tunnel_relay.closed_published.clone();
        let in_flight = ClosedBatchInFlight::start(&self.tunnel_relay.closed_batches_in_flight);
        tokio::spawn(async move {
            let _in_flight = in_flight;
            publish_closed_batch(&nats, &published, server_id, sessions, kind).await;
        });
    }

    /// TEST ONLY (VEZHA-240): how many batches of `closed` messages are still being published.
    #[cfg(test)]
    pub(crate) fn closed_batches_in_flight(&self) -> u64 {
        self.tunnel_relay
            .closed_batches_in_flight
            .load(Ordering::Acquire)
    }

    /// TEST ONLY (VEZHA-175): how many servers the flap breaker holds eviction times for.
    #[cfg(test)]
    pub(crate) fn eviction_log_len(&self) -> usize {
        self.eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_server
            .len()
    }

    /// TEST ONLY (VEZHA-175): how many eviction times the flap breaker holds in all.
    #[cfg(test)]
    pub(crate) fn eviction_log_entries(&self) -> usize {
        self.eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_server
            .values()
            .map(VecDeque::len)
            .sum()
    }

    /// TEST ONLY (VEZHA-175 TL review): how many refused streams (open, not evicted) the hub
    /// remembers in all.
    #[cfg(test)]
    pub(crate) fn refused_streams_len(&self) -> usize {
        self.eviction_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refused
            .values()
            .map(Vec::len)
            .sum()
    }

    /// TEST ONLY (VEZHA-175): a hub whose flap breaker allows `max` evictions per window
    /// (`usize::MAX`: the breaker is off).
    #[cfg(test)]
    pub(crate) fn new_with_flap_limit(max: usize) -> Arc<Self> {
        Self::with_flap_limit(max)
    }

    /// The live browser sessions of every server on this node by kind (VEZHA-149), what the
    /// dashboard shows: the tunnels of the registry (a session is counted while its entry is
    /// there, so one close takes ONE session off, and a stream that ends or is replaced takes
    /// the entries it closes off) plus the sessions relayed over NATS whose browser socket is on
    /// this node ([`AgentHub::track_remote_session`]). A session is in one of the two, so none is
    /// counted twice.
    pub(crate) async fn live_session_counts(&self) -> LiveSessionCounts {
        self.count_live_sessions(None).await
    }

    /// [`AgentHub::live_session_counts`] of one server (the platform-admin server list reads it,
    /// VEZHA-93; it was compiled for tests only before).
    pub(crate) async fn live_session_counts_of(&self, server_id: Uuid) -> LiveSessionCounts {
        self.count_live_sessions(Some(server_id)).await
    }

    async fn count_live_sessions(&self, only: Option<Uuid>) -> LiveSessionCounts {
        let mut counts = LiveSessionCounts::default();
        for tunnel in self.tunnel_senders.read().await.values() {
            if only.is_none_or(|server_id| tunnel.server_id == server_id) {
                counts.add(tunnel.kind);
            }
        }
        for session in self
            .remote_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            if only.is_none_or(|server_id| session.server_id == server_id) {
                counts.add(session.kind);
            }
        }
        counts
    }

    /// Records a session relayed over NATS (the browser socket is on this node, the agent's
    /// stream on another) for the dashboard counters, until the returned guard is dropped
    /// (VEZHA-149).
    pub(crate) fn track_remote_session(
        &self,
        server_id: Uuid,
        kind: TunnelKind,
    ) -> RemoteSessionGuard {
        let id = self.next_remote_session.fetch_add(1, Ordering::Relaxed);
        self.remote_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, RemoteSession { server_id, kind });
        RemoteSessionGuard {
            sessions: self.remote_sessions.clone(),
            id,
        }
    }

    /// TEST ONLY (VEZHA-199): how many tunnels the hub holds (a leak shows as a count that
    /// does not return to zero).
    #[cfg(test)]
    pub(crate) async fn tunnel_count(&self) -> usize {
        self.tunnel_senders.read().await.len()
    }

    /// TEST ONLY (VEZHA-247): the session id and the recorded generation of every tunnel the hub
    /// holds (the same registry [`AgentHub::tunnel_count`] counts), so that a test can name the
    /// tunnel that is late or left behind instead of only counting.
    #[cfg(test)]
    pub(crate) async fn tunnel_sessions(&self) -> Vec<(String, StreamGeneration)> {
        self.tunnel_senders
            .read()
            .await
            .iter()
            .map(|(session, entry)| (session.clone(), entry.generation))
            .collect()
    }

    /// TEST ONLY (VEZHA-199): the generation `server_id` is registered with right now.
    #[cfg(test)]
    pub(crate) async fn current_generation(&self, server_id: Uuid) -> Option<StreamGeneration> {
        self.connections
            .read()
            .await
            .get(&server_id)
            .map(|registration| registration.generation)
    }

    /// TEST ONLY (VEZHA-199): holds the READ lock of the tunnel registry until the returned
    /// value is dropped, so a test can park every writer of it (the sweeps, the registration of
    /// a tunnel) at a known point and run the steps of a race one at a time.
    #[cfg(test)]
    pub(crate) async fn hold_tunnel_registry(&self) -> impl Send + '_ {
        self.tunnel_senders.read().await
    }

    /// TEST ONLY (VEZHA-153): the number of agent streams whose cleanup has run
    /// (whether or not it removed a registration). A test that ends a stream waits
    /// for this to move, because once a stale stream's cleanup is a no-op there is
    /// nothing else to observe.
    #[cfg(test)]
    pub(crate) fn stream_cleanups(&self) -> u64 {
        self.stream_cleanups.load(Ordering::SeqCst)
    }

    pub async fn is_online(&self, server_id: Uuid) -> bool {
        self.connections.read().await.contains_key(&server_id)
    }

    pub async fn connected_count(&self) -> usize {
        self.connections.read().await.len()
    }

    /// Stores `sample` as the latest of `sid`, but only for the stream that owns the
    /// registration: `generation` must be the one `sid` is registered with right now. A replaced
    /// stream (the old one, in the window before its cancel is noticed, or a duplicate the flap
    /// breaker did not evict) finds another generation and changes nothing, and so does a stream
    /// that has ended (its sample would be left behind for ever: nothing removes it). Returns
    /// whether the sample was stored; the caller publishes it to Redis and NATS only then
    /// (VEZHA-175, VEZHA-200 part 1).
    ///
    /// The check and the write happen under one hold of the `connections` READ lock (then
    /// `latest_telemetry`: the lock order), so a registration cannot replace the stream between
    /// the two, and neither can [`AgentHub::deregister_if_current`].
    pub async fn store_telemetry(
        &self,
        sid: Uuid,
        generation: StreamGeneration,
        sample: grpc::TelemetrySample,
    ) -> bool {
        let connections = self.connections.read().await;
        if connections
            .get(&sid)
            .is_none_or(|current| current.generation != generation)
        {
            return false;
        }
        // TEST ONLY: a scheduling point between the check and the write, inside the critical
        // section (the read lock is held, so no registration can run in between). It gives the
        // stress test of VEZHA-175 a window to hit if the check and the write were ever split
        // across two lock holds, and a test can park the store here (`gate_stores`) to run the
        // steps of that race one at a time.
        #[cfg(test)]
        {
            tokio::task::yield_now().await;
            let gate = self
                .store_gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
        }
        self.latest_telemetry.write().await.insert(sid, sample);
        true
    }

    /// TEST ONLY (VEZHA-175): parks every `store_telemetry` that has passed its generation check
    /// (and, in a correct hub, holds the `connections` read lock) until the returned `Notify` is
    /// notified, once per parked store; [`AgentHub::ungate_stores`] removes the gate.
    #[cfg(test)]
    pub(crate) fn gate_stores(&self) -> Arc<tokio::sync::Notify> {
        let gate = Arc::new(tokio::sync::Notify::new());
        *self
            .store_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(gate.clone());
        gate
    }

    /// TEST ONLY (VEZHA-175): removes the gate of [`AgentHub::gate_stores`].
    #[cfg(test)]
    pub(crate) fn ungate_stores(&self) {
        *self
            .store_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// TEST ONLY (VEZHA-247): arms a one-shot gate at `step`: the next tunnel step that gets there
    /// parks until the returned gate is released (that step consumes the arming).
    #[cfg(test)]
    pub(crate) fn gate_tunnel_step(&self, step: TunnelStep) -> Arc<TunnelGate> {
        let gate = Arc::new(TunnelGate::default());
        self.tunnel_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((step, gate.clone()));
        gate
    }

    /// TEST ONLY (VEZHA-247): the park of [`AgentHub::gate_tunnel_step`] (no lock is held across it).
    #[cfg(test)]
    async fn pass_tunnel_gate(&self, step: TunnelStep) {
        let gate = {
            let mut gates = self
                .tunnel_gates
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            gates
                .iter()
                .position(|(armed, _)| *armed == step)
                .map(|at| gates.remove(at).1)
        };
        if let Some(gate) = gate {
            gate.reached.notify_one();
            gate.release.notified().await;
        }
    }

    pub async fn latest_telemetry(&self, sid: Uuid) -> Option<grpc::TelemetrySample> {
        self.latest_telemetry.read().await.get(&sid).cloned()
    }

    pub async fn send_command(
        &self,
        server_id: Uuid,
        cmd_type: i32,
        params: HashMap<String, String>,
    ) -> Result<grpc::CommandResult, String> {
        let command_id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        // Scope-key: bind the waiter to the server_id we're sending the
        // command to. `deliver_command_result` rejects results whose
        // inbound agent doesn't match. It is also bound to the generation of the stream the
        // command goes to (VEZHA-248), read under the same `connections` lock as the sender,
        // so the end of that stream drops it (`fail_command_waiters`).
        let (generation, agent_tx) = {
            let conns = self.connections.read().await;
            let registration = conns
                .get(&server_id)
                .ok_or_else(|| HUB_NOT_CONNECTED.to_string())?;
            self.command_waiters
                .write()
                .await
                .insert(command_id.clone(), (server_id, registration.generation, tx));
            (registration.generation, registration.tx.clone())
        };
        let payload = grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: command_id.clone(),
            command_type: cmd_type,
            params,
        });
        // (a full channel makes this wait for at most the bound of `send_bounded`: a stuck agent
        // fails the caller and loses its registration, which also fails this command's waiter)
        if let Err(e) = self
            .send_to_agent(server_id, generation, &agent_tx, payload)
            .await
        {
            self.command_waiters.write().await.remove(&command_id);
            return Err(e);
        }
        self.await_result(&command_id, rx).await
    }

    pub async fn fire_command(
        &self,
        server_id: Uuid,
        cmd_type: i32,
        params: HashMap<String, String>,
    ) -> Result<(), String> {
        let payload = grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: Uuid::new_v4().to_string(),
            command_type: cmd_type,
            params,
        });
        self.send_payload(server_id, payload).await
    }

    /// Sends the start (or stop) command of a tunnel to the agent that runs it (VEZHA-199 TL).
    ///
    /// A start command sent with [`AgentHub::fire_command`] goes to whichever stream is
    /// registered when it is sent, and the tunnel is recorded with the generation of the stream
    /// registered when it was opened. When a newer stream registered in between, the command
    /// started a shell on the NEW stream, for a tunnel that is closed (or about to be): an
    /// orphaned shell until that stream ends. This sends to the registered generation of the
    /// tunnel or to nobody: the generation is compared with the registration's under the same
    /// `connections` read lock that the sender is taken from, so it does not depend on the
    /// tunnel's flag having been set already (the sweep that sets it runs after the newer
    /// registration is visible).
    pub async fn fire_command_on_tunnel(
        &self,
        tunnel: &TunnelGuard,
        cmd_type: i32,
        params: HashMap<String, String>,
    ) -> Result<(), String> {
        let Some(generation) = tunnel.generation else {
            return Err(HUB_NOT_CONNECTED.to_string());
        };
        let tx = self
            .connections
            .read()
            .await
            .get(&tunnel.server_id)
            .filter(|registration| registration.generation == generation)
            .map(|registration| registration.tx.clone())
            .ok_or_else(|| "The agent stream that owns the tunnel has ended".to_string())?;
        #[cfg(test)]
        self.pass_tunnel_gate(TunnelStep::BeforeStartSend).await;
        let payload = grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: Uuid::new_v4().to_string(),
            command_type: cmd_type,
            params,
        });
        // the `connections` lock is not held here (see `sender_of`)
        self.send_bounded(
            tunnel.server_id,
            generation,
            &tx,
            Ok(grpc::ServerToAgent {
                payload: Some(payload),
            }),
        )
        .await
    }

    pub async fn send_terminal_data(
        &self,
        server_id: Uuid,
        session_id: &str,
        data: Vec<u8>,
        action: i32,
    ) -> Result<(), String> {
        check_tunnel_frame_size(data.len())?;
        let td = grpc::TerminalData {
            session_id: session_id.to_string(),
            data,
            action,
            ..Default::default()
        };
        let payload = grpc::server_to_agent::Payload::TerminalData(td);
        self.send_payload(server_id, payload).await
    }

    pub async fn send_vnc_data(
        &self,
        server_id: Uuid,
        session_id: &str,
        data: Vec<u8>,
        action: i32,
    ) -> Result<(), String> {
        check_tunnel_frame_size(data.len())?;
        let vd = grpc::VncData {
            session_id: session_id.to_string(),
            data,
            action,
        };
        let payload = grpc::server_to_agent::Payload::VncData(vd);
        self.send_payload(server_id, payload).await
    }

    /// Insert `tx` and hand back an RAII guard. Drop the guard (normally,
    /// or via panic unwind) and the session entry is removed without any
    /// explicit `deregister_tunnel` call. This is the preferred entry
    /// point for new code paths — it prevents a panic in the middle of a
    /// terminal/VNC/exec relay loop from leaking the entry forever.
    ///
    /// `server_id` binds the session to the agent it was opened for
    /// (TASK-039-B). `deliver_tunnel_data` drops bytes from any other
    /// agent.
    ///
    /// The tunnel is recorded with the generation of the stream `server_id` is registered
    /// with right now (VEZHA-199): when that stream ends the hub drops `tx` and the relay
    /// loop ends. The generation is read and the entry inserted under one hold of the
    /// `tunnel_senders` write lock (then `connections` read: the lock order), so a stream
    /// that ends meanwhile either has its end sweep this entry or is not the generation
    /// recorded; no entry can be added to a generation after its sweep.
    ///
    /// When no stream is registered for `server_id` there is nothing for the session to run
    /// on: nothing is recorded, `tx` is dropped (the receiver reads closed at once) and the
    /// guard reports [`TunnelGuard::agent_stream_ended`]. The callers check `is_online`
    /// first; this is the race where the stream ended in between.
    ///
    /// (TEST ONLY since VEZHA-175: the three tunnel kinds of `main.rs` register through
    /// [`AgentHub::register_tunnel_with_stop`], and a source pin keeps it that way. This form,
    /// with no stop command, is what the tests that do not look at stops use.)
    #[cfg(test)]
    pub async fn register_tunnel_guarded(
        &self,
        server_id: Uuid,
        session_id: String,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> TunnelGuard {
        self.register_tunnel_with_stop(server_id, session_id, tx, None)
            .await
    }

    /// [`AgentHub::register_tunnel_guarded`] for a tunnel whose agent-side session the hub
    /// stops itself when it closes the tunnel of a replaced stream (VEZHA-175):
    /// `stop_cmd` is the command type that stops it (the `session_id` parameter names it).
    pub async fn register_tunnel_with_stop(
        &self,
        server_id: Uuid,
        session_id: String,
        tx: mpsc::Sender<Vec<u8>>,
        stop_cmd: Option<i32>,
    ) -> TunnelGuard {
        let stream_ended = Arc::new(AtomicBool::new(false));
        let stall = Arc::new(StallSignal::default());
        let input_mode = Arc::new(AtomicU8::new(0));
        let recorded;
        {
            // order: tunnel_senders, then connections
            let mut tunnels = self.tunnel_senders.write().await;
            #[cfg(test)]
            self.pass_tunnel_gate(TunnelStep::BeforeGenerationRead)
                .await;
            let generation = self
                .connections
                .read()
                .await
                .get(&server_id)
                .map(|registration| registration.generation);
            // TEST ONLY: a scheduling point between reading the generation and inserting the
            // entry, inside the critical section (the `tunnel_senders` write lock is held, so
            // nothing can run between the two). It gives the stress test of VEZHA-199 a window
            // to hit if the read and the insert were ever split across two lock holds.
            #[cfg(test)]
            {
                tokio::task::yield_now().await;
                self.pass_tunnel_gate(TunnelStep::AfterGenerationRead).await;
            }
            recorded = generation;
            match generation {
                Some(generation) => {
                    tunnels.insert(
                        session_id.clone(),
                        TunnelEntry {
                            server_id,
                            generation,
                            tx,
                            stream_ended: stream_ended.clone(),
                            stall: stall.clone(),
                            stop_cmd,
                            kind: TunnelKind::from_stop_cmd(stop_cmd),
                            input_mode: input_mode.clone(),
                        },
                    );
                }
                None => {
                    stream_ended.store(true, Ordering::SeqCst);
                    warn!(
                        %server_id, %session_id,
                        "tunnel registered while no agent stream is registered for the server; not recorded",
                    );
                }
            }
        }
        TunnelGuard {
            senders: self.tunnel_senders.clone(),
            session_id,
            stream_ended,
            stall,
            server_id,
            generation: recorded,
            input_mode,
        }
    }

    /// Records the tunnel session a `vezha.tunnel.<server>.to-agent.<session>.start-*` message
    /// opened for `server_id` (VEZHA-174), so that the agent-to-NATS direction can tell the
    /// agent's own session from one it only names ([`AgentHub::route_agent_tunnel_frame`]).
    /// The generation is read and the entry inserted under one hold of the `nats_sessions`
    /// write lock (then `connections` read), as [`AgentHub::register_tunnel_with_stop`] does,
    /// so a stream that ends meanwhile either has its sweep take this entry or is not the
    /// generation recorded. A session id already recorded for another server is not taken over.
    pub(crate) async fn record_nats_session(
        &self,
        server_id: Uuid,
        session_id: &str,
    ) -> NatsSessionRecord {
        let usable = !session_id.is_empty()
            && session_id.len() <= NATS_SESSION_ID_MAX
            && session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !usable {
            return NatsSessionRecord::Invalid;
        }
        let mut sessions = self.nats_sessions.write().await;
        match sessions.get(session_id) {
            Some(session) if session.server_id != server_id => {
                return NatsSessionRecord::Conflict;
            }
            // a repeated start of a recorded pair is never refused by the cap (it is not a new
            // session); anything else is counted per server. A start is rare (a person opened a
            // session), so the scan under the lock costs nothing on the frame path.
            Some(_) => {}
            None => {
                let open = sessions
                    .values()
                    .filter(|session| session.server_id == server_id)
                    .count();
                if open >= NATS_SESSIONS_PER_SERVER_MAX {
                    return NatsSessionRecord::LimitReached;
                }
            }
        }
        let generation = self
            .connections
            .read()
            .await
            .get(&server_id)
            .map(|registration| registration.generation);
        let Some(generation) = generation else {
            return NatsSessionRecord::Offline;
        };
        sessions.insert(
            session_id.to_string(),
            NatsSession {
                server_id,
                generation,
                input_mode: AtomicU8::new(0),
                reported_mode: AtomicU8::new(0),
            },
        );
        NatsSessionRecord::Recorded
    }

    /// Forgets the NATS tunnel session `session_id` of `server_id` (its stop message). Another
    /// server's entry of that id is left alone.
    pub(crate) async fn forget_nats_session(&self, server_id: Uuid, session_id: &str) {
        let mut sessions = self.nats_sessions.write().await;
        if sessions
            .get(session_id)
            .is_some_and(|session| session.server_id == server_id)
        {
            sessions.remove(session_id);
        }
    }

    /// TEST ONLY (VEZHA-174): how many NATS tunnel sessions the hub records (a leak shows as a
    /// count that does not return to zero).
    #[cfg(test)]
    pub(crate) async fn nats_session_count(&self) -> usize {
        self.nats_sessions.read().await.len()
    }

    /// Decides what happens to a tunnel frame the agent behind `from_server_id` sent for
    /// `session_id` when NATS is on (VEZHA-174): published on `vezha.tunnel-out.*` only if the
    /// session is one a browser on another node opened for THIS agent. The hub path
    /// ([`AgentHub::deliver_tunnel_data`]) checks the owner of its own sessions; this is the same
    /// check for the sessions of the NATS path, which the hub never saw. A refused frame is
    /// counted and logged WITHOUT its payload (the session id is bounded and quoted: the agent
    /// names it). The frame must also come from the STREAM the session was started on
    /// (`from_generation`, VEZHA-249): a refused duplicate stream of the same server id, or a
    /// replaced one that is still open, is dropped and counted, never published.
    pub(crate) async fn route_agent_tunnel_frame(
        &self,
        session_id: &str,
        from_server_id: Uuid,
        from_generation: StreamGeneration,
        kind: &str,
        payload_len: usize,
    ) -> TunnelFrameRoute {
        let recorded = self
            .nats_sessions
            .read()
            .await
            .get(session_id)
            .map(|session| (session.server_id, session.generation));
        match recorded {
            Some((owner, generation))
                if owner == from_server_id && generation == from_generation =>
            {
                return TunnelFrameRoute::Publish;
            }
            Some((owner, generation)) if owner == from_server_id => {
                if let Some(suppressed) = self.agent_frames.note_stale_generation_tunnel_frame() {
                    warn!(
                        %from_server_id, from_generation, session_generation = generation,
                        kind, payload_len, suppressed,
                        session_id = ?log_session_id(session_id),
                        "tunnel frame from a stream that does not own the session; not published on NATS",
                    );
                }
                return TunnelFrameRoute::Refused;
            }
            Some((owner, _)) => {
                let total = self
                    .tunnel_relay
                    .refused_foreign
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if let Some(suppressed) = self
                    .tunnel_relay
                    .log_foreign
                    .permit(std::time::Instant::now())
                {
                    warn!(
                        %from_server_id, owner = %owner, kind, payload_len, total, suppressed,
                        session_id = ?log_session_id(session_id),
                        "tunnel frame names a session of another server; not published on NATS",
                    );
                }
                return TunnelFrameRoute::Refused;
            }
            None => {}
        }
        if self.tunnel_senders.read().await.contains_key(session_id) {
            return TunnelFrameRoute::HubOnly;
        }
        let total = self
            .tunnel_relay
            .refused_unknown
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        debug!(
            %from_server_id, kind, payload_len, total,
            session_id = ?log_session_id(session_id),
            "tunnel frame names no session opened for this agent; not published on NATS",
        );
        TunnelFrameRoute::Refused
    }

    /// The consumer side (VEZHA-174): should the browser node of the NATS tunnel session
    /// `session_id`, opened for `expected_server`, relay this `vezha.tunnel-out.*` message to its
    /// socket? The node knows which server it opened the session for (the id it put in the start
    /// message); the ingress node names the agent the frame came from in the subject,
    /// `vezha.tunnel-out.<session>.<kind>.<server id>`, so a message whose owner is another
    /// server, or whose subject has another shape, is dropped (counted, logged without its
    /// payload).
    ///
    /// A subject WITHOUT an owner, `vezha.tunnel-out.<session>.<kind>` (an ingress node of the
    /// previous version, or a test publisher), is relayed and counted as legacy unless
    /// [`AgentHub::set_tunnel_out_requires_owner`] (`VEZHA_TUNNEL_OUT_REQUIRE_OWNER`) is on.
    /// Who may publish on NATS at all is VEZHA-210's question: the owner in the subject is as
    /// forgeable as any other part of an unauthenticated message.
    pub(crate) fn admit_tunnel_out(
        &self,
        subject: &str,
        session_id: &str,
        expected_server: Uuid,
        payload_len: usize,
    ) -> bool {
        let (kind, owner) = split_tunnel_out_subject(subject, session_id);
        let counters = &self.tunnel_relay;
        let malformed = kind.is_empty() || owner.is_some_and(|o| o.is_empty() || o.contains('.'));
        if malformed {
            let total = counters.out_malformed.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(suppressed) = counters.log_out.permit(std::time::Instant::now()) {
                warn!(
                    %expected_server, payload_len, total, suppressed,
                    "tunnel-out message with a malformed subject; not relayed to the browser",
                );
            }
            return false;
        }
        let Some(owner) = owner else {
            if self.tunnel_out_requires_owner.load(Ordering::Relaxed) {
                let total = counters
                    .out_unattributed_refused
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if let Some(suppressed) = counters.log_out.permit(std::time::Instant::now()) {
                    warn!(
                        %expected_server, payload_len, total, suppressed,
                        "tunnel-out message names no owner and owners are required; not relayed to the browser",
                    );
                }
                return false;
            }
            counters.out_legacy_accepted.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        match Uuid::parse_str(owner) {
            Ok(owner_id) if owner_id == expected_server => true,
            Ok(owner_id) => {
                let total = counters.out_wrong_owner.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(suppressed) = counters.log_out.permit(std::time::Instant::now()) {
                    warn!(
                        %expected_server, claimed_owner = %owner_id, payload_len, total, suppressed,
                        "tunnel-out message names another server than the session's; not relayed to the browser",
                    );
                }
                false
            }
            Err(_) => {
                let total = counters.out_malformed.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(suppressed) = counters.log_out.permit(std::time::Instant::now()) {
                    warn!(
                        %expected_server, payload_len, total, suppressed,
                        "tunnel-out message names an owner that is not a server id; not relayed to the browser",
                    );
                }
                false
            }
        }
    }

    /// What the browser node does with one `vezha.tunnel-out.<session>.>` message (VEZHA-174,
    /// VEZHA-240): [`AgentHub::admit_tunnel_out`] decides whether the sender is the session's
    /// agent, and only an ADMITTED message of kind `closed` ([`TUNNEL_OUT_CLOSED_KIND`]) means that
    /// its stream ended. A `closed` message that names NO owner is ignored whatever the switch
    /// `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` says: a payload frame without an owner is only a frame
    /// of an older ingress node (and an older node never publishes `closed`), but closing is
    /// destructive, so nothing that cannot say who it is may close a session. A `closed` of another
    /// owner is refused (and counted) by the owner gate like any frame. The body is not read: a
    /// `closed` message is never a payload.
    pub(crate) fn classify_tunnel_out(
        &self,
        subject: &str,
        session_id: &str,
        expected_server: Uuid,
        payload_len: usize,
    ) -> TunnelOutVerdict {
        let (kind, owner) = split_tunnel_out_subject(subject, session_id);
        // (VEZHA-147: an `ended` message closes as well, so it needs its owner just the same)
        if (kind == TUNNEL_OUT_CLOSED_KIND || kind == TUNNEL_OUT_ENDED_KIND) && owner.is_none() {
            let counters = &self.tunnel_relay;
            let total = counters
                .out_closed_unattributed_ignored
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            if let Some(suppressed) = counters.log_out.permit(std::time::Instant::now()) {
                warn!(
                    %expected_server, payload_len, total, suppressed,
                    "tunnel-out closed message names no owner; ignored (closing needs the owner)",
                );
            }
            return TunnelOutVerdict::Refused;
        }
        if !self.admit_tunnel_out(subject, session_id, expected_server, payload_len) {
            TunnelOutVerdict::Refused
        } else if kind == TUNNEL_OUT_CLOSED_KIND {
            TunnelOutVerdict::Closed
        } else if kind == TUNNEL_OUT_ENDED_KIND {
            TunnelOutVerdict::Ended
        } else {
            TunnelOutVerdict::Payload
        }
    }

    /// TEST ONLY: requires (or stops requiring) an owner in `vezha.tunnel-out.*` subjects
    /// ([`AgentHub::admit_tunnel_out`]; production reads `VEZHA_TUNNEL_OUT_REQUIRE_OWNER` once).
    #[cfg(test)]
    pub(crate) fn set_tunnel_out_requires_owner(&self, required: bool) {
        self.tunnel_out_requires_owner
            .store(required, Ordering::Relaxed);
    }

    /// TEST ONLY: what the NATS tunnel ownership checks did so far (VEZHA-174).
    #[cfg(test)]
    pub(crate) fn tunnel_relay_stats(&self) -> TunnelRelayStats {
        let c = &self.tunnel_relay;
        TunnelRelayStats {
            published: c.published.load(Ordering::Relaxed),
            refused_foreign: c.refused_foreign.load(Ordering::Relaxed),
            refused_unknown: c.refused_unknown.load(Ordering::Relaxed),
            start_refused: c.start_refused.load(Ordering::Relaxed),
            out_wrong_owner: c.out_wrong_owner.load(Ordering::Relaxed),
            out_malformed: c.out_malformed.load(Ordering::Relaxed),
            out_unattributed_refused: c.out_unattributed_refused.load(Ordering::Relaxed),
            out_legacy_accepted: c.out_legacy_accepted.load(Ordering::Relaxed),
            closed_published: c.closed_published.load(Ordering::Relaxed),
            out_closed_unattributed_ignored: c
                .out_closed_unattributed_ignored
                .load(Ordering::Relaxed),
            stalled_closed: c.stalled_closed.load(Ordering::Relaxed),
            nats_publish_dropped: c.nats_publish_dropped.load(Ordering::Relaxed),
            redis_publish_dropped: c.redis_publish_dropped.load(Ordering::Relaxed),
        }
    }

    /// Records the ingest mode gate of the stream `generation` of `sid` (VEZHA-160), replacing
    /// the one of an older stream of the same server. A gate is never replaced by the one of an
    /// OLDER generation (VEZHA-160 QA): `register_relaying` awaits after it hands the generation
    /// out, so the task of an older stream can come here after the newer stream has bound its
    /// own, and the newer stream would be left with no gate (it reads as Active, whatever the
    /// policy it is told).
    fn bind_ingest_gate(&self, sid: Uuid, generation: StreamGeneration, gate: Arc<IngestGate>) {
        let mut gates = self
            .ingest_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if gates.get(&sid).is_some_and(|(g, _)| *g > generation) {
            return;
        }
        gates.insert(sid, (generation, gate));
    }

    /// Forgets the gate of the stream `generation` of `sid` when it is still the recorded one (a
    /// newer stream's gate stays).
    fn unbind_ingest_gate(&self, sid: Uuid, generation: StreamGeneration) {
        let mut gates = self
            .ingest_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if gates.get(&sid).is_some_and(|(g, _)| *g == generation) {
            gates.remove(&sid);
        }
    }

    /// Why the telemetry of the stream `generation` of `sid` must be dropped, `None` while the
    /// mode the hub recorded for it is Active (or none is recorded).
    fn ingest_drop_reason(
        &self,
        sid: Uuid,
        generation: StreamGeneration,
    ) -> Option<crate::metrics::IngestDropReason> {
        self.ingest_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&sid)
            .filter(|(g, _)| *g == generation)
            .and_then(|(_, gate)| gate.dropping())
    }

    /// True while the ingress stream of `server_id` on this node is decided Ignore with the reason
    /// IP_MISMATCH (VEZHA-1 TL review, F1: the admin servers list shows it). It is the live state
    /// of the stream's gate: it follows every policy the stream is told, and it is gone when the
    /// stream closes (the gate is unbound), so a server with no stream here is `false`. Like the
    /// session flags of the same row it is the view of THIS node.
    pub(crate) fn ip_mismatch_ignored_of(&self, server_id: Uuid) -> bool {
        self.ingest_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&server_id)
            .is_some_and(|(_, gate)| gate.ip_mismatch_ignored())
    }

    /// The counter of the telemetry dropped for a stream that is not Active (VEZHA-160); a clone
    /// shares the counts (the `/metrics` registry is built with one).
    pub(crate) fn ingest_mode_drops(&self) -> crate::metrics::IngestModeDrops {
        self.ingest_mode_drops.clone()
    }

    /// TEST ONLY: how many streams have a recorded ingest gate (VEZHA-160 QA: none is left once the
    /// streams are gone).
    #[cfg(test)]
    pub(crate) fn ingest_gates_len(&self) -> usize {
        self.ingest_gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// TEST ONLY: what the telemetry ingress validation dropped so far (VEZHA-172).
    #[cfg(test)]
    pub(crate) fn telemetry_ingest_stats(&self) -> TelemetryIngestStats {
        self.telemetry_ingest.stats()
    }

    async fn send_payload(
        &self,
        server_id: Uuid,
        payload: grpc::server_to_agent::Payload,
    ) -> Result<(), String> {
        let (generation, tx) = self
            .sender_of(server_id)
            .await
            .ok_or_else(|| HUB_NOT_CONNECTED.to_string())?;
        self.send_to_agent(server_id, generation, &tx, payload)
            .await
    }

    /// Sends `payload` on the channel of the agent stream `generation` of `server_id`. The
    /// `connections` lock is not held here: a full channel makes this wait, for at most the bound
    /// of `send_bounded`.
    async fn send_to_agent(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        tx: &AgentTx,
        payload: grpc::server_to_agent::Payload,
    ) -> Result<(), String> {
        let msg = grpc::ServerToAgent {
            payload: Some(payload),
        };
        self.send_bounded(server_id, generation, tx, Ok(msg)).await
    }

    /// The ONE way a message goes into an agent's outbound channel from a caller that is not the
    /// agent's own stream (VEZHA-200): `try_send`, which is all the healthy case costs (no timer);
    /// when the channel is full, a wait for ONE free slot of at most
    /// [`AgentHub::agent_send_timeout`] ([`AGENT_SEND_TIMEOUT`] by default). A slot that frees
    /// inside the bound means the agent is reading (however slowly): the message goes in and the
    /// stream stays. Past it the agent has not taken a message for the whole bound (it answers
    /// the h2 pings and has stopped reading its stream): the call fails with
    /// [`AGENT_STUCK_ERROR`] and THAT stream's registration is dropped
    /// ([`AgentHub::evict_stuck_stream`]), so that every later caller fails at once instead of
    /// waiting a bound each. A channel whose receiver is gone fails as it always did
    /// (`Send to agent failed`). `send_timeout` is cancel safe: a caller that is dropped while
    /// it waits sends nothing and evicts nothing.
    ///
    /// The bound is the channel's, not the caller's: callers queue for slots in order, so with
    /// several waiting the last one waits for as many slots as there are callers ahead of it.
    /// When a wait times out and another caller's send got in during it
    /// ([`Registration::progress`]) the agent IS reading, only slower than this caller's place in
    /// the queue allows: the wait starts again instead of the stream being dropped. It ends for
    /// good when the message gets in, or when a whole bound passes in which no send got in.
    ///
    /// No hub lock is held while waiting (the sender was cloned out under the `connections` read
    /// lock and that lock released: see [`AgentHub::sender_of`]), and the eviction takes
    /// `connections` and the locks after it in the hub's lock order.
    async fn send_bounded(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        tx: &AgentTx,
        message: Result<grpc::ServerToAgent, Status>,
    ) -> Result<(), String> {
        let mut message = match tx.try_send(message) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(HUB_SEND_FAILED.to_string());
            }
            Err(mpsc::error::TrySendError::Full(message)) => message,
        };
        // the channel is full: the rare path, which may take the read lock for a moment (nothing
        // else is held). `None`: the registration is not this stream's any more (replaced or
        // ended): the wait is bounded all the same, and there is nothing to drop at its end.
        let progress = self
            .connections
            .read()
            .await
            .get(&server_id)
            .filter(|current| current.generation == generation)
            .map(|current| current.progress.clone());
        loop {
            let seen = progress.as_ref().map(|count| count.load(Ordering::SeqCst));
            match tx.send_timeout(message, self.agent_send_timeout()).await {
                Ok(()) => {
                    if let Some(count) = &progress {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    return Ok(());
                }
                Err(mpsc::error::SendTimeoutError::Closed(_)) => {
                    return Err(HUB_SEND_FAILED.to_string());
                }
                Err(mpsc::error::SendTimeoutError::Timeout(returned)) => {
                    let moved = progress
                        .as_ref()
                        .is_some_and(|count| Some(count.load(Ordering::SeqCst)) != seen);
                    if moved {
                        message = returned;
                        continue;
                    }
                    self.evict_stuck_stream(server_id, generation).await;
                    return Err(AGENT_STUCK_ERROR.to_string());
                }
            }
        }
    }

    /// The bound of the wait for room in an agent's channel (see [`AGENT_SEND_TIMEOUT`]).
    pub(crate) fn agent_send_timeout(&self) -> StdDuration {
        StdDuration::from_millis(self.agent_send_timeout_ms.load(Ordering::Relaxed))
    }

    /// TEST ONLY (VEZHA-200): the bound of the wait for room in an agent's channel for this hub.
    #[cfg(test)]
    pub(crate) fn set_agent_send_timeout(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.agent_send_timeout_ms.store(millis, Ordering::Relaxed);
    }

    /// TEST ONLY (VEZHA-200): how many messages more the channel of the stream `server_id` is
    /// registered with takes before it is full (`None`: nobody is registered).
    #[cfg(test)]
    pub(crate) async fn agent_channel_room(&self, server_id: Uuid) -> Option<usize> {
        self.connections
            .read()
            .await
            .get(&server_id)
            .map(|registration| registration.tx.capacity())
    }

    /// TEST ONLY (VEZHA-200): the stream task of the agent panics while it handles its next
    /// telemetry sample.
    #[cfg(test)]
    pub(crate) fn panic_on_next_telemetry(&self) {
        self.panic_on_telemetry.store(true, Ordering::SeqCst);
    }

    /// Drops the registration of the stream `generation` of `server_id` because a send to it
    /// found its channel full for the whole bound (VEZHA-200): the stream's read loop is
    /// cancelled (the stream task then ends and runs its cleanup, as for an evicted stream), and
    /// the registration, its sample and its tunnels go NOW, by the same generation-checked
    /// removal as the stream's own cleanup ([`AgentHub::end_registration`]), so the server shows
    /// offline and the callers that come next fail without waiting. No notice is queued for the
    /// stream (its channel is full, that is the point). Idempotent by generation: many callers
    /// time out together, and the stream's own cleanup runs after this; whoever is second finds
    /// another generation or nothing and changes nothing. A stream that has been replaced or has
    /// ended meanwhile is left alone: only the CURRENT registration is the stuck one.
    ///
    /// What the agent does next is its own: the real agent notices when its h2 stream ends (the
    /// stream task ending drops the request half and every sender of the response) or when it
    /// reads again, and reconnects after its fixed 5 s as a first registration.
    async fn evict_stuck_stream(&self, server_id: Uuid, generation: StreamGeneration) {
        let current = self
            .connections
            .read()
            .await
            .get(&server_id)
            .filter(|current| current.generation == generation)
            .map(|current| (current.cancel.clone(), current.nats.clone()));
        let Some((cancel, nats)) = current else {
            return;
        };
        warn!(
            %server_id, generation,
            timeout_ms = self.agent_send_timeout_ms.load(Ordering::Relaxed),
            "agent stream dropped: a send to it found its channel full for the whole bound (the \
             agent answers the transport's pings and has stopped reading its stream)",
        );
        cancel.cancel();
        // the NATS client of the stream's own task (kept in its registration) so that the browser
        // node of a NATS-relayed session of this stream is told it closed (VEZHA-240), as by the
        // stream's own cleanup; no hub lock is held
        self.end_registration(server_id, generation, &nats).await;
    }

    /// The outbound sender of the stream `server_id` is registered with, and its generation,
    /// cloned out so that the `connections` lock is released before anything is sent. A send
    /// waits when the agent's channel is full (an agent that stopped reading its stream); holding
    /// the read lock across that wait made the first writer (any `register`, from any agent) wait
    /// behind it and every later reader (`is_online`, every other send) behind that writer,
    /// so one stuck agent froze the hub for all servers.
    async fn sender_of(&self, server_id: Uuid) -> Option<(StreamGeneration, AgentTx)> {
        self.connections
            .read()
            .await
            .get(&server_id)
            .map(|registration| (registration.generation, registration.tx.clone()))
    }

    /// Drops the senders of the command waiters that were registered for stream `generation` of
    /// `server_id` (VEZHA-248): each caller gets [`COMMAND_WAITER_DROPPED`] from
    /// [`AgentHub::await_result`] at once. Called when that stream ended, was evicted or was
    /// replaced, after `connections` is released. Only that generation: the waiters of a newer
    /// stream of the same server, and of other servers, stay. A result that arrives later finds
    /// no entry and is counted as one nobody waits for. Returns how many were dropped.
    async fn fail_command_waiters(&self, server_id: Uuid, generation: StreamGeneration) -> usize {
        let mut waiters = self.command_waiters.write().await;
        let before = waiters.len();
        waiters
            .retain(|_, (server, recorded, _)| !(*server == server_id && *recorded == generation));
        before - waiters.len()
    }

    async fn await_result(
        &self,
        command_id: &str,
        rx: oneshot::Receiver<grpc::CommandResult>,
    ) -> Result<grpc::CommandResult, String> {
        let res = tokio::time::timeout(StdDuration::from_secs(30), rx).await;
        self.command_waiters.write().await.remove(command_id);
        match res {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(_)) => Err(COMMAND_WAITER_DROPPED.to_string()),
            Err(_) => Err(HUB_COMMAND_TIMED_OUT.to_string()),
        }
    }

    /// Deliver a CommandResult back to the waiter — but only if the
    /// inbound agent (`from_server_id`) is the same one we sent the
    /// command to. Mismatch is logged and dropped; without this check
    /// any agent could poison another server's command result by
    /// echoing back a guessed/observed command_id. The waiter's
    /// `await_result` then times out, which is the right outcome —
    /// the legitimate target agent will deliver later, or the call
    /// times out cleanly.
    async fn deliver_command_result(
        &self,
        command_id: &str,
        result: grpc::CommandResult,
        from_server_id: Uuid,
    ) {
        let mut waiters = self.command_waiters.write().await;
        match waiters.get(command_id) {
            Some((expected, _, _)) if *expected == from_server_id => {
                if let Some((_, _, tx)) = waiters.remove(command_id) {
                    let _ = tx.send(result);
                }
            }
            Some((expected, _, _)) => {
                // counted, and one line a second (QA of VEZHA-173)
                if let Some(suppressed) = self.agent_frames.note_wrong_server_command_result() {
                    warn!(
                        %command_id, %from_server_id, expected = %expected, suppressed,
                        "command_result from wrong server_id; dropping",
                    );
                }
            }
            None => {
                // Either timed out / cancelled, or never registered: dropped, COUNTED (VEZHA-173)
                self.agent_frames.note_unmatched_command_result();
            }
        }
    }

    /// Deliver tunnel bytes — same scope check as command results.
    /// A docker-exec or terminal session_id learned by another agent
    /// can't be used to inject keystroke output into the legitimate
    /// session.
    ///
    /// THE WAIT FOR ROOM IS BOUNDED (VEZHA-241): this runs on the agent's own stream task, so a
    /// browser that stopped reading (a full channel, 8 MiB in production) would otherwise stop
    /// that agent's telemetry, command results and the cleanup at the end of its stream for as
    /// long as the browser stays stalled. A frame that finds the channel full waits for room, at
    /// most [`AgentHub::tunnel_send_timeout`] ([`TUNNEL_SEND_TIMEOUT`] by default): a consumer
    /// that is slow but reading frees a slot within that (the relay's send completes as the
    /// socket takes the bytes, see `browser_socket.rs`) and keeps its tunnel, the burst
    /// backpressure of the 8 MiB buffer is unchanged. One that does not is cut off: THAT tunnel
    /// is closed ([`AgentHub::close_stalled_tunnel`]), the frame that found no room is dropped
    /// with it, and the stream goes on.
    ///
    /// The other tunnels of the same agent that had frames queued when the wait began and had
    /// none taken by the end of it are closed in the same breath ("companions"): this task is the
    /// only sender into any of them and it was right here, so a channel that holds as much as it
    /// did has not had one frame read for the whole bound. That is the very test the frame that
    /// waited failed. Without it every stalled tunnel of an agent would cost its stream one
    /// bound in turn (4 stalled browsers: 16 s before the agent's other traffic moved).
    ///
    /// THE STREAM MUST OWN THE SESSION (VEZHA-249): `from_generation` is the generation of the
    /// stream the frame came in on and must equal the one the tunnel was registered for. A
    /// refused duplicate stream of the same server id (the flap breaker left it open) passes the
    /// server check and would otherwise feed a session it was never given; its frame is dropped
    /// and counted ([`AgentFrameCounters::note_stale_generation_tunnel_frame`]).
    pub(crate) async fn deliver_tunnel_data_from(
        &self,
        session_id: &str,
        data: Vec<u8>,
        from_server_id: Uuid,
        from_generation: StreamGeneration,
    ) {
        // The sender is cloned and the read lock released BEFORE the send waits for room
        // (VEZHA-199 QA): the end of a stream sweeps `tunnel_senders` under the WRITE lock
        // ([`AgentHub::close_tunnels_of`]), and a consumer that stopped reading (a full
        // channel) would otherwise hold that sweep, and with it every later reader of the
        // registry (any other agent's tunnel frames), behind its pending send. A clone of the
        // sender that outlives the sweep only delays the close of that one channel until the
        // pending send finishes, which it does as soon as its consumer reads again or goes, and
        // at the latest at the bound of VEZHA-241.
        let target = {
            let tunnels = self.tunnel_senders.read().await;
            match tunnels.get(session_id) {
                Some(tunnel)
                    if tunnel.server_id == from_server_id
                        && tunnel.generation == from_generation =>
                {
                    Some(TunnelHandle::of(session_id, tunnel))
                }
                Some(tunnel) if tunnel.server_id == from_server_id => {
                    if let Some(suppressed) = self.agent_frames.note_stale_generation_tunnel_frame()
                    {
                        warn!(
                            %session_id, %from_server_id, from_generation,
                            session_generation = tunnel.generation, suppressed,
                            "tunnel_data from a stream that does not own the session; dropping",
                        );
                    }
                    None
                }
                Some(tunnel) => {
                    // counted, and one line a second (QA of VEZHA-173)
                    if let Some(suppressed) = self.agent_frames.note_wrong_server_tunnel_frame() {
                        warn!(
                            %session_id, %from_server_id, expected = %tunnel.server_id, suppressed,
                            "tunnel_data from wrong server_id; dropping",
                        );
                    }
                    None
                }
                None => {
                    // no session of that id: dropped, COUNTED (VEZHA-173)
                    self.agent_frames.note_unrouted_tunnel_frame();
                    None
                }
            }
        };
        let Some(target) = target else { return };
        // room: the common case, no timer. A closed channel (the relay loop ended) takes nothing.
        let data = match target.tx.try_send(data) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
            Err(mpsc::error::TrySendError::Full(data)) => data,
        };
        // The wait begins: note which other tunnels of this agent hold frames, and how many
        // slots they have free now (see the companions above).
        let companions = self
            .companions_with_queued_frames(from_server_id, &target)
            .await;
        // No lock is held here. `send_timeout` is cancel safe (the frame is dropped when this
        // future is: the stream was evicted, or it ended).
        match target
            .tx
            .send_timeout(data, self.tunnel_send_timeout())
            .await
        {
            Ok(()) | Err(mpsc::error::SendTimeoutError::Closed(_)) => {}
            Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                self.close_stalled_tunnel(from_server_id, target).await;
                for companion in companions {
                    if !companion.tx.is_closed() && companion.tx.capacity() == companion.free {
                        self.close_stalled_tunnel(from_server_id, companion).await;
                    }
                }
            }
        }
    }

    /// Records the echo mode of the PTY of `session_id` that the agent reported in a `TerminalData`
    /// frame (VEZHA-205). The mode is the AGENT's: it is recorded only when the frame comes from
    /// the server the session was opened for AND from the stream the session was started on (the
    /// checks of [`AgentHub::deliver_tunnel_data_from`] and
    /// [`AgentHub::route_agent_tunnel_frame`]); a refused, stale or foreign stream records
    /// nothing (those frames are counted and logged by the byte path). Nothing a browser sends
    /// reaches here.
    ///
    /// A local session's entry is written (the relay's audit parser reads that cell); a
    /// NATS-relayed session of this agent is written in its record, and `Some(mode)` comes back
    /// when it CHANGED, so that the caller publishes it on `vezha.tunnel-mode.*` (only a change is
    /// published; an agent that never reports a mode never causes a message).
    pub(crate) async fn note_input_mode(
        &self,
        session_id: &str,
        from_server_id: Uuid,
        from_generation: StreamGeneration,
        mode: crate::terminal_audit_mode::InputMode,
    ) -> Option<crate::terminal_audit_mode::InputMode> {
        let value = mode.as_u8();
        {
            let sessions = self.nats_sessions.read().await;
            if let Some(session) = sessions.get(session_id) {
                let owns =
                    session.server_id == from_server_id && session.generation == from_generation;
                if owns {
                    session.reported_mode.store(value, Ordering::SeqCst);
                }
                return (owns && session.input_mode.swap(value, Ordering::SeqCst) != value)
                    .then_some(mode);
            }
        }
        let tunnels = self.tunnel_senders.read().await;
        if let Some(tunnel) = tunnels.get(session_id)
            && tunnel.server_id == from_server_id
            && tunnel.generation == from_generation
        {
            tunnel.input_mode.store(value, Ordering::SeqCst);
        }
        None
    }

    /// The NATS-relayed sessions of `server_id` whose mode the agent reported and that is not
    /// unknown, with that mode: what the periodic re-publish sends (VEZHA-205 F4). A session whose
    /// agent never reported a mode, or reported none last, is not in the list.
    pub(crate) async fn known_input_modes(
        &self,
        server_id: Uuid,
    ) -> Vec<(String, crate::terminal_audit_mode::InputMode)> {
        self.nats_sessions
            .read()
            .await
            .iter()
            .filter(|(_, session)| session.server_id == server_id)
            .filter_map(|(id, session)| {
                let mode = crate::terminal_audit_mode::InputMode::from_u8(
                    session.reported_mode.load(Ordering::SeqCst),
                );
                (mode != crate::terminal_audit_mode::InputMode::Unknown).then(|| (id.clone(), mode))
            })
            .collect()
    }

    /// The mode of a NATS-relayed session was not published (the bounded publish gave up): forget
    /// it, so that the next frame that carries a mode is a change again and is published.
    pub(crate) async fn forget_published_input_mode(&self, session_id: &str, server_id: Uuid) {
        if let Some(session) = self.nats_sessions.read().await.get(session_id)
            && session.server_id == server_id
        {
            session
                .input_mode
                .store(INPUT_MODE_UNPUBLISHED, Ordering::SeqCst);
        }
    }

    /// TEST ONLY: [`AgentHub::deliver_tunnel_data_from`] as the stream that CURRENTLY owns
    /// `from_server_id` (the generation the tests' tunnels are registered with). The streams'
    /// read loops never use it: they pass their own generation.
    #[cfg(test)]
    pub(crate) async fn deliver_tunnel_data(
        &self,
        session_id: &str,
        data: Vec<u8>,
        from_server_id: Uuid,
    ) {
        let generation = self
            .connections
            .read()
            .await
            .get(&from_server_id)
            .map_or(0, |registration| registration.generation);
        self.deliver_tunnel_data_from(session_id, data, from_server_id, generation)
            .await;
    }

    /// The agent reported the session `session_id` over (VEZHA-147: an exited terminal or docker
    /// exec, a stopped VNC capture): the browser's socket must close, so the session ends here
    /// the way a sweep ends the session of an ended stream, for this one entry. A local tunnel's
    /// entry is removed (its sender goes, so the relay reads the bytes still queued, then a closed
    /// channel; the flag is set first, so it sends no stop to an agent that ended the session
    /// itself), a NATS-relayed session of this agent leaves the record and its browser node is told
    /// with an `ended` message ([`TUNNEL_OUT_ENDED_KIND`], published like the `closed` message of
    /// VEZHA-240, but telling the browser not to reconnect), a local one sets its `session_over`
    /// flag the same way for its own relay. Only the
    /// agent the session was opened for may end it. Returns whether a session of this agent was
    /// found. Called AFTER the frame's final payload was relayed (the agent's frames are handled
    /// one at a time, so the order holds), with no lock held.
    pub(crate) async fn end_session_of_agent(
        &self,
        session_id: &str,
        from_server_id: Uuid,
        from_generation: StreamGeneration,
        nats: &Option<async_nats::Client>,
    ) -> bool {
        let mut found = false;
        {
            let mut tunnels = self.tunnel_senders.write().await;
            if tunnels.get(session_id).is_some_and(|tunnel| {
                tunnel.server_id == from_server_id && tunnel.generation == from_generation
            }) && let Some(tunnel) = tunnels.remove(session_id)
            {
                // before the sender goes, as in `close_tunnels_where`; the second flag says it
                // was the agent's session that ended, not its stream (read-only for the
                // generation, the sweep and the live counts: only the relay reads it)
                tunnel.stall.session_over.store(true, Ordering::SeqCst);
                tunnel.stream_ended.store(true, Ordering::SeqCst);
                found = true;
            }
        }
        let relayed = {
            let mut sessions = self.nats_sessions.write().await;
            if sessions.get(session_id).is_some_and(|session| {
                session.server_id == from_server_id && session.generation == from_generation
            }) {
                sessions.remove(session_id).is_some()
            } else {
                false
            }
        };
        if relayed {
            // the `ended` message, not `closed`: the browser must not reconnect to a shell that
            // exited (VEZHA-147), while it does after the end of the agent's stream
            self.publish_end_message(
                nats,
                from_server_id,
                vec![session_id.to_string()],
                TUNNEL_OUT_ENDED_KIND,
            );
            found = true;
        }
        found
    }

    /// The other tunnels of the stream `target` runs on that hold at least one frame right now,
    /// each with the number of free slots its channel has (see
    /// [`AgentHub::deliver_tunnel_data`], "companions"). Takes the read lock for the scan only.
    async fn companions_with_queued_frames(
        &self,
        server_id: Uuid,
        target: &TunnelHandle,
    ) -> Vec<TunnelHandle> {
        self.tunnel_senders
            .read()
            .await
            .iter()
            .filter(|(session_id, tunnel)| {
                session_id.as_str() != target.session_id
                    && tunnel.server_id == server_id
                    && tunnel.generation == target.generation
                    && !tunnel.tx.is_closed()
                    && tunnel.tx.capacity() < tunnel.tx.max_capacity()
            })
            .map(|(session_id, tunnel)| TunnelHandle::of(session_id, tunnel))
            .collect()
    }

    /// The bound of the wait for room in a tunnel's channel (see [`TUNNEL_SEND_TIMEOUT`]).
    pub(crate) fn tunnel_send_timeout(&self) -> StdDuration {
        StdDuration::from_millis(self.tunnel_send_timeout_ms.load(Ordering::Relaxed))
    }

    /// TEST ONLY (VEZHA-241): the bound of the wait for room in a tunnel's channel for this hub.
    #[cfg(test)]
    pub(crate) fn set_tunnel_send_timeout(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.tunnel_send_timeout_ms.store(millis, Ordering::Relaxed);
    }

    /// Runs one NATS publish of an agent's inbound loop with the bound and the pause of
    /// [`PublishGate::run`] (VEZHA-171): `publish` resolves to whether the client took the message
    /// (the client's send is cancel safe, a cancelled one queues nothing).
    async fn publish_to_nats_bounded(
        &self,
        what: &'static str,
        publish: impl Future<Output = bool>,
    ) -> bool {
        self.nats_publish_gate
            .run(&self.tunnel_relay.nats_publish_dropped, what, publish)
            .await
    }

    /// The `SET` of a telemetry sample into Redis, bounded the same way (VEZHA-171).
    async fn publish_to_redis_bounded(&self, publish: impl Future<Output = bool>) -> bool {
        self.redis_publish_gate
            .run(
                &self.tunnel_relay.redis_publish_dropped,
                "telemetry to Redis",
                publish,
            )
            .await
    }

    /// TEST ONLY (VEZHA-171): the bound of one NATS publish of an agent's inbound loop.
    #[cfg(test)]
    pub(crate) fn set_nats_publish_bound(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.nats_publish_gate
            .bound_ms
            .store(millis, Ordering::Relaxed);
    }

    /// TEST ONLY (VEZHA-171): the bound of one telemetry `SET` into Redis.
    #[cfg(test)]
    pub(crate) fn set_redis_publish_bound(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.redis_publish_gate
            .bound_ms
            .store(millis, Ordering::Relaxed);
    }

    /// Closes the ONE tunnel whose consumer stopped reading (VEZHA-241): its entry is removed
    /// (only if it is still the entry the stalled send was made on: a session id registered
    /// again, or a tunnel already swept by the end of its stream, is left alone) and the flag of
    /// its guard is set before the sender goes, so the relay loop that finds its channel closed
    /// sends no second stop. Dropping the hub's sender ends the relay loop of the browser socket
    /// once it has read what was queued, the same way the end of a stream does (VEZHA-199), and
    /// the relay is woken by [`TunnelGuard::stalled`] in case it is stuck in `socket.send` to
    /// the stalled browser: it then ends the socket at once.
    ///
    /// The agent learns of it: the stop command of the session's kind goes to the stream that
    /// runs the session (the entry's generation, still the registered one), so its shell, VNC or
    /// exec session ends instead of producing into the void (its further frames find no entry
    /// and are dropped at the door). The stop is queued without waiting
    /// ([`AgentHub::notify_replaced_stream`]: `try_send`, then a bounded spawned send), so the
    /// stream task does not wait for the agent's own channel either.
    ///
    /// One `warn` per tunnel: the entry is removed here once, and later frames of the session
    /// find no entry.
    async fn close_stalled_tunnel(&self, server_id: Uuid, stalled: TunnelHandle) {
        {
            let mut tunnels = self.tunnel_senders.write().await;
            let still_ours = tunnels
                .get(&stalled.session_id)
                .is_some_and(|entry| Arc::ptr_eq(&entry.stream_ended, &stalled.own));
            if !still_ours {
                return;
            }
            stalled.own.store(true, Ordering::SeqCst);
            stalled.stall.signal();
            tunnels.remove(&stalled.session_id);
        }
        // counted once per tunnel actually removed (VEZHA-171); the running total is in the line
        let total = self
            .tunnel_relay
            .stalled_closed
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        warn!(
            %server_id, session_id = %stalled.session_id, generation = stalled.generation,
            total,
            timeout_ms = self.tunnel_send_timeout_ms.load(Ordering::Relaxed),
            "tunnel closed: its consumer did not read for the whole bound while its channel was full",
        );
        let Some(stop_cmd) = stalled.stop_cmd else {
            return;
        };
        // the stream the session runs on: only if it is still the registered one (an ended or
        // replaced stream stopped its sessions itself, and a stop sent to a newer stream would
        // name a session it never ran). `connections` is taken alone, after `tunnel_senders`.
        let tx = {
            let conns = self.connections.read().await;
            conns
                .get(&server_id)
                .filter(|registration| registration.generation == stalled.generation)
                .map(|registration| registration.tx.clone())
        };
        if let Some(tx) = tx {
            Self::notify_replaced_stream(
                server_id,
                stalled.generation,
                tx,
                vec![Ok(stop_message(stop_cmd, &stalled.session_id))],
            );
        }
    }
}

/// The cleanup of one agent stream, guaranteed to run (VEZHA-200). The task that owns a stream's
/// whole life makes one right after its registration; the normal end calls [`StreamCleanup::run`]
/// and the guard is spent. If the task is instead unwound (a panic in the read loop or in a
/// handler of a message) or dropped before it got there, `Drop` hands the same cleanup to a new
/// task on the runtime, so the registration (and sample, tunnels, refused streams) of the stream
/// does not outlive it: the server would otherwise show online, with a sender whose receiver is
/// gone, until the agent registered again.
///
/// Idempotent by generation like the cleanup itself ([`AgentHub::deregister_relaying`]): it runs
/// at most once per guard, and a registration that a newer stream or a stuck-agent drop
/// ([`AgentHub::evict_stuck_stream`]) already ended is not touched twice in any way that matters.
pub(crate) struct StreamCleanup {
    /// `None` once the cleanup was taken (by [`StreamCleanup::run`] or by `Drop`).
    parts: Option<CleanupParts>,
}

/// What the cleanup of one stream needs and owns: the stream's slot in the ingress guard goes
/// back with it, LAST (after the registration is gone), on every way out.
struct CleanupParts {
    hub: Arc<AgentHub>,
    nats: Option<async_nats::Client>,
    server_id: Uuid,
    generation: StreamGeneration,
    permit: StreamPermit,
}

impl CleanupParts {
    /// The cleanup of the stream: the registration (and sample, tunnels, waiters of THIS
    /// generation), the ingest gate, then the slot.
    async fn run(self) -> bool {
        let removed = self
            .hub
            .deregister_relaying(self.server_id, self.generation, &self.nats)
            .await;
        self.hub.unbind_ingest_gate(self.server_id, self.generation);
        // the slot of the stream goes back last, after its registration is gone
        drop(self.permit);
        removed
    }
}

impl StreamCleanup {
    pub(crate) fn new(
        hub: Arc<AgentHub>,
        nats: Option<async_nats::Client>,
        server_id: Uuid,
        generation: StreamGeneration,
        permit: StreamPermit,
    ) -> Self {
        Self {
            parts: Some(CleanupParts {
                hub,
                nats,
                server_id,
                generation,
                permit,
            }),
        }
    }

    /// The normal end of the stream: the cleanup, awaited; the guard is spent.
    pub(crate) async fn run(mut self) -> bool {
        match self.parts.take() {
            Some(parts) => parts.run().await,
            None => false,
        }
    }
}

impl Drop for StreamCleanup {
    fn drop(&mut self) {
        let Some(parts) = self.parts.take() else {
            return;
        };
        let (server_id, generation) = (parts.server_id, parts.generation);
        // (no runtime left, the process is shutting down: nothing outlives it)
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            warn!(
                %server_id, generation,
                "agent stream task ended without its cleanup (a panic, or the task was \
                 dropped): the drop guard runs it",
            );
            runtime.spawn(async move {
                parts.run().await;
            });
        }
    }
}

/// What a tunnel delivery keeps of an entry once the registry lock is released (VEZHA-241): the
/// sender, the identity of the entry, and what the hub needs to close it when its consumer
/// stalls.
struct TunnelHandle {
    session_id: String,
    tx: mpsc::Sender<Vec<u8>>,
    /// The entry's flag: told apart from another entry under the same session id by
    /// [`Arc::ptr_eq`], and set when the hub closes the tunnel.
    own: Arc<AtomicBool>,
    stall: Arc<StallSignal>,
    generation: StreamGeneration,
    stop_cmd: Option<i32>,
    /// The free slots of the channel when the handle was taken (what a companion is judged by).
    free: usize,
}

impl TunnelHandle {
    fn of(session_id: &str, tunnel: &TunnelEntry) -> Self {
        Self {
            session_id: session_id.to_string(),
            tx: tunnel.tx.clone(),
            own: tunnel.stream_ended.clone(),
            stall: tunnel.stall.clone(),
            generation: tunnel.generation,
            stop_cmd: tunnel.stop_cmd,
            free: tunnel.tx.capacity(),
        }
    }
}

/// RAII handle returned by `AgentHub::register_tunnel_guarded`. Dropping
/// the guard removes the session entry from `tunnel_senders` regardless
/// of whether the surrounding task ended cleanly or unwound from a
/// panic.
///
/// We try `try_write` first because the lock is uncontested ~always at
/// session-end (only the relay's own task holds it briefly to read).
/// If it is contested we fall back to `tokio::spawn` — but only when a
/// runtime handle is available; if Drop runs without one (e.g. shutdown
/// teardown) we accept the rare leak rather than panic.
pub struct TunnelGuard {
    senders: Arc<RwLock<HashMap<String, TunnelEntry>>>,
    session_id: String,
    stream_ended: Arc<AtomicBool>,
    stall: Arc<StallSignal>,
    /// The server the tunnel was opened for.
    server_id: Uuid,
    /// The generation of the stream the tunnel was recorded on (`None`: no stream was
    /// registered, nothing was recorded).
    generation: Option<StreamGeneration>,
    /// The cell of the entry's echo mode (VEZHA-205): the relay's audit parser reads it.
    input_mode: Arc<AtomicU8>,
}

impl TunnelGuard {
    /// The echo mode of the session's PTY as the agent last reported it
    /// ([`AgentHub::note_input_mode`]); the audit parser of the relay reads it. Nothing else
    /// writes it: not the browser's frames, not a stream that does not own the session.
    pub(crate) fn input_mode(&self) -> Arc<AtomicU8> {
        self.input_mode.clone()
    }

    /// True when the hub closed this tunnel because the agent stream that owned it ended,
    /// or because no stream was registered when it was opened (VEZHA-199), or because its
    /// consumer stayed stalled for the whole bound (VEZHA-241: the hub then queued the stop of
    /// the session itself, [`AgentHub::close_stalled_tunnel`]). The relay then
    /// sends no stop command: the agent stopped its sessions with the stream (and a stop
    /// goes to whichever stream is registered NOW, which never ran the session).
    /// Read it after the relay loop has ended: the hub sets the flag before it drops the
    /// sender that ends the loop.
    pub fn agent_stream_ended(&self) -> bool {
        self.stream_ended.load(Ordering::SeqCst)
    }

    /// True when the hub closed this tunnel because its consumer stopped reading (VEZHA-241):
    /// the output still queued for it was not taken and will not be, and the browser has to be
    /// told ([`TunnelGuard::stalled`] wakes the relay that is stuck sending to it).
    pub fn closed_for_stall(&self) -> bool {
        self.stall.closed.load(Ordering::SeqCst)
    }

    /// True when the hub closed this tunnel because the AGENT reported the session over
    /// (VEZHA-147: an exited terminal or docker exec, a stopped VNC capture), not because its
    /// stream ended. The relay then tells the browser [`SESSION_ENDED_CLOSE_REASON`] (no
    /// reconnect) instead of the stream-end reason. Read after the relay loop has ended: the hub
    /// sets it before it drops the sender that ends the loop.
    pub fn agent_ended_session(&self) -> bool {
        self.stall.session_over.load(Ordering::SeqCst)
    }

    /// Resolves when the hub closes this tunnel because its consumer stopped reading
    /// (VEZHA-241), at once if it already has (the wake is kept). The relay races its
    /// `socket.send` against this: a send to a browser whose window is closed would otherwise
    /// never end, and the socket would linger until the browser read again.
    pub async fn stalled(&self) {
        self.stall.wake.notified().await;
    }

    /// TEST ONLY: the generation of the agent stream this tunnel was recorded on, `None` when
    /// no stream was registered for the server at the time (the tunnel was not recorded).
    #[cfg(test)]
    pub fn generation(&self) -> Option<StreamGeneration> {
        self.generation
    }
}

/// Removes `session_id` from the registry only when the entry is the one the guard that
/// calls this registered (VEZHA-199 QA): a session id registered AGAIN replaced the entry,
/// and the older guard's drop must not remove the newer registration. (The ids are fresh
/// v4 UUIDs of the server, so this does not happen in production; the check costs one
/// pointer comparison.)
fn remove_own_entry(
    tunnels: &mut HashMap<String, TunnelEntry>,
    session_id: &str,
    own: &Arc<AtomicBool>,
) {
    if tunnels
        .get(session_id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.stream_ended, own))
    {
        tunnels.remove(session_id);
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        // Fast path: synchronous `try_write` succeeds when nothing else
        // is holding the lock, which is the common case at session end.
        if let Ok(mut g) = self.senders.try_write() {
            remove_own_entry(&mut g, &self.session_id, &self.stream_ended);
            return;
        }
        // Slow path: lock is held; schedule a removal task. Only safe
        // if a tokio runtime is reachable from this thread.
        let senders = self.senders.clone();
        let session_id = std::mem::take(&mut self.session_id);
        let own = self.stream_ended.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut tunnels = senders.write().await;
                remove_own_entry(&mut tunnels, &session_id, &own);
            });
        } else {
            warn!(
                session_id = %session_id,
                "TunnelGuard dropped outside a tokio runtime; entry not removed",
            );
        }
    }
}

#[derive(Clone)]
pub struct GrpcRuntimeState {
    business_db: crate::PgPool,
    pub agent_hub: Arc<AgentHub>,
    geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    redis_conn: Option<redis::aio::ConnectionManager>,
    nats_client: Option<async_nats::Client>,
    /// Lazily-loaded internal CA. Populated on first `mint_cert` call
    /// (the enrollment server is the only place that needs it).
    /// Wrapped in OnceCell+Mutex so we serialise the first lookup
    /// across concurrent enrollers without taking a global lock on
    /// the steady-state path.
    ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,
    /// The lock-out protection of the enrolment codes (VEZHA-230): the cooldown of a locked
    /// code and the per-peer failure limit. The defaults until `with_enrolment_guard`.
    enrolment_guard: Arc<EnrolmentGuard>,
    /// The hello deadline and the per-peer stream limits of the agent ingress (VEZHA-170). The
    /// defaults until `with_ingress_guard`.
    ingress_guard: Arc<IngressGuard>,
    /// How long the database part of an unauthenticated enrolment call may take in all
    /// (`ENROLMENT_DB_CALL_TIMEOUT`, VEZHA-251).
    db_call_limit: StdDuration,
    /// The nonces of the hellos whose identity proof verified (VEZHA-159): per process, like the
    /// hub; one hello is admitted once per window.
    hello_replay: Arc<crate::nonce_cache::ReplayGuard>,
    /// The reverse proxies whose `X-Forwarded-For` the ingress believes when it decides which
    /// address a hello comes from (`TRUSTED_PROXY_CIDRS`, VEZHA-161). The default set until
    /// `with_trusted_proxies`.
    trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    /// The forwarded client certificate as a second factor (`CLIENT_CERT_MODE`, VEZHA-177): `off`
    /// until `with_client_cert`.
    client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,
}

/// The bound of the database part of `JoinWithOtp`, `ReconnectWithOtp` and `MintCert` (VEZHA-251
/// QA): a connection that is up and was answered at startup but whose every statement stalls (a
/// database or network that drops packets: the socket stays open, `is_closed()` stays false)
/// used to hold such a call for as long as the caller waited (10-40 s and more were seen), the
/// pool's connect bounds being of no help once a connection exists. Every statement of these
/// calls is one keyed statement answered in milliseconds (the CA's first seeding is the
/// longest); 15 s is far above that (the agent has no bound of its own on these calls). A server-side
/// `SET statement_timeout` was NOT used: the connection is the one shared request connection of
/// the whole backend (audit exports, reports and aggregates run on it, and a bound for those is
/// not this ticket's to choose), and a server that has stopped answering never enforces it. When
/// the bound runs out the call ends with the same fixed `Internal` text as any other database
/// failure, and the connection it was waiting on is not handed out again (`PgPool::mark_stalled`),
/// so the next call reconnects. The owner may change it here (one place).
#[cfg(not(test))]
const ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(15);
/// No shorter than the connect bound in a test process (CPU load of the database tier); the
/// bound is tested with its own value (`GrpcRuntimeState::with_db_call_limit`) and the production
/// value is pinned by a source check.
#[cfg(test)]
const ENROLMENT_DB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The body of [`GrpcRuntimeState::within_db_bound`], on any pool and with any bound: the 30 s
/// policy refresh of a live agent stream uses it too (VEZHA-173 TL: a tick whose statements are
/// swallowed ends at the bound, the stream goes on). Out of time the step's future is dropped,
/// the connection it last used is condemned and the answer is the fixed `Internal` text.
async fn within_db_bound_on<T>(
    pool: &crate::PgPool,
    limit: StdDuration,
    step: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    // the scope knows the step's deadline: a connection the step's future drops when the bound
    // runs out is closed, not put back in the pool (`PgConn::drop`), and the one it asked last is
    // the one reported below
    let scope = crate::pg_pool::TickScope::within(limit);
    let bounded = crate::TICK_CONNECTION.scope(scope.clone(), step);
    match tokio::time::timeout(limit, bounded).await {
        Ok(answer) => answer,
        Err(_elapsed) => {
            let asked = scope.asked();
            if asked != 0 && pool.mark_stalled(asked) {
                error!(
                    bound = ?limit,
                    "grpc: the database did not answer a bounded statement (an enrolment call or a policy refresh) within its bound; the connection is replaced"
                );
            } else {
                debug!(
                    bound = ?limit,
                    "grpc: bounded database step out of time (connection already condemned or none handed out)"
                );
            }
            Err(fixed(Code::Internal, "[0x000C0001] database unavailable"))
        }
    }
}

#[derive(Clone)]
struct BootstrapSession {
    server_id: Uuid,
    expires_at: Timestamp,
}

impl GrpcRuntimeState {
    pub fn new(
        business_db: crate::PgPool,
        agent_hub: Arc<AgentHub>,
        geoip_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
        redis_conn: Option<redis::aio::ConnectionManager>,
        nats_client: Option<async_nats::Client>,
    ) -> Self {
        let hello_replay = Arc::new(crate::nonce_cache::ReplayGuard::new(redis_conn.clone()));
        Self {
            business_db,
            agent_hub,
            geoip_reader,
            redis_conn,
            nats_client,
            ca: Arc::new(tokio::sync::OnceCell::new()),
            enrolment_guard: Arc::new(EnrolmentGuard::new(EnrolmentLimits::default(), 0)),
            ingress_guard: Arc::new(IngressGuard::new(IngressLimits::default(), 0)),
            db_call_limit: ENROLMENT_DB_CALL_TIMEOUT,
            hello_replay,
            trusted_proxies: Arc::new(crate::client_ip::TrustedProxies::default()),
            client_cert: Arc::new(crate::client_cert_header::ClientCertRuntime::off()),
        }
    }

    /// This runtime with the given forwarded-certificate settings (`CLIENT_CERT_MODE`,
    /// VEZHA-177): the processes build it from the environment once at start, the tests give
    /// literals and a counter of their own.
    pub(crate) fn with_client_cert(
        mut self,
        client_cert: Arc<crate::client_cert_header::ClientCertRuntime>,
    ) -> Self {
        self.client_cert = client_cert;
        self
    }

    /// The same settings counting into the counter of the scrape registry (the ingress embedded in
    /// the API process: the standalone `MODE=ingress` and `MODE=enrollment` have no scrape).
    pub(crate) fn with_client_cert_outcomes(
        mut self,
        outcomes: crate::metrics::ClientCertOutcomes,
    ) -> Self {
        let config = self.client_cert.config().clone();
        self.client_cert = Arc::new(crate::client_cert_header::ClientCertRuntime::new(
            config, outcomes,
        ));
        self
    }

    /// The headers of a call, when the forwarded certificate is to be looked at (`observe` or
    /// `enforce`); `None` in `off`: nothing is read, nothing is copied.
    fn client_cert_headers(
        &self,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Option<axum::http::HeaderMap> {
        (self.client_cert.mode() != crate::client_cert_header::ClientCertMode::Off)
            .then(|| metadata.clone().into_headers())
    }

    /// The forwarded-certificate check of one call that names `server_id` (VEZHA-177): the outcome
    /// is counted and logged; `false` only in `enforce` for an outcome that is not `ok` (the caller
    /// answers with the uniform refusal). A failing database or CA lookup is `false` in `enforce`
    /// (fail closed) and counts nothing in `observe`. `serial_hex` is the serial of the certificate
    /// that was presented when it verified as a certificate of the server (an `ok` or a `revoked`).
    async fn client_cert_admits(
        &self,
        db: &tokio_postgres::Client,
        headers: &axum::http::HeaderMap,
        server_id: Uuid,
        call: &str,
    ) -> crate::client_cert_header::CertCheck {
        use crate::client_cert_header as cch;
        let enforcing = self.client_cert.enforcing();
        let Ok(ca) = self.ca().await else {
            return cch::CertCheck::new(!enforcing, None);
        };
        let verified = cch::inspect(
            headers,
            self.client_cert.config(),
            &ca.cert_pem,
            server_id,
            datetime::unix_now(),
        );
        let revoked = match &verified {
            Ok(found) => match cch::is_revoked(db, &found.serial_hex).await {
                Ok(revoked) => revoked,
                Err(err) => {
                    error!(%server_id, error = %crate::error_chain(&err), "client certificate: revocation lookup failed");
                    return cch::CertCheck::new(!enforcing, None);
                }
            },
            Err(_) => false,
        };
        let reason = verified.as_ref().err().map_or("", |(_, word)| *word);
        let reason = if revoked { "serial is revoked" } else { reason };
        let serial_hex = verified.as_ref().ok().map(|found| found.serial_hex.clone());
        let outcome = cch::finish(verified, revoked);
        self.client_cert.record(server_id, outcome, reason, call);
        cch::CertCheck::new(!(enforcing && !outcome.is_ok()), serial_hex)
    }

    /// This runtime with the given trusted-proxy set (`TRUSTED_PROXY_CIDRS`, VEZHA-161): the
    /// processes read it from the environment once at start, the tests give literals.
    pub(crate) fn with_trusted_proxies(
        mut self,
        trusted_proxies: Arc<crate::client_ip::TrustedProxies>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    /// TEST-ONLY: the trusted-proxy set this runtime places a hello by (the wiring tests of
    /// `main.rs` read what the process builder put there).
    #[cfg(test)]
    pub(crate) fn trusted_proxies(&self) -> &crate::client_ip::TrustedProxies {
        &self.trusted_proxies
    }

    /// TEST-ONLY: this runtime with a bound of its own for the database part of an
    /// unauthenticated enrolment call (VEZHA-251).
    #[cfg(test)]
    pub(crate) fn with_db_call_limit(mut self, limit: StdDuration) -> Self {
        self.db_call_limit = limit;
        self
    }

    /// Runs the database part of an unauthenticated enrolment call (`step`) for at most
    /// `ENROLMENT_DB_CALL_TIMEOUT` (VEZHA-251 QA). Out of time, the call ends with the fixed
    /// `Internal` text of every database failure, the step's future is dropped (every statement
    /// of these calls is one atomic statement, none leaves a transaction open on the shared
    /// connection) and the connection the step last used is not handed out again
    /// (`PgPool::mark_stalled`; nothing is condemned when the step never got one, and a
    /// connection that has been replaced since is not blamed). One `ERROR` per stalled
    /// connection, not one per call.
    async fn within_db_bound<T>(
        &self,
        step: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        within_db_bound_on(&self.business_db, self.db_call_limit, step).await
    }

    /// This runtime with the given ingress protection (`MODE=ingress` builds it from the
    /// environment; the tests from literals).
    pub(crate) fn with_ingress_guard(mut self, guard: Arc<IngressGuard>) -> Self {
        self.ingress_guard = guard;
        self
    }

    /// The memory of the hello nonces (VEZHA-159).
    #[cfg(test)]
    pub(crate) fn hello_replay(&self) -> &crate::nonce_cache::ReplayGuard {
        &self.hello_replay
    }

    /// This runtime with the given enrolment lock-out protection (`MODE=enrollment` builds it
    /// from the environment; the tests from literals).
    pub(crate) fn with_enrolment_guard(mut self, guard: Arc<EnrolmentGuard>) -> Self {
        self.enrolment_guard = guard;
        self
    }

    /// Get (or initialise on first call) the cached internal CA.
    /// Backs the `mint_cert` enrollment RPC (TASK-039-A).
    async fn ca(&self) -> Result<Arc<crate::ca::CaMaterial>, Status> {
        self.ca
            .get_or_try_init(|| async {
                let db = self.db().await?;
                crate::ca::ensure_ca_credentials(&db)
                    .await
                    .map(Arc::new)
                    .map_err(|e| {
                        error!(error = %crate::error_chain(e.as_ref()), "ensure_ca_credentials failed");
                        fixed(Code::Internal, "[0x000C0010] CA initialisation failed")
                    })
            })
            .await
            .cloned()
    }

    /// Get a working DB client, reconnecting transparently if needed.
    ///
    /// The caller of every unauthenticated gRPC method (Enrollment, the AgentControl handshake)
    /// gets a FIXED text: the pool's error is logged here and never put in the status (VEZHA-182;
    /// the `Debug` of the error used to be the answer). Same pattern as `db_status`.
    async fn db(&self) -> Result<crate::PgConn, Status> {
        self.business_db
            .get_as(crate::CallerClass::Unauthenticated)
            .await
            .map_err(|err| {
                // One line per hold-off window with the count of those held back (VEZHA-251): a
                // database that does not answer turns every call away, and each used to log.
                match self.business_db.admit_unavailable_log() {
                    Some(0) => error!(?err, "grpc: business database unavailable"),
                    Some(held_back) => {
                        error!(?err, held_back, "grpc: business database unavailable");
                    }
                    None => {}
                }
                fixed(Code::Internal, "[0x000C0001] database unavailable")
            })
    }

    /// Issues a bootstrap token for `server_id` and stores ONLY its SHA-256 (VEZHA-168): one
    /// statement that inserts the row (`expires_at` is the DATABASE's `now()` plus
    /// `BOOTSTRAP_TOKEN_TTL_MINUTES`) and deletes the server's expired rows. The token itself is
    /// returned to the caller and is nowhere else (not in the table, not in a log). A failing
    /// statement is the fixed database failure; the callers are the bounded enrolment calls
    /// (`within_db_bound`), which already own the time limit.
    async fn issue_bootstrap_token(&self, server_id: Uuid) -> Result<String, Status> {
        let token = format!("{}:{}", server_id, Uuid::new_v4().as_simple());
        let hash = bootstrap_token_hash(&token);
        let db = self.db().await?;
        db.execute(
            "WITH cleanup AS ( \
               DELETE FROM bootstrap_tokens WHERE server_id = $2 AND expires_at <= now() \
               RETURNING 1 \
             ) \
             INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
             VALUES ($1, $2, now() + make_interval(mins => $3))",
            &[&hash, &server_id, &BOOTSTRAP_TOKEN_TTL_MINUTES],
        )
        .await
        .map_err(db_status)?;
        Ok(token)
    }

    /// TEST ONLY (VEZHA-49): moves every outstanding bootstrap token `by` closer to its expiry,
    /// because the lifetime is read from the database clock (VEZHA-168: the rows are rewritten).
    /// Compiled only for tests; no production caller.
    #[cfg(test)]
    pub(crate) async fn age_bootstrap_tokens(&self, by: StdDuration) {
        let db = self.db().await.expect("a connection to age the tokens");
        db.execute(
            "UPDATE bootstrap_tokens SET expires_at = expires_at - make_interval(secs => $1)",
            &[&(by.as_secs_f64())],
        )
        .await
        .expect("age the bootstrap tokens");
    }

    /// TAKES the token: ONE statement, `DELETE ... WHERE token_hash AND server_id AND expires_at >
    /// now() RETURNING`, so of any number of calls (on this process or any other replica) that
    /// present it at once exactly one gets the session, and the expiry is the database's clock
    /// (VEZHA-168). That call, and only it, may [`GrpcRuntimeState::restore_bootstrap_token`] it
    /// when the database work it guards fails (VEZHA-252). An unknown, mistyped, other server's or
    /// expired token is `None` (an expired row is left to the next issue for its server and to the
    /// cascade of the server's deletion). A token that is not even of the form the issue makes
    /// (`<server id>:<secret>`) is refused without touching the database. A database failure is
    /// the fixed status: the statement either ran (the token is spent, as when its answer is lost)
    /// or did not (the token is untouched).
    async fn consume_bootstrap_token(
        &self,
        token: &str,
    ) -> Result<Option<BootstrapSession>, Status> {
        let Some(server_id) = bootstrap_token_server(token) else {
            return Ok(None);
        };
        let hash = bootstrap_token_hash(token);
        self.within_db_bound(async {
            let db = self.db().await?;
            let row = db
                .query_opt(
                    "DELETE FROM bootstrap_tokens \
                     WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \
                     RETURNING server_id, expires_at",
                    &[&hash, &server_id],
                )
                .await
                .map_err(db_status)?;
            Ok(row.map(|row| BootstrapSession {
                server_id: row.get("server_id"),
                expires_at: row.get("expires_at"),
            }))
        })
        .await
    }

    /// Puts back a token that [`GrpcRuntimeState::consume_bootstrap_token`] took and whose use
    /// failed on the database (VEZHA-252: an outage must not cost the agent its token). ONE
    /// statement, compare-and-restore: the row comes back with its ORIGINAL `expires_at` (the
    /// lifetime is not extended), only while that is still in the future by the database's clock
    /// (an expired token is not resurrected), and a row that is present is never overwritten
    /// (`ON CONFLICT DO NOTHING`; the taker is the only one that can hold this token). Best
    /// effort, as it always was: when the database is still down the token stays spent, and the
    /// agent enrols again. Run by the failure path of `MintCert` and, on a task, by the drop guard
    /// ([`TakenToken`]).
    async fn restore_bootstrap_token(&self, token: &str, session: &BootstrapSession) {
        let hash = bootstrap_token_hash(token);
        let restored = self
            .within_db_bound(async {
                let db = self.db().await?;
                db.execute(
                    "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) \
                     SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \
                     ON CONFLICT (token_hash) DO NOTHING",
                    &[&hash, &session.server_id, &session.expires_at],
                )
                .await
                .map_err(db_status)
            })
            .await;
        if let Err(err) = restored {
            warn!(
                server_id = %session.server_id,
                code = ?err.code(),
                "grpc: a bootstrap token could not be given back (database failure); it stays spent",
            );
        }
    }
}

/// The lifetime of a bootstrap token, in minutes (unchanged by VEZHA-168; counted on the database
/// clock now).
const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 30;

/// TEST ONLY: a token of the form the issue makes that was never issued (no row), for the tests of
/// a database that is down: the take is the first thing that fails there.
#[cfg(test)]
pub(crate) fn unissued_bootstrap_token() -> String {
    format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().as_simple())
}

/// What the table stores of a bootstrap token: its SHA-256 (VEZHA-168). The token is 128 random
/// bits behind the server id, so a plain hash needs no salt; a read of the table (a backup, a
/// replica, an operator) yields nothing that can be presented to `MintCert`.
fn bootstrap_token_hash(token: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The server id a token names (`<server id>:<secret>`, the form `issue_bootstrap_token` makes):
/// the take is keyed by it, so a token that does not carry one cannot be valid.
fn bootstrap_token_server(token: &str) -> Option<Uuid> {
    let (server, _secret) = token.split_once(':')?;
    Uuid::parse_str(server).ok()
}

/// The bootstrap token a `MintCert` took (VEZHA-252). While `on_drop` is set, a call that is
/// DROPPED (its caller went away, the connection was lost) puts the token back: it has not
/// reached the statement that stores the identity secret, so nothing was handed out and nothing
/// stored. The call clears it before that statement (`secret_may_be_stored`): from then on a drop
/// leaves the token spent, because whether the secret was stored is not known. The put-back is
/// the same compare-and-restore as for a failed call (absent row, original expiry), on a task
/// (a drop cannot wait for the database).
struct TakenToken {
    state: GrpcRuntimeState,
    token: String,
    session: Option<BootstrapSession>,
    on_drop: bool,
}

impl TakenToken {
    fn secret_may_be_stored(&mut self) {
        self.on_drop = false;
    }

    /// The token stays spent (a mint, or an answer that says it cannot be used).
    fn spent(&mut self) {
        self.session = None;
    }

    /// The call failed on the database: the token goes back now, and only once.
    async fn give_back(&mut self) {
        if let Some(session) = self.session.take() {
            self.state
                .restore_bootstrap_token(&self.token, &session)
                .await;
        }
    }
}

impl Drop for TakenToken {
    fn drop(&mut self) {
        let Some(session) = self.session.take().filter(|_| self.on_drop) else {
            return;
        };
        let (state, token) = (self.state.clone(), std::mem::take(&mut self.token));
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { state.restore_bootstrap_token(&token, &session).await });
        }
    }
}

/// What becomes of the bootstrap token of a `MintCert` that failed after it took the token
/// (VEZHA-252).
enum TokenFate {
    /// The failure is the database's (or the CA's seeding in it): the token goes back, the
    /// agent retries with it.
    Restored,
    /// The answer says the token cannot be used (its owner is out, its server is gone) or the
    /// certificate could not be signed: the token stays spent, as it always did.
    Spent,
}

/// The largest message the `AgentControl` service DECODES from an agent, in bytes of one gRPC
/// message (VEZHA-148). It is the same 4 MiB tonic applied silently before; it is written down
/// because it is a decision, and because it binds BEFORE any identity exists: the hello is read
/// under it, so every unauthenticated stream can make the hub buffer this much (at most
/// `MAX_UNAUTHENTICATED_STREAMS_PER_PEER` streams per peer, `ingress_guard.rs`). That is the
/// reason it is not raised.
///
/// Why it is enough: the largest message an agent sends on purpose is below 3 MiB. The agent caps
/// its own answers: a forensic or integrity report chunk is read at most 2 MiB and sent as base64
/// (2 MiB * 4 / 3 = 2.67 MiB plus a JSON envelope of about 100 bytes); a docker log answer is cut
/// to `DOCKER_LOGS_MAX_OUTPUT_BYTES` (3 MiB, `agent/src/process/docker.rs`) since this ticket;
/// a terminal read is 4 KiB, a VNC frame 50 to 150 KB, a telemetry sample is bounded by the TOPN
/// of process groups (tens of KB), and the backend drops a sample of more than
/// `MAX_METRICS_PER_SAMPLE` metrics anyway.
///
/// What a message over it does is fixed by tonic and cannot be survived: the length is checked
/// when the 5-byte frame header is read, before one byte of the body is buffered, and the read
/// fails with `OutOfRange`; `Streaming` yields that error once and then ends, because the
/// framing of the call is lost. The stream therefore ends, with the status `[0x000C0018]` and
/// the counter `unreadable_frames` (VEZHA-173): see `run_agent_loop`. An agent older than this
/// ticket that answers a docker log request with more than 4 MiB is told that status and
/// reconnects, as before.
pub(crate) const AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// The largest message the `AgentControl` service ENCODES for an agent, in bytes. 4 MiB is the
/// limit every deployed agent decodes with (tonic's default; the agent sets none), so nothing
/// larger can ever be read by one: with no limit here the hub would write a message (up to the
/// 64 MiB a browser frame may be) that ends the AGENT's stream when it reads it. With it, tonic
/// refuses the message when it is encoded, before it is written. Everything the backend sends on
/// purpose is far below it (a command is a few parameters; a policy or a configuration, a few
/// KB), and the only message of free size, the tunnel frame, is checked BEFORE it is queued
/// ([`TUNNEL_FRAME_MAX_BYTES`]) so that this limit stays a backstop.
pub(crate) const AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// The room kept for the message around the bytes of a tunnel frame (the session id, the action,
/// the oneof tags and the length prefixes): a session id is a UUID, so 4 KiB is generous.
const TUNNEL_FRAME_ENVELOPE_BYTES: usize = 4 * 1024;

/// The most bytes of one terminal or VNC frame the hub sends to an agent in ONE message
/// (VEZHA-148). A browser frame is forwarded as one gRPC message and axum accepts 64 MiB: a frame
/// over this could only end the agent's stream (the agent decodes 4 MiB at most). Keystrokes,
/// pastes and RFB input are far smaller. The sender gets an error, the tunnel session ends as
/// for any failed send, and the agent's stream is untouched.
pub(crate) const TUNNEL_FRAME_MAX_BYTES: usize =
    AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE - TUNNEL_FRAME_ENVELOPE_BYTES;

/// The `Enrollment` service DECODES requests of at most this many bytes (VEZHA-148). It is
/// called before any identity exists, so the limit is what an anonymous caller can make the
/// process buffer per call; tonic's 4 MiB was never needed. A request is a code, a UUID and four
/// short texts that the backend itself cuts to 253 bytes and fewer; the tests send a 100 000-byte
/// text, so the limit is 1 MiB, not 64 KiB. An over-limit request is answered by `OutOfRange`
/// and the fixed text of [`scrub_decode_status`].
pub(crate) const ENROLLMENT_MAX_DECODING_MESSAGE_SIZE: usize = 1024 * 1024;

/// The `Enrollment` service ENCODES responses of at most this many bytes: the largest is the
/// certificate answer (three PEM documents, a few KB).
pub(crate) const ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE: usize = 1024 * 1024;

pub async fn run_enrollment_server<F>(
    bind_addr: SocketAddr,
    state: Arc<GrpcRuntimeState>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // VEZHA-181: pending identity secrets nobody asked about are expired (and audited) here; the
    // task ends with the server.
    let _sweeper = identity_rotation::spawn_sweeper(state.clone());
    let service = EnrollmentGrpcService { state };
    info!(%bind_addr, "enrollment mode started");

    tonic::transport::Server::builder()
        .add_service(ScrubDecodeStatus(
            grpc::enrollment_server::EnrollmentServer::new(service)
                .max_decoding_message_size(ENROLLMENT_MAX_DECODING_MESSAGE_SIZE)
                .max_encoding_message_size(ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE),
        ))
        .serve_with_shutdown(bind_addr, shutdown)
        .await
        .context("enrollment gRPC server terminated with error")
}

/// The one text an unauthenticated caller of a unary Enrollment method is told when its request
/// cannot be read (VEZHA-176 QA).
const UNREADABLE_REQUEST_TEXT: &str = "[0x000C0017] request could not be read";

/// tonic decodes the request of a unary method BEFORE the handler runs, and answers a request it
/// cannot decode with its own status: `failed to decode Protobuf message: JoinWithOtpRequest.otp:
/// invalid string value ...` (the message type, the field, the decoder's words) or `decoded
/// message length too large: found N bytes, the limit is: 4194304 bytes`. The Enrollment methods
/// are called before any identity exists, so that text is the same class of leak as the first
/// message of the agent stream ([`read_first_message`]): it says nothing to an agent and
/// describes the build. This layer keeps the gRPC code of such an answer and replaces its text
/// with [`UNREADABLE_REQUEST_TEXT`]. A refusal our own handlers make is never touched: none of
/// their texts starts with tonic's words.
fn scrub_decode_status<B>(mut response: axum::http::Response<B>) -> axum::http::Response<B> {
    let headers = response.headers_mut();
    let is_decode_failure = match (
        headers.get("grpc-status").and_then(|v| v.to_str().ok()),
        headers.get("grpc-message").and_then(|v| v.to_str().ok()),
    ) {
        (Some("13"), Some(message)) => message
            .replace("%20", " ")
            .starts_with("failed to decode Protobuf message"),
        (Some("11"), Some(message)) => message
            .replace("%20", " ")
            .contains("decoded message length too large"),
        _ => false,
    };
    if is_decode_failure {
        warn!("enrolment: a request could not be read (undecodable or over the size limit)");
        // (spaces percent-encoded, as `grpc-message` carries them)
        if let Ok(text) =
            axum::http::HeaderValue::from_str(&UNREADABLE_REQUEST_TEXT.replace(' ', "%20"))
        {
            headers.insert("grpc-message", text);
        }
    }
    response
}

/// The Enrollment service with [`scrub_decode_status`] applied to every response (a thin wrapper
/// built on tonic's own re-exports: no new dependency).
#[derive(Clone)]
struct ScrubDecodeStatus<S>(S);

impl<S: tonic::server::NamedService> tonic::server::NamedService for ScrubDecodeStatus<S> {
    const NAME: &'static str = S::NAME;
}

impl<S, B> tonic::codegen::Service<tonic::codegen::http::Request<B>> for ScrubDecodeStatus<S>
where
    S: tonic::codegen::Service<
            tonic::codegen::http::Request<B>,
            Response = tonic::codegen::http::Response<tonic::body::Body>,
        >,
    S::Future: Send + 'static,
    S::Error: 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(
        &mut self,
        cx: &mut tonic::codegen::Context<'_>,
    ) -> tonic::codegen::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: tonic::codegen::http::Request<B>) -> Self::Future {
        let future = self.0.call(request);
        Box::pin(async move { future.await.map(scrub_decode_status) })
    }
}

pub async fn run_ingress_server<F>(
    bind_addr: SocketAddr,
    state: Arc<GrpcRuntimeState>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // VEZHA-22 (A): a typo in LEGACY_HELLO_POLICY stops the start, it is never guessed
    let legacy_policy =
        LegacyHelloPolicy::parse(std::env::var("LEGACY_HELLO_POLICY").ok().as_deref())
            .map_err(|message| anyhow::anyhow!(message))?;
    let service = AgentControlGrpcService { state };
    info!(%bind_addr, ?legacy_policy, "ingress mode started (h2c)");

    // Single h2c listener — Traefik handles TLS termination and
    // forwards plain h2c to us. Application-layer identity proof
    // (TASK-039-A's residual concern) is tracked separately.
    //
    // h2 flow-control windows. Defaults (64 KiB) starve the agent's
    // bidirectional stream when VNC frames (50-150 KB JPEG each)
    // exceed the per-stream window: the agent waits for our
    // WINDOW_UPDATE before sending more, the stream stalls, and we
    // eventually RST_STREAM with a generic "h2 protocol error". The
    // agent applies matching client-side bumps in build_channel().
    // Without both sides, only one direction benefits.
    tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))
        .http2_keepalive_timeout(Some(std::time::Duration::from_secs(20)))
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .add_service(
            grpc::agent_control_server::AgentControlServer::new(service)
                .max_decoding_message_size(AGENT_STREAM_MAX_DECODING_MESSAGE_SIZE)
                .max_encoding_message_size(AGENT_STREAM_MAX_ENCODING_MESSAGE_SIZE),
        )
        .serve_with_shutdown(bind_addr, shutdown)
        .await
        .context("ingress gRPC server terminated with error")
}

#[derive(Clone)]
struct EnrollmentGrpcService {
    state: Arc<GrpcRuntimeState>,
}

impl EnrollmentGrpcService {
    /// The failure-limit key of the caller of `request` (VEZHA-230): its TCP peer and the
    /// metadata it sent decide, through `TRUSTED_PROXY_COUNT` (`client_ip.rs`); `None` when the
    /// callers cannot be told apart and the per-peer limit must not apply.
    fn peer_key<T>(&self, request: &Request<T>) -> Option<String> {
        let guard = &self.state.enrolment_guard;
        let headers = request.metadata().clone().into_headers();
        guard.peer_key(&headers, request.remote_addr(), guard.now().1)
    }

    /// `peer` is the failure-limit key of the caller (`EnrolmentGuard::peer_key`), `None` when it
    /// cannot be told apart.
    async fn do_join_with_otp(
        &self,
        payload: &grpc::JoinWithOtpRequest,
        peer: Option<&str>,
    ) -> Result<Response<grpc::JoinWithOtpResponse>, Status> {
        let cluster_id = parse_uuid(&payload.cluster_id, "[0x000C000C] invalid cluster_id")?;
        // A peer that has used up its failures is refused here, BEFORE any code is touched
        // (VEZHA-230): its guesses take no attempt from the stored code, so a flood from one
        // address cannot lock the code of a cluster whose id it knows. The answer is the one of
        // every other refusal.
        let guard = &self.state.enrolment_guard;
        let (now, now_instant) = guard.now();
        if guard.peer_throttled(peer, now_instant) {
            return Err(fixed(Code::NotFound, "[0x000C0002] Invalid or expired OTP"));
        }
        // The code check is the ONLY step that is run again after a closed connection (VEZHA-231):
        // it is one statement that takes the attempt, so a statement that never ran took none.
        // Nothing after it is retried, whatever the error was: the attempt is counted once the
        // right code is compared, and the redeem below spends the code (a retry that came after
        // a first redeem validated the same code again and made a SECOND server, VEZHA-231).
        let this = self;
        let otp = payload.otp.as_str();
        let cooldown = guard.limits().lock_cooldown_seconds;
        let valid = retry_once_if_closed(&self.state.business_db, "join_with_otp", || async move {
            let db = this.state.db().await?;
            // the owner gate (VEZHA-163): before the code is touched; false answers as a wrong code
            if !cluster_owner_may_run_agents(&db, cluster_id).await? {
                return Ok(false);
            }
            validate_join_otp(&db, cluster_id, otp, now, cooldown).await
        })
        .await?;
        if !valid {
            // counted once per request (the retry above is inside the check, not around this)
            guard.record_peer_failure(peer, now_instant);
            return Err(fixed(Code::NotFound, "[0x000C0002] Invalid or expired OTP"));
        }

        let mut db = self.state.db().await?;
        let (cluster_name, owner_id) = fetch_cluster_info(&db, cluster_id).await?;
        // The client's text is bounded and cleaned only now, once the code is accepted, and never
        // logged (VEZHA-169): a hostname with nothing left takes the default name.
        let hostname = non_empty_or(
            sanitize_hello_text(&payload.hostname, HOSTNAME_MAX_BYTES),
            "unknown",
        );
        let os = sanitize_hello_text(&payload.os, OTHER_TEXT_MAX_BYTES);
        let server_id = Uuid::new_v4();
        // VEZHA-166: the code is spent, the server created and its trial licence issued by ONE
        // statement, so exactly one of any number of joins with one code wins, and a join that
        // fails anywhere leaves no server, no licence and the code unspent. The code check above
        // only compared; a join that lost the race to spend the code is answered, and counted
        // against the peer, exactly like a used code.
        // The redeem spends the STORED code (`DELETE ... WHERE otp = $2`), so it is given the
        // normalised form the check accepted, not the typed text (VEZHA-233: lower case, hyphens
        // and spaces are accepted by the check and would never match the stored raw code).
        let otp = crate::enrolment_code::normalize(&payload.otp);
        let redeemed = redeem_join_otp(
            &mut db,
            JoinRedeem {
                cluster_id,
                otp: &otp,
                now,
                server_id,
                owner_id,
                hostname: &hostname,
                // the sanitised value computed above (VEZHA-169), never the request's text
                os: &os,
            },
        )
        .await?;
        if !redeemed {
            guard.record_peer_failure(peer, now_instant);
            return Err(fixed(Code::NotFound, "[0x000C0002] Invalid or expired OTP"));
        }

        drop(db);
        let bootstrap_token = self.state.issue_bootstrap_token(server_id).await?;
        let response = grpc::JoinWithOtpResponse {
            server_id: server_id.to_string(),
            bootstrap_token,
            pinned_ip: String::new(),
            cluster_name,
        };
        Ok(Response::new(response))
    }

    async fn do_reconnect_with_otp(
        &self,
        payload: &grpc::ReconnectWithOtpRequest,
        peer: Option<&str>,
    ) -> Result<Response<grpc::ReconnectWithOtpResponse>, Status> {
        let server_id = parse_uuid(&payload.server_id, "[0x000C000C] invalid server_id")?;
        // As in `do_join_with_otp`: a throttled peer is refused before any code is touched.
        let guard = &self.state.enrolment_guard;
        let (now, now_instant) = guard.now();
        if guard.peer_throttled(peer, now_instant) {
            return Err(fixed(Code::NotFound, "[0x000C0003] Invalid or expired OTP"));
        }
        // As in `do_join_with_otp`: only the code check is run again after a closed connection.
        let this = self;
        let otp = payload.reconnect_otp.as_str();
        let cooldown = guard.limits().lock_cooldown_seconds;
        let valid = retry_once_if_closed(
            &self.state.business_db,
            "reconnect_with_otp",
            || async move {
                let db = this.state.db().await?;
                // the owner gate (VEZHA-163): before the code is touched; false answers as a wrong code
                if !server_owner_may_run_agents(&db, server_id).await? {
                    return Ok(false);
                }
                validate_reconnect_otp(&db, server_id, otp, now, cooldown).await
            },
        )
        .await?;
        if !valid {
            guard.record_peer_failure(peer, now_instant);
            return Err(fixed(Code::NotFound, "[0x000C0003] Invalid or expired OTP"));
        }

        let db = self.state.db().await?;
        ensure_server_exists(&db, server_id).await?;
        consume_reconnect_otp(&db, server_id).await?;

        drop(db);
        let bootstrap_token = self.state.issue_bootstrap_token(server_id).await?;
        Ok(Response::new(grpc::ReconnectWithOtpResponse {
            bootstrap_token,
        }))
    }
}

#[tonic::async_trait]
impl grpc::enrollment_server::Enrollment for EnrollmentGrpcService {
    async fn join_with_otp(
        &self,
        request: Request<grpc::JoinWithOtpRequest>,
    ) -> Result<Response<grpc::JoinWithOtpResponse>, Status> {
        // The one retry after a closed connection is inside `do_join_with_otp`, around the code
        // check only (VEZHA-231); a whole-request retry made a second server.
        let peer = self.peer_key(&request);
        let payload = request.into_inner();
        self.state
            .within_db_bound(self.do_join_with_otp(&payload, peer.as_deref()))
            .await
    }

    async fn reconnect_with_otp(
        &self,
        request: Request<grpc::ReconnectWithOtpRequest>,
    ) -> Result<Response<grpc::ReconnectWithOtpResponse>, Status> {
        let peer = self.peer_key(&request);
        let payload = request.into_inner();
        self.state
            .within_db_bound(self.do_reconnect_with_otp(&payload, peer.as_deref()))
            .await
    }

    async fn mint_cert(
        &self,
        request: Request<grpc::MintCertRequest>,
    ) -> Result<Response<grpc::MintCertResponse>, Status> {
        let peer = self.peer_key(&request);
        // VEZHA-177: the forwarded certificate is looked at for a renewal only (`None` in `off`)
        let cert_headers = self.state.client_cert_headers(request.metadata());
        let payload = request.into_inner();
        // VEZHA-178: a request without a bootstrap token that carries the fields of a proof is a
        // RENEWAL (authorised by the agent's current identity secret). Every other request,
        // including every request of a deployed agent (which sets the token and nothing else) and
        // an empty one, takes the unchanged path below.
        if identity_rotation::is_renewal_request(&payload) {
            return self
                .do_renew_mint(&payload, peer.as_deref(), cert_headers.as_ref())
                .await;
        }
        let token = payload.bootstrap_token.as_str();
        // The token is TAKEN here (single use under concurrency: one taker, whatever the number
        // of parallel calls) and goes back only when the database work below fails
        // (VEZHA-252): an outage used to cost the agent its token, and the retry answered
        // `[0x000C0004]`. A successful mint, and every answer that says the token cannot be
        // used, leaves it spent. A call that is dropped before it answers (its caller went) gives
        // it back only while no identity secret could have been stored (`TakenToken`).
        let Some(session) = self.state.consume_bootstrap_token(token).await? else {
            return Err(fixed(
                Code::Unauthenticated,
                "[0x000C0004] Invalid bootstrap token",
            ));
        };
        let server_id = session.server_id;
        let mut taken = TakenToken {
            state: (*self.state).clone(),
            token: token.to_string(),
            session: Some(session),
            on_drop: true,
        };

        let minted = async {
            // Confirm the server still exists (the bootstrap window may
            // outlive an admin-side delete). Holding the DB guard across
            // the CA path is fine — `ensure_ca_credentials` uses its own
            // connection.
            // (each database step of this call is bounded, `within_db_bound`: VEZHA-251 QA)
            let refusal = self
                .state
                .within_db_bound(async {
                    let db = self.state.db().await?;
                    // the owner gate (VEZHA-163): a token issued while the owner was in good
                    // standing (it lives 30 minutes) mints nothing once the owner is out. The
                    // caller is told what it is told for any token that cannot be used (the
                    // token is spent either way), never the owner's state; a failing lookup
                    // fails closed (and gives the token back: VEZHA-252).
                    if !server_owner_may_run_agents(&db, server_id).await? {
                        return Ok(Some(fixed(
                            Code::Unauthenticated,
                            "[0x000C0004] Invalid bootstrap token",
                        )));
                    }
                    match ensure_server_exists(&db, server_id).await {
                        Ok(()) => Ok(None),
                        // the server is gone: the token cannot be used (a failing lookup is
                        // `Internal`, never `NotFound`)
                        Err(gone) if gone.code() == Code::NotFound => Ok(Some(gone)),
                        Err(err) => Err(err),
                    }
                })
                .await
                .map_err(|err| (err, TokenFate::Restored))?;
            if let Some(refusal) = refusal {
                return Err((refusal, TokenFate::Spent));
            }

            // TASK-039-A — sign with the internal CA stored in DB,
            // replacing the previous DEV constants. `ca()` is cached
            // process-wide; first call seeds the row.
            let ca = self
                .state
                .within_db_bound(self.state.ca())
                .await
                .map_err(|err| (err, TokenFate::Restored))?;
            let minted = crate::ca::mint_agent_cert(&ca, server_id).map_err(|e| {
                error!(%server_id, ?e, "agent cert mint failed");
                (
                    fixed(Code::Internal, "[0x000C0011] cert minting failed"),
                    TokenFate::Spent,
                )
            })?;

            // TASK-039-A residual — generate and persist a fresh 32-byte
            // HMAC secret. Returned to the agent in the response so it
            // can sign every Hello with it. Set by an enrolment mint (current at once; an admin reconnect clears a pending rotation); a renewal is `do_renew_mint` (VEZHA-178 / 181).
            let identity_secret: [u8; 32] = {
                use rand::RngCore;
                let mut buf = [0u8; 32];
                rand::rng().fill_bytes(&mut buf);
                buf
            };
            taken.secret_may_be_stored();
            self.state
                .within_db_bound(async {
                    let db = self.state.db().await?;
                    // ONE statement: the secret is stored and the `AgentCertMint` row is
                    // written from the updated row (VEZHA-167), so the row exists if and only
                    // if the secret was stored; the actor is the server (`actor_type`
                    // 'Agent', `actor_id` is NOT NULL), the metadata its two ids and never
                    // the secret. A failing audit insert fails the statement: the secret is
                    // not stored and the token comes back (the same `[0x000C0012]` as a
                    // failing update). `$1` the server, `$2` the secret. The update locks the
                    // server's cluster FIRST (an uncorrelated InitPlan, `FOR KEY SHARE`): the
                    // audit row's foreign key needs that row and a cluster deletion holds it
                    // while its cascade waits for the server's row (VEZHA-167 QA).
                    db.query_one(
                        "WITH upd AS ( \
                           UPDATE servers SET identity_secret = $2, \
                                              pending_identity_secret = NULL, \
                                              pending_identity_expires_at = NULL \
                             WHERE id = $1 \
                             AND (SELECT id FROM clusters \
                                  WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) \
                                  FOR KEY SHARE) IS NOT NULL \
                           RETURNING id, cluster_id \
                         ), audit AS ( \
                           INSERT INTO audit_log \
                             (id, cluster_id, actor_type, actor_id, action, resource_type, \
                              resource_id, metadata) \
                           SELECT gen_random_uuid(), upd.cluster_id, 'Agent', upd.id, \
                                  'AgentCertMint', 'Server', upd.id, \
                                  jsonb_build_object('serverId', upd.id::text, \
                                                     'clusterId', upd.cluster_id::text) \
                           FROM upd \
                           RETURNING id \
                         ) \
                         SELECT count(*)::bigint AS written FROM audit",
                        &[&server_id, &(&identity_secret[..])],
                    )
                    .await
                    .map(|_| ())
                    .map_err(|err| {
                        error!(%server_id, error = %crate::error_chain(&err), "persist identity secret");
                        fixed(Code::Internal, "[0x000C0012] persist identity secret")
                    })
                })
                .await
                .map_err(|err| (err, TokenFate::Restored))?;
            let identity_secret_hex = identity_secret
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();

            Ok::<_, (Status, TokenFate)>(grpc::MintCertResponse {
                client_cert_pem: minted.cert_pem.into_bytes(),
                client_key_pem: minted.key_pem.into_bytes(),
                ca_chain_pem: ca.cert_pem.clone().into_bytes(),
                not_before: Some(prost_types::Timestamp {
                    seconds: minted.not_before.unix_timestamp(),
                    nanos: minted.not_before.nanosecond() as i32,
                }),
                not_after: Some(prost_types::Timestamp {
                    seconds: minted.not_after.unix_timestamp(),
                    nanos: minted.not_after.nanosecond() as i32,
                }),
                serial: minted.serial_hex,
                identity_secret_hex,
                identity_secret_pending: false,
                identity_pending_expires_at: None,
            })
        }
        .await;

        match minted {
            Ok(response) => {
                taken.spent();
                Ok(Response::new(response))
            }
            Err((status, TokenFate::Spent)) => {
                taken.spent();
                Err(status)
            }
            Err((status, TokenFate::Restored)) => {
                taken.give_back().await;
                Err(status)
            }
        }
    }

    async fn acknowledge_identity_rotation(
        &self,
        request: Request<grpc::AcknowledgeIdentityRotationRequest>,
    ) -> Result<Response<grpc::AcknowledgeIdentityRotationResponse>, Status> {
        let peer = self.peer_key(&request);
        let payload = request.into_inner();
        self.state
            .within_db_bound(identity_rotation::acknowledge(
                &self.state,
                &payload,
                peer.as_deref(),
            ))
            .await
            .map(Response::new)
    }
}

impl EnrollmentGrpcService {
    /// The renewal mint (VEZHA-178 / VEZHA-181), see [`identity_rotation`].
    async fn do_renew_mint(
        &self,
        payload: &grpc::MintCertRequest,
        peer: Option<&str>,
        cert_headers: Option<&axum::http::HeaderMap>,
    ) -> Result<Response<grpc::MintCertResponse>, Status> {
        self.state
            .within_db_bound(identity_rotation::renew(
                &self.state,
                payload,
                peer,
                cert_headers,
            ))
            .await
            .map(Response::new)
    }
}

#[derive(Clone)]
struct AgentControlGrpcService {
    state: Arc<GrpcRuntimeState>,
}

type AgentStreamResponse =
    Pin<Box<dyn Stream<Item = Result<grpc::ServerToAgent, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl grpc::agent_control_server::AgentControl for AgentControlGrpcService {
    type AgentStreamStream = AgentStreamResponse;

    async fn agent_stream(
        &self,
        request: Request<tonic::Streaming<grpc::AgentToServer>>,
    ) -> Result<Response<Self::AgentStreamStream>, Status> {
        // VEZHA-161: the address this hello comes from is the TCP peer, or, when the peer is one
        // of the trusted proxies (`TRUSTED_PROXY_CIDRS`), the right-most `x-forwarded-for` entry
        // that is not a trusted proxy (`client_ip.rs`). The agent's own `agent_public_ip` is never
        // part of it: a client does not get to say where it is when that decides an access
        // question. `None` when no address can be had; the geo check then refuses (when blocks
        // are configured), it does not guess.
        let client_ip = self.state.trusted_proxies.client_address(
            &request.metadata().clone().into_headers(),
            request.remote_addr().map(|a| a.ip()),
        );
        // VEZHA-170: the slot of this stream in the per-peer limits (`ingress_guard.rs`). The
        // permit is the stream's life: every way out of this handler (the `?`s, a handler dropped
        // by tonic) releases it, and the two paths that outlive the handler (the registered
        // stream's task, the linger of a rejected one) take it with them.
        let ingress = self.state.ingress_guard.clone();
        // VEZHA-177: only in `observe` / `enforce` is the forwarded certificate looked at
        let cert_headers = self.state.client_cert_headers(request.metadata());
        let peer_key = ingress.peer_key(request.metadata(), request.remote_addr());
        let mut permit = ingress
            .admit(peer_key.clone())
            .map_err(|refusal| refusal.status())?;
        let mut inbound = request.into_inner();
        // Outbound channel: server → agent. Carries EVERYTHING the backend
        // sends to a given agent — Commands (Start/StopTerminal,
        // Start/StopVnc, container actions), TerminalData (every
        // keystroke), VncData (every mouse/keyboard event), ConfigUpdate,
        // PolicyUpdate, and the periodic NATS-relay ferry traffic.
        //
        // The original size was 8. Any user activity pushed it close to
        // saturation, and once full, `send_payload`'s
        // `tx.send(Ok(msg)).await` blocks the calling task. The blocked
        // task is often the same one servicing h2 PINGs from this stream
        // (tonic multiplexes on a tokio runtime); a stalled task means
        // PINGs aren't ack'd within the agent's `keep_alive_timeout(10s)`,
        // which kills the gRPC stream from the agent side and forces a
        // reconnect.
        //
        // Symptom on the user side: a working terminal/VNC session
        // suddenly disconnects, and subsequent reconnect attempts hit
        // `is_online() == false` (agent isn't fully re-registered yet),
        // so the WS socket closes immediately and the FE shows
        // "[disconnected, reconnecting in Ns…]" repeatedly. This is the
        // recurring ~30-60 s terminal-disconnect issue tracked since
        // v1.11.x — the fix matches the buffer ladder used elsewhere
        // (agent outbound mpsc 2048, backend tunnel 2048).
        let (tx, rx) = mpsc::channel(2048);
        // The hello is waited for at most `hello_timeout` (VEZHA-170): a stream that says
        // nothing is ended with a status instead of being held for ever. The deadline is ONE
        // instant for the whole of the handshake (the whole first message, however slowly its
        // bytes come, and the admission below), so a client that dribbles the hello byte by byte
        // or a database that does not answer cannot hold the slot for longer.
        let deadline = tokio::time::Instant::now() + ingress.limits().hello_timeout;
        let first = match tokio::time::timeout_at(deadline, read_first_message(&mut inbound)).await
        {
            Ok(first) => first?,
            Err(_) => {
                ingress.note_hello_timeout(peer_key.as_deref());
                return Err(fixed(
                    Code::DeadlineExceeded,
                    "[0x000C0013] no hello received in time",
                ));
            }
        };
        let Some(first_message) = first else {
            return Ok(wrap_stream(rx));
        };
        let hello = extract_hello(first_message)?;
        // The admission (a pooled connection and the queries behind the hello) is under the same
        // deadline: a database that does not answer ends the stream with the deadline status
        // instead of holding an unauthenticated slot. Dropping the admission mid-way changes
        // nothing in this process (it only reads and best-effort updates `servers.last_seen_at`).
        let admission = async {
            let db = self.state.db().await?;
            resolve_admission(
                &db,
                &hello,
                client_ip,
                self.state.geoip_reader.as_deref(),
                &self.state.hello_replay,
                cert_headers.as_ref().map(|headers| (&*self.state, headers)),
            )
            .await
        };
        let (server_id, admitted) = match tokio::time::timeout_at(deadline, admission).await {
            Ok(admission) => admission?,
            Err(_) => {
                ingress.note_hello_timeout(peer_key.as_deref());
                return Err(fixed(
                    Code::DeadlineExceeded,
                    "[0x000C0013] hello not admitted in time",
                ));
            }
        };
        if let Some(sid) = server_id {
            // Admitted: the stream now counts against the peer's total, not its unauthenticated
            // streams. An agent reconnecting after a drop the server has not noticed yet (its old
            // stream is still registered) replaces that stream below, which frees a slot, so it is
            // let through whatever the count (`ingress_guard.rs`).
            let replaces_live = self.state.agent_hub.is_online(sid).await;
            permit
                .authenticate(replaces_live)
                .map_err(|refusal| refusal.status())?;
        }
        // VEZHA-160: the ingest mode this stream is TOLD in the Welcome is the one the hub enforces
        // (`IngestGate`); the policy refresh moves it with every PolicyUpdate it sends.
        let ingest_gate = Arc::new(IngestGate::from_policy(
            admitted.ingest_mode,
            &admitted.ignore_reasons,
        ));
        send_welcome(&tx, admitted).await?;
        if let Some(sid) = server_id {
            let hub = self.state.agent_hub.clone();
            let db_pool = self.state.business_db.clone();
            let db_call_limit = self.state.db_call_limit;
            let geo = self.state.geoip_reader.clone();
            let redis = self.state.redis_conn.clone();
            let nats = self.state.nats_client.clone();
            // The registration is made INSIDE the task that owns the stream's whole life, and the
            // handler only waits for it (VEZHA-175 TL review). tonic drops this handler future when
            // the client resets the call; a `register` made by a future that was dropped after the
            // map insert left a registration with a dead channel (the server showed online and
            // every command failed) until the agent registered again. Now the task always runs to
            // its cleanup, and a reset call just ends the stream it reads.
            let (registered_tx, registered_rx) = oneshot::channel::<()>();
            tokio::spawn(async move {
                let registration = hub.register_relaying(sid, tx.clone(), &nats).await;
                let generation = registration.generation;
                // From here the registration is cleaned up even when this task panics or is
                // dropped (VEZHA-200); the normal end below runs it explicitly. The guard also
                // unbinds the ingest gate and gives the stream's slot back, last, as the end
                // always did.
                let cleanup =
                    StreamCleanup::new(hub.clone(), nats.clone(), sid, generation, permit);
                // (VEZHA-160: before the first frame is read, so none is judged by an older mode)
                hub.bind_ingest_gate(sid, generation, ingest_gate.clone());
                // ends this stream's read loop when a newer stream evicts it (VEZHA-175) or when
                // a send to it found its channel full for the whole bound (VEZHA-200)
                let evicted = registration.cancel;
                // the policy refresh ends the stream through the same token when the owner is out
                let owner_out = evicted.clone();
                // Ensure a long-lived NATS relay exists for this server
                // (survives agent reconnects)
                hub.ensure_nats_relay(sid, nats.clone()).await;
                // (an error: the handler was dropped; the stream is read and cleaned up regardless)
                let _ = registered_tx.send(());
                let policy_tx = tx.clone();
                let policy_db = db_pool.clone();
                let policy_hub = hub.clone();
                let policy_db_limit = db_call_limit;
                let cancel = tokio_util::sync::CancellationToken::new();
                let cancel_clone = cancel.clone();
                // the policy loop ends with this task even when it unwinds (VEZHA-200)
                let _policy_stop = cancel.clone().drop_guard();
                let policy_gate = ingest_gate.clone();
                let policy_task = tokio::spawn(async move {
                    run_policy_loop(
                        &policy_db,
                        &policy_hub,
                        sid,
                        generation,
                        client_ip,
                        geo.as_deref(),
                        &policy_tx,
                        cancel_clone,
                        owner_out,
                        policy_db_limit,
                        &policy_gate,
                    )
                    .await;
                });
                let nats_for_loop = nats.clone();
                run_agent_loop(
                    &hub,
                    sid,
                    generation,
                    evicted,
                    inbound,
                    tx,
                    redis,
                    nats_for_loop,
                    db_pool,
                )
                .await;
                cancel.cancel();
                let _ = policy_task.await;
                // Don't deregister the NATS relay — it survives reconnects.
                // Remove the registration and sample of THIS stream only: when the
                // agent has already reconnected (a newer stream replaced this one
                // in the hub, and evicted it: its loop above ended because of that) the
                // newer registration stays (VEZHA-153, VEZHA-175).
                cleanup.run().await;
            });
            // answer only once the agent is registered (as before: the welcome and the first
            // commands then find a routable server)
            registered_rx
                .await
                .map_err(|_| fixed(Code::Internal, "agent registration did not complete"))?;
        } else {
            // a rejected hello: the reason is already queued; the stream is closed after the
            // bounded linger, not held open (VEZHA-170)
            close_rejected_stream(tx, inbound, permit, ingress);
        }
        Ok(wrap_stream(rx))
    }
}

/// Bounds the refusal warning of [`check_tunnel_frame_size`]: one line per window for the whole
/// process (VEZHA-148 TL).
static TUNNEL_FRAME_REFUSED_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
const TUNNEL_FRAME_REFUSED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

/// Refuses a tunnel frame the agent could not read ([`TUNNEL_FRAME_MAX_BYTES`]). Nothing is
/// queued and the content is never logged (it is the user's keystrokes or input), only its size.
fn check_tunnel_frame_size(len: usize) -> Result<(), String> {
    if len > TUNNEL_FRAME_MAX_BYTES {
        // The NATS path and the resize-shaped frames of the WebSocket path ignore the error and
        // keep the session open, so a sender could make this one line per frame: one line per
        // window for the whole process, counting what it held back (the `LogGate` of
        // VEZHA-213, as in `owner_gate`).
        if let Some(held_back) = TUNNEL_FRAME_REFUSED_WARN
            .admit(std::time::Instant::now(), TUNNEL_FRAME_REFUSED_WARN_WINDOW)
        {
            warn!(
                bytes = len,
                limit = TUNNEL_FRAME_MAX_BYTES,
                similar_refusals_held_back = held_back,
                "tunnel frame for an agent refused: it is larger than one agent message may be"
            );
        }
        return Err(format!(
            "Tunnel frame too large: {len} bytes, at most {TUNNEL_FRAME_MAX_BYTES}"
        ));
    }
    Ok(())
}

fn extract_hello(message: grpc::AgentToServer) -> Result<grpc::Hello, Status> {
    let Some(payload) = message.payload else {
        return Err(fixed(Code::InvalidArgument, "[0x000C0005] missing payload"));
    };
    match payload {
        grpc::agent_to_server::Payload::Hello(hello) => Ok(hello),
        _ => Err(fixed(
            Code::InvalidArgument,
            "[0x000C0006] first message must be hello payload",
        )),
    }
}

async fn read_first_message(
    inbound: &mut tonic::Streaming<grpc::AgentToServer>,
) -> Result<Option<grpc::AgentToServer>, Status> {
    inbound.message().await.map_err(|cause| {
        // The peer is not authenticated yet. What it gets is one fixed text (VEZHA-176): the
        // tonic status of a decode failure carries the decoder's own words, the size it found and
        // the limit, which say nothing to an agent and a lot about the build. The server log gets
        // the gRPC code of the failure only: the decoder's text holds values the peer chose.
        warn!(
            grpc_code = ?cause.code(),
            "agent stream: the first message could not be read (undecodable, over the size limit or cut off)"
        );
        fixed(Code::Internal, "[0x000C0007] failed to read first message")
    })
}

/// The address stored in `servers.last_ip` (shown to the owner, never used for a decision): the
/// agent's own report when it is an address, else the address the ingress resolved
/// (`TrustedProxies::client_address`). VEZHA-161: the geo blocks no longer read the agent's report
/// at all, see `load_geo_facts` and `lookup_geo_place`.
fn effective_ip_for_record(hello: &grpc::Hello, client_ip: Option<IpAddr>) -> Option<String> {
    if !hello.agent_public_ip.is_empty() && hello.agent_public_ip.parse::<IpAddr>().is_ok() {
        return Some(hello.agent_public_ip.clone());
    }
    client_ip.map(|ip| ip.to_string())
}

/// Writes the effective client address of an admitted hello or a live stream's refresh as the
/// server's pin (VEZHA-1, `ip_stick`): with `ip_stick_mode` on the address becomes the pinned
/// one, with it off it is pinned only while none is known. The caller has already decided that
/// a write is wanted (`ip_stick::pin_wanted`); the SQL stays the race-safe authority and says
/// what STANDS afterwards: the row it wrote, or, when it wrote nothing (another hello got there
/// first, the mode changed since the policy was read), a fresh read of the row. Best effort: a
/// failed statement is logged (bounded) and the next hello or refresh tries again (`None`).
async fn write_pin(db: &Client, server_id: Uuid, ip: IpAddr) -> Option<crate::ip_stick::PinState> {
    #[cfg(test)]
    note_pin_write_tried(server_id);
    let text = crate::ip_stick::pinned_text(ip);
    let outcome = async {
        let written = db
            .query_opt(crate::ip_stick::PIN_SQL, &[&server_id, &text])
            .await?;
        match written {
            Some(row) => Ok(Some(row)),
            None => {
                db.query_opt(crate::ip_stick::READ_PIN_SQL, &[&server_id])
                    .await
            }
        }
    }
    .await;
    match outcome {
        Ok(row) => row.map(|row| crate::ip_stick::PinState {
            pinned_ip: row.get("pinned_ip"),
            ip_stick_mode: row.get("ip_stick_mode"),
        }),
        Err(e) => {
            if let Some(held_back) = PIN_FAILED_LOG.due(std::time::Instant::now()) {
                warn!(%server_id, ?e, held_back, "the effective address of a server could not be pinned. Logged at most once every 30 seconds");
            }
            None
        }
    }
}

/// TEST ONLY (F5): how many times the pin statement was run for each server. The ids are unique
/// per test world, so a test reads the count of its own server whatever else runs.
#[cfg(test)]
static PIN_WRITES_TRIED: std::sync::OnceLock<Mutex<HashMap<Uuid, u32>>> =
    std::sync::OnceLock::new();

#[cfg(test)]
fn note_pin_write_tried(server_id: Uuid) {
    *PIN_WRITES_TRIED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(server_id)
        .or_default() += 1;
}

/// TEST ONLY (F5): see [`PIN_WRITES_TRIED`].
#[cfg(test)]
pub(crate) fn pin_writes_tried(server_id: Uuid) -> u32 {
    PIN_WRITES_TRIED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&server_id)
        .copied()
        .unwrap_or(0)
}

/// The pin step of an ADMITTED hello: writes the address when that can change anything (F5) and
/// the policy did not ignore it for a geo block (F3), then decides the mode again against the
/// pin that stands (F7, [`redecide_after_pin`]). Split from `resolve_admission` so that a test
/// can run the two halves of a race in a fixed order.
pub(crate) async fn settle_hello_pin(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    policy: &mut ServerPolicy,
) {
    if let Some(ip) = client_ip
        && crate::ip_stick::pin_wanted(
            policy.ip_stick_mode,
            &policy.pinned_ip,
            ip,
            &policy.ignore_reasons,
        )
        && let Some(state) = write_pin(db, server_id, ip).await
    {
        redecide_after_pin(policy, &state, client_ip, server_id);
    }
}

/// F7 (VEZHA-1 TL review): the hello decided on the pin it READ; after the pin step it knows
/// what stands. When that is a pin of another address on a server that must stick (the first of
/// two racing hellos won it), this hello is told what the loser of that race would have been
/// told a moment later: Ignore with IP_MISMATCH and the pin that stands. Nothing changes for a
/// hello that already is a mismatch, or that fits what stands.
fn redecide_after_pin(
    policy: &mut ServerPolicy,
    state: &crate::ip_stick::PinState,
    client_ip: Option<IpAddr>,
    server_id: Uuid,
) {
    let already = policy
        .ignore_reasons
        .contains(&(grpc::IgnoreReason::IpMismatch as i32));
    if already || !crate::ip_stick::mismatch_after_pin(state, client_ip) {
        return;
    }
    policy.ingest_mode = 2;
    policy
        .ignore_reasons
        .push(grpc::IgnoreReason::IpMismatch as i32);
    policy.pinned_ip = state.pinned_ip.clone();
    note_ip_mismatch(server_id, &policy.effective_ip, &state.pinned_ip);
}

/// The bounded, PER SERVER warning about a stream ignored for its address (several servers
/// ignored at once are each named, F1).
fn note_ip_mismatch(server_id: Uuid, effective_ip: &str, pinned_ip: &str) {
    if let Some(held_back) = IP_MISMATCH_LOG.due(server_id, std::time::Instant::now()) {
        warn!(
            %server_id,
            effective_ip = %effective_ip,
            pinned_ip = %pinned_ip,
            held_back,
            "ip_stick_mode is off and the server is reached from an address other than the pinned one: its stream is ignored (IP_MISMATCH). Logged at most once every 10 seconds per server"
        );
    }
}

async fn resolve_admission(
    db: &Client,
    hello: &grpc::Hello,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    replay: &crate::nonce_cache::ReplayGuard,
    client_cert: Option<(&GrpcRuntimeState, &axum::http::HeaderMap)>,
) -> Result<(Option<Uuid>, grpc::Welcome), Status> {
    let Some(server_id) = Uuid::parse_str(&hello.server_id).ok() else {
        return Ok((None, rejected_welcome("Invalid server_id")));
    };

    // TASK-039-A residual — verify the agent's HMAC over the Hello
    // payload. If the server has a secret recorded (it ran
    // mint_cert at least once on a v0.8.24+ agent), the HMAC is
    // mandatory. Otherwise (legacy agent, no secret stored yet),
    // we accept the Hello unverified for backward compat, but only
    // when the server has been seen before (VEZHA-158: a never-seen,
    // secret-less server is refused like an unknown one).
    //
    // VEZHA-176: this is ALSO the lookup of the server (one query, whether the id exists or
    // not), and every way of failing it is one answer: the peer is not told whether the id
    // exists or which part of the proof was wrong. The real cause is logged, with the id only.
    let identity =
        verify_hello_identity(db, server_id, hello, LegacyHelloPolicy::from_env()).await?;
    if let HelloIdentity::Refused(cause) = identity {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            cause,
        );
        return Ok((None, identity_refusal()));
    }
    // VEZHA-177: the forwarded client certificate, a second factor (`CLIENT_CERT_MODE`; `None`
    // when it is `off`). Counted in `observe`, refused in `enforce` with the answer of every
    // identity failure; before the nonce is remembered, so a refused hello burns no proof.
    if let Some((state, headers)) = client_cert
        && !state
            .client_cert_admits(db, headers, server_id, "Hello")
            .await
            .admitted
    {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            IdentityCause::ClientCertRefused,
        );
        return Ok((None, identity_refusal()));
    }
    // VEZHA-159: a proof is good ONCE. The nonce of a proof that verified is remembered, and a
    // second hello with the same (server, nonce) is refused with the answer of a wrong proof
    // (it must not be told apart). A legacy hello proved nothing and remembers nothing. This
    // comes BEFORE the owner gate below: a replayed capture must not learn "cluster disabled"
    // (that answer is only for a hello whose proof is still fresh).
    if matches!(
        identity,
        HelloIdentity::Proven | HelloIdentity::ProvenPending(_)
    ) && replay
        .admit(
            server_id,
            &hello.identity_nonce_hex,
            hello.identity_timestamp,
        )
        .await
        .is_err()
    {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            IdentityCause::Replayed,
        );
        return Ok((None, identity_refusal()));
    }
    // the owner gate (VEZHA-163): before anything is written for this hello
    if !server_owner_may_run_agents(db, server_id).await? {
        return Ok((None, cluster_disabled_welcome()));
    }
    // VEZHA-181: the first proof with the pending secret of a renewal is its acknowledgement: the
    // secret becomes the current one and the old one is retired. A promotion that finds nothing to
    // promote (the pending secret expired or was replaced since the proof was checked) refuses
    // the hello like a wrong proof; the agent's old secret, if it was not retired, is still good.
    if let HelloIdentity::ProvenPending(secret) = &identity
        && !identity_rotation::promote(db, server_id, secret, identity_rotation::Via::Hello).await?
    {
        log_identity_refusal(
            &UNKNOWN_SERVER_HELLO_WARN,
            std::time::Instant::now(),
            UNKNOWN_SERVER_HELLO_WARN_WINDOW,
            server_id,
            IdentityCause::ProofMismatch,
        );
        return Ok((None, identity_refusal()));
    }
    // The policy (licence, pause, geo blocks) is decided BEFORE the hello is written to the
    // server row: a hello refused because its geo check cannot be made (VEZHA-161) leaves no
    // version, address or `last_seen_at` behind.
    let mut policy = resolve_hello_policy(db, server_id, client_ip, geoip).await?;
    // Record agent version, arch, last_ip, and last_seen_at from Hello.
    // Best-effort: ignore errors (column may not exist yet on very old schemas).
    //
    // The client's text is bounded and cleaned here, AFTER the HMAC above was checked over the
    // raw signed bytes, and never logged (VEZHA-169); nothing left means "not sent".
    let agent_ver: Option<String> =
        stored_hello_text(&hello.agent_version, AGENT_VERSION_MAX_BYTES);
    let arch: Option<String> = stored_hello_text(&hello.arch, OTHER_TEXT_MAX_BYTES);
    // `last_ip` is shown to the owner: the agent's own report when it is an address, else the
    // resolved client address. It decides nothing (VEZHA-161).
    let record_ip: Option<String> = effective_ip_for_record(hello, client_ip);
    // `has_gui` — the agent always sends a concrete bool, but legacy
    // agents still send the proto default (false). We don't have a
    // way to distinguish "no GUI" from "old agent", so the UI treats
    // a NULL column as "unknown → show the Remote Desktop button as
    // before". Persist as Some(b) and let the column stay non-null
    // once a modern agent connects.
    let has_gui: bool = hello.has_gui;
    let _ = db
        .execute(
            "UPDATE servers SET agent_version = $1, arch = COALESCE($2, arch), \
             last_ip = COALESCE($3, last_ip), has_gui = $4, last_seen_at = NOW() \
             WHERE id = $5",
            &[&agent_ver, &arch, &record_ip, &has_gui, &server_id],
        )
        .await;
    // VEZHA-1: the hello is admitted (any refusal returned above): its address is pinned when
    // that can change anything (F5) and the policy did not ignore it for a geo block (F3), and the
    // mode is decided again against the pin that STANDS afterwards, so that of two hellos racing
    // for the first pin of a server only the winner is Active (F7).
    settle_hello_pin(db, server_id, client_ip, &mut policy).await;
    let welcome = grpc::Welcome {
        admission: 1,
        rejection_reason: 0,
        rejection_message: String::new(),
        ingest_mode: policy.ingest_mode,
        ignore_reasons: policy.ignore_reasons,
        effective_license: policy.effective_license,
        license_expires_at: policy.license_expires_at,
        ip_mismatch_policy: policy.ip_mismatch_policy,
        effective_ip: policy.effective_ip,
        pinned_ip: policy.pinned_ip,
        metric_config: Some(grpc::MetricConfig {
            topn_size: parse_env_i32("VEZHA_TOPN_DEFAULT", 50),
            metric_windows: HashMap::new(),
            watches: Vec::new(),
            watch_ttl_seconds: 0,
            process_entry_limit: parse_env_i32("VEZHA_PROCESS_ENTRY_LIMIT", 200),
            favorite_cmdlines: Vec::new(),
            active_collectors: Vec::new(), // empty = collect all (initial state)
        }),
    };
    Ok((Some(server_id), welcome))
}

async fn send_welcome(
    tx: &mpsc::Sender<Result<grpc::ServerToAgent, Status>>,
    welcome: grpc::Welcome,
) -> Result<(), Status> {
    let msg = grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::Welcome(welcome)),
    };
    tx.send(Ok(msg))
        .await
        .map_err(|_| fixed(Code::Internal, "[0x000C0008] send failed"))
}

fn wrap_stream(
    rx: mpsc::Receiver<Result<grpc::ServerToAgent, Status>>,
) -> Response<AgentStreamResponse> {
    Response::new(Box::pin(ReceiverStream::new(rx)))
}

/// Keeps the stream of a REJECTED hello open for the linger (`IngressLimits::reject_linger`, a few
/// seconds) so the rejected `Welcome` that is queued reaches the agent, reads and drops whatever the
/// agent sends meanwhile, and then closes it (the response ends cleanly: the agent already handles
/// the end of a stream). It ends sooner when the agent closes its side first. Before VEZHA-170 this
/// held the stream open for as long as the client cared to (40 of 40 after an hour of stream time).
/// The permit is released with the task, on every way out.
fn close_rejected_stream(
    tx: mpsc::Sender<Result<grpc::ServerToAgent, Status>>,
    mut inbound: tonic::Streaming<grpc::AgentToServer>,
    permit: StreamPermit,
    ingress: Arc<IngressGuard>,
) {
    let linger = ingress.limits().reject_linger;
    tokio::spawn(async move {
        let _permit = permit;
        let _hold = tx;
        let drain = async {
            loop {
                match inbound.message().await {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        };
        if tokio::time::timeout(linger, drain).await.is_err() {
            ingress.note_reject_closed_by_linger();
        }
    });
}

/// The read loop of one agent stream. It ends when the agent's stream ends or fails, and (VEZHA-175)
/// when `evicted` is cancelled: a newer stream of the same server replaced this one in the hub
/// and told it. The cancel is observed while waiting for the next message AND while handling one
/// (a handler stuck on a stalled tunnel consumer must not keep an evicted stream alive), so an
/// evicted stream can no longer store telemetry, publish or deliver tunnel bytes after its
/// current await; a message handled in the window before the cancel is seen is still refused by
/// the generation guard of [`AgentHub::store_telemetry`].
#[allow(clippy::too_many_arguments)]
async fn run_agent_loop(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    evicted: tokio_util::sync::CancellationToken,
    mut inbound: tonic::Streaming<grpc::AgentToServer>,
    to_agent: mpsc::Sender<Result<grpc::ServerToAgent, Status>>,
    redis: Option<redis::aio::ConnectionManager>,
    nats: Option<async_nats::Client>,
    pool: crate::PgPool,
) {
    // The validation state of THIS stream (VEZHA-172): a reconnect is a new stream and starts
    // with a full bucket and no sequence expectation.
    let mut ingest = StreamIngest::new(tokio::time::Instant::now());
    // The presence refresh of THIS stream (VEZHA-173): `servers.last_seen_at` moves at most once
    // per window while accepted telemetry or heartbeats arrive; never awaited here.
    let mut last_seen = LastSeenRefresher::new(pool, server_id, hub.agent_frames.clone());
    loop {
        let message = tokio::select! {
            biased;
            _ = evicted.cancelled() => {
                info!(%server_id, generation, "agent stream cancelled (evicted by a newer stream, or its owner is out): read loop ends");
                break;
            }
            message = inbound.message() => message,
        };
        match message {
            Ok(Some(mut msg)) => {
                // A telemetry frame that fails the ingress rules is dropped here, counted and
                // logged; the stream itself is never closed for it.
                if let Some(grpc::agent_to_server::Payload::Telemetry(sample)) =
                    msg.payload.as_mut()
                    && !screen_telemetry(hub, server_id, generation, sample, &mut ingest)
                {
                    continue;
                }
                // an accepted sample or a heartbeat: the agent is alive (VEZHA-173)
                if matches!(
                    msg.payload,
                    Some(
                        grpc::agent_to_server::Payload::Telemetry(_)
                            | grpc::agent_to_server::Payload::Heartbeat(_)
                    )
                ) {
                    last_seen.alive();
                }
                tokio::select! {
                    biased;
                    _ = evicted.cancelled() => {
                        info!(%server_id, generation, "agent stream cancelled (evicted by a newer stream, or its owner is out): read loop ends");
                        break;
                    }
                    _ = handle_agent_message(hub, server_id, generation, msg, &redis, &nats) => {}
                }
            }
            Ok(None) => break,
            Err(err) => {
                // A message that cannot be read in the middle of the stream (not protobuf, cut
                // off, over the size limit): the agent is told one fixed status instead of an
                // end with no reason (VEZHA-173, the style of VEZHA-176). The cause goes to the
                // log as the gRPC code only: the decoder's text carries values the peer chose.
                // A connection that FAILED (a reset, a broken pipe) is not a message that cannot
                // be read: it is counted apart and the stream ends as it always did, with no
                // status. `try_send`: an agent that stopped reading (a full channel) is not
                // waited for.
                if hub
                    .agent_frames
                    .note_read_failure(server_id, generation, &err)
                {
                    let _ = to_agent.try_send(Err(fixed(
                        Code::Internal,
                        "[0x000C0018] agent message could not be read",
                    )));
                }
                break;
            }
        }
    }
}

/// Runs the ingress rules of VEZHA-172 ([`crate::telemetry_ingest`]) on one telemetry sample of a
/// stream: rate, then sequence, then the content (non-finite values and the reserved `license.*`
/// names are removed from the sample in place). Returns `false` when the whole frame is dropped.
/// The drop is counted in the hub's counters and written to the log as numbers only (never a
/// metric name or value: both are agent-controlled), at most one line per window per stream.
/// Whatever the answer, the stream stays open.
fn screen_telemetry(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    sample: &mut grpc::TelemetrySample,
    ingest: &mut StreamIngest,
) -> bool {
    let (admission, log) = ingest.admit(sample, tokio::time::Instant::now(), &hub.telemetry_ingest);
    if let Some(dropped) = log {
        warn!(
            %server_id,
            generation,
            rate_limited = dropped.rate_limited,
            duplicate_seq = dropped.duplicate,
            replayed_seq = dropped.replayed,
            non_finite_values = dropped.non_finite,
            reserved_license_metrics = dropped.reserved,
            malformed_entries = dropped.malformed,
            over_limit_entries = dropped.over_limit,
            "agent telemetry dropped at ingress since the last line of this stream (counts only)"
        );
    }
    admission == Admission::Accept
}

async fn handle_agent_message(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    msg: grpc::AgentToServer,
    redis: &Option<redis::aio::ConnectionManager>,
    nats: &Option<async_nats::Client>,
) {
    // No catch-all arm below (VEZHA-173): a frame kind added to the proto must be decided here,
    // and one nothing uses is COUNTED, never silently dropped.
    let Some(payload) = msg.payload else {
        hub.agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::Empty);
        return;
    };
    match payload {
        grpc::agent_to_server::Payload::Telemetry(mut sample) => {
            // TEST ONLY (VEZHA-200): the planted panic of the stream task
            #[cfg(test)]
            if hub.panic_on_telemetry.load(Ordering::SeqCst) {
                panic!("planted panic in the agent stream task (VEZHA-200 test)");
            }
            // VEZHA-160: a stream whose ingest mode is not Active (paused, unlicensed, ignored,
            // geo-blocked: the mode it was told at the hello or at the last refresh) neither
            // stores nor publishes its telemetry, whatever its agent does; the drop is counted.
            // Heartbeats, events and command results of the stream do not come through here.
            if let Some(reason) = hub.ingest_drop_reason(server_id, generation) {
                hub.ingest_mode_drops.record(reason);
                return;
            }
            // The sample was screened by `screen_telemetry` in the read loop: whatever licence
            // metric the agent reported is already gone (VEZHA-172), so this one, computed by
            // the backend, is the only `license.*` the sample carries.
            // Inject cached license metric into the telemetry
            if let Some(days) = hub.get_license_days(server_id).await {
                sample.metrics.push(grpc::MetricPoint {
                    metric_key: "license.days_until_expiry".to_string(),
                    labels: HashMap::new(),
                    value: days,
                });
            }
            if hub
                .store_telemetry(server_id, generation, sample.clone())
                .await
            {
                publish_telemetry_to_redis(hub, redis, server_id, &sample).await;
                publish_telemetry_to_nats(hub, nats, server_id, &sample).await;
            }
        }
        grpc::agent_to_server::Payload::CommandResult(result) => {
            let cid = result.command_id.clone();
            // server_id is the authenticated identity of the inbound
            // agent stream — passed through so the hub can verify the
            // result is coming from the agent the command was sent to.
            hub.deliver_command_result(&cid, result, server_id).await;
        }
        // VEZHA-147: the frame that says the session is over (`Exited` of a terminal or a docker
        // exec; `Stopped` of a VNC capture, the end of the session its agent started) relays the
        // payload it carries, if any, and then ends the session so that the browser's socket
        // closes. A VNC `Error` is only a notice (the agent keeps the session), so it is traffic.
        grpc::agent_to_server::Payload::TerminalData(td) => {
            let over = td.action == grpc::TerminalAction::Exited as i32;
            // the echo mode the agent reports (VEZHA-205) is recorded BEFORE the frame's bytes
            // are relayed: the prompt and the mode that goes with it reach the browser side
            // in that order. The field is never relayed as bytes.
            if !over {
                note_terminal_input_mode(
                    hub,
                    nats,
                    (server_id, generation),
                    &td.session_id,
                    td.input_mode,
                )
                .await;
            }
            relay_agent_tunnel_frame(
                hub,
                nats,
                (server_id, generation),
                &td.session_id,
                "terminal",
                td.data,
                over,
            )
            .await;
        }
        grpc::agent_to_server::Payload::VncData(vd) => {
            let over = vd.action == grpc::VncAction::Stopped as i32;
            relay_agent_tunnel_frame(
                hub,
                nats,
                (server_id, generation),
                &vd.session_id,
                "vnc",
                vd.data,
                over,
            )
            .await;
        }
        // The heartbeat refreshed `last_seen_at` in the read loop (`LastSeenRefresher`); the
        // product has no store or view for it, nor for the two event kinds (see `agent_frames`).
        grpc::agent_to_server::Payload::Heartbeat(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::Heartbeat),
        grpc::agent_to_server::Payload::UserSessionEvent(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::UserSession),
        grpc::agent_to_server::Payload::RemovableStorageEvent(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::RemovableStorage),
        // the stream's Hello was read before this loop: nothing a later one says is used
        grpc::agent_to_server::Payload::Hello(_) => hub
            .agent_frames
            .note_unconsumed(server_id, UnconsumedFrame::RepeatedHello),
    }
}

/// One `TerminalData` / `VncData` frame of an agent: relayed to the NATS browser nodes and to the
/// local tunnel of the session, as before. `session_over` (the frame is the agent's `Exited` /
/// `Stopped`, VEZHA-147): the payload is relayed only when there is one (an empty message is no
/// traffic: the browser got an empty message and a socket that stayed open), then the session
/// ends ([`AgentHub::end_session_of_agent`]). A frame that ends nothing and relays nothing is
/// still counted as one that named no session, as every frame was.
async fn relay_agent_tunnel_frame(
    hub: &AgentHub,
    nats: &Option<async_nats::Client>,
    (server_id, generation): (Uuid, StreamGeneration),
    session_id: &str,
    kind: &str,
    data: Vec<u8>,
    session_over: bool,
) {
    let silent_end = session_over && data.is_empty();
    if !silent_end {
        relay_tunnel_to_nats(hub, nats, (server_id, generation), session_id, kind, &data).await;
        hub.deliver_tunnel_data_from(session_id, data, server_id, generation)
            .await;
    }
    if session_over
        && !hub
            .end_session_of_agent(session_id, server_id, generation, nats)
            .await
        && silent_end
    {
        hub.agent_frames.note_unrouted_tunnel_frame();
    }
}

/// Records the echo mode a `TerminalData` frame carries ([`AgentHub::note_input_mode`]) and, when
/// the session is relayed over NATS and the mode CHANGED, publishes it for the browser node on
/// `vezha.tunnel-mode.<session>.<server id>` (a 1-byte body: 0 unknown, 1 echo, 2 no echo). The
/// subject is NOT under `vezha.tunnel-out.*`: an older browser node relays everything there to
/// the browser as terminal output. The server id is the authenticated identity of the stream,
/// never a field of the frame. An agent that never reports a mode (absent field = unknown, no
/// change) publishes nothing.
async fn note_terminal_input_mode(
    hub: &AgentHub,
    nats: &Option<async_nats::Client>,
    (server_id, generation): (Uuid, StreamGeneration),
    session_id: &str,
    input_mode: i32,
) {
    let mode = crate::terminal_audit_mode::InputMode::from_wire(input_mode);
    let Some(changed) = hub
        .note_input_mode(session_id, server_id, generation, mode)
        .await
    else {
        return;
    };
    let Some(nats) = nats else { return };
    let subject = crate::terminal_audit_mode::mode_subject(session_id, server_id);
    // bounded (VEZHA-171): a wedged NATS must not hold the agent's loop
    let published = hub
        .publish_to_nats_bounded("tunnel input mode", async {
            crate::nats_auth::publish(nats, subject, vec![changed.as_u8()])
                .await
                .is_ok()
        })
        .await;
    if !published {
        // dropped (wedged or paused NATS): the record forgets what it published, so that the
        // next frame of the agent (every output frame carries the mode) publishes it again
        hub.forget_published_input_mode(session_id, server_id).await;
    }
}

/// One round of the periodic re-publish (VEZHA-205 F4): the CURRENT mode of every NATS session of
/// `server_id` whose mode is known, one byte on the session's mode subject, bounded like the
/// publish of a change. Nothing is published for a session whose mode is unknown, so an agent that
/// reports no mode (every fielded agent) causes no message at all. Returns how many were published.
pub(crate) async fn republish_input_modes(
    hub: &AgentHub,
    nats: &async_nats::Client,
    server_id: Uuid,
) -> usize {
    let mut published = 0;
    for (session_id, mode) in hub.known_input_modes(server_id).await {
        let subject = crate::terminal_audit_mode::mode_subject(&session_id, server_id);
        let sent = hub
            .publish_to_nats_bounded("tunnel input mode repeat", async {
                crate::nats_auth::publish(nats, subject, vec![mode.as_u8()])
                    .await
                    .is_ok()
            })
            .await;
        published += usize::from(sent);
    }
    published
}

/// The ticker of [`republish_input_modes`] for one agent (started with the agent's NATS listener,
/// ends with it): every `every`, until `cancel`.
async fn run_mode_republisher(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    every: StdDuration,
    cancel: tokio_util::sync::CancellationToken,
) {
    let mut ticker = tokio::time::interval(every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                republish_input_modes(&hub, &nats, server_id).await;
            }
        }
    }
}

async fn publish_telemetry_to_redis(
    hub: &AgentHub,
    redis: &Option<redis::aio::ConnectionManager>,
    server_id: Uuid,
    sample: &grpc::TelemetrySample,
) {
    let Some(conn) = redis else { return };
    use prost::Message;
    let key = format!("vezha:telemetry:{server_id}");
    let bytes = sample.encode_to_vec();
    let mut conn = conn.clone();
    // bounded (VEZHA-171): the connection manager has no response timeout, and a Redis that never
    // answers must not hold the agent's loop; the sample is stored in the hub whatever Redis does
    hub.publish_to_redis_bounded(async {
        let result: Result<(), redis::RedisError> = redis::cmd("SET")
            .arg(&key)
            .arg(&bytes)
            .arg("EX")
            .arg(30_u32)
            .query_async(&mut conn)
            .await;
        match result {
            Ok(()) => true,
            Err(e) => {
                warn!(%e, %server_id, "failed to publish telemetry to Redis");
                false
            }
        }
    })
    .await;
}

/// Publish telemetry to NATS for the AlertEvaluator to consume.
/// Serialises the protobuf sample as JSON with server_id and session metadata.
async fn publish_telemetry_to_nats(
    hub: &AgentHub,
    nats: &Option<async_nats::Client>,
    server_id: Uuid,
    sample: &grpc::TelemetrySample,
) {
    let Some(nats) = nats else { return };
    let metrics: Vec<serde_json::Value> = sample
        .metrics
        .iter()
        .map(|m| {
            serde_json::json!({
                "metric_key": m.metric_key,
                "labels": m.labels,
                "value": m.value,
            })
        })
        .collect();
    let payload = serde_json::json!({
        "server_id": server_id,
        "session_id": sample.session_id,
        "seq": sample.seq,
        "metrics": metrics,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    // bounded (VEZHA-171): a wedged NATS must not hold the agent's loop, the sample is stored
    hub.publish_to_nats_bounded("telemetry", async {
        nats.publish("vezha.telemetry.accepted", bytes.into())
            .await
            .is_ok()
    })
    .await;
}

/// Publishes a tunnel frame of the agent behind `server_id` for the browser node of the session,
/// on `vezha.tunnel-out.<session>.<kind>.<server id>` (VEZHA-174), but only for a session that
/// browser node opened for THIS agent ([`AgentHub::route_agent_tunnel_frame`]): a session id
/// the agent merely names (another agent's, one that does not exist, one with dots or
/// wildcards in it) publishes nothing. The server id is the authenticated identity of the
/// stream, never a field of the frame. The browser node's `vezha.tunnel-out.<session>.>`
/// subscription also matches the older `<session>.<kind>` subject, so the extra token needs no
/// change of subscription (rolling upgrade).
async fn relay_tunnel_to_nats(
    hub: &AgentHub,
    nats: &Option<async_nats::Client>,
    (server_id, generation): (Uuid, StreamGeneration),
    session_id: &str,
    kind: &str,
    data: &[u8],
) {
    let Some(nats) = nats else { return };
    if hub
        .route_agent_tunnel_frame(session_id, server_id, generation, kind, data.len())
        .await
        != TunnelFrameRoute::Publish
    {
        return;
    }
    let subject = format!("vezha.tunnel-out.{session_id}.{kind}.{server_id}");
    // bounded (VEZHA-171): a wedged NATS must not hold the agent's loop; the frame is dropped
    if hub
        .publish_to_nats_bounded("tunnel frame", async {
            crate::nats_auth::publish(nats, subject, data.to_vec())
                .await
                .is_ok()
        })
        .await
    {
        hub.tunnel_relay.published.fetch_add(1, Ordering::Relaxed);
    }
}

/// Runs in ingress mode: listens for command and tunnel requests from
/// business-api via NATS, forwards them to the locally connected agent.
async fn run_nats_command_listener(
    nats: Option<async_nats::Client>,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let Some(nats) = nats else {
        info!(%server_id, "NATS relay disabled (no client)");
        return;
    };
    let cmd_cancel = cancel.clone();
    let cfg_cancel = cancel.clone();
    let mode_cancel = cancel.clone();
    let cmd_task = tokio::spawn(run_nats_cmd_sub(
        nats.clone(),
        hub.clone(),
        server_id,
        cmd_cancel,
    ));
    let tun_task = tokio::spawn(run_nats_tunnel_sub(
        nats.clone(),
        hub.clone(),
        server_id,
        cancel,
    ));
    let mode_task = tokio::spawn(run_mode_republisher(
        nats.clone(),
        hub.clone(),
        server_id,
        INPUT_MODE_REPUBLISH_INTERVAL,
        mode_cancel,
    ));
    let cfg_task = tokio::spawn(run_nats_config_sub(nats, hub, server_id, cfg_cancel));
    let _ = cmd_task.await;
    let _ = tun_task.await;
    let _ = cfg_task.await;
    let _ = mode_task.await;
}

async fn run_nats_cmd_sub(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let subject = format!("vezha.cmd.{server_id}");
    let Ok(mut sub) = nats.subscribe(subject.clone()).await else {
        warn!(%server_id, "failed to subscribe to NATS cmd subject");
        return;
    };
    info!(%server_id, %subject, "NATS cmd relay active");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            msg = sub.next() => {
                let Some(msg) = msg else { break };
                debug!(%server_id, "received NATS cmd message");
                handle_nats_command(&hub, server_id, msg, &nats).await;
            }
        }
    }
    info!(%server_id, "NATS cmd relay stopped");
    let _ = sub.unsubscribe().await;
}

async fn run_nats_tunnel_sub(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let subject = format!("vezha.tunnel.{server_id}.>");
    let Ok(mut sub) = nats.subscribe(subject.clone()).await else {
        warn!(%server_id, "failed to subscribe to NATS tunnel subject");
        return;
    };
    info!(%server_id, %subject, "NATS tunnel relay active");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            msg = sub.next() => {
                let Some(msg) = msg else { break };
                handle_nats_tunnel(&hub, server_id, msg, &nats).await;
            }
        }
    }
    info!(%server_id, "NATS tunnel relay stopped");
    let _ = sub.unsubscribe().await;
}

/// Subscribe to `vezha.config.{server_id}` for config updates from business-api.
/// Forwards as ConfigUpdate to the agent via gRPC.
async fn run_nats_config_sub(
    nats: async_nats::Client,
    hub: Arc<AgentHub>,
    server_id: Uuid,
    cancel: tokio_util::sync::CancellationToken,
) {
    let subject = format!("vezha.config.{server_id}");
    let Ok(mut sub) = nats.subscribe(subject.clone()).await else {
        warn!(%server_id, "failed to subscribe to NATS config subject");
        return;
    };
    info!(%server_id, %subject, "NATS config relay active");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            msg = sub.next() => {
                let Some(msg) = msg else { break };
                // VEZHA-210: a push that does not verify is dropped (one bounded warn)
                let Some(body) = crate::nats_auth::open(msg.subject.as_str(), &msg.payload) else {
                    continue;
                };
                // Parse the JSON payload: { "active_collectors": [10, 11, 12, 1, ...] }
                if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) {
                    let active: Vec<i32> = payload
                        .get("active_collectors")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|v| v.as_i64().map(|n| n as i32)).collect())
                        .unwrap_or_default();
                    let proc_limit = payload
                        .get("process_entry_limit")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0) as i32;

                    // Cache the remote on-demand config so the policy loop
                    // merges it instead of overwriting with zeros.
                    {
                        // Extract on-demand features (Processes=1, Containers=2, Services=3)
                        let mut on_demand_features: Vec<i32> = active.iter()
                            .filter(|&&f| f == grpc::CollectionFeature::Processes as i32
                                || f == grpc::CollectionFeature::Containers as i32
                                || f == grpc::CollectionFeature::Services as i32)
                            .copied()
                            .collect();
                        // The web collectors (WebStats=16) are a system collector in the list
                        // above, so a viewer of them has a field of its own (VEZHA-155).
                        if payload
                            .get("web_stats_viewers")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                        {
                            on_demand_features.push(grpc::CollectionFeature::WebStats as i32);
                        }
                        let mut remote = hub.remote_on_demand.write().await;
                        remote.insert(server_id, RemoteOnDemand {
                            process_entry_limit: proc_limit,
                            active_features: on_demand_features,
                        });
                    }

                    // Push merged config (policy loop system metrics + remote on-demand)
                    hub.push_collection_config(server_id).await;
                }
            }
        }
    }
    info!(%server_id, "NATS config relay stopped");
    let _ = sub.unsubscribe().await;
}

async fn handle_nats_command(
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    nats: &async_nats::Client,
) {
    handle_nats_command_with(crate::nats_auth::global(), hub, server_id, msg, nats).await;
}

/// [`handle_nats_command`] with the message authentication given (VEZHA-210): with a key, a
/// message that is not signed for this subject, fresh and not seen before never reaches the agent
/// (dropped, one bounded warn); the reply is signed for the reply subject.
pub(crate) async fn handle_nats_command_with(
    auth: Option<&crate::nats_auth::NatsAuth>,
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    nats: &async_nats::Client,
) {
    #[derive(serde::Deserialize)]
    struct CmdReq {
        command_type: i32,
        #[serde(default)]
        params: HashMap<String, String>,
    }
    // the reply subject the command arrived with is part of the MAC: a command re-published with
    // another inbox (to redirect the answer) does not verify
    let Some(body) = crate::nats_auth::open_reply_with(
        auth,
        msg.subject.as_str(),
        msg.reply.as_ref().map(|r| r.as_str()),
        &msg.payload,
    ) else {
        return;
    };
    let Ok(req) = serde_json::from_slice::<CmdReq>(body) else {
        return;
    };
    let result = hub
        .send_command(server_id, req.command_type, req.params)
        .await;
    let reply_json = command_reply_json(result);
    let bytes = serde_json::to_vec(&reply_json).unwrap_or_default();
    if let Some(reply_to) = msg.reply {
        let body = crate::nats_auth::seal_with(auth, reply_to.as_str(), bytes);
        let _ = nats.publish(reply_to, body).await;
    }
}

/// The body of the reply to a relayed command. The agent's own answer keeps its three fields. A
/// hub error (no agent here, the wait ended, the send failed, the waiter was dropped) is a
/// TRANSPORT failure, not a command the agent ran and failed: it carries `transport_error` (a
/// [`HubErrorKind::wire`] word) next to the old fields, so the business node answers it as it
/// answers the local hub's errors (502 / 504). The old fields stay (`success: false`, the text in
/// `error`), so a business node of the version before this field reads the reply as it always did
/// (a domain failure), and a reply of an old ingress node, which has no field, stays one.
pub(crate) fn command_reply_json(result: Result<grpc::CommandResult, String>) -> serde_json::Value {
    match result {
        Ok(r) => serde_json::json!({
            "success": r.success, "output": r.output, "error": r.error,
        }),
        Err(e) => serde_json::json!({
            "success": false, "output": "", "error": e,
            "transport_error": HubErrorKind::classify(&e).wire(),
        }),
    }
}

async fn handle_nats_tunnel(
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    nats: &async_nats::Client,
) {
    handle_nats_tunnel_with(crate::nats_auth::global(), hub, server_id, msg, nats).await;
}

/// [`handle_nats_tunnel`] with the message authentication given (VEZHA-210): a tunnel message
/// that does not verify opens, feeds or closes nothing.
pub(crate) async fn handle_nats_tunnel_with(
    auth: Option<&crate::nats_auth::NatsAuth>,
    hub: &AgentHub,
    server_id: Uuid,
    msg: async_nats::Message,
    _nats: &async_nats::Client,
) {
    let Some(body) = crate::nats_auth::open_with(auth, msg.subject.as_str(), &msg.payload) else {
        return;
    };
    // Subject: vezha.tunnel.{server_id}.to-agent.{session_id}.{kind}
    let parts: Vec<&str> = msg.subject.as_str().split('.').collect();
    if parts.len() < 6 {
        return;
    }
    if parts[3] != "to-agent" {
        return;
    }
    let session_id = parts[4];
    let kind = parts[5];
    dispatch_tunnel_action(hub, server_id, session_id, kind, body.to_vec()).await;
}

async fn dispatch_tunnel_action(
    hub: &AgentHub,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    payload: Vec<u8>,
) {
    match kind {
        "terminal-data" => {
            let _ = hub
                .send_terminal_data(server_id, session_id, payload, 1)
                .await;
        }
        "terminal-resize" => {
            let _ = hub
                .send_terminal_data(server_id, session_id, payload, 2)
                .await;
        }
        "vnc" => {
            let _ = hub.send_vnc_data(server_id, session_id, payload, 2).await;
        }
        _ => dispatch_tunnel_command(hub, server_id, session_id, kind, payload).await,
    }
}

async fn dispatch_tunnel_command(
    hub: &AgentHub,
    server_id: Uuid,
    session_id: &str,
    kind: &str,
    payload: Vec<u8>,
) {
    let cmd = match kind {
        "start-terminal" => 8,
        "stop-terminal" => 9,
        "start-vnc" => 3,
        "stop-vnc" => 4,
        "start-docker-exec" => 16,
        "stop-docker-exec" => 17,
        _ => return,
    };
    let mut params = HashMap::from([("session_id".to_string(), session_id.to_string())]);
    if cmd == 16 {
        // The payload is the container id a publisher on `vezha.tunnel.*` chose (VEZHA-210: who
        // can publish there is not decided here). Check it with the rule the HTTP routes use
        // (VEZHA-196) before it reaches the agent: defence in depth, the agent checks it too.
        // A missing, non-UTF-8 or invalid id starts nothing.
        let valid = std::str::from_utf8(&payload)
            .ok()
            .filter(|id| crate::is_valid_container_id(id));
        let Some(cid) = valid else {
            warn!(
                %server_id,
                session_id,
                payload_len = payload.len(),
                payload = ?String::from_utf8_lossy(&payload).chars().take(64).collect::<String>(),
                "dropped a start-docker-exec tunnel command: the container id is missing or invalid"
            );
            return;
        };
        params.insert("container_id".to_string(), cid.to_string());
    }
    // The session the browser node names is the one this agent may feed from now on, and only
    // until its stop (VEZHA-174): the agent-to-NATS direction publishes frames of recorded
    // sessions only. Nothing is started for a session that cannot be recorded.
    if matches!(cmd, 3 | 8 | 16) {
        match hub.record_nats_session(server_id, session_id).await {
            NatsSessionRecord::Recorded => {}
            // no stream here (a relay that outlived its agent, or the agent is on another
            // node): the start would have reached nobody, as before
            NatsSessionRecord::Offline => return,
            record => {
                let total = hub
                    .tunnel_relay
                    .start_refused
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if let Some(suppressed) =
                    hub.tunnel_relay.log_start.permit(std::time::Instant::now())
                {
                    warn!(
                        %server_id, kind, ?record, total, suppressed,
                        session_id = ?log_session_id(session_id),
                        "dropped a tunnel start: its session cannot be recorded for this agent"
                    );
                }
                return;
            }
        }
    } else {
        hub.forget_nats_session(server_id, session_id).await;
    }
    let _ = hub.fire_command(server_id, cmd, params).await;
}

pub(crate) struct ServerPolicy {
    pub(crate) ingest_mode: i32,
    pub(crate) ignore_reasons: Vec<i32>,
    effective_license: i32,
    license_expires_at: Option<prost_types::Timestamp>,
    ip_mismatch_policy: i32,
    effective_ip: String,
    pub(crate) pinned_ip: String,
    /// `servers.ip_stick_mode` as the policy statement read it (the pin step skips its write by it).
    ip_stick_mode: bool,
    enabled_collectors: Vec<String>,
    /// The standing of the server's owner, read by the same statement (VEZHA-163: the 30 s
    /// refresh of a live stream judges the owner with the row it reads anyway, not with a second
    /// query per stream).
    owner: crate::owner_standing::OwnerStanding,
    /// `Some` when geo rules apply and the check could not be made (VEZHA-161 TL review). The
    /// hello refuses on it (`resolve_hello_policy`); the 30 s refresh of a live stream decides
    /// what to do with it by its cause (`run_policy_loop`), and the rest of the policy above is
    /// valid either way (the owner gate, the licence, the collectors do not wait for the geo step).
    geo_undecided: Option<GeoUndecided>,
}

/// The policy of a HELLO: the policy of `resolve_server_policy`, or the fixed refusal when the
/// geo check cannot be made (fail closed, VEZHA-161).
pub(crate) async fn resolve_hello_policy(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> Result<ServerPolicy, Status> {
    let policy = resolve_server_policy(db, server_id, client_ip, geoip).await?;
    if let Some(undecided) = policy.geo_undecided {
        if let Some(held_back) = GEO_UNDECIDED_LOG.due(std::time::Instant::now()) {
            warn!(
                reason = undecided.as_str(),
                held_back,
                "geo blocks are configured and the check could not be made: the hello is refused (fail closed). Logged at most once every 10 seconds"
            );
        }
        return Err(undecided.status());
    }
    Ok(policy)
}

/// The policy of a server: LOAD the facts (`load_policy_facts`, SQL and the GeoIP lookup), DECIDE
/// (`vezha_domain::policy::decide_policy`, pure), then log and map the decision to the wire values
/// (VEZHA-34 D2). A geo check that cannot be made does NOT fail this function: it is reported in
/// `ServerPolicy::geo_undecided` and the rest of the policy is complete.
async fn resolve_server_policy(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> Result<ServerPolicy, Status> {
    let read = load_policy_facts(db, server_id, client_ip, geoip).await?;
    let decision = decide_policy(&read.facts);

    if decision.unknown_licence_levels > 0 && first_unknown_level_warning(read.owner_id) {
        warn!(
            %server_id,
            owner_id = %read.owner_id,
            unknown = decision.unknown_licence_levels,
            "licence assignment with a level the platform does not know licenses nothing",
        );
    }
    if decision.geo == GeoDecision::Blocked {
        info!("geo blocked");
    }
    // the hello and the 30 s refresh both come through this function, so they agree (see `ip_stick`)
    if read.facts.ip_mismatch {
        note_ip_mismatch(server_id, &read.effective_ip, &read.pinned_ip);
    }

    let mode = wire_ingest_mode(decision.ingest_mode);
    let reasons: Vec<i32> = decision
        .ignore_reasons
        .iter()
        .map(|reason| wire_ignore_reason(*reason))
        .collect();
    let (eff_license, expires) = match decision.licence {
        Some(licence) => (
            licence.level.proto(),
            Some(to_prost_timestamp(datetime::end_of_day(licence.expires_on))),
        ),
        None => (0, None),
    };

    info!(
        %server_id,
        client_ip = %read.effective_ip,
        %eff_license,
        platform_paused = %read.facts.platform_paused,
        db_ingest = %read.facts.stored_ingest_mode,
        mode,
        ?reasons,
        "resolved server policy",
    );

    Ok(ServerPolicy {
        ingest_mode: mode,
        ignore_reasons: reasons,
        effective_license: eff_license,
        license_expires_at: expires,
        ip_mismatch_policy: wire_ip_mismatch_policy(decision.ip_mismatch_policy),
        effective_ip: read.effective_ip,
        pinned_ip: read.pinned_ip,
        ip_stick_mode: read.ip_stick_mode,
        enabled_collectors: read.enabled_collectors,
        owner: read.owner,
        geo_undecided: match decision.geo {
            GeoDecision::Undecided(cause) => Some(cause),
            GeoDecision::Allowed | GeoDecision::Blocked => None,
        },
    })
}

/// The wire value of the ingest mode a decision tells (`grpc::IngestMode`).
fn wire_ingest_mode(mode: IngestMode) -> i32 {
    match mode {
        IngestMode::Active => grpc::IngestMode::Active as i32,
        IngestMode::Ignore => grpc::IngestMode::Ignore as i32,
    }
}

/// The wire value of an ignore reason (`grpc::IgnoreReason`).
fn wire_ignore_reason(reason: IgnoreReason) -> i32 {
    match reason {
        IgnoreReason::LicenseExpired => grpc::IgnoreReason::LicenseExpired as i32,
        IgnoreReason::PlatformPaused => grpc::IgnoreReason::PlatformPaused as i32,
        IgnoreReason::GeoBlocked => grpc::IgnoreReason::GeoBlocked as i32,
        IgnoreReason::IpMismatch => grpc::IgnoreReason::IpMismatch as i32,
    }
}

/// The wire value of the owner's IP mismatch policy (`grpc::IpMismatchPolicy`).
fn wire_ip_mismatch_policy(policy: IpMismatchPolicy) -> i32 {
    match policy {
        IpMismatchPolicy::Reject => grpc::IpMismatchPolicy::Reject as i32,
        IpMismatchPolicy::Ignore => grpc::IpMismatchPolicy::Ignore as i32,
        IpMismatchPolicy::Allow => grpc::IpMismatchPolicy::Allow as i32,
    }
}

/// What the statements of `load_policy_facts` read of one server: the facts `decide_policy` judges and
/// the values that pass through to `ServerPolicy` unjudged.
struct PolicyRead {
    facts: PolicyFacts,
    owner: crate::owner_standing::OwnerStanding,
    owner_id: Uuid,
    pinned_ip: String,
    ip_stick_mode: bool,
    enabled_collectors: Vec<String>,
    /// The client address as text (the empty text when none was resolved).
    effective_ip: String,
}

/// The loader half of `resolve_server_policy` (VEZHA-34 D2): SQL and the GeoIP lookup, no rule. It
/// reads in this order, as the function did before the split: the server row with the owner's standing,
/// the licence (only for an owner who may run agents), the geo rules and, when rules apply, the lookup of
/// the address, the owner's IP mismatch policy. The only choice it makes is WHAT TO READ.
async fn load_policy_facts(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> Result<PolicyRead, Status> {
    let row = db
        .query_opt(
            &format!(
                "SELECT s.cluster_id, s.platform_paused, \
                        COALESCE(s.pinned_ip, '') AS pinned_ip, s.ip_stick_mode, \
                        s.ingest_mode, c.owner_id, \
                        c.enabled_collectors_json, {} \
                 FROM servers s \
                 JOIN clusters c ON c.id = s.cluster_id \
                 LEFT JOIN app_users u ON u.id = c.owner_id \
                 WHERE s.id = $1",
                crate::owner_standing::COLUMNS
            ),
            &[&server_id],
        )
        .await
        .map_err(db_status)?
        .ok_or_else(|| fixed(Code::NotFound, "[0x000C0009] Server not found"))?;
    let owner = crate::owner_standing::standing_of(&row);

    let owner_id: Uuid = row.get("owner_id");
    let platform_paused: bool = row.get("platform_paused");
    let pinned_ip: String = row.get("pinned_ip");
    let ip_stick_mode: bool = row.get("ip_stick_mode");
    let db_ingest: String = row.get("ingest_mode");
    let enabled_collectors_raw: Option<String> =
        row.try_get("enabled_collectors_json").ok().flatten();
    let enabled_collectors: Vec<String> = enabled_collectors_raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    // The licence is read only for an owner who may run agents (VEZHA-163 + VEZHA-162): the
    // hello has refused an owner who is out before it gets here, and the 30 s refresh ends the
    // stream for one right after this call, sending and caching nothing; so for an owner who is
    // out the licence is not read at all (no query, no unknown-level warning for that owner).
    let licence = if owner.state.may_run_agents() {
        load_licence_facts(db, server_id).await.map_err(db_status)?
    } else {
        None
    };

    let effective_ip = client_ip.map(|ip| ip.to_string()).unwrap_or_default();

    let geo = load_geo_facts(db, geoip, client_ip, owner_id).await;

    // VEZHA-1: whether a server that must stick to its address (`ip_stick_mode` off) is now reached
    // from another one (the rule is `ip_stick::is_mismatch`; what it means for the policy is decided
    // by `decide_policy`).
    let ip_mismatch = crate::ip_stick::is_mismatch(ip_stick_mode, &pinned_ip, client_ip);

    let ip_mismatch_policy = load_ip_mismatch_policy(db, owner_id).await;

    Ok(PolicyRead {
        facts: PolicyFacts {
            platform_paused,
            stored_ingest_mode: db_ingest,
            licence,
            geo,
            ip_mismatch,
            ip_mismatch_policy,
        },
        owner,
        owner_id,
        pinned_ip,
        ip_stick_mode,
        enabled_collectors,
        effective_ip,
    })
}

/// TEST ONLY (VEZHA-34 D2, the characterization tests of the policy rules,
/// `grpc_ingress_tests/policy_characterization_tests.rs`): `ServerPolicy` keeps most of its fields
/// private, so a sibling test module reads it through ONE line of text.
#[cfg(test)]
impl ServerPolicy {
    pub(crate) fn probe(&self) -> String {
        format!(
            "mode={} reasons={:?} licence={} expires={:?} ip_policy={} effective_ip={:?} pinned={:?} stick={} collectors={:?} owner={} geo={}",
            self.ingest_mode,
            self.ignore_reasons,
            self.effective_license,
            self.license_expires_at.as_ref().map(|t| t.seconds),
            self.ip_mismatch_policy,
            self.effective_ip,
            self.pinned_ip,
            self.ip_stick_mode,
            self.enabled_collectors,
            self.owner.state.label(),
            self.geo_undecided.map_or("none", GeoUndecided::as_str),
        )
    }
}

/// TEST ONLY: `resolve_server_policy` as one line of text (`ServerPolicy::probe`), or the status.
#[cfg(test)]
pub(crate) async fn resolve_server_policy_probe(
    db: &Client,
    server_id: Uuid,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
) -> String {
    match resolve_server_policy(db, server_id, client_ip, geoip).await {
        Ok(policy) => policy.probe(),
        Err(status) => format!("status {:?} {}", status.code(), status.message()),
    }
}

/// TEST ONLY: the geo check of a hello (the facts of `load_geo_facts` judged by `decide_geo`) as what it does
/// to a fresh `(mode, reasons)` = `(1, [])`, as one line of text.
#[cfg(test)]
pub(crate) async fn check_geo_blocks_probe(
    db: &Client,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
    owner_id: Uuid,
) -> String {
    let facts = load_geo_facts(db, geoip, client_ip, owner_id).await;
    let (mode, reasons, undecided) = match vezha_domain::policy::decide_geo(&facts) {
        GeoDecision::Blocked => (
            wire_ingest_mode(IngestMode::Ignore),
            vec![wire_ignore_reason(IgnoreReason::GeoBlocked)],
            None,
        ),
        GeoDecision::Allowed => (wire_ingest_mode(IngestMode::Active), Vec::new(), None),
        GeoDecision::Undecided(cause) => (
            wire_ingest_mode(IngestMode::Active),
            Vec::new(),
            Some(cause),
        ),
    };
    format!(
        "mode={mode} reasons={reasons:?} undecided={}",
        undecided.map_or("none", GeoUndecided::as_str)
    )
}

/// The owners whose unknown licence level has been warned about (VEZHA-162): the policy is
/// resolved again every 30 s per server, and one bad row must not fill the log.
static UNKNOWN_LEVEL_WARNED: std::sync::OnceLock<Mutex<std::collections::HashSet<Uuid>>> =
    std::sync::OnceLock::new();

/// An upper bound on the owners remembered, so that the set cannot grow without limit.
const UNKNOWN_LEVEL_WARNED_MAX: usize = 4096;

/// True the first time `owner_id` is seen (and while there is room to remember it).
fn first_unknown_level_warning(owner_id: Uuid) -> bool {
    let mut seen = UNKNOWN_LEVEL_WARNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    seen.len() < UNKNOWN_LEVEL_WARNED_MAX && seen.insert(owner_id)
}

/// The licence a server holds today, as the ONE loader every licence answer uses (VEZHA-162):
/// the handshake and the 30 s refresh (`load_policy_facts`), the licence-days metrics
/// (`compute_license_days`, the alert evaluator's `license.days_until_expiry`) and the HTTP
/// side's effective level (`try_effective_license_level`: the displayed level and the Total
/// gate). The statement (`load_licence_facts`) and the judgement (`vezha_domain::policy::decide_licence`,
/// VEZHA-34 D2) are the two halves.
pub(crate) async fn load_licence_of_server(
    db: &Client,
    server_id: Uuid,
) -> Result<LicenceOfServer, tokio_postgres::Error> {
    Ok(decide_licence(
        load_licence_facts(db, server_id).await?.as_ref(),
    ))
}

/// The loader of the licence of a server: ALL the assignments of the server in one statement, in a
/// deterministic order, together with the database's own `CURRENT_DATE` (VEZHA-180: the date the
/// licence is judged by is the database's, so the count cannot disagree with the licence check by a
/// day when the database's time zone is not UTC); `None` when the server has no assignment at all.
async fn load_licence_facts(
    db: &Client,
    server_id: Uuid,
) -> Result<Option<LicenceFacts>, tokio_postgres::Error> {
    let rows = db
        .query(
            "SELECT CURRENT_DATE AS db_date, l.level, l.start_date, l.end_date, l.is_active, \
                    (l.paused_at IS NOT NULL) AS paused, (l.deleted_at IS NOT NULL) AS deleted, \
                    sla.activates_at, (sla.deactivated_at IS NOT NULL) AS deactivated \
             FROM server_license_assignments sla \
             JOIN licenses l ON l.id = sla.license_id \
             WHERE sla.server_id = $1 \
             ORDER BY sla.activates_at DESC, sla.created_at DESC, sla.id",
            &[&server_id],
        )
        .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let db_date: Day = first.get("db_date");
    let assignments: Vec<Assignment> = rows
        .iter()
        .map(|r| Assignment {
            level: r.get("level"),
            start_date: r.get("start_date"),
            end_date: r.get("end_date"),
            is_active: r.get("is_active"),
            paused: r.get("paused"),
            deleted: r.get("deleted"),
            activates_at: r.get("activates_at"),
            deactivated: r.get("deactivated"),
        })
        .collect();
    Ok(Some(LicenceFacts {
        judged_on: db_date,
        assignments,
    }))
}

/// The text of the refusal of a hello whose geo check could not be made (VEZHA-161): blocks are
/// configured and the address of the caller cannot be placed (no GeoIP database, no address, an
/// address the database does not know, an IPv6 address against an IPv4 database) or the block
/// tables cannot be read. gRPC `Unavailable` (the 503 of this protocol), a fixed text that names
/// no cause: a caller must not learn which rule, which table or which database state refused it
/// (the cause goes to the server log, one word). A caller that IS blocked is not refused: it is
/// admitted with ingest `Ignore` and the reason `GeoBlocked` (the 403 of this protocol), which
/// is a different answer.
const GEO_UNDECIDED_TEXT: &str =
    "[0x000C0019] the client address could not be verified right now, try again later";

/// The refusal of a hello whose geo check could not be made. `GeoUndecided` (why a check could not
/// be made, server log only: `as_str`; whether a live stream survives it: `is_transient`) is a rule
/// of the domain crate (`vezha_domain::policy`, VEZHA-34 D2); the status on the wire is the backend's.
trait GeoUndecidedStatus {
    /// The refusal: always the same status, whatever the cause.
    fn status(self) -> Status;
}

impl GeoUndecidedStatus for GeoUndecided {
    fn status(self) -> Status {
        fixed(Code::Unavailable, GEO_UNDECIDED_TEXT)
    }
}

/// At most one warning in this long PER SERVER about a stream ignored for an address other than
/// the pinned one (VEZHA-1, F1 of the TL review: a gate keyed by the server id, so several
/// ignored servers are each named; the refresh runs every 30 s per stream). The map of servers
/// is bounded (`IP_MISMATCH_LOG_SERVERS`): beyond it the servers that did not fit share one line
/// per interval.
const IP_MISMATCH_LOG_INTERVAL: StdDuration = StdDuration::from_secs(10);
const IP_MISMATCH_LOG_SERVERS: usize = 1024;
static IP_MISMATCH_LOG: crate::log_gate::KeyedGate<Uuid> =
    crate::log_gate::KeyedGate::new(IP_MISMATCH_LOG_INTERVAL, IP_MISMATCH_LOG_SERVERS);

/// How long the pin of a live stream's address may wait inside the licence-days step of the policy
/// refresh (VEZHA-1 TL review F6 / F8). Far above a keyed single-row write; a test process uses a
/// short one so that a lock held on the row can be shown not to hold the PolicyUpdate back.
#[cfg(not(test))]
const PIN_REFRESH_BOUND: StdDuration = StdDuration::from_secs(5);
#[cfg(test)]
const PIN_REFRESH_BOUND: StdDuration = StdDuration::from_secs(1);

/// At most one warning in this long about a pin that could not be written (VEZHA-1).
const PIN_FAILED_LOG_INTERVAL: StdDuration = StdDuration::from_secs(30);
static PIN_FAILED_LOG: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(PIN_FAILED_LOG_INTERVAL);

/// At most one warning in this long about hellos refused because a geo check could not be made.
const GEO_UNDECIDED_LOG_INTERVAL: StdDuration = StdDuration::from_secs(10);
static GEO_UNDECIDED_LOG: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(GEO_UNDECIDED_LOG_INTERVAL);

/// At most one warning in this long about live streams whose geo check could not be made at the
/// policy refresh (one gate for all the streams: the refresh runs every 30 s per stream).
const GEO_REFRESH_LOG_INTERVAL: StdDuration = StdDuration::from_secs(30);
static GEO_REFRESH_UNDECIDED_LOG: crate::log_gate::IntervalGate =
    crate::log_gate::IntervalGate::new(GEO_REFRESH_LOG_INTERVAL);

/// The geo and IP rules that apply to an owner's hello: the owner's own blocks and the global
/// blocks of the types the ingress enforces (`Ingress`, `Total`); `None` when a block table cannot
/// be read (`GeoRuleSet::Unreadable`: it is not known whether any rule applies).
async fn load_geo_rules(db: &Client, owner_id: Uuid) -> Option<Vec<GeoRule>> {
    let owner_rows = db
        .query(
            "SELECT level, code FROM geo_blocks \
             WHERE customer_id = $1",
            &[&owner_id],
        )
        .await
        .ok()?;
    let global_rows = db
        .query(
            "SELECT level, code FROM global_geo_blocks \
             WHERE block_type IN ('Ingress', 'Total')",
            &[],
        )
        .await
        .ok()?;
    Some(
        owner_rows
            .iter()
            .chain(global_rows.iter())
            .map(|row| GeoRule {
                level: row.get("level"),
                code: row.get("code"),
            })
            .collect(),
    )
}

/// The loader half of the geo check of a hello (VEZHA-161, FAIL CLOSED; the decision is
/// `vezha_domain::policy::decide_geo`, VEZHA-34 D2).
///
/// * The rules are read first. With none (no owner block, no global block the ingress enforces)
///   nothing is blocked and neither the address nor the GeoIP database is needed: an empty
///   configuration works with no database at all (`GeoRuleSet::NoRules`).
/// * With rules, the check needs the address (`client_ip`: the TCP peer or, behind a trusted
///   proxy, the right-most untrusted `x-forwarded-for` entry; never what the agent says of
///   itself) and an answer of the GeoIP database for it (`lookup_geo_place`). Whatever is missing
///   leaves the check undecided (`GeoUndecided`): no database, no address, no record for the
///   address, an IPv6 address the (IPv4-only) database cannot be asked about. An IPv4-mapped IPv6
///   address is the IPv4 address.
/// * A blocked address is not refused: the server is told to ignore the stream
///   (ingest mode 2, reason GeoBlocked).
async fn load_geo_facts(
    db: &Client,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
    owner_id: Uuid,
) -> GeoRuleSet {
    let Some(rules) = load_geo_rules(db, owner_id).await else {
        return GeoRuleSet::Unreadable;
    };
    if rules.is_empty() {
        return GeoRuleSet::NoRules;
    }
    GeoRuleSet::Rules {
        rules,
        lookup: lookup_geo_place(geoip, client_ip),
    }
}

/// The lookup of the client address in the GeoIP database, asked only when rules apply.
fn lookup_geo_place(
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    client_ip: Option<IpAddr>,
) -> GeoLookup {
    let Some(reader) = geoip else {
        return GeoLookup::NoDatabase;
    };
    let Some(ip) = client_ip.map(|ip| ip.to_canonical()) else {
        return GeoLookup::NoAddress;
    };
    if ip.is_ipv6() && reader.metadata.ip_version == 4 {
        return GeoLookup::Ipv6AgainstIpv4Database;
    }
    let Ok(found) = reader.lookup(ip) else {
        return GeoLookup::LookupFailed;
    };
    let Ok(decoded) = found.decode::<maxminddb::geoip2::City>() else {
        return GeoLookup::LookupFailed;
    };
    let Some(city) = decoded else {
        return GeoLookup::NotFound;
    };
    let country = city.country.iso_code.unwrap_or("??");
    let continent = city.continent.code.unwrap_or("??");
    info!(%ip, %country, %continent, "geo lookup result");
    GeoLookup::Found(GeoPlace {
        continent: city.continent.code.map(str::to_owned),
        country: city.country.iso_code.map(str::to_owned),
        subdivision: city
            .subdivisions
            .first()
            .and_then(|s| s.iso_code)
            .map(str::to_owned),
        city: city.city.names.english.map(str::to_owned),
    })
}

/// The owner's IP mismatch policy as stored (`app_users.ip_mismatch_policy`); `None` when the
/// statement fails or the owner has no row (`decide_ip_mismatch_policy` reads that as Allow).
async fn load_ip_mismatch_policy(db: &Client, owner_id: Uuid) -> Option<String> {
    let row = db
        .query_opt(
            "SELECT ip_mismatch_policy FROM app_users \
             WHERE id = $1",
            &[&owner_id],
        )
        .await
        .ok()
        .flatten();
    row.map(|r| r.get("ip_mismatch_policy"))
}

#[allow(clippy::too_many_arguments)]
async fn run_policy_loop(
    pool: &crate::PgPool,
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    client_ip: Option<IpAddr>,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    tx: &AgentTx,
    cancel: tokio_util::sync::CancellationToken,
    owner_out: tokio_util::sync::CancellationToken,
    db_call_limit: StdDuration,
    ingest_gate: &IngestGate,
) {
    let mut interval = tokio::time::interval(StdDuration::from_secs(30));
    interval.tick().await; // skip first immediate tick
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = cancel.cancelled() => break,
        }
        // The database steps of a tick are bounded (`within_db_bound_on`, VEZHA-173 TL): a
        // database that swallows every statement left this loop, and with it the stream's
        // cleanup (`policy_task.await`: the agent stayed registered after it had left), waiting
        // for ever. Out of time the TICK ends (the connection is condemned, the fixed `Internal`
        // is logged once per connection by the helper), the stream and the loop go on.
        let stepped = within_db_bound_on(pool, db_call_limit, async {
            let db = match pool.get().await {
                Ok(g) => g,
                Err(e) => {
                    warn!(%server_id, ?e, "policy loop: db unavailable");
                    return Err(fixed(Code::Internal, "[0x000C0001] database unavailable"));
                }
            };
            // (the policy statement also reads the owner's standing: no second query per stream)
            // A geo check that cannot be made is NOT a failure of this step (VEZHA-161 TL
            // review): it comes back in `policy.geo_undecided` and the rest of the policy (the
            // owner gate, the licence, the collectors) is used as always.
            match resolve_server_policy(&db, server_id, client_ip, geoip).await {
                Ok(p) => Ok((db, p)),
                Err(e) => {
                    warn!(%server_id, ?e, "policy refresh failed");
                    Err(e)
                }
            }
        })
        .await;
        let Ok((db, mut policy)) = stepped else {
            continue;
        };
        // The owner gate (VEZHA-163) on a live stream: an owner who was blocked, deleted or
        // paused since the hello ends this stream at its next refresh (the agent reconnects and
        // its hello is refused until the owner is restored). Only a read that says the owner is
        // out ends it; a refresh that fails (above) keeps the stream, as it always did (a blip
        // of the database must not drop every connected agent: a NEW stream, which needs the
        // answer, fails closed in the hello). Nothing is sent or cached for an owner who is out.
        if !owner_gate(Some(policy.owner), "server", server_id) {
            owner_out.cancel();
            break;
        }

        // The geo step (VEZHA-161 TL review). Rules exist and the check cannot be made:
        //  * a cause that is the same at every tick (no GeoIP database, no usable address, an
        //    address the database does not know, IPv6 against an IPv4 database) ends the stream
        //    with the refusal a hello gets: the agent reconnects and is refused at its hello, one
        //    fixed status. A stream admitted while the owner had no rules must not stay
        //    unchecked for ever.
        //  * a transient cause (the rules could not be read, the lookup failed) keeps the last geo
        //    state of the stream for this tick; the rest of the tick runs.
        if let Some(undecided) = policy.geo_undecided {
            if let Some(held_back) = GEO_REFRESH_UNDECIDED_LOG.due(std::time::Instant::now()) {
                warn!(
                    reason = undecided.as_str(),
                    ends_the_stream = !undecided.is_transient(),
                    held_back,
                    "geo blocks are configured and the check of a live stream could not be made at the policy refresh. Logged at most once per interval"
                );
            }
            if !undecided.is_transient() {
                tokio::select! {
                    _ = hub.send_bounded(server_id, generation, tx, Err(undecided.status())) => {}
                    _ = cancel.cancelled() => {}
                }
                owner_out.cancel();
                break;
            }
            // the last geo state: a stream that was told GeoBlocked stays blocked
            if ingest_gate.dropping() == Some(crate::metrics::IngestDropReason::GeoBlocked) {
                policy.ingest_mode = 2;
                if !policy.ignore_reasons.contains(&3) {
                    policy.ignore_reasons.push(3);
                }
            }
        }

        // Cache license days for live-view injection
        // (bounded too; out of time the tick ends before anything is cached or sent).
        // VEZHA-1: the address of the live stream is pinned in the same bounded step, as a hello's
        // is (`ip_stick`: with `ip_stick_mode` on it follows the address, with it off it is
        // kept; a stream the policy above ignored for an address mismatch does not change it).
        // Only when the write can change something (F5: the policy statement just read the pin
        // and the mode) and the stream was not ignored for a geo block (F3). F6 / F8: the pin is
        // the LAST statement of the step and has a bound of its own (`PIN_REFRESH_BOUND`, inside
        // the step's): a row lock held on the server (an admin's long transaction) makes the pin
        // wait, and out of its own bound the tick goes on to send the PolicyUpdate instead of
        // ending with the step. (A third `within_db_bound_on` step after the send was tried and
        // is the one `policy_loop_bound_tests` forbids: it counts exactly two.)
        let pin_ip = client_ip.filter(|ip| {
            crate::ip_stick::pin_wanted(
                policy.ip_stick_mode,
                &policy.pinned_ip,
                *ip,
                &policy.ignore_reasons,
            )
        });
        let Ok(days) = within_db_bound_on(pool, db_call_limit, async {
            let days = compute_license_days(&db, server_id).await;
            if let Some(ip) = pin_ip {
                let bound = PIN_REFRESH_BOUND.min(db_call_limit / 2);
                if tokio::time::timeout(bound, write_pin(&db, server_id, ip))
                    .await
                    .is_err()
                    && let Some(held_back) = PIN_FAILED_LOG.due(std::time::Instant::now())
                {
                    warn!(%server_id, held_back, bound = ?bound, "the pin of a live stream's address did not finish within its bound: the policy update goes out without waiting for it. Logged at most once every 30 seconds");
                }
            }
            Ok(days)
        })
        .await
        else {
            continue;
        };
        hub.set_license_days(server_id, days).await;

        // Update cluster-level enabled collectors and push config if changed
        hub.set_cluster_collectors(server_id, policy.enabled_collectors.clone())
            .await;
        hub.push_collection_config(server_id).await;

        // VEZHA-160: the hub enforces the mode it tells (an Ignore stream is stored again at the
        // first refresh that says Active, on the same stream)
        ingest_gate.set(policy.ingest_mode, &policy.ignore_reasons);
        let update = grpc::PolicyUpdate {
            ingest_mode: policy.ingest_mode,
            ignore_reasons: policy.ignore_reasons,
            effective_license: policy.effective_license,
            license_expires_at: policy.license_expires_at,
            ip_mismatch_policy: policy.ip_mismatch_policy,
        };
        let msg = grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(update)),
        };
        if !send_policy_update(hub, server_id, generation, tx, &cancel, msg).await {
            break;
        }
    }
}

/// The policy push of the policy loop to its own stream: `true` while the loop should go on.
/// (VEZHA-175: an evicted stream's channel may be full, an agent that stopped reading; the
/// stream's end cancels the loop and must not wait for room that never comes. VEZHA-200: the
/// wait is bounded as every other send to an agent, and its bound drops the stream.)
pub(crate) async fn send_policy_update(
    hub: &AgentHub,
    server_id: Uuid,
    generation: StreamGeneration,
    tx: &AgentTx,
    cancel: &tokio_util::sync::CancellationToken,
    msg: grpc::ServerToAgent,
) -> bool {
    tokio::select! {
        sent = hub.send_bounded(server_id, generation, tx, Ok(msg)) => sent.is_ok(),
        _ = cancel.cancelled() => false,
    }
}

/// Days from the database's today to the last day of the licence the server holds (the one the
/// handshake tells: `load_policy_facts` and `decide_policy`), -1 when it holds none (or the query fails). Since
/// VEZHA-162 the count goes through the same loader and the same resolver as the handshake, so
/// a paused, not-yet-active, deleted or unknown-level licence is no longer counted, and the
/// expiry is the winner's, not the nearest of all. The date is the database's `CURRENT_DATE`
/// of the same statement (VEZHA-180), so the count cannot disagree with the licence check by a
/// day when the database's time zone is not UTC.
pub(crate) async fn compute_license_days(db: &Client, server_id: Uuid) -> f64 {
    match load_licence_of_server(db, server_id).await {
        Ok(held) => held.days_for_metric(),
        Err(_) => -1.0,
    }
}

/// The owner gate of the agent side (VEZHA-163): ONE question, asked by every way in (the join,
/// the reconnect, the hello) and by the 30 s refresh of a live stream. `None` means the id names
/// no cluster or server: there is no owner to judge, and the caller's own check answers as it
/// always did. Only an `Active` owner (`owner_standing::OwnerState::may_run_agents`) lets an
/// agent through; the state is read from the database every time (nothing is cached), so an
/// owner who is restored is let through by the next call.
///
/// The reason a caller sees is never the state: join and reconnect answer like a wrong code (the
/// caller is not authenticated as the owner, so the answer must not tell a blocked owner from a
/// mistyped code), the hello answers `CLUSTER_DISABLED` without the cause. The state goes to the
/// log only.
fn owner_gate(
    standing: Option<crate::owner_standing::OwnerStanding>,
    what: &str,
    id: Uuid,
) -> bool {
    match standing {
        None => true,
        Some(standing) if standing.state.may_run_agents() => true,
        Some(standing) => {
            // An owner who is out has every agent retrying every few seconds (and a human's
            // joins): one line per window, counting what it held back (the `LogGate` of
            // VEZHA-213), not one line per refusal.
            if let Some(held_back) =
                OWNER_REFUSED_WARN.admit(std::time::Instant::now(), OWNER_REFUSED_WARN_WINDOW)
            {
                warn!(
                    %id,
                    what,
                    owner_state = standing.state.label(),
                    similar_refusals_held_back = held_back,
                    "owner may not run agents: refused"
                );
            }
            false
        }
    }
}

/// Bounds the refusal warning of [`owner_gate`]: one line per window for the whole process.
static OWNER_REFUSED_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
const OWNER_REFUSED_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);

/// [`owner_gate`] for a cluster (join). A failing lookup is the database failure of every other
/// failing statement (fail closed: the caller stops, nothing is created).
async fn cluster_owner_may_run_agents(db: &Client, cluster_id: Uuid) -> Result<bool, Status> {
    let standing = crate::owner_standing::read_owner_of_cluster(db, cluster_id)
        .await
        .map_err(db_status)?;
    Ok(owner_gate(standing, "cluster", cluster_id))
}

/// [`owner_gate`] for a server (reconnect, hello, and the refresh of a live stream).
async fn server_owner_may_run_agents(db: &Client, server_id: Uuid) -> Result<bool, Status> {
    let standing = crate::owner_standing::read_owner_of_server(db, server_id)
        .await
        .map_err(db_status)?;
    Ok(owner_gate(standing, "server", server_id))
}

/// The hello of a server whose owner may not run agents: the existing `CLUSTER_DISABLED` reason,
/// and a text that does not say which state the owner is in.
fn cluster_disabled_welcome() -> grpc::Welcome {
    let mut welcome = rejected_welcome("Cluster disabled");
    welcome.rejection_reason = grpc::RejectionReason::ClusterDisabled as i32;
    welcome
}

fn rejected_welcome(message: &str) -> grpc::Welcome {
    rejected_welcome_with(grpc::RejectionReason::ServerNotFound, message)
}

fn rejected_welcome_with(reason: grpc::RejectionReason, message: &str) -> grpc::Welcome {
    grpc::Welcome {
        admission: 2,
        rejection_reason: reason as i32,
        rejection_message: message.to_string(),
        ingest_mode: 0,
        ignore_reasons: Vec::new(),
        effective_license: 0,
        license_expires_at: None,
        ip_mismatch_policy: 0,
        effective_ip: String::new(),
        pinned_ip: String::new(),
        metric_config: None,
    }
}

/// How many guesses one join or reconnect code allows (VEZHA-165), the same number as the
/// emailed channel code of VEZHA-102 (`EMAIL_VERIFY_MAX_ATTEMPTS`). Once a stored code has
/// been compared this many times it is locked: every later attempt is refused, the right code
/// included, until the mint routes (`generate_join_otp` / `generate_reconnect_otp`) store a
/// NEW code, which resets the count, or `ENROLMENT_LOCK_COOLDOWN_SECONDS` (default 60) have
/// passed since the guess that used it up (VEZHA-230: the lock expires by itself, so knowing
/// an id is no longer enough to keep a code locked for good). A product parameter, still to
/// be confirmed by the owner: raising it makes the 6-digit code easier to walk (each stored
/// code gives a guesser this many chances in 900 000 per cooldown), lowering it makes a
/// mistyped code, or an agent that retries after a network error, costlier.
pub(crate) const ENROLMENT_OTP_MAX_ATTEMPTS: i32 = 5;

/// The two enrolment code kinds. Each lives in its own legacy table, keyed by the thing it
/// enrols into (a cluster for a join code, a server for a reconnect code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrolmentOtp {
    Join,
    Reconnect,
}

impl EnrolmentOtp {
    /// ONE statement checks and counts. Concurrent attempts serialise on the row and each
    /// re-checks `attempts < N` after the one before it committed, so at most N guesses are
    /// ever compared per stored code however many arrive at once, through however many
    /// connections or replicas (a read followed by a write would let every parallel guess
    /// see the old count). An expired code, a locked code and a missing row all return no
    /// row, and nothing is ever inserted here.
    ///
    /// The lock expires by itself (VEZHA-230): `last_attempt_at` is the time of the last
    /// counted guess, a code with `attempts >= N` is locked until `$4` seconds after it, and the
    /// first guess after that starts the count again (`attempts` becomes 1, the SET reads the
    /// row as it was before the statement). A refused guess changes nothing, so it cannot renew
    /// a lock. A used-up row with no `last_attempt_at` (locked by a build older than this
    /// column) is treated as expired: the cost of the upgrade is one early unlock. Parameters:
    /// `$1` subject, `$2` now (the application's clock, as for `expires_at`), `$3` the limit,
    /// `$4` the cooldown in seconds.
    ///
    /// VEZHA-233: a code of the new format (`char_length(otp) = $6`, 12 characters) takes `$5`
    /// (1000) guesses and is then DEAD: no cooldown renews it, only a new mint (or its expiry)
    /// ends it. The 6-digit codes still stored keep `$3` and the cooldown. The choice is made in
    /// this one statement, from the stored code, so the count is exact under parallel guesses.
    fn take_attempt_sql(self) -> &'static str {
        match self {
            EnrolmentOtp::Join => {
                "UPDATE cluster_join_otps \
                 SET attempts = CASE WHEN char_length(otp) <> $6 AND attempts >= $3 \
                                     THEN 1 ELSE attempts + 1 END, \
                     last_attempt_at = $2 \
                 WHERE cluster_id = $1 AND expires_at > $2 \
                   AND (attempts < CASE WHEN char_length(otp) = $6 THEN $5::INTEGER ELSE $3::INTEGER END \
                        OR (char_length(otp) <> $6 \
                            AND (last_attempt_at IS NULL \
                                 OR last_attempt_at + $4::BIGINT * interval '1 second' <= $2))) \
                 RETURNING otp, attempts"
            }
            EnrolmentOtp::Reconnect => {
                "UPDATE server_reconnect_otps \
                 SET attempts = CASE WHEN char_length(otp) <> $6 AND attempts >= $3 \
                                     THEN 1 ELSE attempts + 1 END, \
                     last_attempt_at = $2 \
                 WHERE server_id = $1 AND expires_at > $2 \
                   AND (attempts < CASE WHEN char_length(otp) = $6 THEN $5::INTEGER ELSE $3::INTEGER END \
                        OR (char_length(otp) <> $6 \
                            AND (last_attempt_at IS NULL \
                                 OR last_attempt_at + $4::BIGINT * interval '1 second' <= $2))) \
                 RETURNING otp, attempts"
            }
        }
    }
}

/// What taking one attempt of a stored enrolment code found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnrolmentAttempt {
    /// An attempt was taken: the stored code to compare with the one sent, and how many
    /// attempts this code has taken now (this one included).
    Compare(String, i32),
    /// Nothing was taken: no code, an expired code, or a code whose attempts are used up.
    /// Deliberately not told apart: the caller answers all three the same way.
    Refused,
}

/// Takes one of the attempts of the stored code of `subject` (a cluster id for a join code,
/// a server id for a reconnect code). Every attempt, right or wrong, takes one; an attempt
/// that is refused takes none. Whether the code is used up is decided here, in the
/// statement, before any comparison, so a lock-out is answered the same way for the right
/// code and for a wrong one. `now` is the application's clock (the caller reads it once per
/// request; tests pass their own), `cooldown_seconds` how long a used-up code stays locked.
pub(crate) async fn take_enrolment_otp_attempt(
    client: &Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<EnrolmentAttempt, Status> {
    let row = client
        .query_opt(
            kind.take_attempt_sql(),
            &[
                &subject,
                &now,
                &ENROLMENT_OTP_MAX_ATTEMPTS,
                &cooldown_seconds,
                &crate::enrolment_code::NEW_FORMAT_MAX_ATTEMPTS,
                &crate::enrolment_code::CODE_LEN_SQL,
            ],
        )
        .await
        .map_err(db_status)?;
    Ok(match row {
        Some(row) => EnrolmentAttempt::Compare(row.get("otp"), row.get("attempts")),
        None => EnrolmentAttempt::Refused,
    })
}

/// Takes an attempt of the stored code and compares it with `otp` in constant time.
/// `Ok(false)` for a wrong, expired, unknown and locked code alike.
async fn validate_enrolment_otp(
    client: &Client,
    kind: EnrolmentOtp,
    subject: Uuid,
    otp: &str,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<bool, Status> {
    let EnrolmentAttempt::Compare(saved_otp, attempts) =
        take_enrolment_otp_attempt(client, kind, subject, now, cooldown_seconds).await?
    else {
        return Ok(false);
    };
    // What a person typed (VEZHA-233): case, hyphens, spaces and the Crockford look-alikes are
    // folded away HERE, because the agent passes the typed string through. The comparison is
    // still the constant-time one, on the normalised input against the raw stored code.
    let otp = crate::enrolment_code::normalize(otp);
    let right = crate::constant_time_eq(saved_otp.as_bytes(), otp.as_bytes());
    if !right && attempts >= crate::enrolment_code::attempt_limit_for(&saved_otp) {
        // Once per stored code (the guess that used it up), so a guesser cannot flood the
        // log; the submitted and the stored code are never logged. The owner can see an
        // attack on the subject here.
        warn!(
            kind = ?kind,
            subject = %subject,
            attempts,
            cooldown_seconds,
            "{}",
            used_up_warning(&saved_otp)
        );
    }
    Ok(right)
}

/// The text of the warning of a code that wrong guesses used up. A 6-digit code still stored is
/// locked until the cooldown ends; a code of the new format has no cooldown (VEZHA-233): it is dead
/// until a new code is made or it expires.
pub(crate) fn used_up_warning(stored: &str) -> &'static str {
    if crate::enrolment_code::attempt_limit_for(stored)
        == crate::enrolment_code::NEW_FORMAT_MAX_ATTEMPTS
    {
        "enrolment code used up by wrong guesses; it is dead until a new code is made or it expires"
    } else {
        "enrolment code used up by wrong guesses; it is locked until the cooldown ends or a new code is made"
    }
}

pub(crate) async fn validate_join_otp(
    client: &Client,
    cluster_id: Uuid,
    otp: &str,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<bool, Status> {
    validate_enrolment_otp(
        client,
        EnrolmentOtp::Join,
        cluster_id,
        otp,
        now,
        cooldown_seconds,
    )
    .await
}

pub(crate) async fn validate_reconnect_otp(
    client: &Client,
    server_id: Uuid,
    otp: &str,
    now: Timestamp,
    cooldown_seconds: i64,
) -> Result<bool, Status> {
    validate_enrolment_otp(
        client,
        EnrolmentOtp::Reconnect,
        server_id,
        otp,
        now,
        cooldown_seconds,
    )
    .await
}

async fn fetch_cluster_info(client: &Client, cluster_id: Uuid) -> Result<(String, Uuid), Status> {
    let row = client
        .query_opt(
            "SELECT name, owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(db_status)?;
    let Some(record) = row else {
        return Err(fixed(Code::NotFound, "[0x000C000A] Cluster not found"));
    };
    Ok((record.get("name"), record.get("owner_id")))
}

/// What `redeem_join_otp` needs to spend a join code and create the server it enrols.
struct JoinRedeem<'a> {
    cluster_id: Uuid,
    /// The code the caller sent (already compared with the stored one by the code check).
    otp: &'a str,
    /// The application's clock of the request, the one the code check expired the code with.
    now: Timestamp,
    server_id: Uuid,
    /// The cluster owner, customer and creator of the trial licence.
    owner_id: Uuid,
    hostname: &'a str,
    os: &'a str,
}

/// The statement of `redeem_join_otp`. Parameters: `$1` cluster, `$2` the code, `$3` now, `$4`
/// server id, `$5` hostname, `$6` owner, `$7` licence id, `$8` assignment id, and, for the full
/// column list only, `$9` os.
///
/// ONE statement, so the whole join is one atomic unit without a transaction (the pool's single
/// connection is shared by every task, a `BEGIN` on it would capture their statements, VEZHA-166):
///
/// * `claimed` is `DELETE ... RETURNING` of the stored code, matched on the code itself and on
///   its expiry. Concurrent redeems of one code queue on the row lock; the ones that come second
///   re-read the row after the first committed, find it gone and claim nothing, through any
///   number of connections or replicas. A code that was replaced by a new mint in the meantime
///   does not match the old text and is not claimed.
/// * the cluster's row is locked (`FOR KEY SHARE`, the lock the server's foreign key takes anyway)
///   BEFORE the code's row, the order of a cluster deletion (the cluster row first, then the
///   cascade to its code): the sub-select is an uncorrelated InitPlan, evaluated before the
///   DELETE reads its first row. With the opposite order a join and a deletion of the same
///   cluster waited for each other and Postgres ended the cycle after 1 s by aborting one side
///   (the join with the generic failure). A cluster that is gone (or deleted while the join
///   waited) locks nothing, claims nothing and is answered like a used code.
/// * every later step reads FROM the one before it, so with nothing claimed nothing is inserted,
///   and an error in any step (the server row, the licence, its assignment) undoes the claim
///   with it: the code stays usable and no half-created server is left.
/// * `spent_unified` deletes the unified `otps` row of the cluster (`cluster_join`, the one the
///   web route writes next to the legacy row) in the same statement, and only for a claimed code
///   (VEZHA-167): a spent code is gone from both tables, and a refused attempt touches neither.
///   Other `otps` rows (another type, another subject) are not matched.
/// * `audit` writes the ONE `AgentEnroll` row of the join (VEZHA-167), read FROM the claim and
///   the assignment: it exists if and only if the join happened, with the server as the actor
///   (`actor_type = 'Agent'`, `actor_id` is NOT NULL) and the cluster; the metadata is the two
///   ids, never the code. A failing audit insert fails the statement (nothing is written, the
///   code stays usable), the policy of the audit CTEs of the web writes (VEZHA-106).
///
/// * `new_license` is the customer's free 30-day Total trial, minted AT MOST ONCE per owner
///   (VEZHA-164, an orchestrator default pending the owner's veto, see TESTING.md): only when
///   the owner has no licence marked `is_trial`, past or present, in any state (a trial of a
///   deleted server counts). The partial unique index `idx_licenses_one_trial_per_customer`
///   backs it: of two joins that race, the one that meets the other's row mints nothing
///   (`ON CONFLICT DO NOTHING`), never fails, and its server is created without a licence
///   (unlicensed until an admin issues one). The step reads and inserts licence rows only, it
///   takes no lock on the cluster or the code, so the lock order above is untouched. The
///   assignment follows the licence, so the trial is bound to this one server.
///   `audit` reads from the server alone: a join without a trial is still a join.
///
/// The one row returned (the server's id, the licence's and the assignment's ids, both NULL
/// when no trial was minted) exists if and only if the code was claimed.
fn redeem_join_otp_sql(full_columns: bool) -> String {
    // The trial's dates come from the database, never from the application's clock (VEZHA-180:
    // every licence check compares with the database's `CURRENT_DATE`, so a trial dated by the
    // application is "not yet started" or a day off whenever the database's zone is not UTC).
    // `CURRENT_DATE` is fixed for a statement: the licence and its assignment get the same day.
    let server_insert = if full_columns {
        "INSERT INTO servers \
           (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, created_at) \
         SELECT $4::uuid, cluster_id, $5::text, $5::text, $9::text, '', FALSE, 'Active', NOW() \
         FROM claimed"
    } else {
        // a database from before those columns (see `is_undefined_column`)
        "INSERT INTO servers (id, cluster_id, name, created_at) \
         SELECT $4::uuid, cluster_id, $5::text, NOW() FROM claimed"
    };
    format!(
        "WITH claimed AS ( \
           DELETE FROM cluster_join_otps \
           WHERE cluster_id = (SELECT id FROM clusters WHERE id = $1 FOR KEY SHARE) \
             AND otp = $2 AND expires_at > $3 \
           RETURNING cluster_id \
         ), new_server AS ( \
           {server_insert} \
           RETURNING id \
         ), new_license AS ( \
           INSERT INTO licenses \
             (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, \
              is_trial) \
           SELECT $7::uuid, $6::uuid, 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, $6::uuid, TRUE \
           FROM new_server \
           WHERE NOT EXISTS (SELECT 1 FROM licenses WHERE customer_id = $6::uuid AND is_trial) \
           ON CONFLICT DO NOTHING \
           RETURNING id \
         ), new_assignment AS ( \
           INSERT INTO server_license_assignments \
             (id, server_id, license_id, activates_at) \
           SELECT $8::uuid, new_server.id, new_license.id, CURRENT_DATE \
           FROM new_server, new_license \
           RETURNING id \
         ), spent_unified AS ( \
           DELETE FROM otps \
           WHERE otp_type = 'cluster_join' \
             AND subject_id IN (SELECT cluster_id FROM claimed) \
           RETURNING subject_id \
         ), audit AS ( \
           INSERT INTO audit_log \
             (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
           SELECT gen_random_uuid(), claimed.cluster_id, 'Agent', new_server.id, 'AgentEnroll', \
                  'Server', new_server.id, \
                  jsonb_build_object('serverId', new_server.id::text, \
                                     'clusterId', claimed.cluster_id::text) \
           FROM claimed, new_server \
           RETURNING id \
         ) \
         SELECT new_server.id AS server_id, \
                (SELECT id FROM new_license) AS license_id, \
                (SELECT id FROM new_assignment) AS assignment_id \
         FROM new_server"
    )
}

/// Spends the stored join code of the cluster and creates the server, its trial licence and the
/// licence's assignment, all or nothing (VEZHA-166); the trial only for the owner's first join
/// (VEZHA-164). `Ok(true)`: this call spent the code and the server exists (with its trial
/// licence and assignment when the owner had none before). `Ok(false)`: this call did not (the code was spent by a join that was
/// faster, replaced by a new one, or expired since the check): nothing was written. `Err`: a
/// statement error; nothing was written and the code is as it was, so a later join with it works.
///
/// An error whose cause is a lost connection leaves it unknown whether the statement ran (the
/// server may have committed it before the answer was lost): like every step after the code
/// check it is NOT run again (VEZHA-231), the caller gets the failure and the agent's own retry
/// finds either the server's code spent or still stored.
///
/// VEZHA-33 D3 (the S1 licence protocol, QA N9): the statement runs in a transaction that first takes
/// the OWNER's trial lock ([`JOIN_TRIAL_LOCK_SQL`]), so two joins of one owner on two pooled
/// connections (or two replicas) take the statement's snapshot one after the other: the second one's
/// `NOT EXISTS` sees the first one's trial and mints none, whether or not the partial unique index
/// `idx_licenses_one_trial_per_customer` exists (its start-up build can fail and only warns). The
/// statement itself, its cluster-first row lock order and its answers are unchanged; the lock is
/// taken before any row lock of it and nothing else takes it, so no cycle can form.
async fn redeem_join_otp(db: &mut crate::PgConn, join: JoinRedeem<'_>) -> Result<bool, Status> {
    let license_id = Uuid::new_v4();
    let assignment_id = Uuid::new_v4();
    let mut tx = db.begin().await.map_err(db_status)?;
    let outcome = redeem_join_in(&mut tx, &join, license_id, assignment_id).await;
    let row = match outcome {
        Ok(row) => row,
        Err(err) => {
            // nothing of the statement is kept; a connection that is gone fails this too
            let _ = tx.rollback().await;
            return Err(db_status(err));
        }
    };
    tx.commit().await.map_err(db_status)?;
    if let Some(row) = &row {
        // the licence id comes back only when this join minted the owner's one trial
        if row.get::<_, Option<Uuid>>("license_id").is_some() {
            info!(server_id = %join.server_id, %license_id, "issued 30-day trial license");
        } else {
            info!(server_id = %join.server_id, "joined without a trial license (the owner's trial was minted before)");
        }
    }
    Ok(row.is_some())
}

/// The owner's trial lock (VEZHA-33 D3), transaction-scoped like the licence locks of `main.rs`
/// (`pg_advisory_xact_lock`: released by the commit or the rollback, never by a connection that goes
/// back to the pool); `$1` the owner (the customer of the trial). Its own family of names
/// (`vezha:license-trial:`), apart from the server's and the licence's.
const JOIN_TRIAL_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:license-trial:' || $1::uuid::text, 0))";

/// The steps of [`redeem_join_otp`] inside its transaction: the owner's lock, then the statement
/// (the one with the columns the schema script adds; on a database from before them, the one without
/// them, after the savepoint of the first one was rolled back: an error aborts a transaction).
async fn redeem_join_in(
    tx: &mut crate::pg_pool::Tx<'_>,
    join: &JoinRedeem<'_>,
    license_id: Uuid,
    assignment_id: Uuid,
) -> Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
    tx.execute(JOIN_TRIAL_LOCK_SQL, &[&join.owner_id]).await?;
    let attempt = {
        let savepoint = tx.savepoint("vezha_join_full").await?;
        let attempt = savepoint
            .query_opt(
                redeem_join_otp_sql(true).as_str(),
                &[
                    &join.cluster_id,
                    &join.otp,
                    &join.now,
                    &join.server_id,
                    &join.hostname,
                    &join.owner_id,
                    &license_id,
                    &assignment_id,
                    &join.os,
                ],
            )
            .await;
        match attempt {
            Ok(row) => {
                savepoint.commit().await?;
                Ok(row)
            }
            Err(err) => {
                // the server may have aborted the connection with it: the first error is the one
                let _ = savepoint.rollback().await;
                Err(err)
            }
        }
    };
    match attempt {
        Ok(row) => Ok(row),
        Err(err) if is_undefined_column(&err) => {
            tx.query_opt(
                redeem_join_otp_sql(false).as_str(),
                &[
                    &join.cluster_id,
                    &join.otp,
                    &join.now,
                    &join.server_id,
                    &join.hostname,
                    &join.owner_id,
                    &license_id,
                    &assignment_id,
                ],
            )
            .await
        }
        Err(err) => Err(err),
    }
}

/// The reconnect redemption (VEZHA-167): ONE statement that spends the stored code of the
/// server (the legacy row), deletes the unified `otps` row of the same code (`server_reconnect`
/// for this server; no other row is matched) and writes the one `AgentReconnect` row, read
/// FROM the server's own row (so none is written for a server that is gone). The actor is the
/// server (`actor_type = 'Agent'`, `actor_id` is NOT NULL); the metadata is the two ids and
/// never the code. No transaction: the pool's single connection is shared (VEZHA-166). A failing
/// statement leaves the codes as they were and the caller fails. `$1` the server.
///
/// The audit row has a foreign key to the cluster, so the statement needs the cluster's row; a
/// deletion of the cluster locks it first and cascades to the server and its codes. Both deletes
/// therefore lock the cluster's row (`FOR KEY SHARE`, an uncorrelated InitPlan evaluated before
/// the first row is touched) BEFORE the code's row, the order of the deletion, as the join's
/// claim does: with the opposite order the two waited for each other and Postgres ended the
/// cycle after 1 s by aborting one side (VEZHA-167 QA, `a_reconnect_that_meets_a_cluster_deletion...`).
///
/// The order of the two deletes among themselves matters too, and it is the REVERSE of the text:
/// the executor runs data-modifying steps that nothing reads in the opposite order of their
/// definition, so `spent_unified` takes the unified row before `consumed` takes the per-table
/// row, the order of `DELETE_SERVER_SQL` (the unified row first, the per-table row by cascade at
/// the end); a swap of the two would form a lock cycle with a server deletion (VEZHA-167 TL,
/// `a_reconnect_that_meets_a_server_deletion_forms_no_lock_cycle`).
const CONSUME_RECONNECT_OTP_SQL: &str = "\
WITH consumed AS ( \
  DELETE FROM server_reconnect_otps WHERE server_id = $1 \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) FOR KEY SHARE) IS NOT NULL \
  RETURNING server_id \
), spent_unified AS ( \
  DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1 \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) FOR KEY SHARE) IS NOT NULL \
  RETURNING subject_id \
), audit AS ( \
  INSERT INTO audit_log \
    (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
  SELECT gen_random_uuid(), s.cluster_id, 'Agent', s.id, 'AgentReconnect', 'Server', s.id, \
         jsonb_build_object('serverId', s.id::text, 'clusterId', s.cluster_id::text) \
  FROM servers s WHERE s.id = $1 \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

async fn consume_reconnect_otp(client: &Client, server_id: Uuid) -> Result<(), Status> {
    client
        .query_one(CONSUME_RECONNECT_OTP_SQL, &[&server_id])
        .await
        .map_err(db_status)?;
    Ok(())
}

async fn ensure_server_exists(client: &Client, server_id: Uuid) -> Result<(), Status> {
    if !server_exists(client, server_id).await? {
        return Err(fixed(Code::NotFound, "[0x000C000B] Server not found"));
    }
    Ok(())
}

async fn server_exists(client: &Client, server_id: Uuid) -> Result<bool, Status> {
    let row = client
        .query_opt("SELECT 1 FROM servers WHERE id = $1", &[&server_id])
        .await
        .map_err(db_status)?;
    Ok(row.is_some())
}

/// TASK-039-A residual — verify the Hello's HMAC against the
/// server's stored identity secret.
///
///   * No such server → refused (cause `UnknownServer`), after the SAME single query and the
///     SAME proof computation as a server that exists (VEZHA-176, see [`check_identity_proof`]).
///   * Server without a secret that HAS been seen (`last_seen_at` is set: it connected before, so
///     it is a legacy server in service) → [`HelloIdentity::Legacy`], accepted (transitional; no
///     proof is looked at).
///   * Server without a secret that was NEVER seen (`last_seen_at IS NULL`: enrolled, but MintCert
///     never completed, or a legacy row that never connected) → refused (cause
///     `NoSecretNeverSeen`), after the same single query and the same proof computation as an
///     unknown server, so the answer and its work are those of any other refusal (VEZHA-158).
///     Nothing sets `last_seen_at` before the first hello (the hello itself, after this check,
///     and the presence refresh of a stream that already passed it, are the only writers).
///   * Secret stored, no HMAC fields on the Hello → refused.
///   * Secret stored, HMAC mismatches → refused.
///   * Secret stored, timestamp outside ±120 s of now → refused.
///   * All present and matching → [`HelloIdentity::Proven`] (the one case whose nonce is
///     remembered by the caller, VEZHA-159: a proof is good once).
///
/// The caller answers every refusal with [`identity_refusal`], whatever the cause: the cause is
/// for the server log only.
///
/// Bubbles `Err(Status)` only on DB-access failures.
pub(crate) async fn verify_hello_identity(
    db: &Client,
    server_id: Uuid,
    hello: &grpc::Hello,
    legacy: LegacyHelloPolicy,
) -> Result<HelloIdentity, Status> {
    let row = db
        .query_opt(
            "SELECT identity_secret, last_seen_at IS NOT NULL AS seen, \
                    CASE WHEN pending_identity_expires_at > now() \
                         THEN pending_identity_secret END AS pending_secret \
             FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
        .map_err(db_status)?;
    // VEZHA-181: the live (unexpired) pending secret of a renewal, if there is one
    let pending: Option<Vec<u8>> = row
        .as_ref()
        .and_then(|row| row.get::<_, Option<Vec<u8>>>("pending_secret"));
    let mut never_seen_without_secret = false;
    let mut legacy_refused = false;
    let (key, known): (Vec<u8>, bool) = match row {
        // no such server: the proof is checked against a fixed key, so that this branch does the
        // work of the others (a proof that fails whatever it says)
        None => (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false),
        Some(row) => match row.get::<_, Option<Vec<u8>>>("identity_secret") {
            Some(secret) => (secret, true),
            None if row.get::<_, bool>("seen") => match legacy {
                LegacyHelloPolicy::Admit => {
                    // Legacy path: no secret, but the server has connected before (a legacy
                    // server in service). Admitted while `LEGACY_HELLO_POLICY=admit` (the
                    // default): counted and logged (rate limited) so the owner can see the
                    // usage before flipping the policy to `refuse` (VEZHA-22, finding A).
                    note_legacy_hello_admitted(server_id);
                    return Ok(HelloIdentity::Legacy);
                }
                LegacyHelloPolicy::Refuse => {
                    // `LEGACY_HELLO_POLICY=refuse`: a hello that would be admitted on the id
                    // alone is checked like an unknown server (the fixed key, the same work, the
                    // same uniform answer); only the cause in the log tells it apart.
                    legacy_refused = true;
                    (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false)
                }
            },
            None => {
                // VEZHA-158: no secret and never seen, so there is nothing a bare id may open:
                // checked like an unknown server (the fixed key, the same work, the same answer);
                // only the cause in the log tells it apart.
                never_seen_without_secret = true;
                (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false)
            }
        },
    };
    // VEZHA-159 TL: the proof's MAC runs over the session id and the nonce BEFORE anything is
    // verified, and both are the peer's strings (up to the 4 MiB message limit: ~166 ms of HMAC
    // in a debug build, per unauthenticated hello). A real agent sends a UUID, 32 hex characters
    // and 64 hex characters, so a field over the cap is not one: refused like every other
    // unproven hello, whether or not the id is a server (the cap does not depend on `known`).
    if identity_fields_too_long(hello) {
        return Ok(HelloIdentity::Refused(IdentityCause::FieldTooLong));
    }
    // VEZHA-178: a proof whose purpose slot is one of the labels of the enrolment calls was made
    // for MintCert / AcknowledgeIdentityRotation, never for a stream: refused like a wrong proof
    // (after the same work, so that nothing tells the answer apart).
    let reserved = identity_rotation::is_reserved_purpose(&hello.session_id);
    let now = datetime::unix_now();
    match check_identity_proof(&key, known, server_id, hello, now) {
        Ok(()) if reserved => Ok(HelloIdentity::Refused(IdentityCause::ProofMismatch)),
        Ok(()) => Ok(HelloIdentity::Proven),
        Err(IdentityCause::UnknownServer) if never_seen_without_secret => {
            Ok(HelloIdentity::Refused(IdentityCause::NoSecretNeverSeen))
        }
        Err(IdentityCause::UnknownServer) if legacy_refused => {
            Ok(HelloIdentity::Refused(IdentityCause::LegacyRefused))
        }
        Err(cause) => {
            // VEZHA-181: not the current secret; the pending one of a renewal that the agent has
            // not acknowledged is tried next (the first proof with it promotes it). Only a server
            // that has a live pending secret does this second computation.
            match pending {
                Some(pending)
                    if known
                        && check_identity_proof(&pending, true, server_id, hello, now).is_ok()
                        && !reserved =>
                {
                    Ok(HelloIdentity::ProvenPending(pending))
                }
                _ => Ok(HelloIdentity::Refused(cause)),
            }
        }
    }
}

/// Logs the real cause of a refused hello, with the server id and nothing the peer chose.
///
/// A hello for an id that is NOT a server is the one refusal an unauthenticated peer can repeat
/// without knowing anything (a stranger needs no id, no secret, no certificate), and it is a line
/// this ticket added: the refusals of a real server keep one line each, as before, because the
/// operator reads from them which agent has the wrong secret or clock. So the line of an unknown
/// id is bounded like the other warnings an outsider can provoke (the [`crate::log_gate::LogGate`] of
/// VEZHA-213, as in [`owner_gate`]): one line per window for the whole process, counting what it
/// held back.
fn log_identity_refusal(
    unknown_server_throttle: &crate::log_gate::LogGate,
    now: std::time::Instant,
    window: StdDuration,
    server_id: Uuid,
    cause: IdentityCause,
) {
    // a hello for an id that is not a server, or for a server that never finished its enrolment
    // (VEZHA-158), is repeatable by a peer that knows nothing but an id: both are bounded
    let held_back = if matches!(
        cause,
        IdentityCause::UnknownServer
            | IdentityCause::NoSecretNeverSeen
            | IdentityCause::LegacyRefused
    ) {
        match unknown_server_throttle.admit(now, window) {
            Some(held_back) => held_back,
            None => return,
        }
    } else {
        0
    };
    warn!(
        %server_id,
        cause = cause.as_log(),
        similar_refusals_held_back = held_back,
        "rejecting Hello: identity not proven"
    );
}

/// What the ingress does with a hello of a server that has NO identity secret but HAS been seen
/// (`LEGACY_HELLO_POLICY`, VEZHA-22 finding A; the "slice B" of VEZHA-158).
///
/// * `Admit` (the default): the hello is admitted on the server id alone, as before; each such
///   admission is counted (`LEGACY_HELLO_ADMITTED`) and logged, rate limited, so the owner can
///   read how many legacy agents are still in service before flipping the policy.
/// * `Refuse`: the same hello is refused with the uniform refusal of every other identity failure
///   (the agent must be re-enrolled with a reconnect code, which mints its secret). The
///   enrolment path (join and reconnect codes, MintCert) is not a Hello and is unaffected.
///
/// Cutover order (owner, TESTING.md "VEZHA-22 fix batch"): issue the reconnect codes for every
/// server the count query lists first, wait for them to be redeemed, then set `refuse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum LegacyHelloPolicy {
    #[default]
    Admit,
    Refuse,
}

impl LegacyHelloPolicy {
    /// `admit` or `refuse` (any case, blanks ignored); unset or blank is `admit`. Anything else
    /// is an error that stops the start-up: a typo must not silently keep the weak policy
    /// (the one case is `refuse`, which is why it is never guessed from a near miss).
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Admit);
        };
        match raw.to_ascii_lowercase().as_str() {
            "admit" => Ok(Self::Admit),
            "refuse" => Ok(Self::Refuse),
            _ => Err(format!(
                "LEGACY_HELLO_POLICY must be `admit` or `refuse`, got {raw:?}"
            )),
        }
    }

    /// The policy of the process environment (read once per hello: a handful per second at most).
    /// An unreadable value falls back to the DEFAULT with a warning: the ingress must not refuse
    /// every agent because of a typo; the start-up check of `main` already stops the process.
    pub(crate) fn from_env() -> Self {
        match Self::parse(std::env::var("LEGACY_HELLO_POLICY").ok().as_deref()) {
            Ok(policy) => policy,
            Err(message) => {
                warn!("{message}; using `admit`");
                Self::Admit
            }
        }
    }
}

/// Legacy hellos admitted by this process since it started (VEZHA-22, `LEGACY_HELLO_POLICY=admit`).
/// Process-wide, so NO test reads it (other tests of the process add to it): a test counts on its
/// own `LEGACY_HELLO_TEST_COUNTER`.
static LEGACY_HELLO_ADMITTED: AtomicU64 = AtomicU64::new(0);

/// One line per window for the whole process, with the number held back.
static LEGACY_HELLO_ADMITTED_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
#[cfg(not(test))]
const LEGACY_HELLO_ADMITTED_WARN_WINDOW: StdDuration = StdDuration::from_secs(300);
#[cfg(test)]
const LEGACY_HELLO_ADMITTED_WARN_WINDOW: StdDuration = StdDuration::ZERO;

#[cfg(test)]
tokio::task_local! {
    /// A counter of the TEST that scoped it: the admissions of the hellos verified inside
    /// `LEGACY_HELLO_TEST_COUNTER.scope(..)` are counted here too. The process-wide counter above is
    /// shared by every test of the process (VEZHA-22 TL notes finding 5), so a test asserts on its
    /// own counter, never on that one.
    pub(crate) static LEGACY_HELLO_TEST_COUNTER: Arc<AtomicU64>;
}

/// Counts one legacy admission and logs it (rate limited; the server id only, no secret and
/// nothing the peer chose).
fn note_legacy_hello_admitted(server_id: Uuid) {
    #[cfg(test)]
    let _ = LEGACY_HELLO_TEST_COUNTER.try_with(|counter| counter.fetch_add(1, Ordering::Relaxed));
    let total = LEGACY_HELLO_ADMITTED.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(held_back) = LEGACY_HELLO_ADMITTED_WARN
        .admit(std::time::Instant::now(), LEGACY_HELLO_ADMITTED_WARN_WINDOW)
    {
        warn!(
            %server_id,
            legacy_hello_admitted = total,
            similar_admissions_held_back = held_back,
            "admitting a legacy Hello: the server has no identity secret, so its id alone is its identity (LEGACY_HELLO_POLICY=admit); re-enrol it with a reconnect code and then set LEGACY_HELLO_POLICY=refuse"
        );
    }
}

/// Bounds the log line of a hello for an id that is not a server: one per window, for the whole
/// process.
static UNKNOWN_SERVER_HELLO_WARN: crate::log_gate::LogGate = crate::log_gate::LogGate::new();
#[cfg(not(test))]
const UNKNOWN_SERVER_HELLO_WARN_WINDOW: StdDuration = StdDuration::from_secs(60);
/// No window in a test process: the tests of the suites share one process and one log, and the
/// ones that read the line of their own hello must not depend on which test spoke first. The
/// throttle itself is tested through [`log_identity_refusal`] with its own throttle and window.
#[cfg(test)]
const UNKNOWN_SERVER_HELLO_WARN_WINDOW: StdDuration = StdDuration::ZERO;

/// The key the proof of a hello for an id that is not a server is computed against (VEZHA-176).
/// Fixed, not secret: it only has to make that branch spend the time of the others.
pub(crate) const UNKNOWN_SERVER_PROOF_KEY: [u8; 32] = *b"vezha-unknown-server-proof-key-1";

/// The window of the proof's timestamp around the server's clock, in seconds. Agent and backend
/// should be NTP-synced; 2 minutes is generous for clock skew without giving attackers a useful
/// window for capture-and-replay: the nonce of a proof that verified is remembered for this window
/// plus a margin (VEZHA-159, `nonce_cache`), so a hello replayed inside the window is refused with
/// the answer of a wrong proof (pinned by `handshake_identity_matrix`). The memory is per process
/// unless Redis is configured.
const IDENTITY_PROOF_WINDOW_SECS: u64 = 120;

/// The longest session id, nonce or proof (in bytes) a hello may carry for its identity proof to
/// be looked at at all (VEZHA-159 TL). The agent sends a UUID (36), 32 hex characters (the 16
/// random bytes of the nonce) and 64 hex characters (the HMAC-SHA256); this is eight times the
/// longest of them. The reason it exists: the MAC is computed over these strings before the proof
/// is verified, and they may be megabytes.
pub(crate) const IDENTITY_FIELD_MAX_BYTES: usize = 256;

fn identity_fields_too_long(hello: &grpc::Hello) -> bool {
    hello.session_id.len() > IDENTITY_FIELD_MAX_BYTES
        || hello.identity_nonce_hex.len() > IDENTITY_FIELD_MAX_BYTES
        || hello.identity_hmac_hex.len() > IDENTITY_FIELD_MAX_BYTES
}

/// What the identity check of a hello came to.
pub(crate) enum HelloIdentity {
    /// The server has a secret and the hello proved it.
    Proven,
    /// VEZHA-181: the hello proved the PENDING secret of an unacknowledged renewal (the secret is
    /// carried so that the promotion is compare-and-set on it). The caller promotes it.
    ProvenPending(Vec<u8>),
    /// The server has no secret (a legacy agent): admitted without a proof.
    Legacy,
    /// Not proven; the cause is for the log, never for the peer.
    Refused(IdentityCause),
}

/// Why a hello did not prove an identity. NEVER put on the wire: [`identity_refusal`] is the one
/// answer for all of them (VEZHA-176).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityCause {
    /// The proof verified, but its nonce was already used inside the window (VEZHA-159).
    Replayed,
    /// The session id, the nonce or the proof is longer than [`IDENTITY_FIELD_MAX_BYTES`].
    FieldTooLong,
    UnknownServer,
    /// The server exists but has no identity secret and was never seen (VEZHA-158): it did not
    /// finish its enrolment (no MintCert), so a bare id is no identity. Answered as an unknown
    /// server; the cause only tells the operator's log apart.
    NoSecretNeverSeen,
    /// The server has no identity secret but HAS been seen (a legacy agent in service) and
    /// `LEGACY_HELLO_POLICY=refuse`: a bare id is no identity any more (VEZHA-22, finding A).
    /// Answered as an unknown server, like every other refusal.
    LegacyRefused,
    ProofMissing,
    TimestampOutsideWindow,
    ProofNotHex,
    /// The session id has a `|` or the nonce is not exactly 32 lowercase hex characters
    /// (VEZHA-178 TL F4), whatever the MAC says.
    ProofMalformed,
    ProofMismatch,
    /// `CLIENT_CERT_MODE=enforce` and the forwarded client certificate did not verify (VEZHA-177).
    /// Answered as every other identity failure.
    ClientCertRefused,
}

impl IdentityCause {
    /// A fixed word for the server log (no value of the peer).
    fn as_log(self) -> &'static str {
        match self {
            Self::Replayed => "nonce already used (replay)",
            Self::FieldTooLong => "session id, nonce or proof too long",
            Self::UnknownServer => "unknown server",
            Self::NoSecretNeverSeen => {
                "no identity secret and never seen (enrolment not completed)"
            }
            Self::LegacyRefused => {
                "no identity secret (legacy agent) and LEGACY_HELLO_POLICY=refuse: reconnect with a new code"
            }
            Self::ProofMissing => "proof fields missing",
            Self::TimestampOutsideWindow => "timestamp outside the window",
            Self::ProofNotHex => "proof is not hex",
            Self::ProofMalformed => {
                "session id has a separator or the nonce is not 32 hex characters"
            }
            Self::ProofMismatch => "proof does not match",
            Self::ClientCertRefused => {
                "forwarded client certificate not verified and CLIENT_CERT_MODE=enforce"
            }
        }
    }
}

/// The proof check of a hello against `key`, with NO early exit: the timestamp, the encoding of the
/// proof and the HMAC are all computed whatever the first of them says, and the comparison is
/// `constant_time_eq`. A server that does not exist is checked against a fixed dummy key
/// (`known == false`) and fails after the same work as a wrong proof, so the time of the answer
/// does not tell the cases apart (VEZHA-176; no sleeps). The cause reported is the first that
/// applies, in the order of the checks: unknown, missing fields, timestamp, encoding, mismatch.
fn check_identity_proof(
    key: &[u8],
    known: bool,
    server_id: Uuid,
    hello: &grpc::Hello,
    now_unix: i64,
) -> Result<(), IdentityCause> {
    check_proof_kind(ProofKind::Hello, key, known, server_id, hello, now_unix)
}

/// Which call a proof was made for. The payload of the two differs in its FIRST field (VEZHA-178
/// TL F4), so a proof made for one is no proof for the other whatever its other fields say: no
/// Hello can ever form the payload of a renewal or an acknowledgement, and the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofKind {
    /// The agent's Hello: `identity_v1|{server_id}|{session_id}|{nonce}|{timestamp}`.
    Hello,
    /// The enrolment calls of a rotation (`MintCert` renewal, `AcknowledgeIdentityRotation`):
    /// `identity_mint_v1|{server_id}|{purpose}|{nonce}|{timestamp}`.
    Enrolment,
}

impl ProofKind {
    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Hello => "identity_v1",
            Self::Enrolment => "identity_mint_v1",
        }
    }
}

/// Whether the text of a proof's `session_id` slot and its nonce have the shape that makes the
/// payload unambiguous and the nonce one value (VEZHA-178 TL F4): no `|` in the session id (the
/// payload's separator: `a|b` + nonce `c` and `a` + nonce `b|c` would be one payload), and a nonce
/// of exactly 32 LOWERCASE hex characters (what the agent sends: 16 random bytes as `{b:02x}`).
/// The nonce is the replay memory's key, so `AB..` and `ab..` must not be two nonces.
fn identity_proof_shape_ok(hello: &grpc::Hello) -> bool {
    let nonce = hello.identity_nonce_hex.as_bytes();
    !hello.session_id.contains('|')
        && nonce.len() == 32
        && nonce
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// [`check_identity_proof`] for a kind of call (see [`ProofKind`]); the work is the same for both.
fn check_proof_kind(
    kind: ProofKind,
    key: &[u8],
    known: bool,
    server_id: Uuid,
    hello: &grpc::Hello,
    now_unix: i64,
) -> Result<(), IdentityCause> {
    let fields_present = !hello.identity_hmac_hex.is_empty()
        && !hello.identity_nonce_hex.is_empty()
        && hello.identity_timestamp != 0;
    let in_window = now_unix.abs_diff(hello.identity_timestamp) <= IDENTITY_PROOF_WINDOW_SECS;
    let shape_ok = identity_proof_shape_ok(hello);

    let payload = format!(
        "{}|{server_id}|{}|{}|{}",
        kind.prefix(),
        hello.session_id,
        hello.identity_nonce_hex,
        hello.identity_timestamp,
    );
    let expected = identity_mac(key, payload.as_bytes());
    let provided = hex::decode(&hello.identity_hmac_hex);
    // the comparison is made on EVERY branch (an empty slice stands in for a proof that is not
    // hex, for a key the HMAC refused), and its result is combined with `&`, not `&&`: nothing
    // short-circuits it away (the structural guard of `hello_refusal_tests` counts the calls)
    let equal = identity_compare(
        expected.as_deref().unwrap_or_default(),
        provided.as_deref().unwrap_or_default(),
    );
    let matches = equal & expected.is_some() & provided.is_ok();

    if !known {
        Err(IdentityCause::UnknownServer)
    } else if !fields_present {
        Err(IdentityCause::ProofMissing)
    } else if !in_window {
        Err(IdentityCause::TimestampOutsideWindow)
    } else if provided.is_err() {
        Err(IdentityCause::ProofNotHex)
    } else if !shape_ok {
        Err(IdentityCause::ProofMalformed)
    } else if !matches {
        Err(IdentityCause::ProofMismatch)
    } else {
        Ok(())
    }
}

/// The HMAC of the proof's payload under `key` (None only for a key the HMAC refuses, which
/// HMAC-SHA256 does not do for any length). The ONE place the proof's MAC is computed: every
/// branch of [`check_identity_proof`] calls it exactly once.
fn identity_mac(key: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    #[cfg(test)]
    proof_work::record_mac(key);
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).ok()?;
    mac.update(payload);
    Some(mac.finalize().into_bytes().to_vec())
}

/// The ONE comparison of a computed proof with the one the peer sent (constant time in the
/// content); every branch of [`check_identity_proof`] calls it exactly once.
fn identity_compare(expected: &[u8], provided: &[u8]) -> bool {
    #[cfg(test)]
    proof_work::record_compare();
    crate::constant_time_eq(expected, provided)
}

/// Test seam (VEZHA-176 QA): counts, per thread, the proof computations and comparisons of
/// [`check_identity_proof`] and remembers the key of the last computation, so that a test can
/// assert that every refusal branch did the work and used a key, instead of reading the source.
#[cfg(test)]
pub(crate) mod proof_work {
    use std::cell::RefCell;

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub(crate) struct ProofWork {
        pub(crate) macs: u32,
        pub(crate) compares: u32,
        pub(crate) last_key: Vec<u8>,
    }

    thread_local! {
        static WORK: RefCell<ProofWork> = RefCell::new(ProofWork::default());
    }

    pub(super) fn record_mac(key: &[u8]) {
        WORK.with(|w| {
            let mut w = w.borrow_mut();
            w.macs += 1;
            w.last_key = key.to_vec();
        });
    }

    pub(super) fn record_compare() {
        WORK.with(|w| w.borrow_mut().compares += 1);
    }

    /// The work done on this thread since the last call (and resets it).
    pub(crate) fn take() -> ProofWork {
        WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))
    }
}

/// The ONE answer to a hello whose identity was not proven (VEZHA-176): an unknown server id, a
/// server with a secret and a missing, stale, future, malformed or wrong proof. Same reason, same
/// text, byte for byte, so that an unauthenticated peer learns nothing about which server ids
/// exist or what part of the proof was wrong; the cause is in the server log with the server id.
///
/// The reason is `INVALID_CERT`, the one of the four existing reasons that does not say "no such
/// server" (`SERVER_NOT_FOUND`, what every refusal used to say, told the peer exactly that) and
/// that is true of every case: the hello's proof is what failed. The real agent does not branch on
/// the reason (`agent/src/grpc/stream.rs` logs `{reason:?} - {message}` and retries), so what
/// makes the answer actionable for an agent whose secret is stale is the TEXT: it names the
/// server id, the identity secret and the clock, and the way out (re-enrol).
fn identity_refusal() -> grpc::Welcome {
    rejected_welcome_with(grpc::RejectionReason::InvalidCert, IDENTITY_REFUSAL_TEXT)
}

/// The text of [`identity_refusal`]. A server-side code (`0x000C0016`) ties the line the agent
/// logs to the operator's side.
const IDENTITY_REFUSAL_TEXT: &str = "[0x000C0016] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)";

/// `refusal` is the whole answer text (`[0x000C000C] invalid <field>`): it names the request FIELD,
/// a constant of the call site, never the value (VEZHA-253: the text is a `&'static str`, so a
/// value cannot be interpolated into it).
fn parse_uuid(value: &str, refusal: &'static str) -> Result<Uuid, Status> {
    Uuid::parse_str(value).map_err(|_| fixed(Code::InvalidArgument, refusal))
}

fn to_prost_timestamp(timestamp: Timestamp) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: datetime::unix_secs(timestamp),
        nanos: datetime::subsec_nanos(timestamp) as i32,
    }
}

fn non_empty_or(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_string()
    } else {
        value
    }
}

fn parse_env_i32(key: &str, default_value: i32) -> i32 {
    std::env::var(key)
        .ok()
        .and_then(|raw| raw.trim().parse::<i32>().ok())
        .filter(|parsed| *parsed > 0)
        .unwrap_or(default_value)
}

fn db_status(err: tokio_postgres::Error) -> Status {
    error!(error = %crate::error_chain(&err), "grpc database operation failed");
    let mut status = fixed(Code::Internal, "[0x000C000D] database operation failed");
    // The class is decided HERE, where the driver's error is still typed (VEZHA-231). The text
    // is one fixed text for every database failure (VEZHA-182) and says nothing about the class;
    // the marker travels in the status's in-process `source`, which tonic never puts on the wire.
    if is_lost_connection(&err) {
        status.set_source(Arc::new(LostConnection));
    }
    status
}

/// The class of a database failure that is a connection that was closed or reset, as opposed to
/// a statement, constraint or any other database error (VEZHA-231). Carried by the status as its
/// `source`; never serialised, so nothing of it is client-visible.
#[derive(Debug)]
struct LostConnection;

impl std::fmt::Display for LostConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the database connection was closed or reset")
    }
}

impl std::error::Error for LostConnection {}

/// Whether `err` says the connection itself is gone: the driver's own "closed" error, a
/// connection reset, broken or cut short in the error's source chain, or the server announcing
/// that it is ending the session (an administrator's termination, a crash, a lost connection).
/// Anything else (a constraint, a statement that errors, a timeout, a missing relation, a
/// refused connect) is NOT one: it would fail the same way again, or has already had its effect.
fn is_lost_connection(err: &tokio_postgres::Error) -> bool {
    err.is_closed()
        || err.code().is_some_and(is_connection_loss_sqlstate)
        || caused_by_reset_connection(err)
}

/// The SQLSTATEs with which the server itself ends a session: `57P01` admin_shutdown (what
/// `pg_terminate_backend` and a server stop send), `57P02` crash_shutdown, `08003`
/// connection_does_not_exist and `08006` connection_failure. Not the rest of class 57 (`57014`
/// query_canceled is a statement timeout) and not `08P01` (a protocol violation).
fn is_connection_loss_sqlstate(code: &tokio_postgres::error::SqlState) -> bool {
    use tokio_postgres::error::SqlState;
    [
        SqlState::ADMIN_SHUTDOWN,
        SqlState::CRASH_SHUTDOWN,
        SqlState::CONNECTION_DOES_NOT_EXIST,
        SqlState::CONNECTION_FAILURE,
    ]
    .contains(code)
}

/// An I/O error of the kind of a reset, aborted, broken or cut-short connection anywhere in the
/// source chain of `err` (the error itself included).
fn caused_by_reset_connection(err: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind;
    let mut current = Some(err);
    while let Some(cause) = current {
        let reset = cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            )
        });
        if reset {
            return true;
        }
        current = cause.source();
    }
    false
}

/// Detect a database failure that was a closed or reset connection (see [`db_status`]): the
/// ONLY failure after which `retry_once_if_closed` runs a step again. Decided by the marker
/// `db_status` put on the status, never by its text.
fn is_transient_closed(status: &Status) -> bool {
    status.code() == Code::Internal
        && std::error::Error::source(status).is_some_and(|cause| cause.is::<LostConnection>())
}

/// Runs `step`; when it fails because the database connection was closed or reset
/// ([`is_transient_closed`]), reconnects the pool and runs it ONCE more. Any other failure, and
/// the second failure of a closed connection, is returned as it is.
///
/// Only a step that is safe to run twice may go through here: the first run may or may not have
/// reached the database. The enrolment code check is (one statement that takes the attempt);
/// creating a server record is not (VEZHA-231).
async fn retry_once_if_closed<T, F, Fut>(
    pool: &crate::PgPool,
    what: &str,
    mut step: F,
) -> Result<T, Status>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Status>>,
{
    match step().await {
        Err(status) if is_transient_closed(&status) => {
            warn!(
                what,
                "database connection was closed, retrying this step once"
            );
            pool.force_reconnect_as(crate::CallerClass::Unauthenticated)
                .await;
            step().await
        }
        other => other,
    }
}

fn is_undefined_column(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .map(|db_err| db_err.code() == &tokio_postgres::error::SqlState::UNDEFINED_COLUMN)
        .unwrap_or(false)
}

// (TASK-039-A) The hardcoded DEV_CLIENT_CERT_PEM / DEV_CLIENT_KEY_PEM
// / DEV_CA_CERT_PEM constants were removed in v1.11.25. Agent client
// certificates are now signed by an internal CA persisted in the
// `ca_credentials` table — see `crate::ca`. The CA private key never
// leaves the backend's DB; per-agent certs are minted on demand
// inside the `mint_cert` enrollment RPC.
#[cfg(test)]
mod ip_resolution_tests;

#[cfg(test)]
mod db_outage_tests;

#[cfg(test)]
mod enrolment_retry_tests;

#[cfg(test)]
mod pool_cooldown_tests;

#[cfg(test)]
mod nats_auth_handler_tests;

#[cfg(test)]
mod tunnel_consumer_tests;

#[cfg(test)]
mod tunnel_closed_tests;

#[cfg(test)]
mod tunnel_end_tests;

#[cfg(test)]
mod tunnel_generation_tests;

#[cfg(test)]
mod input_mode_tests;

#[cfg(test)]
mod tunnel_out_ownership_tests;

#[cfg(test)]
pub(crate) mod tunnel_out_qa_tests;

#[cfg(test)]
mod agent_frames_tests;

#[cfg(test)]
mod hello_refusal_tests;

#[cfg(test)]
mod policy_loop_bound_tests;

#[cfg(test)]
mod identity_rotation_sweep_tests;

#[cfg(test)]
mod message_limits_tests;

#[cfg(test)]
mod command_waiter_tests;

#[cfg(test)]
mod mint_token_tests;

#[cfg(test)]
mod ingest_gate_binding_tests;

#[cfg(test)]
mod stream_cleanup_order_tests;

#[cfg(test)]
mod client_cert_tests;

#[cfg(test)]
mod policy_wire_tests;
