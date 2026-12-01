use super::*;

pub(super) type AgentTx = mpsc::Sender<Result<grpc::ServerToAgent, Status>>;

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
    pub(super) fn new() -> Self {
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

/// The bound of the telemetry `SET` into Redis (VEZHA-171), STRICTLY shorter than the Redis adapter's 2 s (the manager's response and connection timeouts and its backstop): at equal lengths `tokio::time::timeout` polls the inner call before its own clock, the adapter's error wins the tie and the gate sees a failed publish, not a timed-out one, so a Redis that answers nothing would cost the loop this bound for EVERY sample with no pause (QA of O2b, F-A). Lowered per hub by tests (`AgentHub::set_redis_publish_bound`).
pub(crate) const REDIS_PUBLISH_BOUND: StdDuration = StdDuration::from_millis(1500);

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
pub(super) type CommandWaiter = (Uuid, StreamGeneration, oneshot::Sender<grpc::CommandResult>);

/// The `reason` of the `SessionEvicted` message sent to a replaced stream (static: no ids).
pub(crate) const SESSION_EVICTED_REASON: &str =
    "replaced by a newer connection with the same server identity";

/// The `reason` of the notice sent to a stream the flap breaker did not evict when the stream that
/// owns its server ends (VEZHA-175 TL review: the stream would otherwise stay connected, refused
/// and unroutable, with nobody registered). Static, no ids.
pub(crate) const SESSION_EVICTED_OWNER_ENDED_REASON: &str =
    "the connection that held this server identity ended: reconnect to take it over";

/// One browser tunnel (a terminal, VNC or docker-exec session) as the hub keeps it (VEZHA-199).
pub(super) struct TunnelEntry {
    /// The server the session was opened for (TASK-039-B: only this agent may feed it).
    pub(super) server_id: Uuid,
    /// The generation of the agent stream that owned `server_id` when the tunnel was
    /// registered: the stream the session was started on. The real agent stops every
    /// session when ITS stream ends, so this is the stream whose end ends the tunnel.
    pub(super) generation: StreamGeneration,
    /// Where the agent's bytes for this session go; dropping it ends the relay loop.
    pub(super) tx: mpsc::Sender<Vec<u8>>,
    /// Set just before the hub drops `tx` because the stream ended (see [`TunnelGuard`]).
    pub(super) stream_ended: Arc<AtomicBool>,
    /// Set (and the relay woken) when the hub closes the tunnel because its consumer stopped
    /// reading (VEZHA-241): the relay may be blocked in `socket.send` to that consumer, which
    /// the dropped sender cannot interrupt.
    pub(super) stall: Arc<StallSignal>,
    /// The command type that stops the agent-side session (VEZHA-175): when a newer stream
    /// replaces the stream that runs the session, the hub sends it to the OLD stream before it
    /// lets the old stream's channel go (the replaced live agent would keep the shell otherwise).
    pub(super) stop_cmd: Option<i32>,
    /// What the session is (derived from `stop_cmd`, VEZHA-149): the dashboard counts the live
    /// sessions per kind from this registry, so a session is counted exactly while its entry is
    /// here (a close removes only its own entry, a sweep removes the entries it closes).
    pub(super) kind: TunnelKind,
    /// The echo mode of the session's PTY as its AGENT last reported it (VEZHA-205,
    /// `terminal_audit_mode::InputMode` as a byte: 0 unknown, 1 echo, 2 no echo). Written only by
    /// [`AgentHub::note_input_mode`], which applies the same server and stream-generation checks
    /// as the bytes of the session; read by the relay's audit parser.
    pub(super) input_mode: Arc<AtomicU8>,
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
    pub(super) fn add(&mut self, kind: TunnelKind) {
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
pub(super) struct RemoteSession {
    pub(super) server_id: Uuid,
    pub(super) kind: TunnelKind,
}

/// RAII record of a NATS-relayed browser session (VEZHA-149): the session is counted from
/// [`AgentHub::track_remote_session`] until this is dropped, whichever way the relay ends
/// (a close, an error, a panic, the `closed` message of an ended stream, the watchdog dropping
/// the future).
pub(crate) struct RemoteSessionGuard {
    pub(super) sessions: Arc<std::sync::Mutex<HashMap<u64, RemoteSession>>>,
    pub(super) id: u64,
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
pub(super) struct NatsSession {
    /// The server the start message named: only this agent may feed the session.
    pub(super) server_id: Uuid,
    /// The generation of the stream the session was started on (swept with it).
    pub(super) generation: StreamGeneration,
    /// The echo mode of the session's PTY last reported by that agent (VEZHA-205,
    /// `terminal_audit_mode::InputMode` as a byte): the last value published on
    /// `vezha.tunnel-mode.*`, so that only a CHANGE is published.
    pub(super) input_mode: AtomicU8,
    /// The mode the agent reported LAST (0 unknown), whatever was published: what the periodic
    /// re-publish sends ([`AgentHub::known_input_modes`], VEZHA-205 F4).
    pub(super) reported_mode: AtomicU8,
}

/// The value of [`NatsSession::input_mode`] after a publish that was dropped: no mode byte equals
/// it, so the next reported mode is a change and is published.
pub(super) const INPUT_MODE_UNPUBLISHED: u8 = u8::MAX;

/// How often the node that holds an agent's stream re-publishes the CURRENT mode of every NATS
/// session of that agent whose mode is known (VEZHA-205 F4): NATS is at-most-once and the mode is
/// published on a change only, so a lost `NO_ECHO` message would otherwise stand until the next
/// change. One byte per session per interval, nothing for a session whose mode is unknown.
pub(super) const INPUT_MODE_REPUBLISH_INTERVAL: StdDuration = StdDuration::from_secs(5);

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
pub(super) const NATS_SESSION_ID_MAX: usize = 128;

/// The most NATS tunnel sessions recorded for one server at a time (VEZHA-174 TL). The record
/// lives until the session's stop or the stream's end, so a browser node that crashes without a
/// stop (or a hostile NATS publisher, VEZHA-210) would otherwise grow it for as long as the
/// agent's stream lives. A person opens a handful of terminals / VNC / exec sessions per server;
/// this is far above that, and small enough that a flood holds some tens of KiB per agent.
pub(super) const NATS_SESSIONS_PER_SERVER_MAX: usize = 512;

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
pub(super) const TUNNEL_CLOSED_PUBLISH_BOUND: StdDuration = StdDuration::from_secs(2);

/// The least time between two warn lines of one kind of refusal (VEZHA-174 QA).
const REFUSAL_LOG_INTERVAL_MS: u64 = 1_000;

/// Lets one warn line per [`REFUSAL_LOG_INTERVAL_MS`] through for a kind of refusal: a hostile
/// agent (or NATS publisher) that sends a refused frame per packet would otherwise write a log
/// line per packet. The counters still count every refusal; the line says how many lines the
/// gate held back since the previous one.
pub(super) struct RefusalLogGate {
    pub(super) origin: std::time::Instant,
    pub(super) gate: crate::log_gate::AtomicGate,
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
    pub(super) fn permit(&self, now: std::time::Instant) -> Option<u64> {
        // the gate reads 0 as "no line yet" and the first instant after `origin` is 0 ms: add 1
        let now_ms = now.saturating_duration_since(self.origin).as_millis() as u64 + 1;
        self.gate.admit(now_ms, REFUSAL_LOG_INTERVAL_MS)
    }
}

/// Counters of the NATS tunnel ownership checks (VEZHA-174). Process-lifetime, per hub.
#[derive(Default)]
pub(super) struct TunnelRelayCounters {
    /// Gates of the warn lines: frames naming another server's session, refused starts, and the
    /// consumer's refusals.
    pub(super) log_foreign: RefusalLogGate,
    pub(super) log_start: RefusalLogGate,
    pub(super) log_out: RefusalLogGate,
    pub(super) published: AtomicU64,
    pub(super) refused_foreign: AtomicU64,
    pub(super) refused_unknown: AtomicU64,
    pub(super) start_refused: AtomicU64,
    pub(super) out_wrong_owner: AtomicU64,
    pub(super) out_malformed: AtomicU64,
    pub(super) out_unattributed_refused: AtomicU64,
    pub(super) out_legacy_accepted: AtomicU64,
    /// `closed` messages published when a stream ended or was replaced (VEZHA-240). Shared with
    /// the detached task that publishes a batch ([`AgentHub::publish_closed`]).
    pub(super) closed_published: Arc<AtomicU64>,
    /// How many of those batches are still being published (a detached task each).
    pub(super) closed_batches_in_flight: Arc<AtomicU64>,
    /// `closed` messages the consumer dropped for naming no owner.
    pub(super) out_closed_unattributed_ignored: AtomicU64,
    /// Tunnels the hub closed because their consumer stopped reading for the whole bound of
    /// [`TUNNEL_SEND_TIMEOUT`] (VEZHA-241, counted by VEZHA-171). One per tunnel actually
    /// removed: a late timeout that finds its entry gone or replaced counts nothing.
    pub(super) stalled_closed: AtomicU64,
    /// NATS publishes of the agents' inbound loops that were given up (VEZHA-171): the one that
    /// waited the whole [`NATS_PUBLISH_BOUND`] and the ones skipped while the publishes are paused.
    pub(super) nats_publish_dropped: AtomicU64,
    /// The same for the telemetry `SET` into Redis (VEZHA-171), see [`REDIS_PUBLISH_BOUND`].
    pub(super) redis_publish_dropped: AtomicU64,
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
pub(super) struct PublishGate {
    /// The bound of one publish, in milliseconds (lowered by tests only).
    pub(super) bound_ms: AtomicU64,
    pause: Mutex<PublishPause>,
}

impl PublishGate {
    pub(super) fn new(bound: StdDuration) -> Self {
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
    pub(super) async fn run(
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
pub(super) fn tunnel_out_requires_owner_from_env() -> bool {
    tunnel_out_requires_owner_from(
        std::env::var("VEZHA_TUNNEL_OUT_REQUIRE_OWNER")
            .ok()
            .as_deref(),
    )
}

/// How the hub tells the relay of a tunnel that it closed the tunnel because the browser stopped
/// reading (VEZHA-241). The sender of the channel is dropped as well, but the relay can be inside
/// `socket.send` to the stalled browser, where nothing but this wakes it: it then ends the socket
/// (a close frame if the socket still takes one) instead of staying until the browser reads.
#[derive(Default)]
pub(super) struct StallSignal {
    pub(super) closed: AtomicBool,
    pub(super) wake: Notify,
    /// VEZHA-147: set by [`AgentHub::end_session_of_agent`], just before the entry's sender goes,
    /// when the agent reported the SESSION over (as opposed to its stream ending): the relay then
    /// closes the browser's socket with [`SESSION_ENDED_CLOSE_REASON`], which the frontend does
    /// not reconnect on. Carried here because every holder of the entry already shares this
    /// struct; nothing but the relay reads it.
    pub(super) session_over: AtomicBool,
}

impl StallSignal {
    /// The hub: the flag first, then the wake (a permit is kept when nobody waits yet).
    pub(super) fn signal(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }
}

/// A tunnel the hub closed because the stream that owned it was replaced or ended.
pub(super) struct ClosedTunnel {
    pub(super) session_id: String,
    pub(super) generation: StreamGeneration,
    pub(super) stop_cmd: Option<i32>,
}

/// What a sweep of a stream's sessions removed ([`AgentHub::close_tunnels_where`]).
pub(super) struct SweptTunnels {
    /// The tunnels whose browser socket is on this node (their relay loops end).
    pub(super) closed: Vec<ClosedTunnel>,
    /// The NATS-relayed sessions (VEZHA-174 record) of the same streams: the browser node of each
    /// is told with a `closed` message ([`AgentHub::publish_closed`]). At most
    /// [`NATS_SESSIONS_PER_SERVER_MAX`] of one server.
    pub(super) nats_sessions: Vec<String>,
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
pub(super) struct ClosedBatchInFlight(Arc<AtomicU64>);

impl ClosedBatchInFlight {
    pub(super) fn start(counter: &Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter.clone())
    }
}

impl Drop for ClosedBatchInFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The live registration of a server: the stream that owns it and its outbound channel.
pub(super) struct Registration {
    pub(super) generation: StreamGeneration,
    pub(super) tx: AgentTx,
    /// Cancelled when a newer stream evicts this one (see [`StreamRegistration::cancel`]).
    pub(super) cancel: tokio_util::sync::CancellationToken,
    /// How many sends have been let into the channel after they had to WAIT for room (VEZHA-200):
    /// a slot only frees when the agent's stream takes a message, so a send that waited and got
    /// in is proof that the agent is reading. A send that times out looks at it
    /// ([`AgentHub::send_bounded`]): the channel has "stayed full for the whole bound" only when
    /// no send got in during it.
    pub(super) progress: Arc<AtomicU64>,
    /// The NATS client the stream's own task was registered with (`register_relaying`), so that
    /// the drop of a stuck stream ([`AgentHub::evict_stuck_stream`]) tells the browser nodes of
    /// its relayed sessions on the SAME client as the stream's own cleanup would. The hub's
    /// `nats_for_config` is set in business-api mode only: in ingress mode (the node that holds
    /// the agents' streams) it is empty, and the `closed` messages of the swept sessions would
    /// be lost (the cleanup that runs after finds nothing left to tell).
    pub(super) nats: Option<crate::SharedBus>,
}

/// The value of the switch (see [`tunnel_out_requires_owner_from_env`]): only `1` and `true`
/// (any case, surrounding blanks ignored) switch it on.
pub(super) fn tunnel_out_requires_owner_from(value: Option<&str>) -> bool {
    value.is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// The most of a session id a log line shows (an agent names it: it is bounded and quoted).
pub(super) fn log_session_id(session_id: &str) -> String {
    session_id.chars().take(64).collect()
}

/// The body of the task [`AgentHub::publish_closed`] spawns: publishes the `closed` message of each
/// session, at most [`NATS_SESSIONS_PER_SERVER_MAX`], all within [`TUNNEL_CLOSED_PUBLISH_BOUND`].
pub(super) async fn publish_closed_batch(
    nats: &crate::SharedBus,
    published: &AtomicU64,
    server_id: Uuid,
    sessions: Vec<String>,
    kind: &'static str,
) {
    let outcome = tokio::time::timeout(TUNNEL_CLOSED_PUBLISH_BOUND, async {
        for session_id in sessions.iter().take(NATS_SESSIONS_PER_SERVER_MAX) {
            if crate::nats_calls::publish_tunnel_out(
                &**nats,
                session_id,
                kind,
                server_id,
                Vec::new(),
            )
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

#[cfg(test)]
mod qa_g1h_types_target_tests;
