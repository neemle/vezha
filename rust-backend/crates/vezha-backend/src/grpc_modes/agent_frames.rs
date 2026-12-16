//! What the agent stream does with the frames that have no consumer, the refresh of
//! `servers.last_seen_at` while an agent is connected, and the end of a stream whose frame cannot
//! be read (VEZHA-173).
//!
//! WHAT THE AGENT SENDS (`agent/src/grpc/stream.rs`, `agent/src/events`, `agent/src/terminal`):
//! after the Hello a telemetry sample every second while the server is admitted as ACTIVE; in
//! IGNORE mode no telemetry, instead a `HeartbeatEvent` every 10 seconds (the application has no
//! other heartbeat: the transport's keep-alive is HTTP/2 PING); a `UserSessionEvent` or a
//! `RemovableStorageEvent` whenever its poll (every 5 s) sees a login, a logout, a mount or an
//! unmount (Linux only: the macOS and Windows polls are stubs that return nothing); a
//! `CommandResult` per command; `TerminalData` for a terminal session and `VncData` (JPEG frames)
//! for a VNC session. The table with what the backend does with each is in
//! `rust-backend/TESTING.md` ("What the agent stream does with each frame").
//!
//! THE DECISION PER KIND. The product has no consumer for the three event kinds: the specification
//! asks for incidents of type `removable_storage_change` and for login events, but no table, no
//! route and no view of the frontend holds them, and this ticket adds none (no migration, no
//! proto change). They are read, COUNTED ([`AgentFrameCounters`]) and written to the log without
//! any of their fields, at most one line per second for the whole process. A heartbeat also
//! proves the agent is alive, so it (like an accepted telemetry sample) refreshes
//! `servers.last_seen_at` ([`LastSeenRefresher`]).

use super::*;
use std::sync::atomic::AtomicUsize;

/// The least time between two refreshes of `servers.last_seen_at` by ONE stream. The online
/// count of the cluster statistics falls back to `last_seen_at` against the cluster's offline
/// threshold (120 s by default), so the refresh has to be several times shorter than that.
pub(super) const LAST_SEEN_REFRESH_INTERVAL: StdDuration = StdDuration::from_secs(30);

/// The longest a refresh statement may take. A refresh that is not answered by then is given up
/// (counted and logged); it never holds the stream's read loop, which does not wait for it at all.
pub(super) const LAST_SEEN_UPDATE_BOUND: StdDuration = StdDuration::from_secs(1);

/// The most refresh statements of the whole process that may be in flight at once, whatever the
/// number of streams. Every refresh is a statement on the ONE connection the business pool holds
/// (the same one the hello, the policy loops and the telemetry persistence use), and every stream
/// asks once per window: after a restart of the backend thousands of agents reconnect together and
/// all of their windows end together. A stream that finds the slots taken is not refused its
/// refresh: its window is not started, so the next frame asks again (a heartbeat comes every
/// 10 s, a sample every second, against a 120 s default threshold).
pub(super) const LAST_SEEN_MAX_IN_FLIGHT: usize = 8;

/// A frame of the agent stream that nothing consumes (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UnconsumedFrame {
    Heartbeat,
    UserSession,
    RemovableStorage,
    /// An `AgentToServer` without a payload.
    Empty,
    /// A second Hello on a stream that has had its Hello.
    RepeatedHello,
}

impl UnconsumedFrame {
    fn name(self) -> &'static str {
        match self {
            Self::Heartbeat => "heartbeat",
            Self::UserSession => "user session event",
            Self::RemovableStorage => "removable storage event",
            Self::Empty => "frame without a payload",
            Self::RepeatedHello => "second hello",
        }
    }

    /// A frame the agent sends on purpose, as opposed to one it should never send.
    fn expected(self) -> bool {
        matches!(
            self,
            Self::Heartbeat | Self::UserSession | Self::RemovableStorage
        )
    }
}

/// Process-lifetime counters of the frames of the agent streams that were read and not used, of
/// the frames their consumers found nobody for, and of the `last_seen_at` refreshes. Per hub.
/// Values are COUNTS of frames and statements, never a field of a frame.
#[derive(Default)]
pub(crate) struct AgentFrameCounters {
    heartbeats: AtomicU64,
    user_session_events: AtomicU64,
    removable_storage_events: AtomicU64,
    empty_frames: AtomicU64,
    repeated_hellos: AtomicU64,
    /// `CommandResult` frames that matched no waiting command (it timed out, or never existed).
    unmatched_command_results: AtomicU64,
    /// `TerminalData` / `VncData` frames that named no open tunnel session.
    unrouted_tunnel_frames: AtomicU64,
    /// `CommandResult` / `TerminalData` / `VncData` frames that named a command or a session of
    /// ANOTHER server: refused (QA of VEZHA-173: they were refused with a warn line per frame, so
    /// a hostile agent could write a line per packet; now counted, one line a second).
    wrong_server_command_results: AtomicU64,
    wrong_server_tunnel_frames: AtomicU64,
    /// `TerminalData` / `VncData` frames of the RIGHT server but of a stream that is not the one
    /// the session belongs to (VEZHA-249: a refused duplicate stream, or one that was replaced and
    /// is still open): dropped before they reach the session or the NATS relay.
    stale_generation_tunnel_frames: AtomicU64,
    log_wrong_command: RefusalLogGate,
    log_wrong_tunnel: RefusalLogGate,
    log_stale_tunnel: RefusalLogGate,
    /// Refresh statements that ran and were answered.
    last_seen_written: AtomicU64,
    /// Refresh statements that failed or were not answered within [`LAST_SEEN_UPDATE_BOUND`].
    last_seen_failed: AtomicU64,
    /// Refreshes not tried: the pool is in its hold-off after a failed reconnect (VEZHA-214).
    last_seen_skipped_cooling: AtomicU64,
    /// Refreshes not tried: the pool holds no usable connection (its reconnect belongs to the
    /// callers that need an answer, such as the policy loop of the stream, never to a refresh).
    last_seen_skipped_unavailable: AtomicU64,
    /// Refreshes put off: [`LAST_SEEN_MAX_IN_FLIGHT`] statements of the process were in flight.
    last_seen_deferred_busy: AtomicU64,
    /// Refresh statements in flight now, and the most there ever were at once.
    last_seen_in_flight: AtomicUsize,
    last_seen_peak_in_flight: AtomicUsize,
    /// Streams that ended because a message could not be read (not protobuf, cut off, over the
    /// size limit): the agent was told the fixed status.
    unreadable_frames: AtomicU64,
    /// Streams that ended because the connection under them failed (a reset, a broken pipe, an
    /// unanswered keep-alive): nothing was wrong with a message, nobody is told anything.
    connection_failures: AtomicU64,
    log_frames: RefusalLogGate,
    log_unexpected: RefusalLogGate,
    log_last_seen: RefusalLogGate,
}

/// A reading of [`AgentFrameCounters`] (TEST ONLY: in production the counts are in the log).
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AgentFrameStats {
    pub heartbeats: u64,
    pub user_session_events: u64,
    pub removable_storage_events: u64,
    pub empty_frames: u64,
    pub repeated_hellos: u64,
    pub unmatched_command_results: u64,
    pub unrouted_tunnel_frames: u64,
    pub wrong_server_command_results: u64,
    pub wrong_server_tunnel_frames: u64,
    pub stale_generation_tunnel_frames: u64,
    pub last_seen_written: u64,
    pub last_seen_failed: u64,
    pub last_seen_skipped_cooling: u64,
    pub last_seen_skipped_unavailable: u64,
    pub last_seen_deferred_busy: u64,
    pub last_seen_in_flight: usize,
    pub last_seen_peak_in_flight: usize,
    pub unreadable_frames: u64,
    pub connection_failures: u64,
}

impl AgentFrameCounters {
    /// Counts a frame that nothing consumes and writes at most one log line per second.
    pub(super) fn note_unconsumed(&self, server_id: Uuid, frame: UnconsumedFrame) {
        let counter = match frame {
            UnconsumedFrame::Heartbeat => &self.heartbeats,
            UnconsumedFrame::UserSession => &self.user_session_events,
            UnconsumedFrame::RemovableStorage => &self.removable_storage_events,
            UnconsumedFrame::Empty => &self.empty_frames,
            UnconsumedFrame::RepeatedHello => &self.repeated_hellos,
        };
        let total = counter.fetch_add(1, Ordering::Relaxed) + 1;
        let kind = frame.name();
        if frame.expected() {
            if let Some(suppressed) = self.log_frames.permit(std::time::Instant::now()) {
                debug!(
                    %server_id, kind, total, suppressed,
                    "agent frame read and counted: the backend stores no frame of this kind"
                );
            }
        } else if let Some(suppressed) = self.log_unexpected.permit(std::time::Instant::now()) {
            warn!(
                %server_id, kind, total, suppressed,
                "agent frame read and dropped: no stream of this protocol sends it (counted)"
            );
        }
    }

    /// A `CommandResult` that matched no waiting command.
    pub(super) fn note_unmatched_command_result(&self) {
        self.unmatched_command_results
            .fetch_add(1, Ordering::Relaxed);
    }

    /// A `CommandResult` for a command waiting on another server: counted; `Some(lines held
    /// back)` when the warn line may be written now.
    pub(super) fn note_wrong_server_command_result(&self) -> Option<u64> {
        self.wrong_server_command_results
            .fetch_add(1, Ordering::Relaxed);
        self.log_wrong_command.permit(std::time::Instant::now())
    }

    /// A tunnel frame for a session of another server: as above.
    pub(super) fn note_wrong_server_tunnel_frame(&self) -> Option<u64> {
        self.wrong_server_tunnel_frames
            .fetch_add(1, Ordering::Relaxed);
        self.log_wrong_tunnel.permit(std::time::Instant::now())
    }

    /// A tunnel frame of the right server sent by a stream whose generation is not the one of the
    /// session (VEZHA-249): counted; `Some(lines held back)` when the warn line may be written now.
    pub(super) fn note_stale_generation_tunnel_frame(&self) -> Option<u64> {
        self.stale_generation_tunnel_frames
            .fetch_add(1, Ordering::Relaxed);
        self.log_stale_tunnel.permit(std::time::Instant::now())
    }

    /// A tunnel frame that named no open session.
    pub(super) fn note_unrouted_tunnel_frame(&self) {
        self.unrouted_tunnel_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// The read of the next message of a stream failed. Two different things end up here and are
    /// kept apart, in the counters, in the log and in what the agent is told:
    ///
    /// * the MESSAGE cannot be read (not protobuf, cut off by the agent's own end of the call,
    ///   over the size limit): counted as `unreadable_frames`, logged as the gRPC code only (the
    ///   decoder's text carries values the peer chose); returns `true`: the agent is told the
    ///   fixed status;
    /// * the CONNECTION failed (a reset, a broken pipe, an unanswered keep-alive): the agent that
    ///   went away sent nothing wrong; counted as `connection_failures`, returns `false`: the
    ///   stream just ends, as it always did.
    pub(super) fn note_read_failure(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        err: &Status,
    ) -> bool {
        let code = err.code();
        if read_failed_in_transport(err) {
            self.connection_failures.fetch_add(1, Ordering::Relaxed);
            warn!(
                %server_id,
                generation,
                grpc_code = ?code,
                "agent stream read failed: the connection failed; the stream ends"
            );
            false
        } else {
            self.unreadable_frames.fetch_add(1, Ordering::Relaxed);
            warn!(
                %server_id,
                generation,
                grpc_code = ?code,
                "agent stream read failed: a message could not be read (undecodable, cut off or over the size \
                 limit); the stream ends and the agent is told the fixed status"
            );
            true
        }
    }

    /// Takes one of the [`LAST_SEEN_MAX_IN_FLIGHT`] slots of the process, if one is free.
    fn begin_refresh(self: &Arc<Self>) -> Option<RefreshSlot> {
        let mut now = self.last_seen_in_flight.load(Ordering::Acquire);
        loop {
            if now >= LAST_SEEN_MAX_IN_FLIGHT {
                return None;
            }
            match self.last_seen_in_flight.compare_exchange_weak(
                now,
                now + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.last_seen_peak_in_flight
                        .fetch_max(now + 1, Ordering::Relaxed);
                    return Some(RefreshSlot(self.clone()));
                }
                Err(seen) => now = seen,
            }
        }
    }

    #[cfg(test)]
    fn stats(&self) -> AgentFrameStats {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        AgentFrameStats {
            heartbeats: get(&self.heartbeats),
            user_session_events: get(&self.user_session_events),
            removable_storage_events: get(&self.removable_storage_events),
            empty_frames: get(&self.empty_frames),
            repeated_hellos: get(&self.repeated_hellos),
            unmatched_command_results: get(&self.unmatched_command_results),
            unrouted_tunnel_frames: get(&self.unrouted_tunnel_frames),
            wrong_server_command_results: get(&self.wrong_server_command_results),
            wrong_server_tunnel_frames: get(&self.wrong_server_tunnel_frames),
            stale_generation_tunnel_frames: get(&self.stale_generation_tunnel_frames),
            last_seen_written: get(&self.last_seen_written),
            last_seen_failed: get(&self.last_seen_failed),
            last_seen_skipped_cooling: get(&self.last_seen_skipped_cooling),
            last_seen_skipped_unavailable: get(&self.last_seen_skipped_unavailable),
            last_seen_deferred_busy: get(&self.last_seen_deferred_busy),
            last_seen_in_flight: self.last_seen_in_flight.load(Ordering::Relaxed),
            last_seen_peak_in_flight: self.last_seen_peak_in_flight.load(Ordering::Relaxed),
            unreadable_frames: get(&self.unreadable_frames),
            connection_failures: get(&self.connection_failures),
        }
    }
}

/// A slot of the process's in-flight refreshes; held by the refresh task, given back when it ends
/// by any road (answered, given up at its bound, dropped with the runtime).
struct RefreshSlot(Arc<AgentFrameCounters>);

impl Drop for RefreshSlot {
    fn drop(&mut self) {
        self.0.last_seen_in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Did the connection under a stream fail (as opposed to a message that cannot be read)? A status
/// that tonic built from the transport (an h2 reset or error, a hyper or an I/O error) carries
/// that error as its source; the statuses of the message decoder (a protobuf that does not parse,
/// a message over the size limit, a stream that ends inside a message) are made from nothing but
/// their text and carry none. A cancel, an unavailable and an unknown are never the decoder's.
fn read_failed_in_transport(err: &Status) -> bool {
    std::error::Error::source(err).is_some()
        || matches!(
            err.code(),
            Code::Cancelled | Code::Unavailable | Code::DeadlineExceeded | Code::Unknown
        )
}

impl AgentHub {
    /// The counters of the frames of the agent streams (TEST ONLY).
    #[cfg(test)]
    pub(crate) fn agent_frame_stats(&self) -> AgentFrameStats {
        self.agent_frames.stats()
    }
}

/// The refresh of `servers.last_seen_at` of ONE stream, called for every frame that proves the
/// agent is alive (an accepted telemetry sample, a heartbeat).
///
/// * BOUNDED RATE: at most one statement per [`LAST_SEEN_REFRESH_INTERVAL`] per stream, whatever
///   happens to it (a refresh that failed is not retried before the next interval: a database that
///   is struggling is not asked more often). The first one is due one interval after the stream
///   began (the Hello wrote `last_seen_at` itself).
/// * NEVER INLINE: the read loop only decides and spawns; the statement runs in a detached task
///   under [`LAST_SEEN_UPDATE_BOUND`], so a database that does not answer cannot hold the loop
///   (VEZHA-171).
/// * BOUNDED FOR THE PROCESS: at most [`LAST_SEEN_MAX_IN_FLIGHT`] refresh statements are in flight
///   at once for all the streams together (see there); a stream that finds no free slot asks again
///   with its next frame.
/// * RESPECTS THE POOL (VEZHA-214): nothing is tried while the agent runtime's pool is in its
///   hold-off after a failed connect (`backing_off`). Since VEZHA-29 S-RAW-7 the refresh is a call
///   of the `AgentRuntime` port on the agent pool, which MAY dial its first connection (the old
///   refresh never reconnected: it took a usable connection of the in-tree pool within 250 ms or
///   gave up); a failing database is bounded by the pool's connect gate and the call's own bound.
///   Skips and failures are counted ([`AgentFrameCounters`]) and a failure is logged (at most one
///   line per second for the process).
pub(super) struct LastSeenRefresher {
    runtime: Arc<dyn vezha_application::AgentRuntime>,
    server_id: Uuid,
    counters: Arc<AgentFrameCounters>,
    /// On the runtime's clock, which a test moves (`tokio::time::pause` and `advance`).
    due: tokio::time::Instant,
}

impl LastSeenRefresher {
    pub(super) fn new(
        runtime: Arc<dyn vezha_application::AgentRuntime>,
        server_id: Uuid,
        counters: Arc<AgentFrameCounters>,
    ) -> Self {
        let due = tokio::time::Instant::now() + LAST_SEEN_REFRESH_INTERVAL;
        Self {
            runtime,
            server_id,
            counters,
            due,
        }
    }

    /// The agent proved it is alive. Starts a refresh when one is due; returns at once either way.
    pub(super) fn alive(&mut self) {
        let now = tokio::time::Instant::now();
        if now < self.due {
            return;
        }
        if self.runtime.backing_off() {
            self.due = now + LAST_SEEN_REFRESH_INTERVAL;
            self.counters
                .last_seen_skipped_cooling
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(slot) = self.counters.begin_refresh() else {
            // the window is not started: the next frame asks again
            self.counters
                .last_seen_deferred_busy
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        self.due = now + LAST_SEEN_REFRESH_INTERVAL;
        let runtime = self.runtime.clone();
        let counters = self.counters.clone();
        let server_id = self.server_id;
        tokio::spawn(async move {
            let _slot = slot;
            // HOT (VEZHA-29 S-RAW-7, D9): ONE keyed statement through the port, under the client's bound. A call that is not answered by
            // the bound is DROPPED, and a dropped call closes the connection it holds (`call::checkout` hands it out condemned), so a
            // black-holed refresh never leaves a stuck socket in the pool. No connection to be had (the pool is full or held off: the
            // port's `Unavailable`) is "skipped, nothing tried", as it was when the in-tree pool had no usable connection.
            match tokio::time::timeout(LAST_SEEN_UPDATE_BOUND, runtime.touch_last_seen(server_id))
                .await
            {
                Ok(Ok(())) => {
                    counters.last_seen_written.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(err)) if err.is_unavailable() => {
                    counters
                        .last_seen_skipped_unavailable
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(_)) | Err(_) => {
                    let total = counters.last_seen_failed.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Some(suppressed) =
                        counters.log_last_seen.permit(std::time::Instant::now())
                    {
                        warn!(
                            %server_id, total, suppressed,
                            "refreshing servers.last_seen_at failed or was not answered in time \
                             (best effort: the stream is not affected)"
                        );
                    }
                }
            }
        });
    }
}
