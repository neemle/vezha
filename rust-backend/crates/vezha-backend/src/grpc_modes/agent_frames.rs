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

/// The least time between two refreshes of `servers.last_seen_at` by ONE stream. The online
/// count of the cluster statistics falls back to `last_seen_at` against the cluster's offline
/// threshold (120 s by default), so the refresh has to be several times shorter than that.
pub(super) const LAST_SEEN_REFRESH_INTERVAL: StdDuration = StdDuration::from_secs(30);

/// The longest a refresh statement may take. A refresh that is not answered by then is given up
/// (counted and logged); it never holds the stream's read loop, which does not wait for it at all.
pub(super) const LAST_SEEN_UPDATE_BOUND: StdDuration = StdDuration::from_secs(1);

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
    /// Refresh statements that ran and were answered.
    last_seen_written: AtomicU64,
    /// Refresh statements that failed or were not answered within [`LAST_SEEN_UPDATE_BOUND`].
    last_seen_failed: AtomicU64,
    /// Refreshes not tried: the pool is in its hold-off after a failed reconnect (VEZHA-214).
    last_seen_skipped_cooling: AtomicU64,
    /// Refreshes not tried: the pool holds no usable connection (its reconnect belongs to the
    /// callers that need an answer, such as the policy loop of the stream, never to a refresh).
    last_seen_skipped_unavailable: AtomicU64,
    /// Streams that ended because a message could not be read.
    unreadable_frames: AtomicU64,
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
    pub last_seen_written: u64,
    pub last_seen_failed: u64,
    pub last_seen_skipped_cooling: u64,
    pub last_seen_skipped_unavailable: u64,
    pub unreadable_frames: u64,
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

    /// A tunnel frame that named no open session.
    pub(super) fn note_unrouted_tunnel_frame(&self) {
        self.unrouted_tunnel_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// A message of a stream could not be read: counted, and logged as the gRPC code only (the
    /// decoder's text carries values the peer chose).
    pub(super) fn note_unreadable(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        code: Code,
    ) {
        self.unreadable_frames.fetch_add(1, Ordering::Relaxed);
        warn!(
            %server_id,
            generation,
            grpc_code = ?code,
            "agent stream: a message could not be read (undecodable, over the size limit or the \
             connection failed); the stream ends and the agent is told the fixed status"
        );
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
            last_seen_written: get(&self.last_seen_written),
            last_seen_failed: get(&self.last_seen_failed),
            last_seen_skipped_cooling: get(&self.last_seen_skipped_cooling),
            last_seen_skipped_unavailable: get(&self.last_seen_skipped_unavailable),
            unreadable_frames: get(&self.unreadable_frames),
        }
    }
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
/// * RESPECTS THE POOL (VEZHA-214): nothing is tried while the pool is in its hold-off after a
///   failed reconnect, and a refresh never reconnects (it uses the connection the pool holds if it
///   is usable; the stream's policy loop, every 30 s, is what reconnects a pool for the stream).
///   Skips and failures are counted ([`AgentFrameCounters`]) and a failure is logged (at most one
///   line per second for the process).
pub(super) struct LastSeenRefresher {
    pool: crate::PgPool,
    server_id: Uuid,
    counters: Arc<AgentFrameCounters>,
    /// On the runtime's clock, which a test moves (`tokio::time::pause` and `advance`).
    due: tokio::time::Instant,
}

impl LastSeenRefresher {
    pub(super) fn new(
        pool: crate::PgPool,
        server_id: Uuid,
        counters: Arc<AgentFrameCounters>,
    ) -> Self {
        let due = tokio::time::Instant::now() + LAST_SEEN_REFRESH_INTERVAL;
        Self {
            pool,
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
        self.due = now + LAST_SEEN_REFRESH_INTERVAL;
        if self.pool.cooling_down() {
            self.counters
                .last_seen_skipped_cooling
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let pool = self.pool.clone();
        let counters = self.counters.clone();
        let server_id = self.server_id;
        tokio::spawn(async move {
            let statement = async {
                let conn = pool.usable_connection().await?;
                Some(
                    conn.execute(
                        "UPDATE servers SET last_seen_at = NOW() WHERE id = $1",
                        &[&server_id],
                    )
                    .await,
                )
            };
            match tokio::time::timeout(LAST_SEEN_UPDATE_BOUND, statement).await {
                Ok(Some(Ok(_))) => {
                    counters.last_seen_written.fetch_add(1, Ordering::Relaxed);
                }
                Ok(None) => {
                    counters
                        .last_seen_skipped_unavailable
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(Some(Err(_))) | Err(_) => {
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
