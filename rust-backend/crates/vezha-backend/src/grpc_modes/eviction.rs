use super::*;

/// Eviction times of the flap breaker: per server, the times of its evictions inside the window.
/// Memory is bounded: at most [`EVICTION_FLAP_MAX`] times per server, and a server is forgotten
/// once all its times have expired (swept at most once per window, on a registration).
pub(super) struct EvictionLog {
    /// How many evictions of one server fit in a window (`usize::MAX`: the breaker is off, TEST).
    max: usize,
    pub(super) by_server: HashMap<Uuid, VecDeque<tokio::time::Instant>>,
    /// The live streams the breaker did NOT evict, per server (VEZHA-175 TL review): told when
    /// the stream that owns the server ends. Held weakly (the stream's own sender clones keep it
    /// reachable while it runs and are all that is needed), removed by the stream's own cleanup,
    /// and pruned of dead streams on every refusal and sweep: at most one entry per open stream.
    pub(super) refused: HashMap<Uuid, Vec<RefusedStream>>,
    last_sweep: tokio::time::Instant,
}

/// A replaced stream that is still open because the flap breaker refused to evict it.
pub(super) struct RefusedStream {
    pub(super) generation: StreamGeneration,
    pub(super) tx: mpsc::WeakSender<Result<grpc::ServerToAgent, Status>>,
    pub(super) cancel: tokio_util::sync::CancellationToken,
}

impl RefusedStream {
    /// False once every sender of the stream is gone: its loop and its policy task have ended.
    fn is_open(&self) -> bool {
        self.tx.upgrade().is_some()
    }
}

impl EvictionLog {
    pub(super) fn new(max: usize) -> Self {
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
    pub(super) fn sweep(&mut self, now: tokio::time::Instant) {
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
    pub(super) fn remember_refused(&mut self, server_id: Uuid, stream: RefusedStream) {
        let streams = self.refused.entry(server_id).or_default();
        streams.retain(RefusedStream::is_open);
        streams.push(stream);
    }

    /// The stream `generation` of `server_id` has ended: forget it. When it was the OWNER of the
    /// server (`owner_ended`), hands back every stream that was refused for this server, to be
    /// told; otherwise nothing.
    pub(super) fn settle_refused(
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
    pub(super) fn admit(
        &mut self,
        server_id: Uuid,
        now: tokio::time::Instant,
    ) -> Result<(), usize> {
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
pub(super) enum FlapVerdict {
    /// Nothing live was replaced (a first registration, or after the previous stream ended).
    NoIncumbent,
    /// A live stream was replaced and may be evicted (and the eviction is recorded).
    Evict,
    /// A live stream was replaced, but the server already had `evictions` evictions inside the
    /// window: it is not evicted.
    Refuse { evictions: usize },
}

/// The `SessionEvicted` message (BR-022) with `reason`.
pub(super) fn session_evicted_message(reason: &str) -> grpc::ServerToAgent {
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
pub(super) fn stop_message(stop_cmd: i32, session_id: &str) -> grpc::ServerToAgent {
    grpc::ServerToAgent {
        payload: Some(grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: Uuid::new_v4().to_string(),
            command_type: stop_cmd,
            params: HashMap::from([("session_id".to_string(), session_id.to_string())]),
        })),
    }
}
