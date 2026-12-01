use super::*;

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
    nats: Option<crate::SharedBus>,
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
        nats: Option<crate::SharedBus>,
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

#[cfg(test)]
mod qa_g1j_cleanup_target_tests;
