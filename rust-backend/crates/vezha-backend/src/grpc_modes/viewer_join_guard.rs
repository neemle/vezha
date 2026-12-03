//! The guard of a viewer join in flight (VEZHA-36 O6b, F-1 of the O6 QA).
//!
//! [`AgentHub::increment_viewers`] takes the count first and then waits (for the stop debounce's lock and, for the first viewer of a
//! collector, for the push of the configuration: `send_bounded` waits for room when the agent's channel is full). The caller of the
//! join, the live-telemetry stream of a client, can be dropped at any of those waits (the client left, a timeout, a panic that unwinds
//! through the future), and the count it took stayed: no guard existed yet to give it back, so the next viewer's leave took the count
//! from 2 to 1 and never to 0, no stop was pushed, and the collector kept running on the agent until the backend restarted.
//!
//! The guard is armed right after the count is taken (a drop before that point took nothing) and stood down by [`ViewerJoinGuard::disarm`]
//! when the join is about to return its count to the caller, who now owns it. Dropped while armed (the future was dropped at a wait, or
//! the join panicked) it gives the count back through [`AgentHub::decrement_viewers`], from a task of the runtime because the leave must
//! wait for locks, and a `Drop` cannot: the leave arms the 5 s debounce that switches the collector off again.

use std::sync::Arc;

use super::*;

pub(super) struct ViewerJoinGuard {
    hub: Option<Arc<AgentHub>>,
    server_id: Uuid,
    feature: &'static str,
}

impl ViewerJoinGuard {
    pub(super) fn arm(hub: &Arc<AgentHub>, server_id: Uuid, feature: &'static str) -> Self {
        Self {
            hub: Some(Arc::clone(hub)),
            server_id,
            feature,
        }
    }

    pub(super) fn disarm(mut self) {
        self.hub = None;
    }
}

impl Drop for ViewerJoinGuard {
    fn drop(&mut self) {
        let Some(hub) = self.hub.take() else {
            return;
        };
        let (server_id, feature) = (self.server_id, self.feature);
        // (no runtime, no task: the process is going down and the count dies with it)
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                hub.decrement_viewers(server_id, feature).await;
            });
        }
    }
}
