//! The guard of a viewer join in flight (VEZHA-36 O6b, F-1 of the O6 QA; O6c, F-1 of the O6b QA).
//!
//! [`AgentHub::increment_viewers`] takes the count first and then waits (for the stop debounce's lock and, for the first viewer of a
//! collector, for the push of the configuration: `send_bounded` waits for room when the agent's channel is full). The caller of the
//! join, the live-telemetry stream of a client, can be dropped at any of those waits (the client left, a timeout, a panic that unwinds
//! through the future), and the count it took stayed: no guard existed yet to give it back, so the next viewer's leave took the count
//! from 2 to 1 and never to 0, no stop was pushed, and the collector kept running on the agent until the backend restarted.
//!
//! The guard is armed right after the count is taken (a drop before that point took nothing) and stood down by [`ViewerJoinGuard::disarm`]
//! when the join is about to return its count to the caller, who now owns it. Dropped while armed (the future was dropped at a wait, or
//! the join panicked) it gives the count back INSIDE `Drop`, in one atomic step ([`release_viewer`]): a join that is dropped is a join
//! that did not happen at the instant it is dropped, so a viewer that joins right after never sees the phantom count. (O6b gave the
//! count back from a spawned task, and a viewer that joined before that task ran was not a first viewer: nothing was pushed for it and
//! the collector stayed off for up to 30 s, until the next tick of the policy loop: F-1 of the O6b QA.) The 5 s stop debounce is
//! registered at the drop too, under the same hold of its lock as the count, when the lock is free (`try_write`:
//! [`AgentHub::register_stop_debounce`]); only when somebody holds the lock (a join dropped while it waits for it is the common case)
//! is it left to a task ([`AgentHub::arm_stop_debounce`]). A `Drop` outside a runtime gives the count back and registers nothing and
//! does not panic (the process is going down and the debounce dies with it).

use super::*;

/// The counter of `feature` in `counts` (`processes`, `containers`, `services` or `web_stats`; any other name has none).
pub(super) fn counter_of<'a>(counts: &'a ViewerCounts, feature: &str) -> Option<&'a AtomicU32> {
    match feature {
        "processes" => Some(&counts.processes),
        "containers" => Some(&counts.containers),
        "services" => Some(&counts.services),
        "web_stats" => Some(&counts.web_stats),
        _ => None,
    }
}

/// One viewer less, in ONE atomic step that never goes below zero (O6c, F-2 of the O6b QA: the clamp was a `fetch_sub` followed by a
/// `store(0)`, and a join that landed between the two had its count erased). Returns whether the count reached zero (or was zero
/// already: a leave of nobody still arms the debounce, as it always did), that is, whether the stop debounce is to be armed.
pub(super) fn release_viewer(counter: &AtomicU32) -> bool {
    let previous = match counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
        Some(count.saturating_sub(1))
    }) {
        Ok(previous) | Err(previous) => previous,
    };
    previous <= 1
}

/// The pending stop debounces of the hub, one per `(server, feature)`. The value is an `Arc` so that a timer can tell
/// its own entry from the entry of a NEWER debounce of the same key (`Arc::ptr_eq`): see
/// [`AgentHub::register_stop_debounce`].
type StopDebounces = HashMap<(Uuid, &'static str), Arc<tokio_util::sync::CancellationToken>>;

impl AgentHub {
    /// Registers in `debounce` (the hub's map, locked by the caller) the 5 s debounce that switches a collector off after its last
    /// viewer left, and starts its timer: no viewer in 5 s pushes a configuration without it, a join before that cancels it. Synchronous
    /// and to be called from inside a runtime (it spawns the timer). The caller takes the count down and calls this under ONE hold of
    /// the lock (O6c, hosted run 47159804092): whoever sees the count at zero and then reads the map finds the debounce, so "no viewer
    /// and no debounce in the map" is a quiet hub, not a leave that has not got round to registering.
    ///
    /// The timer removes its entry after its push, and only if the entry is still ITS OWN (O6d, F-2 of the O6c QA): the
    /// push can wait for room (an agent that does not read), and a viewer that joins (removes the entry) and leaves
    /// (registers a newer debounce) in that time must keep its entry, or the map would read empty while a stop push is
    /// still owed.
    pub(super) fn register_stop_debounce(
        self: &Arc<Self>,
        debounce: &mut StopDebounces,
        server_id: Uuid,
        feature: &'static str,
    ) {
        let hub = self.clone();
        let cancel = Arc::new(tokio_util::sync::CancellationToken::new());
        if let Some(old) = debounce.insert((server_id, feature), cancel.clone()) {
            old.cancel();
        }
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(StdDuration::from_secs(5)) => {
                    // No new viewer in 5s — send config update to stop collector
                    hub.push_collection_config(server_id).await;
                    let mut debounce = hub.stop_debounce.write().await;
                    if debounce
                        .get(&(server_id, feature))
                        .is_some_and(|entry| Arc::ptr_eq(entry, &cancel))
                    {
                        debounce.remove(&(server_id, feature));
                    }
                }
                _ = cancel.cancelled() => {
                    // Cancelled — a new viewer connected, don't stop
                }
            }
        });
    }

    /// The same, for a caller that gave the count back without the lock (a join dropped while the lock was held by somebody else): it
    /// waits for the lock.
    pub(super) async fn arm_stop_debounce(
        self: &Arc<Self>,
        server_id: Uuid,
        feature: &'static str,
    ) {
        let mut debounce = self.stop_debounce.write().await;
        self.register_stop_debounce(&mut debounce, server_id, feature);
    }
}

pub(super) struct ViewerJoinGuard {
    /// `Some` while armed; the hub is only used to arm the stop debounce.
    hub: Option<Arc<AgentHub>>,
    counts: Arc<ViewerCounts>,
    server_id: Uuid,
    feature: &'static str,
}

impl ViewerJoinGuard {
    pub(super) fn arm(
        hub: &Arc<AgentHub>,
        counts: &Arc<ViewerCounts>,
        server_id: Uuid,
        feature: &'static str,
    ) -> Self {
        Self {
            hub: Some(Arc::clone(hub)),
            counts: Arc::clone(counts),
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
        let Some(counter) = counter_of(&self.counts, self.feature) else {
            return;
        };
        let (server_id, feature) = (self.server_id, self.feature);
        // (no runtime, no debounce: the process is going down and it would die with it)
        let runtime = tokio::runtime::Handle::try_current().ok();
        // the lock is free: the count goes back and the debounce is registered under one hold of it, at the drop
        if let Ok(mut debounce) = hub.stop_debounce.try_write() {
            if release_viewer(counter) && runtime.is_some() {
                hub.register_stop_debounce(&mut debounce, server_id, feature);
            }
            return;
        }
        // somebody holds the lock: the count goes back NOW, before anything else can run, the debounce from a task
        if !release_viewer(counter) {
            return;
        }
        if let Some(runtime) = runtime {
            runtime.spawn(async move {
                hub.arm_stop_debounce(server_id, feature).await;
            });
        }
    }
}
