use super::*;

impl AgentHub {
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
}

impl AgentHub {
    pub async fn latest_telemetry(&self, sid: Uuid) -> Option<grpc::TelemetrySample> {
        self.latest_telemetry.read().await.get(&sid).cloned()
    }
}

impl AgentHub {
    /// Records the ingest mode gate of the stream `generation` of `sid` (VEZHA-160), replacing
    /// the one of an older stream of the same server. A gate is never replaced by the one of an
    /// OLDER generation (VEZHA-160 QA): `register_relaying` awaits after it hands the generation
    /// out, so the task of an older stream can come here after the newer stream has bound its
    /// own, and the newer stream would be left with no gate (it reads as Active, whatever the
    /// policy it is told).
    pub(super) fn bind_ingest_gate(
        &self,
        sid: Uuid,
        generation: StreamGeneration,
        gate: Arc<IngestGate>,
    ) {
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
    pub(super) fn unbind_ingest_gate(&self, sid: Uuid, generation: StreamGeneration) {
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
    pub(super) fn ingest_drop_reason(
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
}

impl AgentHub {
    /// TEST ONLY (VEZHA-200): the stream task of the agent panics while it handles its next
    /// telemetry sample.
    #[cfg(test)]
    pub(crate) fn panic_on_next_telemetry(&self) {
        self.panic_on_telemetry.store(true, Ordering::SeqCst);
    }
}
