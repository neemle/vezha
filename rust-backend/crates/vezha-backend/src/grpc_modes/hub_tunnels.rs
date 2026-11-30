use super::*;

impl AgentHub {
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
}

impl AgentHub {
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
    pub(super) async fn pass_tunnel_gate(&self, step: TunnelStep) {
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
}

impl AgentHub {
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
    pub(super) async fn close_stalled_tunnel(&self, server_id: Uuid, stalled: TunnelHandle) {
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

#[cfg(test)]
mod qa_g1i_tunnels_target_tests;
