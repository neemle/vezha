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

impl AgentHub {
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
        let malformed = kind.is_empty()
            || owner
                .as_deref()
                .is_some_and(|o| o.is_empty() || o.contains('.'));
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
        match Uuid::parse_str(&owner) {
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
}

impl AgentHub {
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
        nats: &Option<crate::SharedBus>,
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
}

#[cfg(test)]
mod qa_g1i_tunnels_target_tests;
