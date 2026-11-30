use super::*;

impl AgentHub {
    pub async fn send_command(
        &self,
        server_id: Uuid,
        cmd_type: i32,
        params: HashMap<String, String>,
    ) -> Result<grpc::CommandResult, String> {
        let command_id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        // Scope-key: bind the waiter to the server_id we're sending the
        // command to. `deliver_command_result` rejects results whose
        // inbound agent doesn't match. It is also bound to the generation of the stream the
        // command goes to (VEZHA-248), read under the same `connections` lock as the sender,
        // so the end of that stream drops it (`fail_command_waiters`).
        let (generation, agent_tx) = {
            let conns = self.connections.read().await;
            let registration = conns
                .get(&server_id)
                .ok_or_else(|| HUB_NOT_CONNECTED.to_string())?;
            self.command_waiters
                .write()
                .await
                .insert(command_id.clone(), (server_id, registration.generation, tx));
            (registration.generation, registration.tx.clone())
        };
        // TL-V25-03: from here on the entry goes with this future, whatever ends it. A caller that
        // wraps the call in a shorter deadline (the MCP tools wait 25 s for a hub that waits 30 s), a REST
        // client that hangs up and a handler that is cancelled drop this future at an `await`; without the
        // guard the entry stayed until the agent answered late or its stream ended.
        let mut guard = CommandWaiterGuard::new(&self.command_waiters, command_id.clone());
        let payload = grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: command_id.clone(),
            command_type: cmd_type,
            params,
        });
        // (a full channel makes this wait for at most the bound of `send_bounded`: a stuck agent
        // fails the caller and loses its registration, which also fails this command's waiter)
        if let Err(e) = self
            .send_to_agent(server_id, generation, &agent_tx, payload)
            .await
        {
            self.command_waiters.write().await.remove(&command_id);
            guard.disarm();
            return Err(e);
        }
        let result = self.await_result(&command_id, rx).await;
        // (`await_result` removed the entry itself: nothing is left for the guard)
        guard.disarm();
        result
    }

    pub async fn fire_command(
        &self,
        server_id: Uuid,
        cmd_type: i32,
        params: HashMap<String, String>,
    ) -> Result<(), String> {
        let payload = grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: Uuid::new_v4().to_string(),
            command_type: cmd_type,
            params,
        });
        self.send_payload(server_id, payload).await
    }

    /// Sends the start (or stop) command of a tunnel to the agent that runs it (VEZHA-199 TL).
    ///
    /// A start command sent with [`AgentHub::fire_command`] goes to whichever stream is
    /// registered when it is sent, and the tunnel is recorded with the generation of the stream
    /// registered when it was opened. When a newer stream registered in between, the command
    /// started a shell on the NEW stream, for a tunnel that is closed (or about to be): an
    /// orphaned shell until that stream ends. This sends to the registered generation of the
    /// tunnel or to nobody: the generation is compared with the registration's under the same
    /// `connections` read lock that the sender is taken from, so it does not depend on the
    /// tunnel's flag having been set already (the sweep that sets it runs after the newer
    /// registration is visible).
    pub async fn fire_command_on_tunnel(
        &self,
        tunnel: &TunnelGuard,
        cmd_type: i32,
        params: HashMap<String, String>,
    ) -> Result<(), String> {
        let Some(generation) = tunnel.generation else {
            return Err(HUB_NOT_CONNECTED.to_string());
        };
        let tx = self
            .connections
            .read()
            .await
            .get(&tunnel.server_id)
            .filter(|registration| registration.generation == generation)
            .map(|registration| registration.tx.clone())
            .ok_or_else(|| "The agent stream that owns the tunnel has ended".to_string())?;
        #[cfg(test)]
        self.pass_tunnel_gate(TunnelStep::BeforeStartSend).await;
        let payload = grpc::server_to_agent::Payload::Command(grpc::Command {
            command_id: Uuid::new_v4().to_string(),
            command_type: cmd_type,
            params,
        });
        // the `connections` lock is not held here (see `sender_of`)
        self.send_bounded(
            tunnel.server_id,
            generation,
            &tx,
            Ok(grpc::ServerToAgent {
                payload: Some(payload),
            }),
        )
        .await
    }
}

impl AgentHub {
    pub(super) async fn send_payload(
        &self,
        server_id: Uuid,
        payload: grpc::server_to_agent::Payload,
    ) -> Result<(), String> {
        let (generation, tx) = self
            .sender_of(server_id)
            .await
            .ok_or_else(|| HUB_NOT_CONNECTED.to_string())?;
        self.send_to_agent(server_id, generation, &tx, payload)
            .await
    }

    /// Sends `payload` on the channel of the agent stream `generation` of `server_id`. The
    /// `connections` lock is not held here: a full channel makes this wait, for at most the bound
    /// of `send_bounded`.
    async fn send_to_agent(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        tx: &AgentTx,
        payload: grpc::server_to_agent::Payload,
    ) -> Result<(), String> {
        let msg = grpc::ServerToAgent {
            payload: Some(payload),
        };
        self.send_bounded(server_id, generation, tx, Ok(msg)).await
    }

    /// The ONE way a message goes into an agent's outbound channel from a caller that is not the
    /// agent's own stream (VEZHA-200): `try_send`, which is all the healthy case costs (no timer);
    /// when the channel is full, a wait for ONE free slot of at most
    /// [`AgentHub::agent_send_timeout`] ([`AGENT_SEND_TIMEOUT`] by default). A slot that frees
    /// inside the bound means the agent is reading (however slowly): the message goes in and the
    /// stream stays. Past it the agent has not taken a message for the whole bound (it answers
    /// the h2 pings and has stopped reading its stream): the call fails with
    /// [`AGENT_STUCK_ERROR`] and THAT stream's registration is dropped
    /// ([`AgentHub::evict_stuck_stream`]), so that every later caller fails at once instead of
    /// waiting a bound each. A channel whose receiver is gone fails as it always did
    /// (`Send to agent failed`). `send_timeout` is cancel safe: a caller that is dropped while
    /// it waits sends nothing and evicts nothing.
    ///
    /// The bound is the channel's, not the caller's: callers queue for slots in order, so with
    /// several waiting the last one waits for as many slots as there are callers ahead of it.
    /// When a wait times out and another caller's send got in during it
    /// ([`Registration::progress`]) the agent IS reading, only slower than this caller's place in
    /// the queue allows: the wait starts again instead of the stream being dropped. It ends for
    /// good when the message gets in, or when a whole bound passes in which no send got in.
    ///
    /// No hub lock is held while waiting (the sender was cloned out under the `connections` read
    /// lock and that lock released: see [`AgentHub::sender_of`]), and the eviction takes
    /// `connections` and the locks after it in the hub's lock order.
    pub(super) async fn send_bounded(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
        tx: &AgentTx,
        message: Result<grpc::ServerToAgent, Status>,
    ) -> Result<(), String> {
        let mut message = match tx.try_send(message) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(HUB_SEND_FAILED.to_string());
            }
            Err(mpsc::error::TrySendError::Full(message)) => message,
        };
        // the channel is full: the rare path, which may take the read lock for a moment (nothing
        // else is held). `None`: the registration is not this stream's any more (replaced or
        // ended): the wait is bounded all the same, and there is nothing to drop at its end.
        let progress = self
            .connections
            .read()
            .await
            .get(&server_id)
            .filter(|current| current.generation == generation)
            .map(|current| current.progress.clone());
        loop {
            let seen = progress.as_ref().map(|count| count.load(Ordering::SeqCst));
            match tx.send_timeout(message, self.agent_send_timeout()).await {
                Ok(()) => {
                    if let Some(count) = &progress {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    return Ok(());
                }
                Err(mpsc::error::SendTimeoutError::Closed(_)) => {
                    return Err(HUB_SEND_FAILED.to_string());
                }
                Err(mpsc::error::SendTimeoutError::Timeout(returned)) => {
                    let moved = progress
                        .as_ref()
                        .is_some_and(|count| Some(count.load(Ordering::SeqCst)) != seen);
                    if moved {
                        message = returned;
                        continue;
                    }
                    self.evict_stuck_stream(server_id, generation).await;
                    return Err(AGENT_STUCK_ERROR.to_string());
                }
            }
        }
    }

    /// The bound of the wait for room in an agent's channel (see [`AGENT_SEND_TIMEOUT`]).
    pub(crate) fn agent_send_timeout(&self) -> StdDuration {
        StdDuration::from_millis(self.agent_send_timeout_ms.load(Ordering::Relaxed))
    }

    /// TEST ONLY (VEZHA-200): the bound of the wait for room in an agent's channel for this hub.
    #[cfg(test)]
    pub(crate) fn set_agent_send_timeout(&self, bound: StdDuration) {
        let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        self.agent_send_timeout_ms.store(millis, Ordering::Relaxed);
    }

    /// TEST ONLY (VEZHA-200): how many messages more the channel of the stream `server_id` is
    /// registered with takes before it is full (`None`: nobody is registered).
    #[cfg(test)]
    pub(crate) async fn agent_channel_room(&self, server_id: Uuid) -> Option<usize> {
        self.connections
            .read()
            .await
            .get(&server_id)
            .map(|registration| registration.tx.capacity())
    }
}

impl AgentHub {
    /// Drops the registration of the stream `generation` of `server_id` because a send to it
    /// found its channel full for the whole bound (VEZHA-200): the stream's read loop is
    /// cancelled (the stream task then ends and runs its cleanup, as for an evicted stream), and
    /// the registration, its sample and its tunnels go NOW, by the same generation-checked
    /// removal as the stream's own cleanup ([`AgentHub::end_registration`]), so the server shows
    /// offline and the callers that come next fail without waiting. No notice is queued for the
    /// stream (its channel is full, that is the point). Idempotent by generation: many callers
    /// time out together, and the stream's own cleanup runs after this; whoever is second finds
    /// another generation or nothing and changes nothing. A stream that has been replaced or has
    /// ended meanwhile is left alone: only the CURRENT registration is the stuck one.
    ///
    /// What the agent does next is its own: the real agent notices when its h2 stream ends (the
    /// stream task ending drops the request half and every sender of the response) or when it
    /// reads again, and reconnects after its fixed 5 s as a first registration.
    async fn evict_stuck_stream(&self, server_id: Uuid, generation: StreamGeneration) {
        let current = self
            .connections
            .read()
            .await
            .get(&server_id)
            .filter(|current| current.generation == generation)
            .map(|current| (current.cancel.clone(), current.nats.clone()));
        let Some((cancel, nats)) = current else {
            return;
        };
        warn!(
            %server_id, generation,
            timeout_ms = self.agent_send_timeout_ms.load(Ordering::Relaxed),
            "agent stream dropped: a send to it found its channel full for the whole bound (the \
             agent answers the transport's pings and has stopped reading its stream)",
        );
        cancel.cancel();
        // the NATS client of the stream's own task (kept in its registration) so that the browser
        // node of a NATS-relayed session of this stream is told it closed (VEZHA-240), as by the
        // stream's own cleanup; no hub lock is held
        self.end_registration(server_id, generation, &nats).await;
    }

    /// The outbound sender of the stream `server_id` is registered with, and its generation,
    /// cloned out so that the `connections` lock is released before anything is sent. A send
    /// waits when the agent's channel is full (an agent that stopped reading its stream); holding
    /// the read lock across that wait made the first writer (any `register`, from any agent) wait
    /// behind it and every later reader (`is_online`, every other send) behind that writer,
    /// so one stuck agent froze the hub for all servers.
    pub(super) async fn sender_of(&self, server_id: Uuid) -> Option<(StreamGeneration, AgentTx)> {
        self.connections
            .read()
            .await
            .get(&server_id)
            .map(|registration| (registration.generation, registration.tx.clone()))
    }

    /// Drops the senders of the command waiters that were registered for stream `generation` of
    /// `server_id` (VEZHA-248): each caller gets [`COMMAND_WAITER_DROPPED`] from
    /// [`AgentHub::await_result`] at once. Called when that stream ended, was evicted or was
    /// replaced, after `connections` is released. Only that generation: the waiters of a newer
    /// stream of the same server, and of other servers, stay. A result that arrives later finds
    /// no entry and is counted as one nobody waits for. Returns how many were dropped.
    pub(super) async fn fail_command_waiters(
        &self,
        server_id: Uuid,
        generation: StreamGeneration,
    ) -> usize {
        let mut waiters = self.command_waiters.write().await;
        let before = waiters.len();
        waiters
            .retain(|_, (server, recorded, _)| !(*server == server_id && *recorded == generation));
        before - waiters.len()
    }

    async fn await_result(
        &self,
        command_id: &str,
        rx: oneshot::Receiver<grpc::CommandResult>,
    ) -> Result<grpc::CommandResult, String> {
        let res = tokio::time::timeout(StdDuration::from_secs(30), rx).await;
        self.command_waiters.write().await.remove(command_id);
        match res {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(_)) => Err(COMMAND_WAITER_DROPPED.to_string()),
            Err(_) => Err(HUB_COMMAND_TIMED_OUT.to_string()),
        }
    }

    /// Deliver a CommandResult back to the waiter — but only if the
    /// inbound agent (`from_server_id`) is the same one we sent the
    /// command to. Mismatch is logged and dropped; without this check
    /// any agent could poison another server's command result by
    /// echoing back a guessed/observed command_id. The waiter's
    /// `await_result` then times out, which is the right outcome —
    /// the legitimate target agent will deliver later, or the call
    /// times out cleanly.
    pub(super) async fn deliver_command_result(
        &self,
        command_id: &str,
        result: grpc::CommandResult,
        from_server_id: Uuid,
    ) {
        let mut waiters = self.command_waiters.write().await;
        match waiters.get(command_id) {
            Some((expected, _, _)) if *expected == from_server_id => {
                if let Some((_, _, tx)) = waiters.remove(command_id) {
                    let _ = tx.send(result);
                }
            }
            Some((expected, _, _)) => {
                // counted, and one line a second (QA of VEZHA-173)
                if let Some(suppressed) = self.agent_frames.note_wrong_server_command_result() {
                    warn!(
                        %command_id, %from_server_id, expected = %expected, suppressed,
                        "command_result from wrong server_id; dropping",
                    );
                }
            }
            None => {
                // Either timed out / cancelled, or never registered: dropped, COUNTED (VEZHA-173)
                self.agent_frames.note_unmatched_command_result();
            }
        }
    }
}

#[cfg(test)]
mod qa_g1h_commands_target_tests;
